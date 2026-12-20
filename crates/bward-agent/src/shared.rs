//! The backend shared between client sessions, the tray and background tasks,
//! plus the policy that keeps its vault fresh.

use std::sync::Arc;
use std::time::Duration;

use bward_core::{Backend, Error, Result, SyncMode};
use tokio::sync::{Mutex, MutexGuard};
use tokio::time::Instant;

/// A vault checked against the server this recently is served as-is.
const FRESH_FOR: Duration = Duration::from_secs(15);

/// How long reading an item waits for a freshness check before falling back to
/// the cached copy. The check itself carries on in the background.
const READ_WAIT: Duration = Duration::from_secs(3);

/// How often the vault is checked in the background while unlocked.
pub const BACKGROUND_CHECK: Duration = Duration::from_secs(60);

pub struct Shared {
    backend: Mutex<Box<dyn Backend>>,
    /// Held for a whole refresh, so concurrent callers share one round-trip.
    refreshing: Mutex<()>,
    /// When the last check finished, whether or not the server was reachable:
    /// an offline server must not delay every single read.
    checked_at: std::sync::Mutex<Option<Instant>>,
}

pub type SharedBackend = Arc<Shared>;

impl Shared {
    pub fn new(backend: Box<dyn Backend>) -> Self {
        Self {
            backend: Mutex::new(backend),
            refreshing: Mutex::new(()),
            checked_at: std::sync::Mutex::new(None),
        }
    }

    pub async fn lock(&self) -> MutexGuard<'_, Box<dyn Backend>> {
        self.backend.lock().await
    }

    /// Record that the vault was just brought up to date (or tried to be).
    pub fn mark_checked(&self) {
        *self.checked_at.lock().unwrap() = Some(Instant::now());
    }

    fn recently_checked(&self) -> bool {
        self.checked_at
            .lock()
            .unwrap()
            .is_some_and(|t| t.elapsed() < FRESH_FOR)
    }

    /// Sync with the server now. The backend is only locked to start the fetch
    /// and to install the result, never across the network round-trip.
    pub async fn refresh(&self, mode: SyncMode) -> Result<()> {
        let _gate = self.refreshing.lock().await;
        self.refresh_gated(mode).await
    }

    async fn refresh_if_stale(&self) -> Result<()> {
        let _gate = self.refreshing.lock().await;
        // Whoever held the gate before us may have just done the work.
        if self.recently_checked() {
            return Ok(());
        }
        self.refresh_gated(SyncMode::IfChanged).await
    }

    async fn refresh_gated(&self, mode: SyncMode) -> Result<()> {
        let fetch = self.lock().await.fetch_sync(mode)?;
        let fetched = fetch.await;
        let result = self.lock().await.apply_sync(fetched).await;
        self.mark_checked();
        result
    }

    /// Check for changes without making the caller wait. `force` ignores how
    /// recently the vault was checked.
    pub fn refresh_in_background(self: &Arc<Self>, force: bool) {
        if !force && self.recently_checked() {
            return;
        }
        let shared = self.clone();
        tokio::spawn(async move {
            let result = if force {
                shared.refresh(SyncMode::IfChanged).await
            } else {
                shared.refresh_if_stale().await
            };
            log_outcome(result);
        });
    }

    /// Make sure the vault is current before an item is read, within reason:
    /// when the server is slow or unreachable the cached copy is used.
    pub async fn ensure_fresh(self: &Arc<Self>) {
        if self.recently_checked() {
            return;
        }
        let shared = self.clone();
        // Spawned so that giving up waiting doesn't cancel it mid-request.
        let task = tokio::spawn(async move { log_outcome(shared.refresh_if_stale().await) });
        if tokio::time::timeout(READ_WAIT, task).await.is_err() {
            tracing::debug!("freshness check is slow; serving the cached vault");
        }
    }
}

fn log_outcome(result: Result<()>) {
    match result {
        Ok(()) | Err(Error::Locked) => {}
        Err(Error::Network(_)) => tracing::debug!("background sync: offline, skipping"),
        Err(e) => tracing::warn!("background sync failed: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use bward_core::mock::MockBackend;
    use bward_core::*;

    /// Unlocked mock whose syncs take `delay` and are counted.
    struct SlowSync {
        inner: MockBackend,
        delay: Duration,
        fetches: Arc<AtomicUsize>,
        applied: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Backend for SlowSync {
        fn fetch_sync(&self, _: SyncMode) -> Result<SyncFetch> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            let delay = self.delay;
            Ok(Box::pin(async move {
                tokio::time::sleep(delay).await;
                Box::new(()) as FetchedSync
            }))
        }
        async fn apply_sync(&mut self, _: FetchedSync) -> Result<()> {
            self.applied.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn vault_version(&self) -> u64 {
            0
        }
        async fn login(&mut self, e: &str, p: &str, s: &str) -> Result<LoginOutcome> {
            self.inner.login(e, p, s).await
        }
        async fn submit_mfa(&mut self, c: &str, m: MfaMethod) -> Result<()> {
            self.inner.submit_mfa(c, m).await
        }
        async fn unlock(&mut self, p: &str) -> Result<()> {
            self.inner.unlock(p).await
        }
        async fn lock(&mut self) {
            self.inner.lock().await
        }
        async fn verify_password(&self, p: &str) -> Result<bool> {
            self.inner.verify_password(p).await
        }
        async fn forget(&mut self) -> Result<()> {
            self.inner.forget().await
        }
        fn state(&self) -> BackendState {
            self.inner.state()
        }
        fn item_summaries(&self) -> Vec<VaultItemSummary> {
            self.inner.item_summaries()
        }
        fn folders(&self) -> &[Folder] {
            self.inner.folders()
        }
        fn organizations(&self) -> &[Organization] {
            self.inner.organizations()
        }
        async fn reveal_item(&self, id: &ItemId) -> Result<VaultItem> {
            self.inner.reveal_item(id).await
        }
        async fn totp_code(&self, id: &ItemId) -> Result<Option<TotpCode>> {
            self.inner.totp_code(id).await
        }
        async fn get_item(&self, id: &ItemId) -> Result<ItemDraft> {
            self.inner.get_item(id).await
        }
        async fn create_item(&mut self, d: &ItemDraft) -> Result<()> {
            self.inner.create_item(d).await
        }
        async fn update_item(&mut self, id: &ItemId, d: &ItemDraft) -> Result<()> {
            self.inner.update_item(id, d).await
        }
        async fn soft_delete_item(&mut self, id: &ItemId) -> Result<()> {
            self.inner.soft_delete_item(id).await
        }
        async fn restore_item(&mut self, id: &ItemId) -> Result<()> {
            self.inner.restore_item(id).await
        }
        async fn delete_item(&mut self, id: &ItemId) -> Result<()> {
            self.inner.delete_item(id).await
        }
    }

    fn slow(delay_secs: u64) -> (SharedBackend, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let (fetches, applied) = (Arc::default(), Arc::default());
        let shared = Arc::new(Shared::new(Box::new(SlowSync {
            inner: MockBackend::unlocked_with_fixtures(),
            delay: Duration::from_secs(delay_secs),
            fetches: Arc::clone(&fetches),
            applied: Arc::clone(&applied),
        })));
        (shared, fetches, applied)
    }

    #[tokio::test(start_paused = true)]
    async fn read_waits_for_check_then_trusts_it_briefly() {
        let (shared, fetches, applied) = slow(1);
        shared.ensure_fresh().await;
        assert_eq!(applied.load(Ordering::SeqCst), 1, "read must wait");
        shared.ensure_fresh().await;
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        tokio::time::advance(FRESH_FOR).await;
        shared.ensure_fresh().await;
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_check_stops_blocking_the_read_but_still_lands() {
        let (shared, _, applied) = slow(20);
        let start = Instant::now();
        shared.ensure_fresh().await;
        assert!(start.elapsed() < Duration::from_secs(4));
        assert_eq!(applied.load(Ordering::SeqCst), 0);

        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(applied.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn backend_stays_available_and_concurrent_checks_are_shared() {
        let (shared, fetches, _) = slow(2);
        let a = tokio::spawn({
            let s = shared.clone();
            async move { s.ensure_fresh().await }
        });
        let b = tokio::spawn({
            let s = shared.clone();
            async move { s.ensure_fresh().await }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        let start = Instant::now();
        assert_eq!(shared.lock().await.state(), BackendState::Unlocked);
        assert_eq!(start.elapsed(), Duration::ZERO, "lock held across network");

        a.await.unwrap();
        b.await.unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }
}
