use std::any::Any;
use std::future::Future;
use std::pin::Pin;

use async_trait::async_trait;

use crate::error::Result;
use crate::types::{
    BackendState, Folder, ItemId, LoginOutcome, MfaMethod, Organization, TotpCode, VaultItem,
    VaultItemSummary,
};

/// How hard a sync should try to avoid downloading the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    /// Ask the server whether anything changed; download only if it did.
    IfChanged,
    /// Always download the whole vault.
    Full,
}

/// Backend-specific result of the network half of a sync. Opaque to callers:
/// hand it back to [`Backend::apply_sync`] on the backend that produced it.
pub type FetchedSync = Box<dyn Any + Send>;

/// Network half of a sync. Borrows nothing from the backend, so it can be
/// awaited without holding the backend's lock.
pub type SyncFetch = Pin<Box<dyn Future<Output = FetchedSync> + Send>>;

#[async_trait]
pub trait Backend: Send {
    async fn login(&mut self, email: &str, password: &str, server: &str) -> Result<LoginOutcome>;
    async fn submit_mfa(&mut self, code: &str, method: MfaMethod) -> Result<()>;
    async fn unlock(&mut self, password: &str) -> Result<()>;
    async fn lock(&mut self);

    /// Check a master password without changing state. Used to satisfy the
    /// per-item master-password reprompt before revealing a protected item.
    async fn verify_password(&self, password: &str) -> Result<bool>;

    /// Start the network half of a sync. Errors if the vault isn't unlocked;
    /// network failures are carried in the result and surface in `apply_sync`.
    fn fetch_sync(&self, mode: SyncMode) -> Result<SyncFetch>;

    /// Install a fetched sync. A fetch that was overtaken by a mutation or a
    /// new session is discarded rather than overwriting newer data.
    async fn apply_sync(&mut self, fetched: FetchedSync) -> Result<()>;

    /// Full sync in one step, for callers that already hold the backend.
    async fn sync(&mut self) -> Result<()> {
        let fetched = self.fetch_sync(SyncMode::Full)?.await;
        self.apply_sync(fetched).await
    }

    /// Changes whenever the vault contents may have changed. Clients compare
    /// it to decide when to reload.
    fn vault_version(&self) -> u64;

    /// Forget the current account: drop any cached vault/session and reset to
    /// the LoggedOut state. Idempotent — safe to call when already logged out.
    async fn forget(&mut self) -> Result<()>;

    fn state(&self) -> BackendState;

    /// Non-secret index for the item list: names, usernames, URI hosts, kind,
    /// folder/org, flags. A real backend keeps only this decrypted while
    /// unlocked — secret fields stay encrypted in memory until [`reveal_item`].
    ///
    /// [`reveal_item`]: Backend::reveal_item
    fn item_summaries(&self) -> Vec<VaultItemSummary>;
    fn folders(&self) -> &[Folder];
    fn organizations(&self) -> &[Organization];

    /// Decrypt a single item on demand, including its secret fields. The
    /// returned plaintext is meant to be consumed and dropped immediately so the
    /// whole vault is never held decrypted at once.
    async fn reveal_item(&self, id: &ItemId) -> Result<VaultItem>;

    async fn totp_code(&self, item_id: &ItemId) -> Result<Option<TotpCode>>;

    async fn get_item(&self, id: &ItemId) -> Result<crate::types::ItemDraft>;

    async fn create_item(&mut self, draft: &crate::types::ItemDraft) -> Result<()>;
    async fn update_item(&mut self, id: &ItemId, draft: &crate::types::ItemDraft) -> Result<()>;
    async fn soft_delete_item(&mut self, id: &ItemId) -> Result<()>;
    async fn restore_item(&mut self, id: &ItemId) -> Result<()>;
    async fn delete_item(&mut self, id: &ItemId) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    // Compile-time check: the trait is object-safe.
    fn _box_it(b: Box<dyn Backend>) -> Box<dyn Backend> {
        b
    }
}
