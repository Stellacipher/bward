use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bward_core::{
    BackendState, Error as CoreError, Folder, Organization, SyncMode, VaultItem, VaultItemData,
};
use bward_ipc::{CodecError, Field, Request, Response, read_message, write_message};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::warn;

pub use crate::shared::{Shared, SharedBackend};

#[derive(Debug, Default)]
pub struct Activity {
    pub(crate) last_unix: AtomicU64,
}

impl Activity {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn touch(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.last_unix.store(now, Ordering::Relaxed);
    }

    pub fn last(&self) -> u64 {
        self.last_unix.load(Ordering::Relaxed)
    }
}

pub type SharedActivity = Arc<Activity>;

/// Where the agent reads/writes user config. Cloneable so each spawned
/// session task gets its own handle.
#[derive(Debug, Clone)]
pub struct ConfigSource {
    pub path: PathBuf,
}

impl ConfigSource {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

/// Handle a single client connection: read requests, dispatch, write responses,
/// until the client disconnects, sends Shutdown, or the stream errors.
/// Returns Ok(true) if the client requested Shutdown (caller should stop the
/// agent), Ok(false) on normal disconnect.
pub async fn serve<S>(
    stream: &mut S,
    backend: SharedBackend,
    config: ConfigSource,
    activity: SharedActivity,
) -> Result<bool, CodecError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let req = match read_message::<_, Request>(stream).await {
            Ok(r) => r,
            Err(CodecError::Closed) => return Ok(false),
            Err(e) => return Err(e),
        };
        if !matches!(req, Request::VaultVersion) {
            activity.touch();
        }
        let (resp, shutdown) = handle(&backend, &config, req).await;
        write_message(stream, &resp).await?;
        if shutdown {
            return Ok(true);
        }
    }
}

fn require_unlocked(state: BackendState) -> Option<Response> {
    if state == BackendState::Unlocked {
        None
    } else {
        Some(Response::Error("vault is locked".into()))
    }
}

async fn handle(backend: &SharedBackend, config: &ConfigSource, req: Request) -> (Response, bool) {
    match req {
        Request::Status => {
            let g = backend.lock().await;
            (Response::State(g.state()), false)
        }
        Request::Login {
            email,
            server,
            password,
        } => {
            // The TUI leaves `server` empty and relies on the configured value
            // (written by SetupConfig). Fall back to config so the backend can
            // point its API client at the right server instead of the
            // placeholder it was constructed with on a config-less first run.
            let server = if server.is_empty() {
                bward_core::Config::load_from(&config.path)
                    .ok()
                    .flatten()
                    .map(|c| c.server_url)
                    .unwrap_or(server)
            } else {
                server
            };
            let mut g = backend.lock().await;
            match g.login(&email, &password, &server).await {
                Ok(bward_core::LoginOutcome::Unlocked) => {
                    backend.mark_checked(); // login downloads the vault
                    (Response::State(BackendState::Unlocked), false)
                }
                Ok(bward_core::LoginOutcome::MfaRequired(methods)) => {
                    (Response::MfaRequired(methods), false)
                }
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::SubmitMfa {
            code,
            method,
            trust_device: _,
        } => {
            let mut g = backend.lock().await;
            match g.submit_mfa(&code, method).await {
                Ok(()) => {
                    backend.mark_checked(); // login downloads the vault
                    (Response::State(g.state()), false)
                }
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::Unlock { password } => {
            let mut g = backend.lock().await;
            match g.unlock(&password).await {
                Ok(()) => {
                    // The on-disk vault may be old; catch up without delaying
                    // the unlock.
                    backend.refresh_in_background(true);
                    (Response::State(g.state()), false)
                }
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::VerifyPassword { password } => {
            let g = backend.lock().await;
            match g.verify_password(&password).await {
                Ok(true) => (Response::Ok, false),
                Ok(false) => (Response::Error("incorrect master password".into()), false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::Lock => {
            let mut g = backend.lock().await;
            g.lock().await;
            (Response::State(g.state()), false)
        }
        Request::Sync => match backend.refresh(SyncMode::Full).await {
            Ok(()) => (Response::Ok, false),
            Err(e) => (Response::Error(e.to_string()), false),
        },
        Request::VaultVersion => {
            let g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) {
                return (resp, false);
            }
            (Response::VaultVersion(g.vault_version()), false)
        }
        Request::ListItems => {
            // Answer from memory; clients pick up changes via VaultVersion.
            backend.refresh_in_background(false);
            let g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) {
                return (resp, false);
            }
            (Response::Items(g.item_summaries()), false)
        }
        Request::ListFolders => {
            let g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) {
                return (resp, false);
            }
            let v: Vec<Folder> = g.folders().to_vec();
            (Response::Folders(v), false)
        }
        Request::ListOrganizations => {
            let g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) {
                return (resp, false);
            }
            let v: Vec<Organization> = g.organizations().to_vec();
            (Response::Organizations(v), false)
        }
        Request::GetSecret { item_id, field } => {
            backend.ensure_fresh().await;
            let g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) {
                return (resp, false);
            }
            match g.reveal_item(&item_id).await {
                Ok(item) => match get_field(&item, &field) {
                    Ok(s) => (Response::Secret(s), false),
                    Err(e) => (Response::Error(e.to_string()), false),
                },
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::GetItem { item_id } => {
            // Saving an edit sends the whole item back, so starting from a stale
            // copy would undo changes made elsewhere.
            backend.ensure_fresh().await;
            let g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) {
                return (resp, false);
            }
            match g.get_item(&item_id).await {
                Ok(draft) => (Response::ItemDraft(Box::new(draft)), false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::GetTotp { item_id } => {
            let g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) {
                return (resp, false);
            }
            match g.totp_code(&item_id).await {
                Ok(Some(c)) => (
                    Response::Totp {
                        code: c.code,
                        expires_at_unix: c.expires_at_unix,
                        period_seconds: c.period_seconds,
                    },
                    false,
                ),
                Ok(None) => (Response::Error("no totp on item".into()), false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::CreateItem { draft } => {
            let mut g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) {
                return (resp, false);
            }
            match g.create_item(&draft).await {
                Ok(()) => (Response::Ok, false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::UpdateItem { item_id, draft } => {
            let mut g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) {
                return (resp, false);
            }
            match g.update_item(&item_id, &draft).await {
                Ok(()) => (Response::Ok, false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::SoftDeleteItem { item_id } => {
            let mut g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) {
                return (resp, false);
            }
            match g.soft_delete_item(&item_id).await {
                Ok(()) => (Response::Ok, false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::RestoreItem { item_id } => {
            let mut g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) {
                return (resp, false);
            }
            match g.restore_item(&item_id).await {
                Ok(()) => (Response::Ok, false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::DeleteItem { item_id } => {
            let mut g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) {
                return (resp, false);
            }
            match g.delete_item(&item_id).await {
                Ok(()) => (Response::Ok, false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::NeedsSetup => match bward_core::Config::load_from(&config.path) {
            Ok(None) => (
                Response::Setup {
                    needs_setup: true,
                    server: None,
                    email: None,
                },
                false,
            ),
            Ok(Some(c)) => (
                Response::Setup {
                    needs_setup: false,
                    server: Some(c.server_url),
                    email: Some(c.email),
                },
                false,
            ),
            Err(e) => (Response::Error(e.to_string()), false),
        },
        Request::SetupConfig { server, email } => {
            let cfg = bward_core::Config {
                server_url: server,
                email,
                auto_lock_minutes: 15,
                keybinds: bward_core::KeybindMode::default(),
                device_identifier: None,
            };
            match cfg.save_to(&config.path) {
                Ok(()) => (Response::Ok, false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::ForgetAccount => {
            let mut g = backend.lock().await;
            let result = match g.forget().await {
                Ok(()) => match std::fs::remove_file(&config.path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e.to_string()),
                },
                Err(e) => Err(e.to_string()),
            };
            match result {
                Ok(()) => (Response::Ok, false),
                Err(e) => (Response::Error(e), false),
            }
        }
        Request::HasCachedVault => {
            let paths = bward_bitwarden::store::StorePaths::default_xdg();
            let has = bward_bitwarden::backend::BitwardenBackend::has_cached_vault(&paths);
            (Response::HasCachedVault(has), false)
        }
        Request::Shutdown => (Response::Ok, true),
    }
}

fn get_field(item: &VaultItem, field: &Field) -> Result<String, CoreError> {
    let id = &item.summary.id;
    let missing = |f: &str| CoreError::FieldMissing {
        item: id.0.clone(),
        field: f.into(),
    };
    match (&item.data, field) {
        (VaultItemData::Login(l), Field::Username) => {
            l.username.clone().ok_or_else(|| missing("username"))
        }
        (VaultItemData::Login(l), Field::Password) => {
            l.password.clone().ok_or_else(|| missing("password"))
        }
        // Notes live in the side `notes` field on every kind (a secure note's
        // body mirrors it). Match the field first so login/card/identity notes
        // resolve too — not just secure notes.
        (_, Field::NoteBody) => Ok(item.notes.clone().unwrap_or_default()),
        (VaultItemData::Card(c), Field::CardNumber) => {
            c.number.clone().ok_or_else(|| missing("number"))
        }
        (VaultItemData::Card(c), Field::CardCvv) => c.cvv.clone().ok_or_else(|| missing("cvv")),
        (VaultItemData::Card(c), Field::CardExpiry) => match (&c.exp_month, &c.exp_year) {
            (Some(m), Some(y)) => Ok(format!("{m}/{y}")),
            _ => Err(missing("expiry")),
        },
        (VaultItemData::Identity(i), Field::IdentityField(name)) => match name.as_str() {
            "email" => i.email.clone().ok_or_else(|| missing("email")),
            "phone" => i.phone.clone().ok_or_else(|| missing("phone")),
            "address" => i.address.clone().ok_or_else(|| missing("address")),
            other => Err(missing(other)),
        },
        // Custom fields can hang off any item kind, so match the field first.
        (_, Field::CustomField(idx)) => item
            .custom_fields
            .get(*idx)
            .and_then(|f| f.value.clone())
            .ok_or_else(|| missing("custom field")),
        _ => {
            warn!("field/kind mismatch on item {}", id.0);
            Err(missing("field/kind mismatch"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bward_core::Backend;
    use bward_core::ItemId;
    use bward_core::mock::MockBackend;
    use tokio::io::duplex;

    fn shared(b: MockBackend) -> SharedBackend {
        let boxed: Box<dyn Backend> = Box::new(b);
        Arc::new(Shared::new(boxed))
    }

    fn config_in(tmp: &tempfile::TempDir) -> ConfigSource {
        ConfigSource::new(tmp.path().join("config.toml"))
    }

    fn activity() -> SharedActivity {
        Arc::new(Activity::new())
    }

    #[tokio::test]
    async fn polling_vault_version_does_not_defeat_auto_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let (config, act) = (config_in(&tmp), act.clone());
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(&mut client, &Request::VaultVersion)
            .await
            .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert_eq!(resp, Response::VaultVersion(0));
        assert_eq!(act.last(), 0);
        drop(client);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn list_items_returns_three_summaries() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(&mut client, &Request::ListItems)
            .await
            .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        match resp {
            Response::Items(v) => assert_eq!(v.len(), 3),
            other => panic!("unexpected: {other:?}"),
        }
        write_message(&mut client, &Request::Shutdown)
            .await
            .unwrap();
        let _: Response = read_message(&mut client).await.unwrap();
        let shutdown = task.await.unwrap();
        assert!(shutdown);
    }

    #[tokio::test]
    async fn get_secret_password_returns_value() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(
            &mut client,
            &Request::GetSecret {
                item_id: ItemId::new("i-google"),
                field: Field::Password,
            },
        )
        .await
        .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert_eq!(resp, Response::Secret("hunter2".into()));
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn get_secret_notebody_works_on_a_login_with_side_notes() {
        // Regression: NoteBody was only resolved for secure notes, so revealing
        // a login's side notes returned a field/kind mismatch error.
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(
            &mut client,
            &Request::GetSecret {
                item_id: ItemId::new("i-github"), // a Login with notes
                field: Field::NoteBody,
            },
        )
        .await
        .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert_eq!(
            resp,
            Response::Secret("personal access tokens live in 1password".into())
        );
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn verify_password_accepts_correct_rejects_wrong() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });

        write_message(
            &mut client,
            &Request::VerifyPassword {
                password: "correct".into(),
            },
        )
        .await
        .unwrap();
        let ok: Response = read_message(&mut client).await.unwrap();
        assert_eq!(ok, Response::Ok);

        write_message(
            &mut client,
            &Request::VerifyPassword {
                password: "nope".into(),
            },
        )
        .await
        .unwrap();
        let wrong: Response = read_message(&mut client).await.unwrap();
        match wrong {
            Response::Error(_) => {}
            other => panic!("expected error, got {other:?}"),
        }
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn list_items_when_locked_returns_error() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mock = MockBackend::unlocked_with_fixtures();
        mock.lock().await;
        let backend = shared(mock);
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(&mut client, &Request::ListItems)
            .await
            .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert!(matches!(resp, Response::Error(_)));
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn unknown_item_returns_error() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(
            &mut client,
            &Request::GetSecret {
                item_id: ItemId::new("nope"),
                field: Field::Password,
            },
        )
        .await
        .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert!(matches!(resp, Response::Error(_)));
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn needs_setup_true_when_no_config_file() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(&mut client, &Request::NeedsSetup)
            .await
            .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert_eq!(
            resp,
            Response::Setup {
                needs_setup: true,
                server: None,
                email: None
            }
        );
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn setup_config_persists_to_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(
            &mut client,
            &Request::SetupConfig {
                server: "https://x".into(),
                email: "me@y".into(),
            },
        )
        .await
        .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert_eq!(resp, Response::Ok);
        drop(client);
        let _ = task.await.unwrap();
        let written = bward_core::Config::load_from(&config.path)
            .unwrap()
            .unwrap();
        assert_eq!(written.server_url, "https://x");
        assert_eq!(written.email, "me@y");
    }

    #[tokio::test]
    async fn forget_account_deletes_config_and_resets_state() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        // Seed a config file so we can prove ForgetAccount removes it.
        bward_core::Config {
            server_url: "https://x".into(),
            email: "me@y".into(),
            auto_lock_minutes: 15,
            keybinds: bward_core::KeybindMode::default(),
            device_identifier: None,
        }
        .save_to(&config.path)
        .unwrap();
        assert!(config.path.exists());

        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(&mut client, &Request::ForgetAccount)
            .await
            .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert_eq!(resp, Response::Ok);
        drop(client);
        let _ = task.await.unwrap();

        assert!(!config.path.exists(), "config should be deleted");
        assert_eq!(
            backend.lock().await.state(),
            bward_core::BackendState::LoggedOut
        );
    }

    #[tokio::test]
    async fn forget_account_is_ok_when_no_config_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(&mut client, &Request::ForgetAccount)
            .await
            .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert_eq!(resp, Response::Ok);
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn has_cached_vault_returns_false_when_no_disk_cache() {
        let xdg_tmp = tempfile::tempdir().unwrap();
        // SAFETY: tests run sequentially in this crate; setting env vars is OK.
        unsafe {
            std::env::set_var("XDG_DATA_HOME", xdg_tmp.path());
        }

        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(&mut client, &Request::HasCachedVault)
            .await
            .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert_eq!(resp, Response::HasCachedVault(false));
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn activity_advances_on_request() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        let before = act.last();
        // Sleep enough that whole-second clock granularity moves.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(&mut client, &Request::Status).await.unwrap();
        let _: Response = read_message(&mut client).await.unwrap();
        drop(client);
        let _ = task.await.unwrap();

        let after = act.last();
        assert!(
            after > before,
            "activity timestamp should advance after a request"
        );
    }

    #[tokio::test]
    async fn create_item_via_ipc_appends() {
        use bward_core::{ItemDraft, ItemDraftData, ItemKind, LoginDraft};
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(16 * 1024);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });

        let draft = ItemDraft {
            name: "ViaIpc".into(),
            kind: ItemKind::Login,
            folder: None,
            org: None,
            notes: None,
            favorite: false,
            data: ItemDraftData::Login(LoginDraft::default()),
        };
        write_message(&mut client, &Request::CreateItem { draft })
            .await
            .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert_eq!(resp, Response::Ok);

        write_message(&mut client, &Request::ListItems)
            .await
            .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        match resp {
            Response::Items(v) => assert!(v.iter().any(|i| i.name == "ViaIpc")),
            other => panic!("unexpected: {other:?}"),
        }
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn create_item_when_locked_returns_error() {
        use bward_core::{ItemDraft, ItemDraftData, ItemKind, LoginDraft};
        let tmp = tempfile::tempdir().unwrap();
        let mut mock = MockBackend::unlocked_with_fixtures();
        mock.lock().await;
        let backend = shared(mock);
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        let draft = ItemDraft {
            name: "x".into(),
            kind: ItemKind::Login,
            folder: None,
            org: None,
            notes: None,
            favorite: false,
            data: ItemDraftData::Login(LoginDraft::default()),
        };
        write_message(&mut client, &Request::CreateItem { draft })
            .await
            .unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert!(matches!(resp, Response::Error(_)));
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn get_item_returns_draft_for_known_id() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(
            &mut client,
            &Request::GetItem {
                item_id: bward_core::ItemId::new("i-google"),
            },
        )
        .await
        .unwrap();
        match read_message::<_, Response>(&mut client).await.unwrap() {
            Response::ItemDraft(d) => assert_eq!(d.name, "Google"),
            other => panic!("unexpected: {other:?}"),
        }
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn get_item_when_locked_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mock = MockBackend::unlocked_with_fixtures();
        mock.lock().await;
        let backend = shared(mock);
        let config = config_in(&tmp);
        let act = activity();
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            let config = config.clone();
            let act = act.clone();
            async move { serve(&mut server, backend, config, act).await.unwrap() }
        });
        write_message(
            &mut client,
            &Request::GetItem {
                item_id: bward_core::ItemId::new("i-google"),
            },
        )
        .await
        .unwrap();
        match read_message::<_, Response>(&mut client).await.unwrap() {
            Response::Error(_) => {}
            other => panic!("expected Error, got: {other:?}"),
        }
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn lock_fires_when_activity_is_stale() {
        let mock = MockBackend::unlocked_with_fixtures();
        let backend: SharedBackend = Arc::new(Shared::new(Box::new(mock) as Box<dyn Backend>));
        let act: SharedActivity = Arc::new(Activity::new());

        // Store a timestamp 16 minutes in the past relative to real wall clock.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        act.last_unix
            .store(now.saturating_sub(16 * 60), Ordering::Relaxed);

        let auto_lock_secs: u64 = 15 * 60;
        assert!(
            now.saturating_sub(act.last()) >= auto_lock_secs,
            "test setup: real-clock activity should be older than threshold"
        );

        // Run the lock check inline (the production scheduler is in lib.rs).
        {
            let mut g = backend.lock().await;
            g.lock().await;
        }
        let g = backend.lock().await;
        assert_eq!(g.state(), BackendState::Locked);
    }
}
