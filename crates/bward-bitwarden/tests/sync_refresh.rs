//! Keeping the vault current: passwords changed in another client must show up
//! after unlock/sync and survive a restart, and flaky networks must not cost
//! the user their cached vault. Uses real crypto against a wiremock server.

use std::path::Path;

use bward_bitwarden::backend::BitwardenBackend;
use bward_bitwarden::crypto::enc_string::encrypt_symmetric;
use bward_bitwarden::crypto::{KdfParams, StretchedKey, derive_master_key, stretch_master_key};
use bward_bitwarden::store::StorePaths;
use bward_core::{Backend, BackendState, Error, ItemId, SyncMode, VaultItemData};
use serde_json::{Value, json};
use tempfile::TempDir;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const EMAIL: &str = "me@example.com";
const MASTER: &str = "correct-horse";
const USER_KEY: [u8; 64] = [7; 64];

fn enc(key: &StretchedKey, plaintext: &[u8]) -> String {
    encrypt_symmetric(key, plaintext).unwrap().to_string()
}

/// `user_key` wrapped the way the server stores it for master password `pw`.
fn wrapped_key(pw: &str, user_key: &[u8; 64]) -> String {
    let mk = derive_master_key(pw, EMAIL, &KdfParams::Pbkdf2 { iterations: 100 }).unwrap();
    enc(&stretch_master_key(&mk), user_key)
}

struct Server {
    mock: MockServer,
    profile_key: String,
}

impl Server {
    async fn start() -> Self {
        Self {
            mock: MockServer::start().await,
            profile_key: wrapped_key(MASTER, &USER_KEY),
        }
    }

    /// Serve a vault holding one login with `password`, at `revision`.
    /// Replaces whatever was served before.
    async fn serve(&self, password: &str, revision: i64) {
        self.mock.reset().await;
        self.token(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "at", "refresh_token": "rt", "expires_in": 3600
        })))
        .await;
        self.get("/api/accounts/revision-date", json!(revision))
            .await;
        let key = StretchedKey::from_64(USER_KEY);
        self.get(
            "/api/sync",
            json!({
                "profile": {
                    "id": "u", "email": EMAIL, "key": self.profile_key, "securityStamp": "s"
                },
                "ciphers": [{
                    "id": "c1", "type": 1, "name": enc(&key, b"Bank"),
                    "revisionDate": "2026-01-01T00:00:00Z",
                    "creationDate": "2026-01-01T00:00:00Z",
                    "login": { "password": enc(&key, password.as_bytes()) }
                }]
            }),
        )
        .await;
    }

    async fn get(&self, p: &str, body: Value) {
        Mock::given(method("GET"))
            .and(path(p))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&self.mock)
            .await;
    }

    async fn token(&self, resp: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(path("/identity/accounts/prelogin"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "kdf": 0, "kdfIterations": 100 })),
            )
            .mount(&self.mock)
            .await;
        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .respond_with(resp)
            .mount(&self.mock)
            .await;
    }

    /// Only token refreshes are answered, with `resp`.
    async fn refresh_fails_with(&self, resp: ResponseTemplate) {
        self.mock.reset().await;
        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .respond_with(resp)
            .mount(&self.mock)
            .await;
    }

    async fn sync_downloads(&self) -> usize {
        let all = self.mock.received_requests().await.unwrap();
        all.iter().filter(|r| r.url.path() == "/api/sync").count()
    }

    async fn login(&self, dir: &Path) -> BitwardenBackend {
        let mut b =
            BitwardenBackend::new(&self.mock.uri(), EMAIL, paths(dir), "dev".into()).unwrap();
        b.login(EMAIL, MASTER, &self.mock.uri()).await.unwrap();
        assert_eq!(b.state(), BackendState::Unlocked);
        b
    }
}

fn paths(dir: &Path) -> StorePaths {
    StorePaths {
        account: dir.join("account.enc"),
    }
}

/// A freshly started agent unlocking from disk.
async fn unlock_from_disk(dir: &Path) -> BitwardenBackend {
    let mut b = BitwardenBackend::from_cache(paths(dir)).unwrap();
    b.unlock(MASTER).await.unwrap();
    b
}

async fn password(b: &BitwardenBackend) -> String {
    match b.reveal_item(&ItemId::new("c1")).await.unwrap().data {
        VaultItemData::Login(l) => l.password.clone().unwrap(),
        _ => panic!("expected a login"),
    }
}

async fn check(b: &mut BitwardenBackend) -> bward_core::Result<()> {
    let fetched = b.fetch_sync(SyncMode::IfChanged)?.await;
    b.apply_sync(fetched).await
}

#[tokio::test]
async fn password_changed_elsewhere_is_picked_up_and_survives_restart() {
    let (server, tmp) = (Server::start().await, TempDir::new().unwrap());
    server.serve("old", 1).await;
    drop(server.login(tmp.path()).await);

    server.serve("new", 2).await;
    let mut b = unlock_from_disk(tmp.path()).await;
    let before = b.vault_version();
    check(&mut b).await.unwrap();
    assert_eq!(password(&b).await, "new");
    assert_ne!(b.vault_version(), before);

    // Restarted without a sync: the disk cache has the new password too.
    let b = unlock_from_disk(tmp.path()).await;
    assert_eq!(password(&b).await, "new");
}

#[tokio::test]
async fn unchanged_revision_skips_the_download() {
    let (server, tmp) = (Server::start().await, TempDir::new().unwrap());
    server.serve("old", 1).await;
    let mut b = server.login(tmp.path()).await;
    check(&mut b).await.unwrap(); // learns the revision
    let (downloads, version) = (server.sync_downloads().await, b.vault_version());

    check(&mut b).await.unwrap();
    assert_eq!(server.sync_downloads().await, downloads);
    assert_eq!(b.vault_version(), version);

    server.serve("new", 2).await;
    check(&mut b).await.unwrap();
    assert_eq!(password(&b).await, "new");
}

#[tokio::test]
async fn server_trouble_during_token_refresh_keeps_the_vault() {
    let (server, tmp) = (Server::start().await, TempDir::new().unwrap());
    server.serve("old", 1).await;
    drop(server.login(tmp.path()).await);

    let mut b = unlock_from_disk(tmp.path()).await;
    server.refresh_fails_with(ResponseTemplate::new(503)).await;
    assert!(check(&mut b).await.is_err());
    assert_eq!(b.state(), BackendState::Unlocked);
    assert_eq!(password(&b).await, "old");
    assert!(paths(tmp.path()).account.exists());
}

#[tokio::test]
async fn revoked_session_logs_out() {
    let (server, tmp) = (Server::start().await, TempDir::new().unwrap());
    server.serve("old", 1).await;
    drop(server.login(tmp.path()).await);

    let mut b = unlock_from_disk(tmp.path()).await;
    let rejected = ResponseTemplate::new(400).set_body_json(json!({ "error": "invalid_grant" }));
    server.refresh_fails_with(rejected).await;
    assert!(matches!(check(&mut b).await, Err(Error::LoggedOut)));
    assert_eq!(b.state(), BackendState::LoggedOut);
    assert!(!paths(tmp.path()).account.exists());
}

#[tokio::test]
async fn overtaken_fetch_does_not_bring_back_old_data() {
    let (server, tmp) = (Server::start().await, TempDir::new().unwrap());
    server.serve("old", 1).await;
    let mut b = server.login(tmp.path()).await;
    server.serve("stale", 2).await;
    let slow = b.fetch_sync(SyncMode::Full).unwrap().await;

    server.serve("new", 3).await;
    b.sync().await.unwrap();
    b.apply_sync(slow).await.unwrap();
    assert_eq!(password(&b).await, "new");
}

#[tokio::test]
async fn fetch_finishing_after_lock_is_dropped() {
    let (server, tmp) = (Server::start().await, TempDir::new().unwrap());
    server.serve("old", 1).await;
    let mut b = server.login(tmp.path()).await;
    let fetched = b.fetch_sync(SyncMode::Full).unwrap().await;
    b.lock().await;
    assert!(matches!(b.apply_sync(fetched).await, Err(Error::Locked)));
    assert_eq!(b.state(), BackendState::Locked);
}

#[tokio::test]
async fn master_password_change_elsewhere_does_not_brick_the_cache() {
    let (mut server, tmp) = (Server::start().await, TempDir::new().unwrap());
    server.serve("old", 1).await;
    let mut b = server.login(tmp.path()).await;

    // The user key is now wrapped under a new master password.
    server.profile_key = wrapped_key("new-master", &USER_KEY);
    server.serve("new", 2).await;
    // This account has no private key to prove our user key is still valid, so
    // the sync is refused and the cache stays openable with the old password.
    assert!(b.sync().await.is_err());
    assert_eq!(password(&b).await, "old");
    let b = unlock_from_disk(tmp.path()).await;
    assert_eq!(password(&b).await, "old");
}
