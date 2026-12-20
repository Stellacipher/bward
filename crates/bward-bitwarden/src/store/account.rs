//! The account cache: session + vault, sealed together in one envelope.
//!
//! Session and vault are always written together (at login and after a sync
//! that changed something) and read together (at unlock), so they share a single Argon2id-derived key — one derivation
//! per unlock instead of two.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::api::types::SyncResponse;
use crate::store::envelope::SealingKey;
use crate::store::session::SessionData;
use crate::store::vault::VaultStoreError;
use crate::store::{ensure_parent_dir, envelope, set_file_mode_600, sibling_tempfile};

/// Decrypted contents of `account.enc`.
#[derive(Debug, Deserialize)]
pub struct AccountData {
    pub session: SessionData,
    pub vault: SyncResponse,
}

/// Borrowed view used for serialization, so callers don't have to clone the
/// (large) vault to save it.
#[derive(Serialize)]
struct AccountRef<'a> {
    session: &'a SessionData,
    vault: &'a SyncResponse,
}

/// Seal `session` + `vault` into `path` with a single password-derived key.
pub fn save_account(
    path: &Path,
    password: &str,
    session: &SessionData,
    vault: &SyncResponse,
) -> Result<(), VaultStoreError> {
    let key = SealingKey::derive(password).map_err(VaultStoreError::Crypto)?;
    save_account_with_key(path, &key, session, vault)
}

/// Like [`save_account`], but with an already-derived key (no Argon2id).
pub fn save_account_with_key(
    path: &Path,
    key: &SealingKey,
    session: &SessionData,
    vault: &SyncResponse,
) -> Result<(), VaultStoreError> {
    let json =
        serde_json::to_vec(&AccountRef { session, vault }).map_err(VaultStoreError::Serialize)?;
    let env = key.seal(&json).map_err(VaultStoreError::Crypto)?;

    ensure_parent_dir(path).map_err(VaultStoreError::Io)?;
    let tmp = sibling_tempfile(path);
    std::fs::write(&tmp, &env).map_err(VaultStoreError::Io)?;
    set_file_mode_600(&tmp).map_err(VaultStoreError::Io)?;
    std::fs::rename(&tmp, path).map_err(VaultStoreError::Io)?;
    Ok(())
}

/// Open `account.enc`, deriving the key once and returning both halves.
pub fn load_account(path: &Path, password: &str) -> Result<AccountData, VaultStoreError> {
    load_account_with_key(path, password).map(|(account, _)| account)
}

/// Like [`load_account`], but also returns the key for later rewrites.
pub fn load_account_with_key(
    path: &Path,
    password: &str,
) -> Result<(AccountData, SealingKey), VaultStoreError> {
    let env = std::fs::read(path).map_err(VaultStoreError::Io)?;
    let (json, key) = envelope::open_with_key(password, &env).map_err(VaultStoreError::Crypto)?;
    let account: AccountData = serde_json::from_slice(&json).map_err(VaultStoreError::Serialize)?;
    Ok((account, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;

    fn fixture_session() -> SessionData {
        SessionData {
            refresh_token: "refresh-xyz".into(),
            trust_device_token: Some("trust-abc".into()),
            device_identifier: "dev-uuid".into(),
            email: "me@example.com".into(),
            server_url: "https://vault.bitwarden.com".into(),
            kdf: KdfParams::Pbkdf2 { iterations: 600000 },
        }
    }

    fn fixture_vault() -> SyncResponse {
        let body = include_str!("../../tests/fixtures/sync_response.json");
        serde_json::from_str(body).expect("fixture is valid JSON")
    }

    #[test]
    fn roundtrip_returns_both_halves() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("account.enc");
        let session = fixture_session();
        let vault = fixture_vault();
        save_account(&path, "hunter2", &session, &vault).unwrap();

        let back = load_account(&path, "hunter2").unwrap();
        assert_eq!(back.session, session);
        assert_eq!(back.vault.ciphers.len(), vault.ciphers.len());
        assert_eq!(back.vault.profile.email, vault.profile.email);
    }

    #[test]
    fn wrong_password_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("account.enc");
        save_account(&path, "right", &fixture_session(), &fixture_vault()).unwrap();
        assert!(load_account(&path, "wrong").is_err());
    }
}
