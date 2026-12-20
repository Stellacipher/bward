//! BitwardenBackend — implements the bward_core::Backend trait.

use std::collections::HashMap;

use async_trait::async_trait;
use bward_core::{
    Backend, BackendState, Error as CoreError, FetchedSync, Folder as DomainFolder, ItemId,
    LoginOutcome, MfaMethod as CoreMfaMethod, Organization as DomainOrg, Result as CoreResult,
    SyncFetch, SyncMode, TotpCode, VaultItem, VaultItemSummary,
};
use sha2::{Digest, Sha256};

use crate::adapter::{Decrypted, convert, reveal_cipher};
use crate::api::types::{Cipher, Profile, SyncResponse};
use crate::api::{
    ApiClient, ApiError, AuthTokens, LoginOutcome as ApiLoginOutcome, MfaProvider, MfaRequest,
    PasswordLoginRequest,
};
use crate::crypto::asym::unwrap_org_key;
use crate::crypto::{
    EncKey, EncString, KdfParams, MacKey, MasterKey, OrgKey, StretchedKey, derive_master_key,
    master_password_hash, stretch_master_key,
};
use crate::store::{
    SealingKey, SessionData, StorePaths, load_account, load_account_with_key, save_account_with_key,
};

pub struct BitwardenBackend {
    client: ApiClient,
    state: State,
    paths: StorePaths,
    server_url: String,
    email: String,
    device_identifier: String,
    /// Bumped on unlock, mutation and whenever a sync brings new data. Lets a
    /// fetch detect it was overtaken, and clients detect they must reload.
    generation: u64,
}

/// What's needed to rewrite the on-disk cache after a sync.
struct CacheState {
    key: SealingKey,
    kdf: KdfParams,
    /// `profile.key` as of unlock; a different value means the cache can't be
    /// safely re-sealed under the password it was opened with.
    profile_key: String,
    /// Digest of the vault currently in memory.
    digest: [u8; 32],
}

/// Result of the network half of a sync.
struct Fetched {
    /// Session and generation the fetch started from.
    base_refresh_token: String,
    generation: u64,
    new_tokens: Option<AuthTokens>,
    outcome: Result<FetchOutcome, FetchError>,
}

enum FetchOutcome {
    Unchanged,
    Vault {
        revision: Option<i64>,
        sync: Box<SyncResponse>,
    },
}

enum FetchError {
    /// The server refused our refresh token: the session is really over.
    SessionRejected,
    Api(ApiError),
}

enum State {
    LoggedOut,
    // No `kdf` here: unlock() reads the authoritative KDF params from the
    // on-disk session, so caching a copy in this state would be dead weight.
    Locked,
    AwaitingMfa {
        master_password: String,
        master_password_hash: Vec<u8>,
        master_key: MasterKey,
        kdf: KdfParams,
        // Captured at login for the not-yet-wired captcha continuation flow
        // (see token.rs::build_password_form). Replayed on MFA submit once
        // that flow lands; unused until then.
        #[allow(dead_code)]
        captcha_bypass: Option<String>,
    },
    Unlocked {
        user_key: StretchedKey,
        org_keys: HashMap<bward_core::OrgId, OrgKey>,
        tokens: AuthTokens,
        // Non-secret index for the list UI (names/usernames/URI hosts), kept
        // decrypted. Secret fields are NOT here.
        summaries: Vec<VaultItemSummary>,
        // The vault's ciphers, still encrypted. A single item is decrypted on
        // demand via `reveal_item`, so the full plaintext vault never resides
        // in memory after unlock.
        ciphers: Vec<Cipher>,
        folders: Vec<DomainFolder>,
        organizations: Vec<DomainOrg>,
        // Server revision the in-memory vault is known to include; `None`
        // forces the next sync to download.
        revision: Option<i64>,
        cache: Box<CacheState>,
    },
}

impl BitwardenBackend {
    pub fn new(
        server_url: &str,
        email: &str,
        paths: StorePaths,
        device_identifier: String,
    ) -> CoreResult<Self> {
        let client = ApiClient::new(server_url, device_identifier.clone()).map_err(api_to_core)?;
        Ok(Self {
            client,
            state: State::LoggedOut,
            paths,
            server_url: server_url.to_string(),
            email: email.to_string(),
            device_identifier,
            generation: 0,
        })
    }

    pub fn from_cache(paths: StorePaths) -> CoreResult<Self> {
        if !paths.account.exists() {
            return Err(CoreError::Backend("incomplete on-disk cache".into()));
        }
        // Placeholder client + identifier — real values filled in on unlock().
        let device_identifier = String::new();
        let client = ApiClient::new("https://placeholder.invalid", device_identifier.clone())
            .map_err(api_to_core)?;
        Ok(Self {
            client,
            state: State::Locked,
            paths,
            server_url: String::new(),
            email: String::new(),
            device_identifier,
            generation: 0,
        })
    }

    pub fn has_cached_vault(paths: &StorePaths) -> bool {
        paths.account.exists()
    }

    async fn complete_unlock(
        &mut self,
        mk: MasterKey,
        kdf: KdfParams,
        tokens: AuthTokens,
        sync: SyncResponse,
        password_for_save: &str,
    ) -> CoreResult<()> {
        let stretched = stretch_master_key(&mk);
        let user_key = decrypt_user_key(&sync.profile.key, &stretched)?;
        let org_keys = decrypt_org_keys(&sync.profile, &user_key)?;
        // mk drops here (ZeroizeOnDrop fires)
        drop(mk);

        let Decrypted {
            items,
            folders,
            organizations,
        } = convert(&sync, &user_key, &org_keys);
        // Keep only the non-secret index resident; the decrypted `items` (with
        // passwords etc.) are dropped at the end of this scope.
        let summaries: Vec<VaultItemSummary> = items.iter().map(|i| i.summary.clone()).collect();
        drop(items);

        let session = SessionData {
            refresh_token: tokens.refresh_token.clone(),
            trust_device_token: tokens.trust_device_token.clone(),
            device_identifier: self.device_identifier.clone(),
            email: self.email.clone(),
            server_url: self.server_url.clone(),
            kdf: kdf.clone(),
        };
        let cache = Box::new(CacheState {
            key: SealingKey::derive(password_for_save).map_err(crypto_to_core)?,
            kdf,
            profile_key: sync.profile.key.clone(),
            digest: vault_digest(&sync)?,
        });
        save_account_with_key(&self.paths.account, &cache.key, &session, &sync)
            .map_err(|e| CoreError::Backend(format!("save account: {e}")))?;

        self.state = State::Unlocked {
            user_key,
            org_keys,
            tokens,
            summaries,
            ciphers: sync.ciphers,
            folders,
            organizations,
            revision: None,
            cache,
        };
        self.generation += 1;
        Ok(())
    }

    fn unlocked_tokens(&self) -> CoreResult<(String, String)> {
        match &self.state {
            State::Unlocked { tokens, .. } => {
                Ok((tokens.access_token.clone(), tokens.refresh_token.clone()))
            }
            _ => Err(CoreError::Locked),
        }
    }

    /// Refresh the access token. If the server rejects the session, wipe it and
    /// go LoggedOut; any other failure (offline, 5xx) leaves everything in place.
    /// Returns the new access token on success. Also updates stored tokens.
    async fn refresh_or_logout(&mut self, refresh_token: &str) -> CoreResult<String> {
        match self.client.refresh(refresh_token).await {
            Ok(new_tokens) => {
                let access = new_tokens.access_token.clone();
                if let State::Unlocked { tokens, .. } = &mut self.state {
                    adopt_tokens(tokens, new_tokens);
                }
                Ok(access)
            }
            Err(e) if session_rejected(&e) => {
                let _ = std::fs::remove_file(&self.paths.account);
                self.state = State::LoggedOut;
                Err(CoreError::LoggedOut)
            }
            Err(e) => Err(api_to_core(e)),
        }
    }

    /// Re-sync after a mutation; tolerate failure (the mutation already succeeded).
    async fn resync_after_mutation(&mut self) {
        // Anything fetched before the mutation is now out of date, and if the
        // sync below fails the next one must not be skipped as "unchanged".
        self.generation += 1;
        if let State::Unlocked { revision, .. } = &mut self.state {
            *revision = None;
        }
        if let Err(e) = self.sync().await {
            tracing::warn!("post-mutation sync failed: {e}");
        }
    }
}

#[async_trait]
impl Backend for BitwardenBackend {
    async fn login(
        &mut self,
        email: &str,
        password: &str,
        server: &str,
    ) -> CoreResult<LoginOutcome> {
        // Normalize the email before any use: it is the prelogin lookup key, the
        // token-grant username, and the KDF salt. A stray leading/trailing space
        // (e.g. pasted into the setup form) makes the server return generic
        // defaults and reject the correct password as "invalid master password".
        let email = email.trim();
        bward_log::debug(
            "login",
            &[
                bward_log::Field::stage("start"),
                bward_log::Field::email_masked(email),
                bward_log::Field::server_host(server),
            ],
        );
        self.email = email.to_string();
        // Rebuild the API client to target the real server. The client may have
        // been constructed with a placeholder (config-less first run); the
        // `server` argument is the authoritative value at login time.
        if !server.is_empty() && server != self.server_url {
            self.client =
                ApiClient::new(server, self.device_identifier.clone()).map_err(api_to_core)?;
        }
        self.server_url = server.to_string();

        let prelogin = self.client.prelogin(email).await.map_err(api_to_core)?;
        let kdf = prelogin.to_kdf_params().map_err(api_to_core)?;
        bward_log::debug(
            "login",
            &[
                bward_log::Field::stage("prelogin"),
                bward_log::Field::kdf(kdf_kind(&kdf)),
            ],
        );
        let kk = kdf_kind(&kdf);
        let mk = derive_master_key(password, email, &kdf).map_err(crypto_to_core)?;
        let pw_hash = master_password_hash(&mk, password, 1).to_vec();

        let req = PasswordLoginRequest {
            email: email.to_string(),
            master_password_hash: pw_hash.clone(),
            kdf: kdf.clone(),
            trust_device: false,
        };
        let api_outcome = self.client.login_password(req).await.map_err(|e| {
            let mut fields = vec![
                bward_log::Field::stage("token"),
                bward_log::Field::error_kind(api_error_kind(&e)),
            ];
            if let ApiError::Http { status, .. } = &e {
                fields.push(bward_log::Field::http_status(*status));
            }
            bward_log::debug("login", &fields);
            bward_log::audit(
                bward_log::AuditEvent::LoginAttempt,
                &[
                    bward_log::Field::outcome(bward_log::Outcome::Error),
                    bward_log::Field::kdf(kk),
                ],
            );
            api_to_core(e)
        })?;
        match api_outcome {
            ApiLoginOutcome::Tokens(tokens) => {
                bward_log::audit(
                    bward_log::AuditEvent::LoginAttempt,
                    &[
                        bward_log::Field::outcome(bward_log::Outcome::Ok),
                        bward_log::Field::kdf(kk),
                    ],
                );
                let sync = self
                    .client
                    .sync(&tokens.access_token)
                    .await
                    .map_err(api_to_core)?;
                self.complete_unlock(mk, kdf, tokens, sync, password)
                    .await?;
                Ok(LoginOutcome::Unlocked)
            }
            ApiLoginOutcome::MfaRequired {
                providers,
                captcha_required: _,
                captcha_bypass_token,
            } => {
                // Not a resolved attempt: first factor accepted, second pending.
                // The LoginAttempt outcome is audited in submit_mfa.
                bward_log::debug(
                    "login",
                    &[
                        bward_log::Field::stage("mfa_required"),
                        bward_log::Field::kdf(kk),
                    ],
                );
                let methods: Vec<CoreMfaMethod> =
                    providers.iter().filter_map(api_mfa_to_core).collect();
                self.state = State::AwaitingMfa {
                    master_password: password.to_string(),
                    master_password_hash: pw_hash,
                    master_key: mk,
                    kdf,
                    captcha_bypass: captcha_bypass_token,
                };
                Ok(LoginOutcome::MfaRequired(methods))
            }
        }
    }

    async fn submit_mfa(&mut self, code: &str, method: CoreMfaMethod) -> CoreResult<()> {
        // Borrow AwaitingMfa fields without consuming the state — we put it
        // back via mem::replace only on success.
        let (master_password, master_password_hash, master_key_seed, kdf) = match &self.state {
            State::AwaitingMfa {
                master_password,
                master_password_hash,
                master_key,
                kdf,
                ..
            } => (
                master_password.clone(),
                master_password_hash.clone(),
                master_key.clone(),
                kdf.clone(),
            ),
            _ => return Err(CoreError::Backend("not awaiting mfa".into())),
        };

        let provider = match method {
            CoreMfaMethod::Totp => MfaProvider::Authenticator,
            CoreMfaMethod::Email => MfaProvider::Email,
        };
        let mfa_req = MfaRequest {
            email: self.email.clone(),
            master_password_hash,
            kdf: kdf.clone(),
            code: code.to_string(),
            provider,
            trust_device: false,
        };
        let tokens = match self.client.submit_mfa(mfa_req).await {
            Ok(t) => {
                bward_log::audit(
                    bward_log::AuditEvent::LoginAttempt,
                    &[
                        bward_log::Field::outcome(bward_log::Outcome::Ok),
                        bward_log::Field::kdf(kdf_kind(&kdf)),
                    ],
                );
                t
            }
            Err(ApiError::Mfa(_)) => {
                // Wrong second factor is a denial, not a system error.
                bward_log::audit(
                    bward_log::AuditEvent::LoginAttempt,
                    &[
                        bward_log::Field::outcome(bward_log::Outcome::Denied),
                        bward_log::Field::kdf(kdf_kind(&kdf)),
                    ],
                );
                // Stay in AwaitingMfa — TUI shows "wrong code, try again".
                return Err(CoreError::BadMfa);
            }
            Err(e) => return Err(api_to_core(e)),
        };
        let sync = self
            .client
            .sync(&tokens.access_token)
            .await
            .map_err(api_to_core)?;
        self.complete_unlock(master_key_seed, kdf, tokens, sync, &master_password)
            .await?;
        Ok(())
    }

    async fn unlock(&mut self, password: &str) -> CoreResult<()> {
        let (account, key) =
            load_account_with_key(&self.paths.account, password).map_err(|_| {
                bward_log::audit(
                    bward_log::AuditEvent::Unlock,
                    &[bward_log::Field::outcome(bward_log::Outcome::Denied)],
                );
                CoreError::BadPassword
            })?;
        let session = account.session;
        let sync = account.vault;
        self.client = ApiClient::new(&session.server_url, session.device_identifier.clone())
            .map_err(api_to_core)?;
        self.server_url = session.server_url.clone();
        self.email = session.email.clone();
        self.device_identifier = session.device_identifier.clone();

        let mk =
            derive_master_key(password, &session.email, &session.kdf).map_err(crypto_to_core)?;

        let stretched = stretch_master_key(&mk);
        let user_key = decrypt_user_key(&sync.profile.key, &stretched)?;
        let org_keys = decrypt_org_keys(&sync.profile, &user_key)?;
        // mk drops here (ZeroizeOnDrop fires)
        drop(mk);

        let Decrypted {
            items,
            folders,
            organizations,
        } = convert(&sync, &user_key, &org_keys);
        let summaries: Vec<VaultItemSummary> = items.iter().map(|i| i.summary.clone()).collect();
        drop(items);

        // Don't block unlock on a token refresh. We keep the stored refresh
        // token and leave the access token empty; the first sync refreshes it
        // (the agent starts one in the background right after unlock), so the network
        // round-trip stays off the unlock critical path and the cached vault
        // appears immediately.
        let tokens = AuthTokens {
            access_token: String::new(),
            refresh_token: session.refresh_token,
            expires_at_unix: 0,
            trust_device_token: session.trust_device_token,
        };
        let cache = Box::new(CacheState {
            key,
            kdf: session.kdf,
            profile_key: sync.profile.key.clone(),
            digest: vault_digest(&sync)?,
        });

        self.state = State::Unlocked {
            user_key,
            org_keys,
            tokens,
            summaries,
            ciphers: sync.ciphers,
            folders,
            organizations,
            revision: None,
            cache,
        };
        self.generation += 1;
        bward_log::audit(
            bward_log::AuditEvent::Unlock,
            &[bward_log::Field::outcome(bward_log::Outcome::Ok)],
        );
        Ok(())
    }

    async fn verify_password(&self, password: &str) -> CoreResult<bool> {
        // Offline check: the master password is what decrypts the local account
        // envelope. One Argon2id, no state change.
        Ok(load_account(&self.paths.account, password).is_ok())
    }

    async fn lock(&mut self) {
        if let State::Unlocked { .. } = std::mem::replace(&mut self.state, State::LoggedOut) {
            self.state = State::Locked;
        }
        bward_log::audit(
            bward_log::AuditEvent::Lock,
            &[bward_log::Field::outcome(bward_log::Outcome::Ok)],
        );
    }

    async fn forget(&mut self) -> CoreResult<()> {
        // Best-effort removal — a missing file is fine (already forgotten).
        let _ = std::fs::remove_file(&self.paths.account);
        self.state = State::LoggedOut;
        bward_log::audit(
            bward_log::AuditEvent::Logout,
            &[bward_log::Field::outcome(bward_log::Outcome::Ok)],
        );
        Ok(())
    }

    fn fetch_sync(&self, mode: SyncMode) -> CoreResult<SyncFetch> {
        let State::Unlocked {
            tokens, revision, ..
        } = &self.state
        else {
            return Err(CoreError::Locked);
        };
        let known = match mode {
            SyncMode::IfChanged => *revision,
            SyncMode::Full => None,
        };
        let fetch = fetch(self.client.clone(), tokens.clone(), known, self.generation);
        Ok(Box::pin(
            async move { Box::new(fetch.await) as FetchedSync },
        ))
    }

    async fn apply_sync(&mut self, fetched: FetchedSync) -> CoreResult<()> {
        let fetched = *fetched
            .downcast::<Fetched>()
            .map_err(|_| CoreError::Backend("sync result from a different backend".into()))?;
        let State::Unlocked {
            tokens,
            user_key,
            org_keys,
            summaries,
            ciphers,
            folders,
            organizations,
            revision,
            cache,
        } = &mut self.state
        else {
            return Err(CoreError::Locked);
        };

        // Another call may have refreshed the session while we were fetching;
        // only touch the session we started from.
        let same_session = tokens.refresh_token == fetched.base_refresh_token;
        let mut tokens_rotated = false;
        if same_session && let Some(new) = fetched.new_tokens {
            tokens_rotated = new.refresh_token != tokens.refresh_token;
            adopt_tokens(tokens, new);
        }

        let (new_revision, sync) = match fetched.outcome {
            Ok(FetchOutcome::Unchanged) => return Ok(()),
            Ok(FetchOutcome::Vault { revision, sync }) => (revision, sync),
            Err(FetchError::SessionRejected) if same_session => {
                let _ = std::fs::remove_file(&self.paths.account);
                self.state = State::LoggedOut;
                return Err(CoreError::LoggedOut);
            }
            Err(FetchError::SessionRejected) => return Ok(()),
            Err(FetchError::Api(e)) => return Err(api_to_core(e)),
        };
        if self.generation != fetched.generation {
            tracing::debug!("discarding sync overtaken by a newer change");
            return Ok(());
        }

        // The wrapped user key changes when the master password, KDF or the
        // user key itself changes. If our user key can't open the account's
        // private key any more, it can't open the items either: keep what we
        // have instead of replacing it with an empty vault.
        let rewrapped = sync.profile.key != cache.profile_key;
        match decrypt_org_keys(&sync.profile, user_key) {
            Ok(keys) if sync.profile.private_key.is_some() => *org_keys = keys,
            Ok(_) if !rewrapped => {}
            Err(_) if !rewrapped => {
                tracing::warn!("could not refresh organization keys; keeping the old ones");
            }
            _ => {
                return Err(CoreError::Backend(
                    "account keys changed on the server; remove this account and log in again"
                        .into(),
                ));
            }
        }

        *revision = new_revision;
        let digest = vault_digest(&sync)?;
        let changed = digest != cache.digest;

        // Persist so the next unlock starts from this vault. After a master
        // password change the file would be sealed under the old password while
        // its keys need the new one, and nothing could open it: skip that.
        if rewrapped {
            tracing::warn!("master password changed elsewhere; not updating the local cache");
        } else if changed || tokens_rotated {
            let session = SessionData {
                refresh_token: tokens.refresh_token.clone(),
                trust_device_token: tokens.trust_device_token.clone(),
                device_identifier: self.device_identifier.clone(),
                email: self.email.clone(),
                server_url: self.server_url.clone(),
                kdf: cache.kdf.clone(),
            };
            if let Err(e) = save_account_with_key(&self.paths.account, &cache.key, &session, &sync)
            {
                tracing::warn!("could not update the local cache: {e}");
            }
        }

        let cipher_count = sync.ciphers.len();
        if changed {
            let Decrypted {
                items,
                folders: new_folders,
                organizations: new_orgs,
            } = convert(&sync, user_key, org_keys);
            *summaries = items.iter().map(|i| i.summary.clone()).collect();
            drop(items);
            *ciphers = sync.ciphers;
            *folders = new_folders;
            *organizations = new_orgs;
            cache.digest = digest;
            self.generation += 1;
        }
        bward_log::audit(
            bward_log::AuditEvent::Sync,
            &[
                bward_log::Field::outcome(bward_log::Outcome::Ok),
                bward_log::Field::item_count(cipher_count),
            ],
        );
        Ok(())
    }

    fn vault_version(&self) -> u64 {
        self.generation
    }

    fn state(&self) -> BackendState {
        match self.state {
            State::LoggedOut => BackendState::LoggedOut,
            State::Locked => BackendState::Locked,
            State::AwaitingMfa { .. } => BackendState::LoggedOut,
            State::Unlocked { .. } => BackendState::Unlocked,
        }
    }

    fn item_summaries(&self) -> Vec<VaultItemSummary> {
        match &self.state {
            State::Unlocked { summaries, .. } => summaries.clone(),
            _ => Vec::new(),
        }
    }

    fn folders(&self) -> &[DomainFolder] {
        match &self.state {
            State::Unlocked { folders, .. } => folders,
            _ => &[],
        }
    }

    fn organizations(&self) -> &[DomainOrg] {
        match &self.state {
            State::Unlocked { organizations, .. } => organizations,
            _ => &[],
        }
    }

    async fn totp_code(&self, _item_id: &ItemId) -> CoreResult<Option<TotpCode>> {
        // Plan C does TOTP generation in the TUI. B4 returns None.
        Ok(None)
    }

    async fn reveal_item(&self, id: &ItemId) -> CoreResult<VaultItem> {
        match &self.state {
            State::Unlocked {
                ciphers,
                user_key,
                org_keys,
                ..
            } => reveal_cipher(ciphers, &id.0, user_key, org_keys)
                .ok_or_else(|| CoreError::ItemNotFound(id.0.clone())),
            _ => Err(CoreError::Locked),
        }
    }

    async fn get_item(&self, id: &ItemId) -> CoreResult<bward_core::ItemDraft> {
        self.reveal_item(id).await.map(|i| i.to_draft())
    }

    async fn create_item(&mut self, draft: &bward_core::ItemDraft) -> CoreResult<()> {
        let (access_token, refresh_token, req) = match &self.state {
            State::Unlocked {
                tokens,
                user_key,
                org_keys,
                ..
            } => {
                let req = crate::adapter::draft_to_request(draft, user_key, org_keys)
                    .map_err(crypto_to_core)?;
                (
                    tokens.access_token.clone(),
                    tokens.refresh_token.clone(),
                    req,
                )
            }
            _ => return Err(CoreError::Locked),
        };

        match self.client.create_cipher(&access_token, &req).await {
            Ok(_) => {}
            Err(ApiError::Unauthorized) => {
                let new_access = self.refresh_or_logout(&refresh_token).await?;
                self.client
                    .create_cipher(&new_access, &req)
                    .await
                    .map_err(api_to_core)?;
            }
            Err(e) => return Err(api_to_core(e)),
        }
        bward_log::audit(
            bward_log::AuditEvent::VaultMutation,
            &[
                bward_log::Field::mutation_kind(bward_log::MutationKind::Create),
                bward_log::Field::outcome(bward_log::Outcome::Ok),
            ],
        );
        self.resync_after_mutation().await;
        Ok(())
    }

    async fn update_item(&mut self, id: &ItemId, draft: &bward_core::ItemDraft) -> CoreResult<()> {
        let (access_token, refresh_token, req) = match &self.state {
            State::Unlocked {
                tokens,
                user_key,
                org_keys,
                ..
            } => {
                let req = crate::adapter::draft_to_request(draft, user_key, org_keys)
                    .map_err(crypto_to_core)?;
                (
                    tokens.access_token.clone(),
                    tokens.refresh_token.clone(),
                    req,
                )
            }
            _ => return Err(CoreError::Locked),
        };
        let cid = id.0.clone();

        match self.client.update_cipher(&access_token, &cid, &req).await {
            Ok(_) => {}
            Err(ApiError::Unauthorized) => {
                let new_access = self.refresh_or_logout(&refresh_token).await?;
                self.client
                    .update_cipher(&new_access, &cid, &req)
                    .await
                    .map_err(api_to_core)?;
            }
            Err(e) => return Err(api_to_core(e)),
        }
        bward_log::audit(
            bward_log::AuditEvent::VaultMutation,
            &[
                bward_log::Field::mutation_kind(bward_log::MutationKind::Update),
                bward_log::Field::outcome(bward_log::Outcome::Ok),
            ],
        );
        self.resync_after_mutation().await;
        Ok(())
    }

    async fn soft_delete_item(&mut self, id: &ItemId) -> CoreResult<()> {
        let (access_token, refresh_token) = self.unlocked_tokens()?;
        let cid = id.0.clone();
        match self.client.soft_delete_cipher(&access_token, &cid).await {
            Ok(()) => {}
            Err(ApiError::Unauthorized) => {
                let new_access = self.refresh_or_logout(&refresh_token).await?;
                self.client
                    .soft_delete_cipher(&new_access, &cid)
                    .await
                    .map_err(api_to_core)?;
            }
            Err(e) => return Err(api_to_core(e)),
        }
        bward_log::audit(
            bward_log::AuditEvent::VaultMutation,
            &[
                bward_log::Field::mutation_kind(bward_log::MutationKind::SoftDelete),
                bward_log::Field::outcome(bward_log::Outcome::Ok),
            ],
        );
        self.resync_after_mutation().await;
        Ok(())
    }

    async fn restore_item(&mut self, id: &ItemId) -> CoreResult<()> {
        let (access_token, refresh_token) = self.unlocked_tokens()?;
        let cid = id.0.clone();
        match self.client.restore_cipher(&access_token, &cid).await {
            Ok(()) => {}
            Err(ApiError::Unauthorized) => {
                let new_access = self.refresh_or_logout(&refresh_token).await?;
                self.client
                    .restore_cipher(&new_access, &cid)
                    .await
                    .map_err(api_to_core)?;
            }
            Err(e) => return Err(api_to_core(e)),
        }
        bward_log::audit(
            bward_log::AuditEvent::VaultMutation,
            &[
                bward_log::Field::mutation_kind(bward_log::MutationKind::Restore),
                bward_log::Field::outcome(bward_log::Outcome::Ok),
            ],
        );
        self.resync_after_mutation().await;
        Ok(())
    }

    async fn delete_item(&mut self, id: &ItemId) -> CoreResult<()> {
        let (access_token, refresh_token) = self.unlocked_tokens()?;
        let cid = id.0.clone();
        match self.client.delete_cipher(&access_token, &cid).await {
            Ok(()) => {}
            Err(ApiError::Unauthorized) => {
                let new_access = self.refresh_or_logout(&refresh_token).await?;
                self.client
                    .delete_cipher(&new_access, &cid)
                    .await
                    .map_err(api_to_core)?;
            }
            Err(e) => return Err(api_to_core(e)),
        }
        bward_log::audit(
            bward_log::AuditEvent::VaultMutation,
            &[
                bward_log::Field::mutation_kind(bward_log::MutationKind::Delete),
                bward_log::Field::outcome(bward_log::Outcome::Ok),
            ],
        );
        self.resync_after_mutation().await;
        Ok(())
    }
}

/// Network half of a sync: refresh the session if needed, then download the
/// vault unless the server still reports the `known` revision.
async fn fetch(
    client: ApiClient,
    tokens: AuthTokens,
    known: Option<i64>,
    generation: u64,
) -> Fetched {
    let mut new_tokens = None;
    // Right after unlock there is no access token yet, so don't bother trying.
    let mut result = if tokens.access_token.is_empty() {
        Err(ApiError::Unauthorized)
    } else {
        fetch_vault(&client, &tokens.access_token, known).await
    };
    let outcome = if matches!(result, Err(ApiError::Unauthorized)) {
        match client.refresh(&tokens.refresh_token).await {
            Ok(t) => {
                result = fetch_vault(&client, &t.access_token, known).await;
                new_tokens = Some(t);
                result.map_err(FetchError::Api)
            }
            Err(e) if session_rejected(&e) => Err(FetchError::SessionRejected),
            Err(e) => Err(FetchError::Api(e)),
        }
    } else {
        result.map_err(FetchError::Api)
    };
    Fetched {
        base_refresh_token: tokens.refresh_token.clone(),
        generation,
        new_tokens,
        outcome,
    }
}

async fn fetch_vault(
    client: &ApiClient,
    access_token: &str,
    known: Option<i64>,
) -> Result<FetchOutcome, ApiError> {
    // Read the revision *before* the vault: a change landing in between then
    // shows up as a newer revision next time instead of being missed.
    let revision = match client.revision_date(access_token).await {
        Ok(r) => Some(r),
        Err(e @ (ApiError::Unauthorized | ApiError::Network(_))) => return Err(e),
        // Server without a usable revision endpoint: always download.
        Err(ApiError::Http { status: 404, .. } | ApiError::BadResponseContent(_)) => None,
        Err(e) if known.is_some() => return Err(e),
        Err(_) => None,
    };
    if known.is_some() && revision == known {
        return Ok(FetchOutcome::Unchanged);
    }
    let sync = Box::new(client.sync(access_token).await?);
    Ok(FetchOutcome::Vault { revision, sync })
}

/// Whether a failed token refresh means the session is over, as opposed to the
/// server being unreachable or unwell.
fn session_rejected(e: &ApiError) -> bool {
    matches!(
        e,
        ApiError::InvalidGrant(_) | ApiError::Unauthorized | ApiError::Http { status: 400, .. }
    )
}

/// Replace `tokens`, keeping the device-trust token that refresh responses omit.
fn adopt_tokens(tokens: &mut AuthTokens, mut new: AuthTokens) {
    if new.trust_device_token.is_none() {
        new.trust_device_token = tokens.trust_device_token.take();
    }
    *tokens = new;
}

fn vault_digest(sync: &SyncResponse) -> CoreResult<[u8; 32]> {
    let json =
        serde_json::to_vec(sync).map_err(|e| CoreError::Backend(format!("hash vault: {e}")))?;
    Ok(Sha256::digest(&json).into())
}

/// Unwrap the keys of every organization the account belongs to.
fn decrypt_org_keys(
    profile: &Profile,
    user_key: &StretchedKey,
) -> CoreResult<HashMap<bward_core::OrgId, OrgKey>> {
    let Some(pk) = &profile.private_key else {
        return Ok(HashMap::new());
    };
    let der = zeroize::Zeroizing::new(decrypt_private_key(pk, user_key)?);
    Ok(unwrap_org_keys(&profile.organizations, &der))
}

fn api_mfa_to_core(p: &MfaProvider) -> Option<CoreMfaMethod> {
    match p {
        MfaProvider::Authenticator => Some(CoreMfaMethod::Totp),
        MfaProvider::Email => Some(CoreMfaMethod::Email),
        _ => None,
    }
}

fn decrypt_user_key(enc: &str, stretched: &StretchedKey) -> CoreResult<StretchedKey> {
    let parsed = EncString::parse(enc).map_err(crypto_to_core)?;
    let bytes = parsed
        .decrypt_symmetric(stretched)
        .map_err(crypto_to_core)?;
    if bytes.len() != 64 {
        return Err(CoreError::Backend(format!(
            "user key wrong length: {}",
            bytes.len()
        )));
    }
    let mut enc_arr = [0u8; 32];
    let mut mac_arr = [0u8; 32];
    enc_arr.copy_from_slice(&bytes[..32]);
    mac_arr.copy_from_slice(&bytes[32..]);
    Ok(StretchedKey::new(
        EncKey::from_bytes(enc_arr),
        MacKey::from_bytes(mac_arr),
    ))
}

fn decrypt_private_key(enc: &str, user_key: &StretchedKey) -> CoreResult<Vec<u8>> {
    let parsed = EncString::parse(enc).map_err(crypto_to_core)?;
    parsed.decrypt_symmetric(user_key).map_err(crypto_to_core)
}

fn unwrap_org_keys(
    orgs: &[crate::api::types::OrganizationProfile],
    private_key_der: &[u8],
) -> HashMap<bward_core::OrgId, OrgKey> {
    let mut out = HashMap::new();
    for org in orgs {
        let Ok(parsed) = EncString::parse(&org.key) else {
            continue;
        };
        let Ok(key) = unwrap_org_key(&parsed, private_key_der) else {
            continue;
        };
        out.insert(bward_core::OrgId(org.id.clone()), key);
    }
    out
}

fn kdf_kind(kdf: &KdfParams) -> bward_log::KdfKind {
    match kdf {
        KdfParams::Pbkdf2 { .. } => bward_log::KdfKind::Pbkdf2,
        KdfParams::Argon2id { .. } => bward_log::KdfKind::Argon2id,
    }
}

/// Allowlist-safe classification of an API error for logging (no message bodies,
/// which could echo server text).
fn api_error_kind(e: &ApiError) -> &'static str {
    match e {
        ApiError::Network(_) => "network",
        ApiError::BadServerUrl(_) => "bad_server_url",
        ApiError::Http { .. } => "http",
        ApiError::InvalidGrant(_) => "invalid_grant",
        ApiError::BadResponseShape(_) => "bad_response_shape",
        ApiError::Unauthorized => "unauthorized",
        ApiError::RateLimited { .. } => "rate_limited",
        ApiError::CaptchaRequired => "captcha_required",
        ApiError::Mfa(_) => "mfa",
        ApiError::BadResponseContent(_) => "bad_response_content",
    }
}

fn api_to_core(e: ApiError) -> CoreError {
    match e {
        ApiError::Network(err) => CoreError::Network(err.to_string()),
        ApiError::Unauthorized => CoreError::LoggedOut,
        ApiError::InvalidGrant(msg) => {
            if msg.to_lowercase().contains("password") {
                CoreError::BadPassword
            } else {
                CoreError::Backend(msg)
            }
        }
        ApiError::Mfa(_) => CoreError::BadMfa,
        other => CoreError::Backend(other.to_string()),
    }
}

fn crypto_to_core(e: crate::crypto::CryptoError) -> CoreError {
    use crate::crypto::CryptoError as CE;
    match e {
        CE::Mac => CoreError::BadPassword,
        CE::Kdf(s) => CoreError::Backend(format!("kdf: {s}")),
        other => CoreError::Backend(format!("crypto: {other}")),
    }
}
