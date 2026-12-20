//! Hardcoded in-memory backend for development and tests.
//! Gated behind `feature = "mock"`.

use async_trait::async_trait;

use crate::backend::{Backend, FetchedSync, SyncFetch, SyncMode};
use crate::error::{Error, Result};
use crate::types::*;

pub struct MockBackend {
    state: BackendState,
    items: Vec<VaultItem>,
    folders: Vec<Folder>,
    orgs: Vec<Organization>,
    pending_mfa: bool,
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockBackend {
    pub fn new() -> Self {
        Self {
            state: BackendState::LoggedOut,
            items: Vec::new(),
            folders: Vec::new(),
            orgs: Vec::new(),
            pending_mfa: false,
        }
    }

    /// Build a populated, already-unlocked instance with fixture vault data.
    pub fn unlocked_with_fixtures() -> Self {
        let personal = Folder {
            id: FolderId("f-personal".into()),
            name: "Personal".into(),
            org: None,
        };
        let work = Folder {
            id: FolderId("f-work".into()),
            name: "Work".into(),
            org: None,
        };
        let acme_org = Organization {
            id: OrgId("o-acme".into()),
            name: "Acme".into(),
        };
        let shared = Folder {
            id: FolderId("f-shared".into()),
            name: "Shared".into(),
            org: Some(acme_org.id.clone()),
        };

        let google = VaultItem {
            summary: VaultItemSummary {
                id: ItemId::new("i-google"),
                name: "Google".into(),
                username: Some("me@example.com".into()),
                uri_host: Some("accounts.google.com".into()),
                uri_hosts: vec!["accounts.google.com".into()],
                kind: ItemKind::Login,
                folder: Some(personal.id.clone()),
                org: None,
                has_totp: true,
                has_notes: false,
                reprompt: false,
                custom_fields: vec![],
                favorite: false,
                deleted: false,
            },
            data: VaultItemData::Login(LoginItem {
                username: Some("me@example.com".into()),
                password: Some("hunter2".into()),
                totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
                uris: vec!["https://accounts.google.com".into()],
            }),
            notes: None,
            custom_fields: vec![],
        };

        let github = VaultItem {
            summary: VaultItemSummary {
                id: ItemId::new("i-github"),
                name: "GitHub".into(),
                username: Some("octocat".into()),
                uri_host: Some("github.com".into()),
                uri_hosts: vec!["github.com".into()],
                kind: ItemKind::Login,
                folder: Some(work.id.clone()),
                org: None,
                has_totp: false,
                has_notes: true,
                reprompt: false,
                custom_fields: vec![
                    CustomField {
                        name: "Account ID".into(),
                        value: Some("acct_12345".into()),
                        hidden: false,
                    },
                    CustomField {
                        name: "Recovery PIN".into(),
                        value: None, // hidden: value withheld from the summary
                        hidden: true,
                    },
                ],
                favorite: false,
                deleted: false,
            },
            data: VaultItemData::Login(LoginItem {
                username: Some("octocat".into()),
                password: Some("correct horse battery staple".into()),
                totp_secret: None,
                uris: vec!["https://github.com".into()],
            }),
            notes: Some("personal access tokens live in 1password".into()),
            custom_fields: vec![
                CustomField {
                    name: "Account ID".into(),
                    value: Some("acct_12345".into()),
                    hidden: false,
                },
                CustomField {
                    name: "Recovery PIN".into(),
                    value: Some("8675309".into()),
                    hidden: true,
                },
            ],
        };

        let recovery = VaultItem {
            summary: VaultItemSummary {
                id: ItemId::new("i-recovery"),
                name: "Recovery codes".into(),
                username: None,
                uri_host: None,
                uri_hosts: vec![],
                kind: ItemKind::Note,
                folder: Some(personal.id.clone()),
                org: None,
                has_totp: false,
                has_notes: false,
                reprompt: false,
                custom_fields: vec![],
                favorite: false,
                deleted: false,
            },
            data: VaultItemData::Note(NoteItem {
                body: "1111-2222\n3333-4444\n5555-6666".into(),
            }),
            notes: None,
            custom_fields: vec![],
        };

        Self {
            state: BackendState::Unlocked,
            items: vec![google, github, recovery],
            folders: vec![personal, work, shared],
            orgs: vec![acme_org],
            pending_mfa: false,
        }
    }
}

fn draft_to_vault_item(id: ItemId, draft: &ItemDraft) -> VaultItem {
    let (username, uri_host, has_totp, data) = match &draft.data {
        ItemDraftData::Login(l) => (
            l.username.clone(),
            l.uris.first().cloned(),
            l.totp.is_some(),
            VaultItemData::Login(LoginItem {
                username: l.username.clone(),
                password: l.password.clone(),
                totp_secret: l.totp.clone(),
                uris: l.uris.clone(),
            }),
        ),
        ItemDraftData::Note => (
            None,
            None,
            false,
            VaultItemData::Note(NoteItem {
                body: draft.notes.clone().unwrap_or_default(),
            }),
        ),
        ItemDraftData::Card(c) => (
            None,
            None,
            false,
            VaultItemData::Card(CardItem {
                cardholder: c.cardholder.clone(),
                number: c.number.clone(),
                brand: c.brand.clone(),
                exp_month: c.exp_month.clone(),
                exp_year: c.exp_year.clone(),
                cvv: c.cvv.clone(),
            }),
        ),
        ItemDraftData::Identity(i) => (
            None,
            None,
            false,
            VaultItemData::Identity(IdentityItem {
                title: i.title.clone(),
                first_name: i.first_name.clone(),
                last_name: i.last_name.clone(),
                email: i.email.clone(),
                phone: i.phone.clone(),
                address: i.address.clone(),
            }),
        ),
    };
    VaultItem {
        summary: VaultItemSummary {
            id,
            name: draft.name.clone(),
            username,
            uri_host: uri_host.clone(),
            uri_hosts: uri_host.into_iter().collect(),
            kind: draft.kind,
            folder: draft.folder.clone(),
            org: draft.org.clone(),
            has_totp,
            has_notes: draft.notes.as_deref().is_some_and(|n| !n.is_empty()),
            reprompt: false,
            custom_fields: vec![],
            favorite: draft.favorite,
            deleted: false,
        },
        data,
        notes: draft.notes.clone(),
        custom_fields: vec![],
    }
}

#[async_trait]
impl Backend for MockBackend {
    async fn login(&mut self, _email: &str, password: &str, _server: &str) -> Result<LoginOutcome> {
        if password != "correct" {
            return Err(Error::BadPassword);
        }
        self.pending_mfa = true;
        self.state = BackendState::LoggedOut;
        Ok(LoginOutcome::MfaRequired(vec![MfaMethod::Totp]))
    }

    async fn submit_mfa(&mut self, code: &str, _method: MfaMethod) -> Result<()> {
        if !self.pending_mfa {
            return Err(Error::Backend("no mfa pending".into()));
        }
        if code != "000000" {
            return Err(Error::BadMfa);
        }
        self.pending_mfa = false;
        *self = Self::unlocked_with_fixtures();
        Ok(())
    }

    async fn unlock(&mut self, password: &str) -> Result<()> {
        if password != "correct" {
            return Err(Error::BadPassword);
        }
        *self = Self::unlocked_with_fixtures();
        Ok(())
    }

    async fn lock(&mut self) {
        self.state = BackendState::Locked;
    }

    async fn verify_password(&self, password: &str) -> Result<bool> {
        Ok(password == "correct")
    }

    async fn forget(&mut self) -> Result<()> {
        self.state = BackendState::LoggedOut;
        Ok(())
    }

    fn fetch_sync(&self, _mode: SyncMode) -> Result<SyncFetch> {
        if self.state != BackendState::Unlocked {
            return Err(Error::Locked);
        }
        Ok(Box::pin(async { Box::new(()) as FetchedSync }))
    }

    async fn apply_sync(&mut self, _fetched: FetchedSync) -> Result<()> {
        Ok(())
    }

    fn vault_version(&self) -> u64 {
        0
    }

    fn state(&self) -> BackendState {
        self.state
    }
    fn item_summaries(&self) -> Vec<VaultItemSummary> {
        self.items.iter().map(|i| i.summary.clone()).collect()
    }
    async fn reveal_item(&self, id: &ItemId) -> Result<VaultItem> {
        if self.state != BackendState::Unlocked {
            return Err(Error::Locked);
        }
        self.items
            .iter()
            .find(|i| &i.summary.id == id)
            .cloned()
            .ok_or_else(|| Error::ItemNotFound(id.0.clone()))
    }
    fn folders(&self) -> &[Folder] {
        &self.folders
    }
    fn organizations(&self) -> &[Organization] {
        &self.orgs
    }

    async fn totp_code(&self, item_id: &ItemId) -> Result<Option<TotpCode>> {
        let item = self
            .items
            .iter()
            .find(|i| &i.summary.id == item_id)
            .ok_or_else(|| Error::ItemNotFound(item_id.0.clone()))?;
        if !item.summary.has_totp {
            return Ok(None);
        }
        Ok(Some(TotpCode {
            code: "482913".into(),
            expires_at_unix: 9_999_999_999,
            period_seconds: 30,
        }))
    }

    async fn get_item(&self, id: &ItemId) -> Result<ItemDraft> {
        if self.state != BackendState::Unlocked {
            return Err(Error::Locked);
        }
        self.items
            .iter()
            .find(|i| &i.summary.id == id)
            .map(|i| i.to_draft())
            .ok_or_else(|| Error::ItemNotFound(id.0.clone()))
    }

    async fn create_item(&mut self, draft: &ItemDraft) -> Result<()> {
        if self.state != BackendState::Unlocked {
            return Err(Error::Locked);
        }
        let id = ItemId::new(format!("mock-{}", self.items.len() + 1));
        self.items.push(draft_to_vault_item(id, draft));
        Ok(())
    }

    async fn update_item(&mut self, id: &ItemId, draft: &ItemDraft) -> Result<()> {
        if self.state != BackendState::Unlocked {
            return Err(Error::Locked);
        }
        let item = self
            .items
            .iter_mut()
            .find(|i| &i.summary.id == id)
            .ok_or_else(|| Error::ItemNotFound(id.0.clone()))?;
        *item = draft_to_vault_item(id.clone(), draft);
        Ok(())
    }

    async fn soft_delete_item(&mut self, id: &ItemId) -> Result<()> {
        if self.state != BackendState::Unlocked {
            return Err(Error::Locked);
        }
        let item = self
            .items
            .iter_mut()
            .find(|i| &i.summary.id == id)
            .ok_or_else(|| Error::ItemNotFound(id.0.clone()))?;
        item.summary.deleted = true;
        Ok(())
    }

    async fn restore_item(&mut self, id: &ItemId) -> Result<()> {
        if self.state != BackendState::Unlocked {
            return Err(Error::Locked);
        }
        let item = self
            .items
            .iter_mut()
            .find(|i| &i.summary.id == id && i.summary.deleted)
            .ok_or_else(|| Error::ItemNotFound(id.0.clone()))?;
        item.summary.deleted = false;
        Ok(())
    }

    async fn delete_item(&mut self, id: &ItemId) -> Result<()> {
        if self.state != BackendState::Unlocked {
            return Err(Error::Locked);
        }
        let before = self.items.len();
        self.items.retain(|i| &i.summary.id != id);
        if self.items.len() == before {
            return Err(Error::ItemNotFound(id.0.clone()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fixtures_have_three_items_and_two_folders_one_org() {
        let m = MockBackend::unlocked_with_fixtures();
        assert_eq!(m.item_summaries().len(), 3);
        assert_eq!(m.folders().len(), 3);
        assert_eq!(m.organizations().len(), 1);
        assert_eq!(m.state(), BackendState::Unlocked);
    }

    #[tokio::test]
    async fn login_with_wrong_password_returns_bad_password() {
        let mut m = MockBackend::new();
        let err = m.login("x", "nope", "srv").await.unwrap_err();
        assert!(matches!(err, Error::BadPassword));
    }

    #[tokio::test]
    async fn login_then_mfa_unlocks_the_vault() {
        let mut m = MockBackend::new();
        let outcome = m.login("x", "correct", "srv").await.unwrap();
        assert!(matches!(outcome, LoginOutcome::MfaRequired(_)));
        m.submit_mfa("000000", MfaMethod::Totp).await.unwrap();
        assert_eq!(m.state(), BackendState::Unlocked);
        assert_eq!(m.item_summaries().len(), 3);
    }

    #[tokio::test]
    async fn totp_code_for_item_with_totp_is_some() {
        let m = MockBackend::unlocked_with_fixtures();
        let code = m.totp_code(&ItemId::new("i-google")).await.unwrap();
        assert!(code.is_some());
        let code = m.totp_code(&ItemId::new("i-github")).await.unwrap();
        assert!(code.is_none());
    }

    fn login_draft(name: &str) -> ItemDraft {
        ItemDraft {
            name: name.into(),
            kind: ItemKind::Login,
            folder: None,
            org: None,
            notes: None,
            favorite: false,
            data: ItemDraftData::Login(LoginDraft {
                username: Some("u".into()),
                password: Some("p".into()),
                totp: None,
                uris: vec![],
            }),
        }
    }

    #[tokio::test]
    async fn create_item_appends() {
        let mut m = MockBackend::unlocked_with_fixtures();
        let before = m.item_summaries().len();
        m.create_item(&login_draft("New")).await.unwrap();
        assert_eq!(m.item_summaries().len(), before + 1);
        assert!(m.item_summaries().iter().any(|i| i.name == "New"));
    }

    #[tokio::test]
    async fn soft_delete_then_restore_uses_deleted_flag() {
        let mut m = MockBackend::unlocked_with_fixtures();
        let id = m.item_summaries()[0].id.clone();
        m.soft_delete_item(&id).await.unwrap();
        let it = m.item_summaries().into_iter().find(|i| i.id == id).unwrap();
        assert!(it.deleted);
        m.restore_item(&id).await.unwrap();
        let it = m.item_summaries().into_iter().find(|i| i.id == id).unwrap();
        assert!(!it.deleted);
    }

    #[tokio::test]
    async fn delete_item_removes_permanently() {
        let mut m = MockBackend::unlocked_with_fixtures();
        let id = m.item_summaries()[0].id.clone();
        m.soft_delete_item(&id).await.unwrap();
        m.delete_item(&id).await.unwrap();
        assert!(!m.item_summaries().iter().any(|i| i.id == id));
        assert!(m.restore_item(&id).await.is_err());
    }

    #[tokio::test]
    async fn get_item_returns_matching_draft() {
        let m = MockBackend::unlocked_with_fixtures();
        let id = ItemId::new("i-google");
        let d = m.get_item(&id).await.unwrap();
        assert_eq!(d.name, "Google");
        match d.data {
            ItemDraftData::Login(l) => assert_eq!(l.password, Some("hunter2".into())),
            _ => panic!("wrong variant"),
        }
    }

    #[tokio::test]
    async fn get_item_unknown_id_errors() {
        let m = MockBackend::unlocked_with_fixtures();
        assert!(m.get_item(&ItemId::new("nope")).await.is_err());
    }

    #[tokio::test]
    async fn mutations_error_when_locked() {
        let mut m = MockBackend::new();
        assert!(m.create_item(&login_draft("x")).await.is_err());
    }

    #[tokio::test]
    async fn update_item_replaces_contents() {
        let mut m = MockBackend::unlocked_with_fixtures();
        let id = m.item_summaries()[0].id.clone();
        m.update_item(&id, &login_draft("Renamed")).await.unwrap();
        let item = m.item_summaries().into_iter().find(|i| i.id == id).unwrap();
        assert_eq!(item.name, "Renamed");
    }
}
