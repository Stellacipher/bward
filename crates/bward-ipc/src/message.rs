use serde::{Deserialize, Serialize};

use bward_core::{BackendState, Folder, ItemId, MfaMethod, Organization, VaultItemSummary};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Field {
    Username,
    Password,
    NoteBody,
    CardNumber,
    CardCvv,
    CardExpiry,
    IdentityField(String),
    /// Index into the item's custom fields (see `VaultItem::custom_fields`).
    CustomField(usize),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    Status,
    NeedsSetup,
    SetupConfig {
        server: String,
        email: String,
    },
    HasCachedVault,
    Login {
        email: String,
        server: String,
        password: String,
    },
    SubmitMfa {
        code: String,
        method: MfaMethod,
        trust_device: bool,
    },
    Unlock {
        password: String,
    },
    /// Check a master password without unlocking — satisfies a per-item reprompt.
    VerifyPassword {
        password: String,
    },
    Lock,
    Sync,
    /// Ask whether the vault changed since the last load. Polled by clients, so
    /// it does not count as user activity for auto-lock.
    VaultVersion,
    ListItems,
    ListFolders,
    ListOrganizations,
    GetItem {
        item_id: ItemId,
    },
    GetSecret {
        item_id: ItemId,
        field: Field,
    },
    GetTotp {
        item_id: ItemId,
    },
    CreateItem {
        draft: bward_core::ItemDraft,
    },
    UpdateItem {
        item_id: ItemId,
        draft: bward_core::ItemDraft,
    },
    SoftDeleteItem {
        item_id: ItemId,
    },
    RestoreItem {
        item_id: ItemId,
    },
    DeleteItem {
        item_id: ItemId,
    },
    /// Wipe the configured account: deletes config + cached vault/session and
    /// resets the backend to LoggedOut. Used by the "remove account" flow.
    ForgetAccount,
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    Ok,
    State(BackendState),
    Setup {
        needs_setup: bool,
        server: Option<String>,
        email: Option<String>,
    },
    HasCachedVault(bool),
    MfaRequired(Vec<MfaMethod>),
    VaultVersion(u64),
    Items(Vec<VaultItemSummary>),
    Folders(Vec<Folder>),
    Organizations(Vec<Organization>),
    Secret(String),
    ItemDraft(Box<bward_core::ItemDraft>),
    Totp {
        code: String,
        expires_at_unix: u64,
        period_seconds: u32,
    },
    Error(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrips_through_json() {
        let req = Request::Login {
            email: "me@x".into(),
            server: "https://vault.bitwarden.com".into(),
            password: "hunter2".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn response_state_unlocked_roundtrips() {
        let resp = Response::State(BackendState::Unlocked);
        let json = serde_json::to_string(&resp).unwrap();
        let back: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(back, resp);
    }

    #[test]
    fn verify_password_request_roundtrips() {
        let req = Request::VerifyPassword {
            password: "hunter2".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn custom_field_variant_roundtrips() {
        let f = Field::CustomField(3);
        let json = serde_json::to_string(&f).unwrap();
        let back: Field = serde_json::from_str(&json).unwrap();
        assert_eq!(back, f);
    }

    #[test]
    fn needs_setup_request_roundtrips() {
        let req = Request::NeedsSetup;
        let json = serde_json::to_string(&req).unwrap();
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn setup_response_roundtrips() {
        let resp = Response::Setup {
            needs_setup: false,
            server: Some("https://vault.bitwarden.com".into()),
            email: Some("me@x".into()),
        };
        let json = serde_json::to_string(&resp).unwrap();
        let back: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(back, resp);
    }

    #[test]
    fn submit_mfa_carries_trust_device_flag() {
        let req = Request::SubmitMfa {
            code: "123456".into(),
            method: MfaMethod::Totp,
            trust_device: true,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"trust_device\":true"));
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn has_cached_vault_response_roundtrips() {
        let r = Response::HasCachedVault(true);
        let j = serde_json::to_string(&r).unwrap();
        let back: Response = serde_json::from_str(&j).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn create_item_request_roundtrips() {
        let req = Request::CreateItem {
            draft: bward_core::ItemDraft {
                name: "Google".into(),
                kind: bward_core::ItemKind::Login,
                folder: None,
                org: None,
                notes: None,
                favorite: false,
                data: bward_core::ItemDraftData::Login(bward_core::LoginDraft {
                    username: Some("u".into()),
                    password: Some("p".into()),
                    totp: None,
                    uris: vec![],
                }),
            },
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn delete_item_request_roundtrips() {
        let req = Request::DeleteItem {
            item_id: ItemId::new("c1"),
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn forget_account_request_roundtrips() {
        let req = Request::ForgetAccount;
        let json = serde_json::to_string(&req).unwrap();
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn get_item_request_roundtrips() {
        let req = Request::GetItem {
            item_id: ItemId::new("abc"),
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn item_draft_response_roundtrips() {
        let resp = Response::ItemDraft(Box::new(bward_core::ItemDraft {
            name: "x".into(),
            kind: bward_core::ItemKind::Note,
            folder: None,
            org: None,
            notes: Some("n".into()),
            favorite: false,
            data: bward_core::ItemDraftData::Note,
        }));
        let json = serde_json::to_string(&resp).unwrap();
        let back: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(back, resp);
    }
}
