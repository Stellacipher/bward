//! Encrypted on-disk persistence for the account (session + vault).

pub mod account;
pub mod envelope;
pub mod session;
pub mod vault;

use std::path::{Path, PathBuf};

pub use account::{
    AccountData, load_account, load_account_with_key, save_account, save_account_with_key,
};
pub use envelope::SealingKey;
pub use session::SessionData;
pub use vault::VaultStoreError;

#[derive(Debug, Clone)]
pub struct StorePaths {
    /// Single file holding the session + vault, sealed with one Argon2id pass.
    pub account: PathBuf,
}

impl StorePaths {
    /// `$XDG_DATA_HOME/bward/account.enc`, fallback `~/.local/share/bward/...`.
    pub fn default_xdg() -> Self {
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join("bward");
        Self {
            account: dir.join("account.enc"),
        }
    }
}

/// Make sure the parent directory exists with mode 0700 (unix only).
pub(crate) fn ensure_parent_dir(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Set file mode to 0600 (unix only).
pub(crate) fn set_file_mode_600(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// `.<name>.tmp` sibling path for atomic write-then-rename.
pub(crate) fn sibling_tempfile(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("file"));
    let mut tmp = std::ffi::OsString::from(".");
    tmp.push(&name);
    tmp.push(".tmp");
    path.with_file_name(tmp)
}
