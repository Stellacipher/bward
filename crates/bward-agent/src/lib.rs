//! bward-agent: daemon that owns the unlocked vault and serves IPC.

pub mod session;
pub mod shared;
#[cfg(feature = "tray")]
pub mod tray;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use bward_core::Backend;
use tokio::net::UnixListener;
use tokio::sync::Notify;
use tracing::{error, info};

use crate::session::{Activity, ConfigSource, SharedActivity, SharedBackend, serve};
use crate::shared::Shared;

/// Per-user runtime directory for the socket + pid file. Prefers
/// `$XDG_RUNTIME_DIR` (already mode 0700, owned by the user). When it's unset
/// we fall back to a *private subdirectory* of the system temp dir rather than
/// the shared temp dir itself — `prepare_socket_dir` then locks it to 0700 so
/// another local user can't reach the unlocked-vault socket.
fn runtime_dir() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("bward"))
}

pub fn default_socket_path() -> PathBuf {
    runtime_dir().join("bward-agent.sock")
}

pub fn default_pid_path() -> PathBuf {
    runtime_dir().join("bward-agent.pid")
}

/// Run the agent until something signals Shutdown.
pub async fn run_agent(
    socket_path: &Path,
    backend: Box<dyn Backend>,
    config: ConfigSource,
) -> Result<()> {
    prepare_socket_dir(socket_path)?;
    if socket_path.exists() {
        std::fs::remove_file(socket_path)
            .with_context(|| format!("removing stale socket at {}", socket_path.display()))?;
    }
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("binding {}", socket_path.display()))?;
    set_socket_mode_600(socket_path)?;
    info!("bward-agent listening on {}", socket_path.display());

    let backend: SharedBackend = Arc::new(Shared::new(backend));
    let activity: SharedActivity = Arc::new(Activity::new());
    activity.touch();
    let stop = Arc::new(Notify::new());

    #[cfg(feature = "tray")]
    tray::start(backend.clone(), stop.clone()).await;

    // Load auto-lock duration from config; 15 min default if no config.
    // Clamp to >= 60s to prevent footgun where 0 means "lock immediately".
    let auto_lock_secs: u64 = bward_core::Config::load_from(&config.path)
        .ok()
        .flatten()
        .map(|c| u64::from(c.auto_lock_minutes) * 60)
        .unwrap_or(15 * 60)
        .max(60);

    let mut idle_tick = tokio::time::interval(std::time::Duration::from_secs(30));
    // Skip the immediate tick that interval emits on first .tick().
    idle_tick.tick().await;

    let mut sync_tick = tokio::time::interval(shared::BACKGROUND_CHECK);
    // After a suspend, check once rather than once per missed tick.
    sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    sync_tick.tick().await; // skip the immediate first tick

    loop {
        let stop_signal = stop.clone();
        tokio::select! {
            _ = stop_signal.notified() => {
                info!("agent shutdown requested");
                break;
            }
            _ = idle_tick.tick() => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs()).unwrap_or(0);
                if now.saturating_sub(activity.last()) >= auto_lock_secs {
                    info!("auto-lock fired (idle {}s)", now - activity.last());
                    let mut g = backend.lock().await;
                    g.lock().await;
                }
            }
            _ = sync_tick.tick() => backend.refresh_in_background(false),
            accept = listener.accept() => {
                let (mut stream, _) = match accept {
                    Ok(a) => a,
                    Err(e) => { error!("accept failed: {e}"); continue; }
                };
                let backend = backend.clone();
                let cfg = config.clone();
                let act = activity.clone();
                let stop = stop.clone();
                tokio::spawn(async move {
                    match serve(&mut stream, backend, cfg, act).await {
                        Ok(true) => { stop.notify_one(); }
                        Ok(false) => {}
                        Err(e) => error!("session error: {e}"),
                    }
                });
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

fn set_socket_mode_600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, perms).with_context(|| format!("chmod 600 {}", path.display()))
}

/// Ensure the socket's parent directory exists and is private (mode 0700).
///
/// `$XDG_RUNTIME_DIR` is already a 0700 user-owned dir, so we leave it alone.
/// For the temp-dir fallback we create and lock down our own subdirectory; if
/// it already exists owned by another user, `set_permissions` fails with EPERM
/// and we refuse to start rather than expose the socket. A 0700 parent also
/// closes the bind→chmod window on the socket file itself: no other user can
/// traverse into the directory regardless of the socket's transient mode.
#[cfg(unix)]
fn prepare_socket_dir(socket_path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let Some(parent) = socket_path.parent() else {
        return Ok(());
    };
    std::fs::create_dir_all(parent)
        .with_context(|| format!("creating socket dir {}", parent.display()))?;
    let is_xdg = std::env::var_os("XDG_RUNTIME_DIR")
        .map(|d| Path::new(&d) == parent)
        .unwrap_or(false);
    if !is_xdg {
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).with_context(
            || {
                format!(
                    "locking socket dir {} to 0700 (is it owned by another user?)",
                    parent.display()
                )
            },
        )?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn prepare_socket_dir(socket_path: &Path) -> Result<()> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating socket dir {}", parent.display()))?;
    }
    Ok(())
}
