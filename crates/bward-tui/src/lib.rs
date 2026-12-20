//! bward-tui: ratatui frontend that talks to the agent.

pub mod app;
pub mod clip;
pub mod keymap;
pub mod recovery;
pub mod screens;
pub mod totp;
pub mod widgets;

use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use bward_clipboard::{Clipboard, Targets};

use crate::clip::ManagedClipboard;
use bward_ipc::{Field, Request, Response, read_message, write_message};
use crossterm::ExecutableCommand;
use crossterm::event::{Event, EventStream, KeyEventKind};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::{Backend, CrosstermBackend};
use tokio::net::UnixStream;
use tokio_stream::StreamExt as _;

use crate::app::{MainState, Pane, Screen, handle_search_key};
use crate::keymap::{Action, Context, Keymap};
use crate::screens::{
    agent_died, confirm, kind_picker, login, main as main_screen, mfa, setup, unlock,
};
use crate::widgets::{
    DetailState, FieldKey, FormAction, FormState, ItemFilter, Toast, TotpDisplay, TreeAction,
    TreeWidget,
};

/// Version and local build time, e.g. `0.1.0 (built 2026-01-31 14:05)`.
pub const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (built ",
    env!("BWARD_BUILD_DATE"),
    ")"
);

/// How often the in-flight spinner overlay advances a frame.
const SPINNER_INTERVAL: Duration = Duration::from_millis(80);

/// How often the main screen asks the agent whether the vault changed.
const VERSION_POLL: Duration = Duration::from_secs(3);

/// Bundles the terminal and the agent connection so request round-trips can
/// animate a spinner overlay while awaiting the reply.
struct Ui<'a, B: Backend> {
    terminal: &'a mut Terminal<B>,
    stream: &'a mut UnixStream,
    keymap: Keymap,
}

impl<B: Backend> Ui<'_, B> {
    /// Send `req` and await the reply, animating a centered spinner + `label`
    /// overlay until it arrives.
    ///
    /// The response read is created once and pinned, then polled across spinner
    /// redraws. A naive `select!` that re-issued the read each tick could drop a
    /// partially-read frame and desync the length-prefixed IPC stream; pinning
    /// keeps the single in-progress read alive instead.
    async fn request(&mut self, req: &Request, label: &str) -> Result<Response> {
        // No base screen to keep (used during transitions): blank + indicator.
        self.request_over(req, label, |_| {}).await
    }

    /// Like [`request`], but repaints `base` (the current screen) under the
    /// indicator each tick so the screen stays visible while the request runs.
    async fn request_over(
        &mut self,
        req: &Request,
        label: &str,
        base: impl Fn(&mut ratatui::prelude::Frame<'_>),
    ) -> Result<Response> {
        let stream = &mut *self.stream;
        let terminal = &mut *self.terminal;
        write_message(stream, req).await?;
        let read_fut = read_message::<_, Response>(stream);
        tokio::pin!(read_fut);
        let mut ticker = tokio::time::interval(SPINNER_INTERVAL);
        let mut frame = 0usize;
        loop {
            tokio::select! {
                biased;
                res = &mut read_fut => return Ok(res?),
                _ = ticker.tick() => {
                    terminal
                        .draw(|f| {
                            base(f);
                            widgets::spinner::render(f, frame, label);
                        })
                        .map_err(|e| anyhow::anyhow!("draw: {e}"))?;
                    frame = frame.wrapping_add(1);
                }
            }
        }
    }
}

pub async fn run_tui(
    socket_path: PathBuf,
    mock: bool,
    keybinds: bward_core::KeybindMode,
    mut clipboard: Box<dyn Clipboard>,
) -> Result<()> {
    let mut stream = UnixStream::connect(&socket_path).await?;

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    stdout.execute(EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let mut events = EventStream::new();

    let result = async {
        let mut ui = Ui {
            terminal: &mut terminal,
            stream: &mut stream,
            keymap: keymap::Keymap::new(keybinds),
        };
        let screen = decide_initial_screen(&mut ui).await?;
        drive(
            &mut ui,
            &mut events,
            screen,
            clipboard.as_mut(),
            socket_path.clone(),
            mock,
        )
        .await
    }
    .await;

    disable_raw_mode()?;
    terminal.backend_mut().execute(LeaveAlternateScreen)?;
    result
}

async fn decide_initial_screen<B: Backend>(ui: &mut Ui<'_, B>) -> Result<Screen> {
    use bward_core::BackendState::*;
    let state = match ui.request(&Request::Status, "Connecting…").await? {
        Response::State(s) => s,
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected Status response: {other:?}"),
    };
    match state {
        Unlocked => Ok(Screen::Main(load_main(ui).await?)),
        Locked => Ok(Screen::Unlock(unlock::UnlockState::new())),
        LoggedOut => {
            let setup_resp = ui.request(&Request::NeedsSetup, "Loading…").await?;
            let (needs_setup, email) = match setup_resp {
                Response::Setup {
                    needs_setup, email, ..
                } => (needs_setup, email),
                Response::Error(e) => anyhow::bail!("agent: {e}"),
                other => anyhow::bail!("unexpected Setup response: {other:?}"),
            };
            if needs_setup {
                return Ok(Screen::Setup(setup::SetupState::default()));
            }
            let has_cache = match ui.request(&Request::HasCachedVault, "Loading…").await? {
                Response::HasCachedVault(v) => v,
                Response::Error(e) => anyhow::bail!("agent: {e}"),
                other => anyhow::bail!("unexpected HasCachedVault response: {other:?}"),
            };
            if has_cache {
                Ok(Screen::Unlock(unlock::UnlockState::new()))
            } else {
                Ok(Screen::Login(login::LoginState::new(
                    email.unwrap_or_default(),
                )))
            }
        }
    }
}

async fn fetch_tree_data<B: Backend>(
    ui: &mut Ui<'_, B>,
) -> Result<(Vec<bward_core::Folder>, Vec<bward_core::Organization>)> {
    let folders = ui.request(&Request::ListFolders, "Loading vault…").await?;
    let orgs = ui
        .request(&Request::ListOrganizations, "Loading vault…")
        .await?;
    tree_data(folders, orgs)
}

fn tree_data(
    folders: Response,
    orgs: Response,
) -> Result<(Vec<bward_core::Folder>, Vec<bward_core::Organization>)> {
    let folders = match folders {
        Response::Folders(v) => v,
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected ListFolders response: {other:?}"),
    };
    let orgs = match orgs {
        Response::Organizations(v) => v,
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected ListOrganizations response: {other:?}"),
    };
    Ok((folders, orgs))
}

/// Requests that make up a main-screen load. The version comes first: if the
/// vault changes while we load, the next poll sees a newer one and reloads.
const MAIN_REQUESTS: [Request; 4] = [
    Request::VaultVersion,
    Request::ListItems,
    Request::ListFolders,
    Request::ListOrganizations,
];

fn build_main([version, items, folders, orgs]: [Response; 4]) -> Result<MainState> {
    let version = match version {
        Response::VaultVersion(v) => v,
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected VaultVersion response: {other:?}"),
    };
    let items = match items {
        Response::Items(v) => v,
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected ListItems response: {other:?}"),
    };
    let (folders, orgs) = tree_data(folders, orgs)?;
    let mut tree = TreeWidget::from_data(&folders, &orgs);
    let trash = items.iter().filter(|i| i.deleted).count();
    tree.set_trash_count(trash);
    let mut main = MainState::new(items, tree);
    main.vault_version = version;
    Ok(main)
}

async fn load_main<B: Backend>(ui: &mut Ui<'_, B>) -> Result<MainState> {
    let mut responses = Vec::with_capacity(MAIN_REQUESTS.len());
    for req in &MAIN_REQUESTS {
        responses.push(ui.request(req, "Loading vault…").await?);
    }
    build_main(responses.try_into().expect("one response per request"))
}

/// Reload the main screen if the agent's vault changed since it was loaded.
/// Silent (no spinner). Only connection failures are errors; a vault that got
/// locked in the meantime is left for the next user action to report.
async fn reload_if_changed(stream: &mut UnixStream, main: &mut MainState) -> Result<()> {
    write_message(stream, &Request::VaultVersion).await?;
    match read_message::<_, Response>(stream).await? {
        Response::VaultVersion(v) if v != main.vault_version => {}
        _ => return Ok(()),
    }
    let mut responses = Vec::with_capacity(MAIN_REQUESTS.len());
    for req in &MAIN_REQUESTS {
        write_message(stream, req).await?;
        responses.push(read_message::<_, Response>(stream).await?);
    }
    if let Ok(fresh) = build_main(responses.try_into().expect("one response per request")) {
        main.replace_data(fresh);
    }
    Ok(())
}

async fn drive<B: Backend>(
    ui: &mut Ui<'_, B>,
    events: &mut EventStream,
    mut screen: Screen,
    clipboard: &mut dyn Clipboard,
    socket: PathBuf,
    mock: bool,
) -> Result<()> {
    let mut clipboard = ManagedClipboard::new(clipboard);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut version_poll = tokio::time::interval(VERSION_POLL);
    version_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let km = ui.keymap;
        ui.terminal
            .draw(|f| render_screen(f, &screen, &km))
            .map_err(|e| anyhow::anyhow!("draw: {e}"))?;

        tokio::select! {
            _ = tick.tick() => {
                if clipboard.clear_if_due(Instant::now())
                    && let Screen::Main(m) = &mut screen
                {
                    m.toast = Some(Toast::info("clipboard cleared"));
                }
                if let Screen::Main(m) = &mut screen {
                    m.clear_expired_toast();
                    let now = unix_now();
                    let current_window = now / 30;
                    let needs_fetch = m.selected_item()
                        .map(|i| i.has_totp)
                        .unwrap_or(false)
                        && match &m.detail.totp_display {
                            None => true,
                            Some(t) => t.fetched_at_window != current_window,
                        };
                    if needs_fetch {
                        if let Some(item) = m.selected_item() {
                            let id = item.id.clone();
                            // Background refresh — kept silent (no spinner overlay)
                            // so a TOTP item view doesn't flash every 30s.
                            write_message(ui.stream, &Request::GetTotp { item_id: id }).await?;
                            match read_message::<_, Response>(ui.stream).await? {
                                Response::Totp { code, .. } => {
                                    m.detail.totp_display = Some(TotpDisplay {
                                        code,
                                        seconds_remaining: crate::totp::seconds_remaining(now),
                                        fetched_at_window: current_window,
                                    });
                                }
                                Response::Error(e) => {
                                    m.toast = Some(Toast::warn(format!("totp: {e}")));
                                }
                                _ => {}
                            }
                        }
                    } else if let Some(t) = &mut m.detail.totp_display {
                        // Just update the countdown.
                        t.seconds_remaining = crate::totp::seconds_remaining(now);
                    }
                }
            }
            _ = version_poll.tick() => {
                if let Screen::Main(m) = &mut screen
                    && let Err(e) = reload_if_changed(ui.stream, m).await
                {
                    screen = Screen::AgentDied(agent_died::AgentDiedState {
                        reason: format!("{e}"),
                    });
                }
            }
            event = events.next() => {
                let Some(event) = event else { break };
                let event = event?;
                let Event::Key(key) = event else { continue };
                // Only act on key presses (and auto-repeat). Terminals with the
                // enhanced/kitty keyboard protocol also emit Release events; acting
                // on those double-types every character — silently corrupting the
                // (masked) master password so the server rejects a correct password.
                if key.kind == KeyEventKind::Release {
                    continue;
                }

                let next = match &mut screen {
                    Screen::Setup(s)      => handle_setup(s, key, ui).await,
                    Screen::Login(s)      => handle_login(s, key, ui).await,
                    Screen::Mfa(s)        => handle_mfa(s, key, ui).await,
                    Screen::Unlock(s)     => handle_unlock(s, key, ui).await,
                    Screen::Main(s)       => handle_main(s, key, ui, &mut clipboard).await,
                    Screen::AgentDied(s)  => handle_agent_died(s, key, &socket, mock, ui).await,
                    Screen::KindPicker(s) => handle_kind_picker(s, key, ui).await,
                    Screen::Form(s)       => handle_form(s, key, ui).await,
                    Screen::Confirm(s)    => handle_confirm(s, key, ui).await,
                };
                match next {
                    Ok(Transition::Stay)            => {}
                    Ok(Transition::Goto(s))         => screen = s,
                    Ok(Transition::Quit)            => break,
                    Err(e) => {
                        if is_broken_pipe(&e) {
                            screen = Screen::AgentDied(agent_died::AgentDiedState {
                                reason: format!("{e}"),
                            });
                            continue;
                        }
                        return Err(e);
                    }
                }
            }
        }
    }
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            matches!(
                io_err.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::UnexpectedEof
            )
        } else {
            false
        }
    })
}

fn render_screen(f: &mut ratatui::prelude::Frame<'_>, screen: &Screen, keymap: &Keymap) {
    match screen {
        Screen::Setup(s) => setup::render(f, s),
        Screen::Login(s) => login::render(f, s),
        Screen::Mfa(s) => mfa::render(f, s),
        Screen::Unlock(s) => unlock::render(f, s),
        Screen::Main(s) => main_screen::render(f, s, keymap),
        Screen::AgentDied(s) => agent_died::render(f, s),
        Screen::KindPicker(s) => kind_picker::render(f, s),
        Screen::Form(s) => {
            let area = f.area();
            crate::widgets::form::render(f, area, s);
        }
        Screen::Confirm(s) => confirm::render(f, s),
    }
    render_version(f);
}

/// Show the version in the bottom-right corner, on the screen's border so it
/// never covers the key hints.
fn render_version(f: &mut ratatui::prelude::Frame<'_>) {
    let area = f.area();
    let text = format!(" v{VERSION} ");
    let width = text.len() as u16;
    // Keep the corner glyph visible; skip entirely if there's no room.
    if area.height == 0 || area.width < width + 2 {
        return;
    }
    let spot = ratatui::layout::Rect::new(area.right() - width - 1, area.bottom() - 1, width, 1);
    f.render_widget(ratatui::widgets::Paragraph::new(text), spot);
}

#[cfg(test)]
mod version_tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn bottom_row(width: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(width, 20)).unwrap();
        let screen = Screen::Main(MainState::new(vec![], TreeWidget::from_data(&[], &[])));
        let km = Keymap::new(bward_core::KeybindMode::Vim);
        t.draw(|f| render_screen(f, &screen, &km)).unwrap();
        let buf = t.backend().buffer();
        (0..width).map(|x| buf[(x, 19)].symbol()).collect()
    }

    #[test]
    fn version_is_shown_bottom_right() {
        let row = bottom_row(100);
        assert!(row.ends_with(&format!(" v{VERSION} ┘")), "{row}");
    }

    #[test]
    fn version_is_skipped_when_too_narrow() {
        assert!(!bottom_row(20).contains("built"));
    }
}

// Transient, single-instance return value; large_enum_variant is noise here
// for the same reason it is on `Screen` (which is the large variant).
#[allow(clippy::large_enum_variant)]
enum Transition {
    Stay,
    Goto(Screen),
    Quit,
}

async fn handle_setup<B: Backend>(
    state: &mut setup::SetupState,
    key: crossterm::event::KeyEvent,
    ui: &mut Ui<'_, B>,
) -> Result<Transition> {
    match setup::handle_key(state, key, &ui.keymap) {
        setup::SetupAction::None => Ok(Transition::Stay),
        setup::SetupAction::Abort => Ok(Transition::Quit),
        setup::SetupAction::Submit { server, email } => {
            match ui
                .request_over(
                    &Request::SetupConfig {
                        server,
                        email: email.clone(),
                    },
                    "Saving…",
                    |f| setup::render(f, state),
                )
                .await?
            {
                Response::Ok => Ok(Transition::Goto(Screen::Login(login::LoginState::new(
                    email,
                )))),
                Response::Error(e) => {
                    state.error = Some(e);
                    Ok(Transition::Stay)
                }
                other => anyhow::bail!("unexpected SetupConfig response: {other:?}"),
            }
        }
    }
}

/// Wipe the configured account and return to the setup screen so the user can
/// re-enter a server + email from scratch.
async fn forget_account<B: Backend>(ui: &mut Ui<'_, B>) -> Result<Transition> {
    match ui
        .request(&Request::ForgetAccount, "Removing account…")
        .await?
    {
        Response::Ok => Ok(Transition::Goto(
            Screen::Setup(setup::SetupState::default()),
        )),
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected ForgetAccount response: {other:?}"),
    }
}

async fn handle_login<B: Backend>(
    state: &mut login::LoginState,
    key: crossterm::event::KeyEvent,
    ui: &mut Ui<'_, B>,
) -> Result<Transition> {
    match login::handle_key(state, key, &ui.keymap) {
        login::LoginAction::None => Ok(Transition::Stay),
        login::LoginAction::Abort => Ok(Transition::Quit),
        login::LoginAction::ForgetAccount => forget_account(ui).await,
        login::LoginAction::Submit { password } => {
            let resp = ui
                .request_over(
                    &Request::Login {
                        email: state.email.clone(),
                        server: String::new(),
                        password,
                    },
                    "Logging in…",
                    |f| login::render(f, state),
                )
                .await?;
            match resp {
                Response::State(bward_core::BackendState::Unlocked) => {
                    Ok(Transition::Goto(Screen::Main(load_main(ui).await?)))
                }
                Response::MfaRequired(methods) => {
                    Ok(Transition::Goto(Screen::Mfa(mfa::MfaState::new(methods))))
                }
                Response::Error(e) => {
                    state.error = Some(e);
                    state.password.clear();
                    Ok(Transition::Stay)
                }
                other => anyhow::bail!("unexpected Login response: {other:?}"),
            }
        }
    }
}

async fn handle_mfa<B: Backend>(
    state: &mut mfa::MfaState,
    key: crossterm::event::KeyEvent,
    ui: &mut Ui<'_, B>,
) -> Result<Transition> {
    match mfa::handle_key(state, key, &ui.keymap) {
        mfa::MfaAction::None => Ok(Transition::Stay),
        mfa::MfaAction::Abort => Ok(Transition::Quit),
        mfa::MfaAction::Submit {
            code,
            method,
            trust_device,
        } => {
            let resp = ui
                .request_over(
                    &Request::SubmitMfa {
                        code,
                        method,
                        trust_device,
                    },
                    "Verifying…",
                    |f| mfa::render(f, state),
                )
                .await?;
            match resp {
                Response::State(bward_core::BackendState::Unlocked) => {
                    Ok(Transition::Goto(Screen::Main(load_main(ui).await?)))
                }
                Response::Error(e) => {
                    state.error = Some(e);
                    state.code.clear();
                    Ok(Transition::Stay)
                }
                other => anyhow::bail!("unexpected SubmitMfa response: {other:?}"),
            }
        }
    }
}

async fn handle_unlock<B: Backend>(
    state: &mut unlock::UnlockState,
    key: crossterm::event::KeyEvent,
    ui: &mut Ui<'_, B>,
) -> Result<Transition> {
    match unlock::handle_key(state, key, &ui.keymap) {
        unlock::UnlockAction::None => Ok(Transition::Stay),
        unlock::UnlockAction::Abort => Ok(Transition::Quit),
        unlock::UnlockAction::ForgetAccount => forget_account(ui).await,
        unlock::UnlockAction::Submit { password } => {
            match ui
                .request_over(&Request::Unlock { password }, "Unlocking…", |f| {
                    unlock::render(f, state)
                })
                .await?
            {
                Response::State(bward_core::BackendState::Unlocked) => {
                    Ok(Transition::Goto(Screen::Main(load_main(ui).await?)))
                }
                Response::Error(e) => {
                    state.error = Some(e);
                    state.password.clear();
                    Ok(Transition::Stay)
                }
                other => anyhow::bail!("unexpected Unlock response: {other:?}"),
            }
        }
    }
}

async fn handle_main<B: Backend>(
    state: &mut MainState,
    key: crossterm::event::KeyEvent,
    ui: &mut Ui<'_, B>,
    clipboard: &mut ManagedClipboard<'_>,
) -> Result<Transition> {
    let km = ui.keymap;

    // While the reprompt is open it captures every key.
    if state.reprompt.is_some() {
        return handle_reprompt_key(state, key, ui).await;
    }

    let ctx = match state.focus {
        Pane::Tree => Context::Tree,
        Pane::List => Context::List,
        Pane::Detail => Context::Detail,
        Pane::Search => Context::Search,
    };
    let action = km.action(ctx, key);

    // Search pane: command keys act; everything else is typed into the query.
    if state.focus == Pane::Search {
        if action == Some(Action::CycleFocus) {
            state.cycle_focus();
        } else {
            let _ = handle_search_key(state, key);
        }
        return Ok(Transition::Stay);
    }

    // Actions available from any of tree / list / detail.
    match action {
        Some(Action::CycleFocus) => {
            state.cycle_focus();
            return Ok(Transition::Stay);
        }
        Some(Action::Quit) => return Ok(Transition::Quit),
        Some(Action::CycleType) => {
            if state.tree.cycle_type() == TreeAction::SelectionChanged {
                state.list_selected = 0;
                state.detail = DetailState::default();
            }
            return Ok(Transition::Stay);
        }
        _ => {}
    }

    if state.focus == Pane::Tree {
        match state.tree.handle_action(action) {
            TreeAction::SelectionChanged => {
                state.list_selected = 0;
                state.detail = DetailState::default();
            }
            TreeAction::None => {}
        }
        return Ok(Transition::Stay);
    }

    if state.focus == Pane::Detail {
        match action {
            Some(Action::NavDown) => state.detail_down(),
            Some(Action::NavUp) => state.detail_up(),
            Some(Action::Reveal) => {
                if gate_reprompt(state) {
                    return Ok(Transition::Stay);
                }
                if let Some(fk) = selected_field_key(state) {
                    reveal_field(state, ui, fk).await?;
                }
            }
            Some(Action::CopyField) => {
                if gate_reprompt(state) {
                    return Ok(Transition::Stay);
                }
                if let Some(fk) = state.selected_item().and_then(|item| {
                    crate::widgets::detail::copyable_fields(item)
                        .get(state.detail.selected)
                        .map(|(_, k)| k.clone())
                }) {
                    copy_detail_field(state, ui, clipboard, fk).await?;
                }
            }
            _ => {}
        }
        return Ok(Transition::Stay);
    }

    // List pane.
    match action {
        Some(Action::Lock) => {
            let _ = ui.request(&Request::Lock, "Locking…").await?;
            Ok(Transition::Quit)
        }
        Some(Action::Search) => {
            state.focus = Pane::Search;
            Ok(Transition::Stay)
        }
        Some(Action::NavDown) => {
            state.move_down();
            state.detail = DetailState::default();
            Ok(Transition::Stay)
        }
        Some(Action::NavUp) => {
            state.move_up();
            state.detail = DetailState::default();
            Ok(Transition::Stay)
        }
        Some(Action::PageDown) => {
            state.page_down();
            state.detail = DetailState::default();
            Ok(Transition::Stay)
        }
        Some(Action::PageUp) => {
            state.page_up();
            state.detail = DetailState::default();
            Ok(Transition::Stay)
        }
        Some(Action::Reveal) => {
            if gate_reprompt(state) {
                return Ok(Transition::Stay);
            }
            if let Some(fk) = primary_gated_field(state) {
                reveal_field(state, ui, fk).await?;
            }
            Ok(Transition::Stay)
        }
        Some(Action::CopyPassword) => {
            if gate_reprompt(state) {
                return Ok(Transition::Stay);
            }
            copy_field(
                state,
                ui,
                clipboard,
                FieldKey::Password,
                Field::Password,
                "password",
            )
            .await?;
            Ok(Transition::Stay)
        }
        Some(Action::CopyUsername) => {
            if gate_reprompt(state) {
                return Ok(Transition::Stay);
            }
            if let Some(item) = state.selected_item() {
                if let Some(u) = item.username.clone() {
                    clipboard
                        .copy(&u, Targets::BOTH)
                        .map_err(|e| anyhow::anyhow!("clipboard: {e}"))?;
                    state.toast = Some(Toast::info("copied username"));
                } else {
                    state.toast = Some(Toast::warn("no username"));
                }
            }
            Ok(Transition::Stay)
        }
        Some(Action::Resync) => {
            match ui.request(&Request::Sync, "Syncing vault…").await? {
                Response::Error(e) => {
                    state.toast = Some(Toast::error(format!("resync failed: {e}")));
                }
                _ => {
                    let fresh = load_main(ui).await?;
                    state.replace_data(fresh);
                    state.toast = Some(Toast::info("resynced"));
                }
            }
            Ok(Transition::Stay)
        }
        Some(Action::OpenUri) => {
            if let Some(item) = state.selected_item() {
                let id = item.id.clone();
                let host_present = item.uri_host.is_some();
                if !host_present {
                    state.toast = Some(Toast::warn("no URI on this item"));
                    return Ok(Transition::Stay);
                }
                // Only the host portion is in VaultItemSummary; open best-effort https URL.
                // A Field::Uri IPC variant would be needed for the full URI (Plan D concern).
                let url = format!("https://{}", item.uri_host.as_deref().unwrap_or(""));
                match std::env::var_os("BROWSER") {
                    Some(browser) => {
                        let result = std::process::Command::new(&browser)
                            .arg(&url)
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn();
                        match result {
                            Ok(_) => state.toast = Some(Toast::info(format!("opened {url}"))),
                            Err(e) => state.toast = Some(Toast::error(format!("browser: {e}"))),
                        }
                    }
                    None => state.toast = Some(Toast::warn("set $BROWSER to use open")),
                }
                let _ = id;
            }
            Ok(Transition::Stay)
        }
        Some(Action::DeleteItem) => {
            let in_trash = state.tree.item_filter() == crate::widgets::ItemFilter::Trash;
            let Some(item) = state.selected_item().cloned() else {
                return Ok(Transition::Stay);
            };
            let cs = if in_trash {
                confirm::ConfirmState::delete(
                    format!(
                        "Permanently delete \"{}\"? This cannot be undone.",
                        item.name
                    ),
                    confirm::PendingAction::PermanentDelete(item.id.clone()),
                )
            } else {
                confirm::ConfirmState::delete(
                    format!("Move \"{}\" to trash?", item.name),
                    confirm::PendingAction::SoftDelete(item.id.clone()),
                )
            };
            Ok(Transition::Goto(Screen::Confirm(cs)))
        }
        Some(Action::RestoreItem) => {
            let in_trash = state.tree.item_filter() == crate::widgets::ItemFilter::Trash;
            if !in_trash {
                state.toast = Some(Toast::warn("only trashed items can be restored"));
                return Ok(Transition::Stay);
            }
            let Some(item) = state.selected_item().cloned() else {
                return Ok(Transition::Stay);
            };
            run_mutation(
                ui,
                Request::RestoreItem {
                    item_id: item.id.clone(),
                },
                "Restoring…",
                "restored",
            )
            .await
        }
        Some(Action::NewItem) => Ok(Transition::Goto(Screen::KindPicker(
            kind_picker::KindPickerState::new(),
        ))),
        Some(Action::EditItem) => {
            let in_trash = state.tree.item_filter() == ItemFilter::Trash;
            if in_trash {
                state.toast = Some(Toast::warn("restore before editing"));
                return Ok(Transition::Stay);
            }
            let Some(item) = state.selected_item().cloned() else {
                return Ok(Transition::Stay);
            };
            let draft = match ui
                .request(
                    &Request::GetItem {
                        item_id: item.id.clone(),
                    },
                    "Loading item…",
                )
                .await?
            {
                Response::ItemDraft(d) => *d,
                Response::Error(e) => {
                    state.toast = Some(Toast::error(format!("edit: {e}")));
                    return Ok(Transition::Stay);
                }
                other => anyhow::bail!("unexpected GetItem response: {other:?}"),
            };
            let (folders, orgs) = fetch_tree_data(ui).await?;
            let form = FormState::from_draft(&draft, item.id.clone(), &folders, &orgs);
            Ok(Transition::Goto(Screen::Form(Box::new(form))))
        }
        _ => Ok(Transition::Stay),
    }
}

async fn copy_field<B: Backend>(
    state: &mut MainState,
    ui: &mut Ui<'_, B>,
    clipboard: &mut ManagedClipboard<'_>,
    fk: FieldKey,
    f: Field,
    label: &str,
) -> Result<()> {
    let Some(item) = state.selected_item().cloned() else {
        return Ok(());
    };
    // Always ask the agent: a value revealed earlier may have changed since.
    let resp = ui
        .request(
            &Request::GetSecret {
                item_id: item.id.clone(),
                field: f,
            },
            "Fetching…",
        )
        .await?;
    let value = match resp {
        Response::Secret(s) => zeroize::Zeroizing::new(s),
        Response::Error(e) => {
            state.toast = Some(Toast::error(format!("{label}: {e}")));
            return Ok(());
        }
        _ => return Ok(()),
    };
    state.detail.cached_secrets.insert(fk, value.clone());
    clipboard
        .copy(&value, Targets::BOTH)
        .map_err(|e| anyhow::anyhow!("clipboard: {e}"))?;
    state.toast = Some(Toast::info(format!("copied {label}")));
    Ok(())
}

/// The IPC field to fetch for a reveal-gated [`FieldKey`], or `None` if the
/// field is always shown (username, URI, TOTP, text custom fields, …) and so
/// has nothing to reveal.
fn gated_ipc_field(item: &bward_core::VaultItemSummary, fk: &FieldKey) -> Option<Field> {
    match fk {
        FieldKey::Password => Some(Field::Password),
        FieldKey::CardNumber => Some(Field::CardNumber),
        FieldKey::CardCvv => Some(Field::CardCvv),
        FieldKey::Notes => Some(Field::NoteBody),
        FieldKey::CustomField(i) => item
            .custom_fields
            .get(*i)
            .filter(|f| f.hidden)
            .map(|_| Field::CustomField(*i)),
        _ => None,
    }
}

/// Toggle reveal for a single field: hide it if already revealed, otherwise
/// fetch the current value and mark it revealed. Non-gated fields are a no-op.
async fn reveal_field<B: Backend>(
    state: &mut MainState,
    ui: &mut Ui<'_, B>,
    fk: FieldKey,
) -> Result<()> {
    if state.detail.revealed.contains(&fk) {
        state.detail.revealed.remove(&fk);
        return Ok(());
    }
    let Some(item) = state.selected_item().cloned() else {
        return Ok(());
    };
    let Some(field) = gated_ipc_field(&item, &fk) else {
        return Ok(()); // nothing to reveal for an always-shown field
    };
    match ui
        .request(
            &Request::GetSecret {
                item_id: item.id.clone(),
                field,
            },
            "Fetching…",
        )
        .await?
    {
        Response::Secret(s) => {
            state
                .detail
                .cached_secrets
                .insert(fk.clone(), zeroize::Zeroizing::new(s));
        }
        Response::Error(e) => {
            state.toast = Some(Toast::error(format!("fetch: {e}")));
            return Ok(());
        }
        _ => return Ok(()),
    }
    state.detail.revealed.insert(fk);
    Ok(())
}

/// The field the detail-pane cursor is on, if any.
fn selected_field_key(state: &MainState) -> Option<FieldKey> {
    let item = state.selected_item()?;
    crate::widgets::detail::copyable_fields(item)
        .get(state.detail.selected)
        .map(|(_, k)| k.clone())
}

/// The item's primary reveal-gated field, used by the list pane's Space (which
/// has no field cursor): password for a login, number for a card, body for a
/// note. Identities have no gated primary.
fn primary_gated_field(state: &MainState) -> Option<FieldKey> {
    match state.selected_item()?.kind {
        bward_core::ItemKind::Login => Some(FieldKey::Password),
        bward_core::ItemKind::Card => Some(FieldKey::CardNumber),
        bward_core::ItemKind::Note => Some(FieldKey::Notes),
        bward_core::ItemKind::Identity => None,
    }
}

/// If the selected item needs a master-password reprompt that hasn't been
/// satisfied for this view, open the prompt and return true so the caller
/// aborts the secret action.
fn gate_reprompt(state: &mut MainState) -> bool {
    let needs =
        state.selected_item().is_some_and(|i| i.reprompt) && !state.detail.reprompt_authorized;
    if needs && state.reprompt.is_none() {
        state.reprompt = Some(crate::app::RepromptPrompt::new());
    }
    needs
}

/// Handle a key while the reprompt overlay is open. Enter verifies the master
/// password (one offline check); on success the current item is authorized for
/// this view. Esc cancels.
async fn handle_reprompt_key<B: Backend>(
    state: &mut MainState,
    key: crossterm::event::KeyEvent,
    ui: &mut Ui<'_, B>,
) -> Result<Transition> {
    use crossterm::event::KeyCode::*;
    match key.code {
        Esc => state.reprompt = None,
        Enter => {
            let pw = match &state.reprompt {
                Some(rp) => rp.input.value().to_string(),
                None => return Ok(Transition::Stay),
            };
            if pw.is_empty() {
                if let Some(rp) = state.reprompt.as_mut() {
                    rp.error = Some("master password is required".into());
                }
                return Ok(Transition::Stay);
            }
            match ui
                .request(&Request::VerifyPassword { password: pw }, "Verifying…")
                .await?
            {
                Response::Ok => {
                    state.detail.reprompt_authorized = true;
                    state.reprompt = None;
                    state.toast = Some(Toast::info("verified — repeat to view/copy"));
                }
                Response::Error(e) => {
                    if let Some(rp) = state.reprompt.as_mut() {
                        rp.input.clear();
                        rp.error = Some(e);
                    }
                }
                _ => {}
            }
        }
        _ => {
            if let Some(rp) = state.reprompt.as_mut() {
                rp.input.handle_key(key);
            }
        }
    }
    Ok(Transition::Stay)
}

/// Copy the field highlighted in the detail pane: Username/URI come from the
/// summary, TOTP via GetTotp, everything else via GetSecret.
async fn copy_detail_field<B: Backend>(
    state: &mut MainState,
    ui: &mut Ui<'_, B>,
    clipboard: &mut ManagedClipboard<'_>,
    key: FieldKey,
) -> Result<()> {
    let clip = |cb: &mut ManagedClipboard<'_>, v: &str| {
        cb.copy(v, Targets::BOTH)
            .map_err(|e| anyhow::anyhow!("clipboard: {e}"))
    };
    match key {
        FieldKey::Username => {
            if let Some(u) = state.selected_item().and_then(|i| i.username.clone()) {
                clip(clipboard, &u)?;
                state.toast = Some(Toast::info("copied username"));
            }
        }
        FieldKey::Uri(i) => {
            if let Some(h) = state
                .selected_item()
                .and_then(|it| it.uri_hosts.get(i).cloned())
            {
                clip(clipboard, &h)?;
                state.toast = Some(Toast::info("copied URI"));
            }
        }
        FieldKey::Totp => {
            let id = state
                .selected_item()
                .filter(|i| i.has_totp)
                .map(|i| i.id.clone());
            if let Some(id) = id {
                match ui
                    .request(&Request::GetTotp { item_id: id }, "Fetching code…")
                    .await?
                {
                    Response::Totp { code, .. } => {
                        clip(clipboard, &code)?;
                        state.toast = Some(Toast::info("copied TOTP"));
                    }
                    Response::Error(e) => state.toast = Some(Toast::error(format!("totp: {e}"))),
                    _ => {}
                }
            }
        }
        FieldKey::Password => {
            copy_field(
                state,
                ui,
                clipboard,
                FieldKey::Password,
                Field::Password,
                "password",
            )
            .await?
        }
        FieldKey::CardNumber => {
            copy_field(
                state,
                ui,
                clipboard,
                FieldKey::CardNumber,
                Field::CardNumber,
                "card number",
            )
            .await?
        }
        FieldKey::CardCvv => {
            copy_field(
                state,
                ui,
                clipboard,
                FieldKey::CardCvv,
                Field::CardCvv,
                "CVV",
            )
            .await?
        }
        FieldKey::CardExpiry => {
            copy_field(
                state,
                ui,
                clipboard,
                FieldKey::CardExpiry,
                Field::CardExpiry,
                "expiry",
            )
            .await?
        }
        FieldKey::Notes => {
            copy_field(
                state,
                ui,
                clipboard,
                FieldKey::Notes,
                Field::NoteBody,
                "note",
            )
            .await?
        }
        FieldKey::IdentityEmail => {
            copy_field(
                state,
                ui,
                clipboard,
                FieldKey::IdentityEmail,
                Field::IdentityField("email".into()),
                "email",
            )
            .await?
        }
        FieldKey::IdentityPhone => {
            copy_field(
                state,
                ui,
                clipboard,
                FieldKey::IdentityPhone,
                Field::IdentityField("phone".into()),
                "phone",
            )
            .await?
        }
        FieldKey::IdentityAddress => {
            copy_field(
                state,
                ui,
                clipboard,
                FieldKey::IdentityAddress,
                Field::IdentityField("address".into()),
                "address",
            )
            .await?
        }
        FieldKey::CustomField(i) => {
            let label = state
                .selected_item()
                .and_then(|it| it.custom_fields.get(i))
                .map(|f| f.name.clone())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| "field".into());
            copy_field(
                state,
                ui,
                clipboard,
                FieldKey::CustomField(i),
                Field::CustomField(i),
                &label,
            )
            .await?
        }
        _ => {}
    }
    Ok(())
}

async fn handle_kind_picker<B: Backend>(
    state: &mut kind_picker::KindPickerState,
    key: crossterm::event::KeyEvent,
    ui: &mut Ui<'_, B>,
) -> Result<Transition> {
    match kind_picker::handle_key(state, key, &ui.keymap) {
        kind_picker::KindPickerAction::None => Ok(Transition::Stay),
        kind_picker::KindPickerAction::Cancel => {
            Ok(Transition::Goto(Screen::Main(load_main(ui).await?)))
        }
        kind_picker::KindPickerAction::Choose(kind) => {
            let (folders, orgs) = fetch_tree_data(ui).await?;
            let form = FormState::new(kind, &folders, &orgs);
            Ok(Transition::Goto(Screen::Form(Box::new(form))))
        }
    }
}

async fn handle_form<B: Backend>(
    state: &mut FormState,
    key: crossterm::event::KeyEvent,
    ui: &mut Ui<'_, B>,
) -> Result<Transition> {
    use crate::widgets::form::FormMode;
    match state.handle_key(key, &ui.keymap) {
        FormAction::None => Ok(Transition::Stay),
        FormAction::Cancel => {
            if state.dirty {
                Ok(Transition::Goto(Screen::Confirm(
                    confirm::ConfirmState::discard(state.clone()),
                )))
            } else {
                Ok(Transition::Goto(Screen::Main(load_main(ui).await?)))
            }
        }
        FormAction::Submit => {
            let draft = match state.to_draft() {
                Ok(d) => d,
                Err(e) => {
                    state.error = Some(e);
                    return Ok(Transition::Stay);
                }
            };
            let is_create = matches!(state.mode, FormMode::Create);
            let req = match &state.mode {
                FormMode::Create => Request::CreateItem { draft },
                FormMode::Edit(id) => Request::UpdateItem {
                    item_id: id.clone(),
                    draft,
                },
            };
            match ui.request(&req, "Saving…").await? {
                Response::Ok => {
                    let mut main = load_main(ui).await?;
                    main.toast = Some(Toast::info(if is_create { "created" } else { "saved" }));
                    Ok(Transition::Goto(Screen::Main(main)))
                }
                Response::Error(e) => {
                    state.error = Some(e);
                    Ok(Transition::Stay)
                }
                other => anyhow::bail!("unexpected mutation response: {other:?}"),
            }
        }
    }
}

async fn handle_confirm<B: Backend>(
    state: &mut confirm::ConfirmState,
    key: crossterm::event::KeyEvent,
    ui: &mut Ui<'_, B>,
) -> Result<Transition> {
    use crate::screens::confirm::{ConfirmOutcome, PendingAction};
    match confirm::handle_key(state, key, &ui.keymap) {
        ConfirmOutcome::None => Ok(Transition::Stay),
        ConfirmOutcome::No => {
            if matches!(state.action, PendingAction::DiscardForm) {
                let form = state.pending_form.take().expect("discard carries a form");
                Ok(Transition::Goto(Screen::Form(form)))
            } else {
                Ok(Transition::Goto(Screen::Main(load_main(ui).await?)))
            }
        }
        ConfirmOutcome::Yes => {
            let action = state.action.clone();
            match action {
                PendingAction::DiscardForm => {
                    Ok(Transition::Goto(Screen::Main(load_main(ui).await?)))
                }
                PendingAction::SoftDelete(id) => {
                    run_mutation(
                        ui,
                        Request::SoftDeleteItem { item_id: id },
                        "Deleting…",
                        "moved to trash",
                    )
                    .await
                }
                PendingAction::PermanentDelete(id) => {
                    run_mutation(
                        ui,
                        Request::DeleteItem { item_id: id },
                        "Deleting…",
                        "deleted",
                    )
                    .await
                }
            }
        }
    }
}

/// Send a mutation, reload main on success, surface errors as a toast.
async fn run_mutation<B: Backend>(
    ui: &mut Ui<'_, B>,
    req: Request,
    busy: &str,
    ok_msg: &str,
) -> Result<Transition> {
    match ui.request(&req, busy).await? {
        Response::Ok => {
            let mut main = load_main(ui).await?;
            main.toast = Some(Toast::info(ok_msg));
            Ok(Transition::Goto(Screen::Main(main)))
        }
        Response::Error(e) => {
            let mut main = load_main(ui).await?;
            main.toast = Some(Toast::error(format!("error: {e}")));
            Ok(Transition::Goto(Screen::Main(main)))
        }
        other => anyhow::bail!("unexpected mutation response: {other:?}"),
    }
}

async fn handle_agent_died<B: Backend>(
    state: &mut agent_died::AgentDiedState,
    key: crossterm::event::KeyEvent,
    socket: &PathBuf,
    mock: bool,
    ui: &mut Ui<'_, B>,
) -> Result<Transition> {
    match agent_died::handle_key(state, key) {
        agent_died::AgentDiedAction::None => Ok(Transition::Stay),
        agent_died::AgentDiedAction::Quit => Ok(Transition::Quit),
        agent_died::AgentDiedAction::Relaunch => {
            recovery::ensure_agent(socket, mock).await?;
            *ui.stream = UnixStream::connect(socket).await?;
            let fresh = decide_initial_screen(ui).await?;
            Ok(Transition::Goto(fresh))
        }
    }
}

#[cfg(test)]
mod reprompt_tests {
    use super::*;
    use crate::app::MainState;
    use crate::widgets::TreeWidget;
    use bward_core::{ItemId, ItemKind, VaultItemSummary};

    fn item(reprompt: bool) -> VaultItemSummary {
        VaultItemSummary {
            id: ItemId::new("i1"),
            name: "Bank".into(),
            username: None,
            uri_host: None,
            uri_hosts: vec![],
            kind: ItemKind::Login,
            folder: None,
            org: None,
            has_totp: false,
            has_notes: false,
            custom_fields: vec![],
            reprompt,
            favorite: false,
            deleted: false,
        }
    }

    fn main_state(reprompt: bool) -> MainState {
        MainState::new(vec![item(reprompt)], TreeWidget::from_data(&[], &[]))
    }

    #[test]
    fn gate_opens_prompt_for_reprompt_item() {
        let mut s = main_state(true);
        assert!(gate_reprompt(&mut s));
        assert!(s.reprompt.is_some());
    }

    #[test]
    fn gate_passes_after_authorized() {
        let mut s = main_state(true);
        s.detail.reprompt_authorized = true;
        assert!(!gate_reprompt(&mut s));
        assert!(s.reprompt.is_none());
    }

    #[test]
    fn gate_passes_for_non_reprompt_item() {
        let mut s = main_state(false);
        assert!(!gate_reprompt(&mut s));
        assert!(s.reprompt.is_none());
    }
}
