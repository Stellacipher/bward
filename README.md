# bward

A fast, keyboard-driven **Bitwarden terminal client** for Linux, written in Rust.

`bward` runs as two pieces: a small background **agent** that owns the unlocked
vault and a **TUI** that talks to it over a local Unix socket. The vault is
decrypted lazily and only ever held encrypted in memory — secrets are revealed
one item at a time, on demand.

> ⚠️ **Unofficial and early-stage.** Not affiliated with or endorsed by
> Bitwarden. It implements a subset of the Bitwarden protocol and is still
> alpha — review the code before trusting it with a real vault.

## Features

- Browse the vault in a three-pane TUI: sidebar (folders / orgs / item types /
  trash), item list, and a detail pane.
- Fuzzy-ish search and filter by item **type** (logins, cards, notes,
  identities) — cycle with a keypress or pick from the sidebar.
- Copy usernames, passwords, and other fields to the clipboard (X11 + Wayland),
  with **auto-clear** after 20 s.
- View TOTP codes; open an item's URL in `$BROWSER`.
- Create, edit, soft-delete, restore, and permanently delete items.
- Login with email + master password, including **2FA** (authenticator / email).
- Works against self-hosted servers (set your server URL during setup).
- **Stays current:** changes made in other clients are picked up on unlock, in
  the background every minute, and before a secret is read or an item is edited.
- **Auto-lock** after inactivity; offline access to the last synced vault.

## Security model

- Your **master password never leaves the machine**. Keys are derived with the
  account's KDF (PBKDF2-HMAC-SHA256 or Argon2id) following Bitwarden's scheme.
- Vault items are decrypted from Bitwarden **EncStrings** — AES-256-CBC with
  encrypt-then-MAC HMAC-SHA256 (constant-time verification); RSA-OAEP unwraps
  organization keys.
- The local cache (`account.enc`) is sealed with **Argon2id + AES-256-GCM**. The
  derived cache key (not the master password) stays in the agent's memory while
  unlocked so the cache can be updated after a sync.
- **Reveal-on-demand:** while unlocked, the agent keeps the vault's ciphers
  encrypted in memory and decrypts a single item only when it's requested. Only
  a non-secret index (names, usernames, URI hosts) stays in plaintext.
- Key material is wrapped in zeroize-on-drop types and redacts itself from
  debug output; the clipboard is wiped 20 s after a copy.
- Config and cache files are written `0600` inside `0700` directories, and the
  agent's IPC socket lives in a private (`0700`) directory.

## Requirements

- **Linux** (uses Unix domain sockets, XDG dirs, and `wl-copy`/`xclip` or
  `arboard` for the clipboard).
- **Rust 1.85+** (edition 2024).
- For clipboard support: a running X11 or Wayland session. Wayland needs
  `wl-clipboard` (`wl-copy`); X11 uses `arboard`, with `xclip` for the PRIMARY
  selection.

## Build & install

```sh
cargo build --release
# binary at target/release/bward
```

## Usage

Just run the binary — the TUI launches and starts the agent automatically if it
isn't already running:

```sh
bward            # or: cargo run --release
```

On first run you'll be walked through **setup** (server URL + email), then
**login** (master password, plus a 2FA prompt if your account requires it).
After that, launching `bward` shows an **unlock** prompt for the master password.

The agent can also be run on its own:

```sh
bward agent
```

Useful flags (global): `--socket <path>` to override the agent socket, and
`--mock` to run against an in-memory fixture backend (development only).

### Keybindings

Two presets, selected by `keybinds` in the config file (default `vim`). Arrow
keys, `Tab`, `Enter`, and `Esc` work in both. The tables below show the **vim**
preset; in **nano** mode, `j/k/h/l` and the single-letter actions are replaced
by arrow navigation and Ctrl-chords (the footer hint bar always reflects the
active mode).

`Tab` cycles focus through **sidebar → table → detail**. `q` (nano `^X`) quits
from any pane; `/` (nano `^W`) starts a search.

| Pane | Vim keys | Nano equivalents |
| --- | --- | --- |
| Global | `Tab` next pane · `q` quit · `t` cycle item-type filter | `Tab` · `^X` · `^F` |
| Sidebar | `j`/`k` move · `Space`/`Enter` expand/collapse · `h`/`l` collapse/expand | arrows |
| Item list | `j`/`k` move · `/` search · `c` copy password · `u` copy username · `Space` reveal · `Enter`/`o` open URL · `n` new · `E` edit · `D` delete · `R` restore · `Q` lock & quit | arrows · `^W` · `^C` · `^U` · `Space` · `Enter`/`^O` · `^N` · `^E` · `^D` · `^T` · `^L` |
| Detail | `j`/`k` field · `c` copy field · `Space` reveal | arrows · `^C` · `Space` |
| Search | type to filter · `Enter` done · `Esc` clear | (same) |

## Configuration & data

| Path | Contents |
| --- | --- |
| `$XDG_CONFIG_HOME/bward/config.toml` | server URL, email, auto-lock minutes, `keybinds` (`vim`\|`nano`), device id |
| `$XDG_DATA_HOME/bward/account.enc` | encrypted session + vault cache |
| `$XDG_RUNTIME_DIR/bward-agent.sock` | agent IPC socket (private dir) |

(Defaults: `~/.config/bward/` and `~/.local/share/bward/`.)

## Architecture

`bward` is a Cargo workspace:

| Crate | Role |
| --- | --- |
| `bward` | Binary entry point; launches the TUI or `agent` subcommand |
| `bward-agent` | Long-lived daemon that owns the unlocked vault and serves IPC |
| `bward-tui` | `ratatui` frontend; talks to the agent over the socket |
| `bward-ipc` | Length-prefixed JSON request/response codec |
| `bward-bitwarden` | Crypto, Bitwarden API client, on-disk store, vault backend |
| `bward-core` | `Backend` trait, domain types, config, mock backend |
| `bward-clipboard` | X11 / Wayland clipboard backends |
| `bward-log` | Structured tracing / audit logging |

Splitting the unlocked vault into its own process keeps decrypted secrets out of
the (more complex) TUI process and lets the vault stay unlocked across TUI
restarts.

## Development

```sh
cargo test                                  # run the test suite
cargo clippy --all-targets -- -D warnings   # lint (must be clean)
cargo fmt                                    # format
cargo run -- --mock                          # run the TUI against fixtures
```

Dev builds optimize dependencies (and lightly optimize the workspace crates) so
the intentionally-expensive KDFs don't make unlock slow during development — see
`[profile.dev]` in `Cargo.toml`.

## License

Licensed under the [MIT License](LICENSE).
