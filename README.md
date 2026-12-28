# TerraTTY (`terratty`)

![TerraTTY](assets/social-preview.png)

English | [简体中文](README.zh-CN.md)

[![Latest Release](https://img.shields.io/github/v/release/Nexusyyan/terratty?style=flat-square&color=cf4529)](https://github.com/Nexusyyan/terratty/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/Nexusyyan/terratty/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/Nexusyyan/terratty/actions/workflows/ci.yml)
[![Platform: macOS | Windows](https://img.shields.io/badge/platform-macOS%20%7C%20Windows-2b2926.svg?style=flat-square)](.github/workflows/ci.yml)
[![Rust 2024](https://img.shields.io/badge/rust-edition%202024-35653a.svg?style=flat-square)](Cargo.toml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-625c53.svg?style=flat-square)](LICENSE-MIT)

A cross-platform (macOS & Windows), pure-Rust, GPU-accelerated SSH, SFTP, and
Local Terminal desktop workspace built on `gpui-kit`, `alacritty_terminal`,
`russh`, `russh-sftp`, and `portable-pty`.

Designed to deliver a warm, calm, high-craft workspace (`04-notion-arc-warm`
Light & Dark themes) at a fraction of the RAM and battery footprint of
Electron/WebView terminal managers.

## Why Pure Rust + GPUI?

Traditional cross-platform SSH clients bundle Chromium/Electron or heavy web
runtimes, commonly consuming 300-600 MB of RSS at idle and spiking CPU during
continuous terminal output or host polling.

`terratty` compiles to a single native binary with strict memory and
zero-idle-wakeup guardrails:

| Subsystem | Design Guardrail |
| --- | --- |
| UI & Terminal Rendering | Native GPU rendering via `gpui-kit` (Metal on macOS / DirectX on Windows) + `alacritty_terminal` headless grid, 5,000-line default scrollback cap, 4-8 ms frame coalescing, zero layout/shaping for hidden tabs |
| Async Runtime | Bounded shared Tokio runtime (`2..=4` worker threads, never spawning unbounded threads per tab) |
| Local Vault | SQLite WAL mode with `PRAGMA cache_size = -2000` (2 MB page cache cap) |
| SFTP Transfers | Streaming fixed `128 KiB` chunk buffers (never loading multi-GB files into RAM), concurrency cap of `3`, `2 MiB` default guard on remote quick-edit |
| Host Monitor | Zero-agent multiplexed SSH exec, `60`-sample fixed inline ring buffer, and strict zero-idle-wakeup lifecycle (zero timers and zero SSH commands whenever hidden or unfocused) |
| Measured Footprint (macOS 2x Retina) | `~50 MB` cold idle `phys_footprint` (`16 MB` Rust/SQLite heap), `~89 MB` active workspace, `0.0%` idle CPU (zero WebView/Electron) |

## Key Features

- **SSH 2.0 Client (`terratty-ssh`)**:
  - Multi-hop `ProxyJump` chaining (e.g. `ops@bastion.example.com` -> `app@198.51.100.10`) over `direct-tcpip`.
  - Full authentication pipeline: SSH Agent (`SSH_AUTH_SOCK` / Windows OpenSSH agent), OpenSSH private keys (`ed25519`, `rsa`, `ecdsa`), OS Keychain passwords, and 2FA/PAM Keyboard-Interactive prompts.
  - Strict `~/.ssh/known_hosts` verification (including hashed `|1|` entries and SHA-256 fingerprint trust prompts — never silently auto-accepting unknown or mismatched host keys).
  - One-click `~/.ssh/config` host & port-forward importer.
- **Dual-Pane SFTP & Remote Quick Editor (`terratty-sftp`)**:
  - Multiplexed SFTP v3 over existing SSH sessions with local/remote dual-pane parity.
  - Bounded streaming uploads/downloads (`128 KiB` chunks), directory recursion, progress throttling, and clean mid-flight cancellation.
  - Built-in remote text quick-edit with a `2 MiB` safety cap and binary NUL detection.
- **Native Local Terminal (`terratty-pty` + `terratty-term`)**:
  - Cross-platform PTY shell launcher (`/bin/zsh` / `$SHELL` on macOS, `pwsh` / `powershell` / `cmd` on Windows).
  - Full xterm/256-color/TrueColor ANSI emulation, CJK double-width & IME support, bracketed paste sanitization, SGR 1006 mouse reporting, scrollback search, and OSC-8 / URL detection.
- **Port Forwarding & SOCKS5 (`terratty-forward`)**:
  - Local (`-L`), Remote (`-R`), and pure-Rust RFC 1928 Dynamic SOCKS5 (`-D`, IPv4/IPv6/Domain) tunnels.
  - Live atomic TX/RX byte and active connection counters, clean port release on stop, and bounded exponential backoff auto-reconnect (`1s -> 2s -> 4s -> ... -> 30s`).
- **Quick Scripts & Broadcast**:
  - Reusable command snippets with `{{param}}` parameter templates, insert vs. execute actions, and optional broadcast mode gated behind an explicit safety banner.
- **Host OS Icons & Smart Organization**:
  - Vector OS logos (`Ubuntu`, `Debian`, `Windows`, `macOS`, `OpenWrt`, `Linux`, `Alpine`, `Arch`, `Fedora`, `RHEL`, `FreeBSD`) rendered on every host card, list row, and monitor selector, with automatic remote OS detection on SSH connect and manual override in the Host Editor.
- **Zero-Agent Host Monitor (`terratty-monitor`)**:
  - Independent host selector strip with one-click on-demand SSH connect directly from the Monitor view, configurable sampling cadence (`1s` / `2s` / `5s` / `10s`), manual Pause/Resume, and Refresh Now.
  - Cross-platform automatic probe detection across **Linux** (`/proc` + `df -Pk`), **macOS / BSD** (`sysctl`, `vm_stat`, `df -Pk`), and **Windows** (direct PowerShell `pwsh`/`powershell` and stock OpenSSH `cmd.exe` via locale-independent CIM raw counters + .NET `DriveInfo`/`NetworkInterface`).
  - CPU, load average / Windows processor queue, memory/swap (pagefile), network throughput deltas, and pseudo-fs-filtered disk capacity charts.
- **AI / MCP & Headless CLI Automation**:
  - Built-in official `rmcp` stdio MCP server (`terratty mcp`) and structured `--json` CLI (`terratty <cmd> --json`, plus backward-compatible `terratty cli`) inside the single native binary, with `doctor`, `status`, daily rolling JSONL `logs`, `debug-bundle`, and `--profile` isolation.
  - Allows AI assistants (Antigravity, Claude Code, Codex, Cursor) to diagnose health and create or update Quick Scripts (with automatic `{{var}}` parameter extraction), Port Forwards (`-L`/`-R`/`-D`), Hosts, and Groups with `dry_run` preview and `confirm: true` delete guards. Changes persist to SQLite WAL and hot-reload live into open TerraTTY windows while never exposing passwords or private-key passphrases.
- **Native Signed Auto-Updates (macOS & Windows)**:
  - One-click in-app update checks and streaming downloads backed by GitHub Releases (`latest.json` + `latest.json.sig`).
  - Mandatory **Ed25519 signature verification** + **SHA-256 payload verification** before atomic `.app` bundle (macOS) or `.exe` (Windows) swap and relaunch.
- **Warm Design & Bilingual UI**:
  - Locked `04-notion-arc-warm` Light and Dark palettes (warm paper/charcoal canvases, zero pure `#000000`, 9 calibrated pastel server tag colors, optional Always-Dark Terminal Canvas).
  - Compile-time embedded `en` and `zh-CN` localization with system locale detection.

## Downloads

Download prebuilt binaries directly from [GitHub Releases](https://github.com/Nexusyyan/terratty/releases/latest):

- **macOS (Apple Silicon)**: `TerraTTY-macos-arm64.zip` (unzip and move `TerraTTY.app` to `/Applications`)
- **Windows (x64)**: `TerraTTY-windows-x64-portable.zip` (portable bundle) or standalone `terratty.exe`
- **Integrity Verification**: Every release ships `SHA256SUMS.txt` alongside Ed25519-signed `latest.json` / `latest.json.sig` for in-app updates.

## Workspace Architecture

```text
terratty/
├── crates/
│   ├── terratty-core/     # Domain models, SQLite WAL vault, encrypted export, Keychain, ssh_config, i18n, runtime, RSS
│   ├── terratty-pty/      # Cross-platform local PTY launcher (portable-pty)
│   ├── terratty-ssh/      # Async SSH 2.0 client (russh 0.65, ring+rsa+flate2), ProxyJump, strict known_hosts
│   ├── terratty-sftp/     # Multiplexed SFTP v3 client & streaming transfer queue (russh-sftp 4.0)
│   ├── terratty-forward/  # Local (-L), Remote (-R), Dynamic SOCKS5 (-D) manager & auto-reconnect
│   ├── terratty-monitor/  # Zero-agent /proc & sysctl telemetry collector + 60-sample fixed ring
│   ├── terratty-term/     # Headless terminal engine (alacritty_terminal + vte), warm ANSI palette, coalescer
│   └── terratty-app/      # Native GPU desktop workspace (gpui-kit 0.11)
├── assets/
│   ├── locales/     # Embedded en.json & zh-CN.json copy
│   └── bundle/      # macOS Info.plist bundle metadata
└── scripts/
    └── build-macos-app.sh
```

## Launch Options & Shell Integration

TerraTTY supports opening a new local or Administrator terminal tab directly in any target directory, seamlessly reusing an already-running window (or appending a new tab alongside restored session tabs on cold start):

```bash
# Open a new local terminal tab in a specific folder (reuses running window if open)
terratty --cwd /path/to/project

# Open an elevated Administrator terminal tab directly in a target folder (Windows UAC)
terratty --admin --cwd "C:\Windows\System32\drivers\etc"

# Open a WSL terminal tab in a target folder (default or named distro, Windows only)
terratty --wsl --cwd /path/to/project
terratty --wsl=Ubuntu --cwd ~/projects

# Open a new local terminal tab in the caller's current directory, or force a separate window
terratty --new-tab
terratty --new-window --cwd /path/to/project
```

## AI Integration

TerraTTY ships a built-in local **MCP (Model Context Protocol)** server (`rmcp`) and structured **`--json` CLI** in the same binary so AI coding agents can inspect health, read structured logs, write Quick Scripts, configure Port Forwards, and organize Hosts — without ever reading OS Keychain passwords or executing commands behind your back.

### MCP Client Configuration

Run `terratty mcp --print-config` (or open **Settings -> AI & MCP -> Copy MCP Config**) to print a ready-to-paste config pointing at your local binary.

**Antigravity (AGY)** (`~/.gemini/config/mcp_config.json`) & **Claude Code** (project `.mcp.json`):

```json
{
  "mcpServers": {
    "terratty": {
      "command": "/Applications/TerraTTY.app/Contents/MacOS/terratty",
      "args": ["mcp"]
    }
  }
}
```

**Claude Code CLI**:

```bash
claude mcp add terratty -- /Applications/TerraTTY.app/Contents/MacOS/terratty mcp
```

**Codex** (`~/.codex/config.toml`):

```toml
[mcp_servers.terratty]
command = "/Applications/TerraTTY.app/Contents/MacOS/terratty"
args = ["mcp"]
```

On Windows, point `"command"` (or the CLI path) at your `terratty.exe` path.

Exposed MCP tools (19 total, all annotated with `readOnlyHint` / `destructiveHint` / `idempotentHint`):
- **Diagnostics (read-only)**: `doctor`, `status`, `tail_logs`, `vault_info`, `list_known_hosts`
- **Read**: `list_hosts`, `list_groups`, `list_scripts`, `list_forwards`, `list_shortcuts`
- **Mutate (`dry_run` supported)**: `upsert_host`, `upsert_group`, `upsert_script`, `upsert_forward`, `set_shortcut`, `reset_shortcuts`
- **Destructive (`dry_run` supported, requires `confirm: true`)**: `delete_host`, `delete_script`, `delete_forward`

### Headless CLI (`--json` & `--profile`)

Every operational and diagnostic command emits a unified JSON envelope (`{"ok":true,"data":...}` or `{"ok":false,"error":{"code","message","hint"}}`) with exit code `0` (ok), `1` (domain error), or `2` (usage error) when `--json` is passed. Use `--profile <DIR>` (or `TERRATTY_PROFILE`) to isolate data, logs, and IPC during automation or testing:

```bash
# Self-diagnostics, runtime snapshot, structured JSONL logs, and redacted debug bundle
terratty doctor --json
terratty status --json
terratty logs --lines 50 --json
terratty debug-bundle --out ./terratty-diag.zip --json
terratty mcp --print-config

# Preview (dry-run) or create a parameterized Quick Script (auto-extracts {{service}})
terratty script upsert \
  --name "Restart Service" \
  --category "Systemd" \
  --body "sudo systemctl restart {{service}} && sudo systemctl status {{service}} --no-pager" \
  --dry-run --json

# Add a Local (-L) or SOCKS5 (-D) port forward bound to a saved host alias
terratty forward upsert \
  --host prod-app \
  --name "Grafana Tunnel" \
  --kind local \
  --bind-port 13000 \
  --target-host 127.0.0.1 \
  --target-port 3000 --json

# Destructive delete requires explicit --confirm
terratty host delete prod-app --confirm --json
```

Legacy `terratty cli <resource> <action>` subcommands and `--data-dir` / `--audit-data-dir` flags remain supported as backward-compatible aliases. Structured daily rolling JSONL logs are written to `<profile>/logs/app.jsonl.YYYY-MM-DD` (level via `TERRATTY_LOG`, human WARN+ on `stderr`, never `stdout`), with `audit` target events recording `source = "cli" | "mcp" | "gui"` on every mutation.

## Security & Privacy

- **Local-First & Zero Telemetry**: All host profiles, scripts, and forwarding rules live strictly on your machine. No cloud sync, analytics, or background phone-home requests.
- **OS Keychain Secret Hygiene**: Passwords and key passphrases are never written in plaintext to SQLite or logs; they are stored in the native OS Keychain (macOS Keychain / Windows Credential Manager) and held in memory using zeroizing `SecretString`.
- **Encrypted Portable Backups**: Vault JSON export/import encrypts snapshots with Argon2id key derivation and ChaCha20-Poly1305 authenticated encryption.
- **Strict Host Key Trust**: Unknown or changed server host keys always require explicit interactive verification against SHA-256 fingerprints.

## Building & Testing

Prerequisites: Rust stable toolchain (edition 2024). No NASM, CMake, or Perl is
required on Windows because `russh` uses pure-Rust/ring cryptography.

```bash
# Format check
cargo fmt --all -- --check

# Lint (warnings denied)
cargo clippy --workspace --all-targets -- -D warnings

# Run all unit & loopback integration tests
cargo test --workspace

# Build optimized release binary
cargo build --release
```

### macOS `.app` Bundle

```bash
./scripts/build-macos-app.sh
codesign --verify --deep --strict dist/TerraTTY.app
```

### Example `~/.ssh/config` Snippet Supported by Importer

```sshconfig
Host prod-app
    HostName 198.51.100.10
    User ops
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
    ProxyJump ops@bastion.example.com
    LocalForward 127.0.0.1:5432 127.0.0.1:5432
    DynamicForward 127.0.0.1:1080
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your
option. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party
crate license attributions.
