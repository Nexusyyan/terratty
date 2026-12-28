# terratty -- Repository Agent Guide

Cross-platform (macOS + Windows), pure-Rust, GPU-accelerated SSH, SFTP, and Local Terminal desktop workspace built on `gpui-kit`, `alacritty_terminal`, `russh`, `russh-sftp`, and `portable-pty`.

## Stack & Layout

- **Stack**: Rust 2024 single root Cargo Workspace (`resolver = "2"`, dual-licensed `MIT OR Apache-2.0`)
- **UI Engine**: `gpui-kit 0.11` (`default-features = false, features = ["component", "assets"]`) -- bundles pinned `gpui-pre 0.3.14` and `gpui-component 0.11.0`
- **Key paths**:
  - `crates/terratty-core/` -- Domain models, SQLite WAL vault (2 MB cache cap), encrypted export/import, OS Keychain secrets, `~/.ssh/config` importer, bilingual i18n, bounded Tokio runtime, process RSS reader
  - `crates/terratty-pty/` -- Cross-platform local PTY launcher (`portable-pty`)
  - `crates/terratty-ssh/` -- Async SSH 2.0 client (`russh 0.65`, `ProxyJump`, Agent/Key/Password/KbdInteractive, strict `known_hosts`)
  - `crates/terratty-sftp/` -- Multiplexed async SFTP v3 client & bounded streaming transfer queue (`russh-sftp 4.0`)
  - `crates/terratty-forward/` -- Port forwarding (`-L`, `-R`, `-D` RFC 1928 SOCKS5) with auto-reconnect
  - `crates/terratty-monitor/` -- Zero-agent multiplexed `/proc` & `sysctl` host telemetry collector
  - `crates/terratty-term/` -- Headless terminal emulator (`alacritty_terminal 0.26` + `vte 0.15`) & warm ANSI palette
  - `crates/terratty-app/` -- Native GPU desktop application (`gpui-kit`)
  - `assets/locales/{en,zh-CN}.json` -- Compile-time embedded bilingual UI copy
  - `assets/bundle/Info.plist` & `scripts/build-macos-app.sh` -- macOS `.app` packaging & ad-hoc signing
  - `DESIGN.md` -- Canonical UI design specification locked to `04-notion-arc-warm` (`pinned: true`)

## Agent Interfaces

- **CLI**: `terratty <command> --json` -> `{"ok":true,"data":...}` / `{"ok":false,"error":{"code","message","hint"}}`; exit `0` ok, `1` domain error, `2` usage. Legacy `terratty cli ...` remains supported for backward compatibility.
- **MCP**: `terratty mcp` (stdio, official `rmcp` 3.x; 19 annotated tools covering diagnostics, keyboard shortcuts, and vault management, `dry_run` on mutations, `confirm: true` on destructive deletes). Print client config: `terratty mcp --print-config`.
- **Diagnostics**: `terratty doctor --json`, `terratty status --json`, `terratty logs --lines 100 --json`, `terratty debug-bundle --out <zip> --json`.
- **Logs**: `<profile>/logs/app.jsonl.YYYY-MM-DD` (daily rolling JSONL, `TERRATTY_LOG` env filter; human WARN+ on stderr; never stdout; `audit` target events with `source = cli|mcp|gui`).
- **Isolation**: always pass `--profile <TEMP_DIR>` (or `TERRATTY_PROFILE`) when testing; never touch the real profile (`--data-dir` and `--audit-data-dir` remain aliases).

## Verification Commands

```bash
# 1. Pure 7-bit ASCII source audit & privacy/secret hygiene check
node scripts/check-ascii.mjs --root .
node scripts/check-privacy.mjs

# 2. Formatting, lint, and full workspace tests (incl. real-binary CLI & MCP contract tests)
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# 3. Agent-interface smoke run in an isolated profile
TMP_PROFILE="$(mktemp -d)"
target/debug/terratty --profile "$TMP_PROFILE" --json doctor
target/debug/terratty --profile "$TMP_PROFILE" --json status
target/debug/terratty mcp --print-config
target/debug/terratty --profile "$TMP_PROFILE" logs --lines 5 --json
rm -rf "$TMP_PROFILE"

# 4. Release macOS .app bundle build & signature check
./scripts/build-macos-app.sh
codesign --verify --deep --strict dist/TerraTTY.app
```

## Project-Specific Constraints

- **Pure 7-bit ASCII source files**: All `*.rs`, `*.toml`, `*.yml`, `*.yaml`, and `*.sh` files MUST be 100% pure 7-bit ASCII English (no Chinese comments, no em-dashes, no smart quotes). Simplified Chinese UI copy lives strictly in `assets/locales/zh-CN.json`.
- **Single GPUI dependency hierarchy**: Import GPUI exclusively through `gpui-kit = { version = "0.11", default-features = false, features = ["component", "assets"] }`. Never add a standalone `gpui = "0.2"` crate or conflicting GPUI version.
- **Crypto backend**: Keep `russh` on `default-features = false, features = ["flate2", "ring", "rsa"]` so Windows CI compiles without NASM/CMake/Perl.
- **Memory & power guardrails**:
  - Bounded Tokio runtime: `min(available_parallelism, 4)` workers (minimum 2).
  - SQLite WAL with `PRAGMA cache_size = -2000` (2 MB cap).
  - Default terminal scrollback cap: `5,000` lines; coalesced 4-8ms paint loop; hidden tabs do zero layout/shaping.
  - SFTP transfers stream in fixed `64 KiB`-`256 KiB` chunks; remote quick-edit enforces a `2 MiB` default cap.
  - Host monitor polls only when drawer is open, tab is active, and window is focused; ring buffer fixed at 60 samples.
  - Target RSS: `<= 45 MB` cold idle, `<= 75 MB` with 5 active sessions + SFTP + Monitor.
- **Secret hygiene**: Never log or persist plaintext passwords/passphrases; store in native OS Keychain (`keyring`) and wrap in zeroizing `SecretString`.
- **Design lock**: Follow `DESIGN.md` (`04-notion-arc-warm`, `pinned: true`). Never introduce cool slate grays or pure `#000000`.
