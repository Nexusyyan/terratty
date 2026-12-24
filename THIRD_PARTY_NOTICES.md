# Third-Party Notices

`terratty` is dual-licensed under the [MIT License](LICENSE-MIT) and the
[Apache License, Version 2.0](LICENSE-APACHE).

All workspace dependencies are permissive open-source crates (MIT, Apache-2.0,
ISC, BSD, or Public Domain). The dependency graph contains **zero GPL or AGPL
dependencies**, including the GPU UI stack (`gpui-kit` / `gpui-component` /
`gpui-pre`, all licensed under Apache-2.0) and the pure-Rust SSH/crypto stack.

## Core Crate Attributions

| Crate | Version | License | Upstream Repository |
| --- | --- | --- | --- |
| `gpui-kit` | `0.11.0` | `Apache-2.0` | https://github.com/longbridge/gpui-kit |
| `gpui-component` | `0.11.0` | `Apache-2.0` | https://github.com/longbridge/gpui-kit |
| `gpui-pre` | `0.3.14` | `Apache-2.0` | https://github.com/zed-industries/zed |
| `alacritty_terminal` | `0.26.0` | `Apache-2.0` | https://github.com/alacritty/alacritty |
| `vte` | `0.15.0` | `Apache-2.0 OR MIT` | https://github.com/alacritty/vte |
| `russh` | `0.65.4` | `Apache-2.0` | https://github.com/warp-tech/russh |
| `russh-sftp` | `4.0.0` | `Apache-2.0` | https://github.com/AspectUnk/russh-sftp |
| `portable-pty` | `0.9.0` | `MIT` | https://github.com/wezterm/wezterm |
| `ssh2-config` | `0.9.0` | `MIT` | https://github.com/veeso/ssh2-config |
| `keyring` | `4.2.0` | `MIT OR Apache-2.0` | https://github.com/open-source-cooperative/keyring-rs |
| `rusqlite` | `0.32.1` | `MIT` | https://github.com/rusqlite/rusqlite |
| `ring` | `0.17.14` | `Apache-2.0 AND ISC` | https://github.com/briansmith/ring |
| `reqwest` | `0.12.28` | `MIT OR Apache-2.0` | https://github.com/seanmonstar/reqwest |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `semver` | `1.0.28` | `MIT OR Apache-2.0` | https://github.com/dtolnay/semver |
| `argon2` | `0.6.0` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/password-hashes |
| `chacha20poly1305` | `0.11.0` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/AEADs |
| `zeroize` | `1.9.2` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/utils |
| `tokio` | `1.54.1` | `MIT` | https://github.com/tokio-rs/tokio |
| `serde` | `1.0.229` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | https://github.com/clap-rs/clap |
| `rmcp` | `3.17.0` | `MIT` | https://github.com/modelcontextprotocol/rust-sdk |
| `schemars` | `1.2.3` | `MIT` | https://github.com/GREsau/schemars |
| `tracing-subscriber` | `0.3.24` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-appender` | `0.2.6` | `MIT` | https://github.com/tokio-rs/tracing |
| `url` | `2.5.9` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url |
| `zip` | `2.6.1` | `MIT` | https://github.com/zip-rs/zip2 |
| `anyhow` | `1.0.105` | `MIT OR Apache-2.0` | https://github.com/dtolnay/anyhow |

## Bundled C Libraries

- **SQLite** (bundled via `rusqlite` / `libsqlite3-sys`): Dedicated to the Public Domain (https://www.sqlite.org/copyright.html).
- **ring**: Portions derived from OpenSSL/BoringSSL under ISC and Apache-2.0 terms (see upstream `LICENSE` in https://github.com/briansmith/ring).

## License Texts

Full license terms for `terratty` are included in `LICENSE-MIT` and
`LICENSE-APACHE`. Complete transitive dependency license metadata can be
inspected locally at any time via `cargo metadata`.
