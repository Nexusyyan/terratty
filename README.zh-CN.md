# TerraTTY（`terratty`）

![TerraTTY](assets/social-preview.png)

[English](README.md) | 简体中文

[![Latest Release](https://img.shields.io/github/v/release/Nexusyyan/terratty?style=flat-square&color=cf4529)](https://github.com/Nexusyyan/terratty/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/Nexusyyan/terratty/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/Nexusyyan/terratty/actions/workflows/ci.yml)
[![Platform: macOS | Windows](https://img.shields.io/badge/platform-macOS%20%7C%20Windows-2b2926.svg?style=flat-square)](.github/workflows/ci.yml)
[![Rust 2024](https://img.shields.io/badge/rust-edition%202024-35653a.svg?style=flat-square)](Cargo.toml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-625c53.svg?style=flat-square)](LICENSE-MIT)

一款跨平台（macOS 与 Windows）、纯 Rust、GPU 加速的 SSH / SFTP / 本地终端一体化桌面工作区，基于 `gpui-kit`、`alacritty_terminal`、`russh`、`russh-sftp` 与 `portable-pty` 构建。

项目采用 `04-notion-arc-warm` 温润极简设计体系（完整浅色/深色双主题），旨在以极低的内存与功耗开销，替代动辄占用数百 MB 内存的 Electron/WebView 终端管理工具。

## 为什么选择纯 Rust + GPUI？

传统跨平台 SSH 客户端通常内嵌 Chromium/Electron 或重型 Web 运行时，空闲常驻内存往往高达 300-600 MB，在高吞吐日志输出或轮询服务器监控时容易出现界面掉帧与电池消耗过快。

`terratty` 编译为单一原生可执行文件，并从架构层落实严格的内存与零空闲唤醒约束：

| 子系统 | 工程与资源约束 |
| --- | --- |
| UI 与终端渲染 | `gpui-kit` 原生 GPU 渲染（macOS Metal / Windows DirectX）+ `alacritty_terminal` 终端核心；默认 `5,000` 行回滚上限、4-8 ms 帧合并；隐藏标签页零布局/零重绘 |
| 异步运行时 | 共享有界 Tokio 运行时（`2..=4` 工作线程，不为每个标签页无限制开线程池） |
| 本地配置库 | SQLite WAL 模式并强制 `PRAGMA cache_size = -2000`（2 MB 缓存上限） |
| SFTP 传输 | 固定 `128 KiB` 流式分块读写（不将大文件整块加载入内存）、默认最大并发 `3`、远程快速编辑默认 `2 MiB` 安全上限 |
| 主机监控 | 零 Agent 复用 SSH Exec 采集、固定 `60` 采样环形缓冲区、抽屉关闭或窗口失焦时彻底暂停定时器（零唤醒、零命令） |
| 实测占用（macOS 2x Retina） | 冷启动空闲 `phys_footprint` 约 `50 MB`（纯 Rust/SQLite 堆仅 `16 MB`），活跃工作区约 `89 MB`，空闲 CPU `0.0%`（零 WebView/Electron） |

## 核心特性

- **SSH 2.0 客户端（`terratty-ssh`）**：
  - 支持多级 `ProxyJump` 跳板链路（例如 `ops@bastion.example.com` -> `app@198.51.100.10`）。
  - 完整认证管线：本机 SSH Agent（`SSH_AUTH_SOCK` / Windows OpenSSH Agent）、OpenSSH 私钥（`ed25519`、`rsa`、`ecdsa`）、系统钥匙串密码、以及 2FA/PAM 交互式键盘认证。
  - 严格 `~/.ssh/known_hosts` 校验（兼容 OpenSSH `|1|` 哈希主机项与 SHA-256 指纹确认弹窗，绝不静默信任未知或变更主机密钥）。
  - 支持一键解析并导入 `~/.ssh/config` 主机与端口转发规则。
- **双栏 SFTP 与远程快速编辑（`terratty-sftp`）**：
  - 复用现有 SSH 会话的 SFTP v3 客户端，提供本地/远程双栏文件浏览与基础操作。
  - 固定 `128 KiB` 流式上传下载、目录递归传输、限频进度更新及随时安全取消。
  - 远程文本快速编辑内置 `2 MiB` 体积保护与二进制 `NUL` 字节检测。
- **原生本地终端（`terratty-pty` + `terratty-term`）**：
  - 跨平台本地 Shell 启动（macOS `/bin/zsh` / `$SHELL`，Windows `pwsh` / `powershell` / `cmd`）。
  - 完整 ANSI 16/256/TrueColor 色彩、CJK 双宽字符与中文输入法（IME）合成、括号粘贴安全转义、SGR 1006 鼠标上报、回滚搜索及 OSC-8 / URL 识别。
- **端口转发与 SOCKS5 代理（`terratty-forward`）**：
  - 原生支持本地转发（`-L`）、远程转发（`-R`）及纯 Rust RFC 1928 动态 SOCKS5（`-D`，支持 IPv4 / IPv6 / 域名）。
  - 实时原子 TX/RX 流量与活跃连接计数、停止即刻释放端口、以及指数退避自动重连（`1s -> 2s -> 4s -> ... -> 30s`）。
- **快捷脚本与广播执行**：
  - 支持 `{{param}}` 参数化命令模板、仅插入终端或直接执行模式，以及带醒目安全确认条的多窗格广播开关。
- **主机操作系统 Logo 与智能识别**：
  - 主机卡片、列表行与监控选择器自动展示矢量操作系统图标（`Ubuntu`、`Debian`、`Windows`、`macOS`、`OpenWrt`、`Linux`、`Alpine`、`Arch`、`Fedora`、`RHEL`、`FreeBSD`），支持 SSH 连接后自动探测远端系统并落盘，也支持在主机编辑器中手动指定。
- **零 Agent 主机监控（`terratty-monitor`）**：
  - 监控页内置独立主机选择栏，无需先开终端标签即可一键按需建立 SSH 连接并开始监控，支持 `1s` / `2s` / `5s` / `10s` 刷新频率切换、手动暂停/继续与立即刷新。
  - 自动探测并适配 **Linux**（`/proc` + `df -Pk`）、**macOS / BSD**（`sysctl` / `vm_stat` / `df -Pk`）与 **Windows**（兼容 PowerShell `pwsh`/`powershell` 与 OpenSSH 默认 `cmd.exe`，采用语言无关的 CIM 原始计数器与 .NET `DriveInfo`/`NetworkInterface`）。
  - 展示 CPU 利用率、Load Average / Windows 处理器队列、内存/Swap（页面文件）、网络收发速率及自动过滤伪文件系统后的磁盘容量。
- **内置 AI / MCP 与无界面 CLI 自动化**：
  - 同一原生可执行文件内置官方 `rmcp` 本地 stdio MCP 服务（`terratty mcp`）与结构化 `--json` CLI（`terratty <cmd> --json`，并向下兼容 `terratty cli`），配套 `doctor`、`status`、每日滚动 JSONL `logs`、`debug-bundle` 与 `--profile` 隔离。
  - 支持 Antigravity、Claude Code、Codex、Cursor 等 AI 助手进行运行诊断、编写带 `{{var}}` 参数的快捷脚本、配置端口转发（`-L`/`-R`/`-D`）与整理主机，变更支持 `dry_run` 预览，删除强制 `confirm: true` 二次确认；写入 SQLite WAL 后实时热同步到已打开窗口，全程绝不暴露钥匙串密码或私钥口令。
- **macOS / Windows 双端签名自动更新**：
  - 应用内一键检查、流式下载并重启更新，基于 GitHub Releases 发布签名清单（`latest.json` + `latest.json.sig`）。
  - 强制执行 **Ed25519 数字签名校验** 与 **SHA-256 完整性校验**，通过后执行原子替换并平滑重启（macOS `.app` 包 / Windows 单文件 `.exe`）。
- **温润视觉与中英双语**：
  - 严格锁定 `04-notion-arc-warm` 浅色/深色双主题（暖纸白/暖炭黑画布，拒绝纯黑 `#000000` 与冷灰，内置 9 种柔和服务器标签色，支持“终端始终深色”选项）。
  - 编译期内嵌 `en` 与 `zh-CN` 双语资源，启动自动跟随系统语言并可一键切换。

## 下载安装

前往 [GitHub Releases](https://github.com/Nexusyyan/terratty/releases/latest) 直接下载对应平台安装包：

- **macOS（Apple Silicon）**：`TerraTTY-macos-arm64.zip`（解压后将 `TerraTTY.app` 拖入 `/Applications`）
- **Windows（x64）**：`TerraTTY-windows-x64-portable.zip`（便携压缩包）或单文件 `terratty.exe`
- **完整性校验**：每个版本均随附 `SHA256SUMS.txt` 与 Ed25519 签名的 `latest.json` / `latest.json.sig`。

## 工作区架构

```text
terratty/
├── crates/
│   ├── terratty-core/     # 领域模型、SQLite WAL 数据库、加密导出、钥匙串、ssh_config 导入、i18n、运行时与 RSS 监测
│   ├── terratty-pty/      # 跨平台本地 PTY 启动器（portable-pty）
│   ├── terratty-ssh/      # 异步 SSH 2.0 客户端（russh 0.65，ring+rsa+flate2）、ProxyJump、严格 known_hosts
│   ├── terratty-sftp/     # 复用 SFTP v3 客户端与有界流式传输队列（russh-sftp 4.0）
│   ├── terratty-forward/  # 本地（-L）、远程（-R）、动态 SOCKS5（-D）转发管理与自动重连
│   ├── terratty-monitor/  # 零 Agent /proc 与 sysctl 采集器 + 60 采样定长环形缓冲区
│   ├── terratty-term/     # 无头终端引擎（alacritty_terminal + vte）、暖色 ANSI 调色板与帧合并器
│   └── terratty-app/      # 原生 GPU 桌面工作区（gpui-kit 0.11）
├── assets/
│   ├── locales/     # 内嵌 en.json 与 zh-CN.json 国际化词条
│   └── bundle/      # macOS Info.plist 打包元数据
└── scripts/
    └── build-macos-app.sh
```

## 启动参数与右键菜单集成

TerraTTY 支持通过启动参数直接在指定目录新开本地或管理员终端标签页；若主窗口已在运行，会自动通过本机单实例 IPC 将新标签页转发到现有窗口并前置聚焦，不会重复弹出第二个窗口或覆盖已恢复的旧标签页：

```bash
# 在指定目录新开本地终端标签页（若主窗口已运行则自动复用）
terratty --cwd /path/to/project

# 直接以管理员权限在目标目录新开提权终端标签页（Windows UAC）
terratty --admin --cwd "C:\Windows\System32\drivers\etc"

# 在目标目录新开 WSL 终端标签页（自动检测本机已安装发行版，可指定发行版名）
terratty --wsl --cwd /path/to/project
terratty --wsl=Ubuntu --cwd ~/projects

# 在调用方当前工作目录新开标签页，或强制新开独立窗口
terratty --new-tab
terratty --new-window --cwd /path/to/project
```

## AI 集成（MCP 与 CLI）

TerraTTY 在同一原生二进制内内置了基于官方 `rmcp` 的本地 **MCP（Model Context Protocol）** 服务与结构化 **`--json` CLI**，让 AI 编程助手可以运行自检、查看日志、编写快捷脚本、配置端口转发与整理主机列表——全程不读取系统钥匙串密码，也不会在后台私自执行远端命令。

### MCP 客户端配置

执行 `terratty mcp --print-config`（或在应用内打开 **设置 -> AI 与自动化 -> 复制 MCP 配置**）即可输出指向当前本机可执行文件的即贴配置。

**Antigravity（AGY）**（`~/.gemini/config/mcp_config.json`）与 **Claude Code**（项目根目录 `.mcp.json`）：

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

**Claude Code CLI**：

```bash
claude mcp add terratty -- /Applications/TerraTTY.app/Contents/MacOS/terratty mcp
```

**Codex**（`~/.codex/config.toml`）：

```toml
[mcp_servers.terratty]
command = "/Applications/TerraTTY.app/Contents/MacOS/terratty"
args = ["mcp"]
```

Windows 用户将 `"command"`（或命令行路径）替换为本机 `terratty.exe` 路径即可。

内置 MCP 工具共 19 项（均标注 `readOnlyHint` / `destructiveHint` / `idempotentHint`）：
- **只读诊断**：`doctor`、`status`、`tail_logs`、`vault_info`、`list_known_hosts`
- **只读查询**：`list_hosts`、`list_groups`、`list_scripts`、`list_forwards`、`list_shortcuts`
- **变更写入（支持 `dry_run` 预览）**：`upsert_host`、`upsert_group`、`upsert_script`、`upsert_forward`、`set_shortcut`、`reset_shortcuts`
- **破坏性删除（支持 `dry_run`，执行必须传 `confirm: true`）**：`delete_host`、`delete_script`、`delete_forward`

### 无界面 CLI（`--json` 与 `--profile`）

所有核心操作与诊断命令传入 `--json` 后都会在 stdout 输出统一 JSON 信封（`{"ok":true,"data":...}` 或 `{"ok":false,"error":{"code","message","hint"}}`），退出码严格区分 `0`（成功）、`1`（业务/领域错误）、`2`（参数用法错误）。自动化与测试请使用 `--profile <DIR>`（或环境变量 `TERRATTY_PROFILE`）隔离数据、日志与单实例 IPC：

```bash
# 运行自检、状态快照、结构化 JSONL 日志查询与脱敏诊断包导出
terratty doctor --json
terratty status --json
terratty logs --lines 50 --json
terratty debug-bundle --out ./terratty-diag.zip --json
terratty mcp --print-config

# 预览（dry-run）或添加带 {{service}} 参数的快捷脚本（自动提取占位符参数）
terratty script upsert \
  --name "Restart Service" \
  --category "Systemd" \
  --body "sudo systemctl restart {{service}} && sudo systemctl status {{service}} --no-pager" \
  --dry-run --json

# 为已有主机别名添加本地（-L）或 SOCKS5（-D）端口转发
terratty forward upsert \
  --host prod-app \
  --name "Grafana Tunnel" \
  --kind local \
  --bind-port 13000 \
  --target-host 127.0.0.1 \
  --target-port 3000 --json

# 破坏性删除需要显式 --confirm
terratty host delete prod-app --confirm --json
```

原有 `terratty cli <resource> <action>` 子命令及 `--data-dir` / `--audit-data-dir` 参数继续作为向下兼容别名保留。结构化每日滚动日志保存在 `<profile>/logs/app.jsonl.YYYY-MM-DD`（级别由 `TERRATTY_LOG` 控制，人类可读 WARN+ 仅输出至 `stderr`，绝不污染 `stdout`），每次写操作均记录带 `source = "cli" | "mcp" | "gui"` 的 `audit` 事件。

## 安全与隐私设计

- **本地优先、零遥测**：所有主机配置、脚本与转发规则均保存在本地，无云端同步、无埋点、无后台外联。
- **系统钥匙串凭据隔离**：密码与私钥口令绝不以明文落盘至 SQLite 或日志，统一交由系统钥匙串（macOS Keychain / Windows 凭据管理器）保存，内存中采用自动清零的 `SecretString`。
- **加密备份导入导出**：配置库 JSON 备份采用 Argon2id 密钥派生 + ChaCha20-Poly1305 认证加密。
- **严格主机指纹验证**：未知或发生变更的 SSH 主机密钥均会触发交互式 SHA-256 指纹核对。

## 构建与测试

环境要求：Rust 稳定版工具链（edition 2024）。由于 `russh` 默认使用纯 Rust / `ring` 密码学后端，Windows 构建无需额外安装 NASM、CMake 或 Perl。

```bash
# 代码格式检查
cargo fmt --all -- --check

# 严格 Clippy 静态检查
cargo clippy --workspace --all-targets -- -D warnings

# 运行全部单元测试与环回集成测试
cargo test --workspace

# 构建体积优化的 Release 二进制
cargo build --release
```

### 构建 macOS `.app` 应用包

```bash
./scripts/build-macos-app.sh
codesign --verify --deep --strict dist/TerraTTY.app
```

### `~/.ssh/config` 导入示例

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

## 开源许可

本项目采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双重许可协议，您可任选其一遵循。第三方依赖的许可归属详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
