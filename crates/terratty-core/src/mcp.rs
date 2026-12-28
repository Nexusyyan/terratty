//! Official `rmcp` 3.x MCP server adapter over [`AiCore`], served on stdio.

use std::sync::Arc;

use rmcp::{
    ErrorData as McpError, ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
    transport::stdio,
};
use serde_json::json;

use crate::agent_api::{
    ActionSource, AiCore, AppResult, DeleteForwardArgs, DeleteHostArgs, DeleteScriptArgs,
    ListForwardsArgs, ListHostsArgs, ListScriptsArgs, ListShortcutsArgs, ResetShortcutsArgs,
    SetShortcutArgs, TailLogsArgs, UpsertForwardArgs, UpsertGroupArgs, UpsertHostArgs,
    UpsertScriptArgs,
};

fn wrap(result: AppResult) -> Result<CallToolResult, McpError> {
    Ok(match result {
        Ok(data) => CallToolResult::structured(json!({ "ok": true, "data": data })),
        // Domain errors are tool results carrying {ok:false, error:{code,message,hint}}
        // so the agent can inspect `hint` and retry without breaking the JSON-RPC session.
        Err(err) => CallToolResult::structured_error(err.to_json()),
    })
}

/// TerraTTY MCP server exposing diagnostic and vault management tools over stdio.
#[derive(Clone)]
pub struct TerraTtyMcp {
    core: Arc<AiCore>,
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl TerraTtyMcp {
    pub fn new(core: Arc<AiCore>) -> Self {
        Self {
            core,
            tool_router: Self::tool_router(),
        }
    }

    /// Run read-only self-diagnostics (profile, SQLite vault, settings, logs, updater) with remediation hints.
    #[tool(annotations(read_only_hint = true))]
    async fn doctor(&self) -> Result<CallToolResult, McpError> {
        wrap(self.core.doctor())
    }

    /// Return a read-only runtime state snapshot (version, profile, counts, redacted settings, session, last error).
    #[tool(annotations(read_only_hint = true))]
    async fn status(&self) -> Result<CallToolResult, McpError> {
        wrap(self.core.status())
    }

    /// Return the most recent structured JSONL log lines from this profile.
    #[tool(annotations(read_only_hint = true))]
    async fn tail_logs(
        &self,
        Parameters(req): Parameters<TailLogsArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.tail_logs(&req))
    }

    /// Inspect TerraTTY vault location, schema version, SQLite data_version, and record counts.
    #[tool(annotations(read_only_hint = true))]
    async fn vault_info(&self) -> Result<CallToolResult, McpError> {
        wrap(self.core.vault_info())
    }

    /// List saved SSH host profiles (metadata only; passwords and passphrases are never returned).
    #[tool(annotations(read_only_hint = true))]
    async fn list_hosts(
        &self,
        Parameters(req): Parameters<ListHostsArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.list_hosts(&req))
    }

    /// Create or update an SSH host profile by id or exact name. Accepts dry_run=true to preview without writing. Never accepts plaintext passwords.
    #[tool(annotations(
        read_only_hint = false,
        destructive_hint = false,
        idempotent_hint = true
    ))]
    async fn upsert_host(
        &self,
        Parameters(req): Parameters<UpsertHostArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.upsert_host(&req, ActionSource::Mcp))
    }

    /// Delete a saved SSH host profile and its cascading port forwards by UUID or exact name. Destructive: requires confirm=true (or dry_run=true to preview).
    #[tool(annotations(
        read_only_hint = false,
        destructive_hint = true,
        idempotent_hint = false
    ))]
    async fn delete_host(
        &self,
        Parameters(req): Parameters<DeleteHostArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.delete_host(&req, ActionSource::Mcp))
    }

    /// List saved host groups.
    #[tool(annotations(read_only_hint = true))]
    async fn list_groups(&self) -> Result<CallToolResult, McpError> {
        wrap(self.core.list_groups())
    }

    /// Create or update a host group by id or exact name. Accepts dry_run=true to preview without writing.
    #[tool(annotations(
        read_only_hint = false,
        destructive_hint = false,
        idempotent_hint = true
    ))]
    async fn upsert_group(
        &self,
        Parameters(req): Parameters<UpsertGroupArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.upsert_group(&req, ActionSource::Mcp))
    }

    /// List saved TerraTTY Quick Scripts (reusable commands with {{var}} parameter placeholders).
    #[tool(annotations(read_only_hint = true))]
    async fn list_scripts(
        &self,
        Parameters(req): Parameters<ListScriptsArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.list_scripts(&req))
    }

    /// Create or update a TerraTTY Quick Script by id or exact name. Automatically extracts {{var}} placeholders when params is omitted. Accepts dry_run=true.
    #[tool(annotations(
        read_only_hint = false,
        destructive_hint = false,
        idempotent_hint = true
    ))]
    async fn upsert_script(
        &self,
        Parameters(req): Parameters<UpsertScriptArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.upsert_script(&req, ActionSource::Mcp))
    }

    /// Delete a Quick Script by UUID or exact name. Destructive: requires confirm=true (or dry_run=true to preview).
    #[tool(annotations(
        read_only_hint = false,
        destructive_hint = true,
        idempotent_hint = false
    ))]
    async fn delete_script(
        &self,
        Parameters(req): Parameters<DeleteScriptArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.delete_script(&req, ActionSource::Mcp))
    }

    /// List saved SSH port-forwarding rules (-L local, -R remote, -D socks5).
    #[tool(annotations(read_only_hint = true))]
    async fn list_forwards(
        &self,
        Parameters(req): Parameters<ListForwardsArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.list_forwards(&req))
    }

    /// Create or update an SSH port-forwarding rule bound to a saved host. Accepts dry_run=true to preview without writing.
    #[tool(annotations(
        read_only_hint = false,
        destructive_hint = false,
        idempotent_hint = true
    ))]
    async fn upsert_forward(
        &self,
        Parameters(req): Parameters<UpsertForwardArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.upsert_forward(&req, ActionSource::Mcp))
    }

    /// Delete a port-forwarding rule by UUID or rule name (optionally scoped by host). Destructive: requires confirm=true (or dry_run=true to preview).
    #[tool(annotations(
        read_only_hint = false,
        destructive_hint = true,
        idempotent_hint = false
    ))]
    async fn delete_forward(
        &self,
        Parameters(req): Parameters<DeleteForwardArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.delete_forward(&req, ActionSource::Mcp))
    }

    /// List trusted SSH server host-key fingerprints stored in the TerraTTY vault (read-only).
    #[tool(annotations(read_only_hint = true))]
    async fn list_known_hosts(&self) -> Result<CallToolResult, McpError> {
        wrap(self.core.list_known_hosts())
    }

    /// List all keyboard shortcuts with their effective platform bindings, defaults, and customization status.
    #[tool(annotations(read_only_hint = true))]
    async fn list_shortcuts(
        &self,
        Parameters(req): Parameters<ListShortcutsArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.list_shortcuts(&req))
    }

    /// Customize or unbind a keyboard shortcut (with conflict detection, swap/force resolution, and dry_run preview).
    #[tool(annotations(
        read_only_hint = false,
        destructive_hint = false,
        idempotent_hint = true
    ))]
    async fn set_shortcut(
        &self,
        Parameters(req): Parameters<SetShortcutArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.set_shortcut(&req, ActionSource::Mcp))
    }

    /// Reset a single shortcut or all customized shortcuts back to platform defaults. Accepts dry_run=true.
    #[tool(annotations(
        read_only_hint = false,
        destructive_hint = false,
        idempotent_hint = true
    ))]
    async fn reset_shortcuts(
        &self,
        Parameters(req): Parameters<ResetShortcutsArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.core.reset_shortcuts(&req, ActionSource::Mcp))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for TerraTtyMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("terratty", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Call doctor first when something fails. Manage TerraTTY SSH hosts, host groups, \
                 Quick Scripts (with {{var}} placeholders), and Port Forwarding rules (-L/-R/-D). \
                 Changes persist to SQLite WAL and hot-reload live into open TerraTTY windows. \
                 Plaintext passwords and private-key passphrases are never exposed. Mutating tools \
                 accept dry_run=true; destructive delete tools require confirm=true. Errors return \
                 {ok:false,error:{code,message,hint}}; follow hint.",
            )
    }
}

/// Serve the TerraTTY MCP server over process stdin/stdout until EOF.
pub async fn serve_stdio(core: Arc<AiCore>) -> anyhow::Result<()> {
    let service = TerraTtyMcp::new(core).serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use uuid::Uuid;

    use super::*;
    use crate::vault::Vault;

    struct TempProfileDir {
        path: PathBuf,
    }

    impl TempProfileDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("terratty-rmcp-test-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&path).expect("create temp profile dir");
            Self { path }
        }
    }

    impl Drop for TempProfileDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[tokio::test]
    async fn rmcp_server_handles_protocol_tools_hot_reload_dry_run_and_confirm() {
        let dir = TempProfileDir::new();
        let db_path = dir.path.join("vault.db");
        let gui_vault = Vault::open(&db_path).expect("open gui vault");
        let initial_ver = gui_vault.data_version().expect("initial data_version");

        let core = Arc::new(AiCore::open(&dir.path).expect("open AiCore"));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let service = TerraTtyMcp::new(core)
                .serve(server_io)
                .await
                .expect("serve rmcp");
            let _ = service.waiting().await;
        });

        let (read_half, mut write_half) = tokio::io::split(client_io);
        let mut reader = BufReader::new(read_half);

        async fn send_msg(w: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>, msg: Value) {
            let mut s = serde_json::to_string(&msg).unwrap();
            s.push('\n');
            w.write_all(s.as_bytes()).await.unwrap();
            w.flush().await.unwrap();
        }
        async fn recv_msg(
            r: &mut BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
        ) -> Value {
            let mut line = String::new();
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_line(&mut line))
                .await
                .expect("timed out waiting for MCP server response")
                .unwrap();
            assert!(n > 0, "unexpected EOF from MCP server");
            serde_json::from_str(&line).expect("valid JSON-RPC frame")
        }

        // 1. Initialize handshake (protocolVersion 2025-11-25)
        send_msg(
            &mut write_half,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "unit-test", "version": "1.0" }
                }
            }),
        )
        .await;
        let init = recv_msg(&mut reader).await;
        assert_eq!(init["result"]["serverInfo"]["name"], "terratty");
        assert!(
            init["result"]["instructions"]
                .as_str()
                .unwrap_or_default()
                .contains("doctor")
        );

        send_msg(
            &mut write_half,
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )
        .await;

        // 2. tools/list covers all 19 tools with annotations
        send_msg(
            &mut write_half,
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        )
        .await;
        let list = recv_msg(&mut reader).await;
        let tools = list["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 19);

        // 3. dry_run does not modify SQLite vault
        send_msg(
            &mut write_half,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "upsert_host",
                    "arguments": {
                        "name": "cloud-node-01",
                        "hostname": "198.51.100.10",
                        "dry_run": true
                    }
                }
            }),
        )
        .await;
        let dry = recv_msg(&mut reader).await;
        assert_eq!(dry["result"]["structuredContent"]["ok"], true);
        assert_eq!(dry["result"]["structuredContent"]["data"]["dry_run"], true);
        assert!(gui_vault.list_hosts().unwrap().is_empty());

        // 4. Real writes propagate via PRAGMA data_version
        send_msg(
            &mut write_half,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "upsert_host",
                    "arguments": {
                        "name": "cloud-node-01",
                        "hostname": "198.51.100.10",
                        "username": "ubuntu",
                        "os": "ubuntu",
                        "tag_color": "peach"
                    }
                }
            }),
        )
        .await;
        assert_eq!(
            recv_msg(&mut reader).await["result"]["structuredContent"]["ok"],
            true
        );

        send_msg(
            &mut write_half,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "upsert_script",
                    "arguments": {
                        "name": "Restart Systemd Unit",
                        "category": "Systemd",
                        "body": "sudo systemctl restart {{service}} && sudo systemctl status {{service}} --no-pager",
                        "auto_run": false
                    }
                }
            }),
        )
        .await;
        assert_eq!(
            recv_msg(&mut reader).await["result"]["structuredContent"]["ok"],
            true
        );

        send_msg(
            &mut write_half,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "upsert_forward",
                    "arguments": {
                        "host": "cloud-node-01",
                        "name": "Grafana Local",
                        "kind": "local",
                        "bind_host": "127.0.0.1",
                        "bind_port": 13000,
                        "target_host": "127.0.0.1",
                        "target_port": 3000
                    }
                }
            }),
        )
        .await;
        assert_eq!(
            recv_msg(&mut reader).await["result"]["structuredContent"]["ok"],
            true
        );

        assert_ne!(gui_vault.data_version().unwrap(), initial_ver);
        assert_eq!(
            gui_vault.list_scripts().unwrap()[0].params[0].name,
            "service"
        );
        assert_eq!(gui_vault.list_forwards().unwrap()[0].bind_port, 13000);

        // 5. Destructive delete without confirm=true is refused with CONFIRMATION_REQUIRED + hint
        send_msg(
            &mut write_half,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "delete_host",
                    "arguments": { "host": "cloud-node-01" }
                }
            }),
        )
        .await;
        let refused = recv_msg(&mut reader).await;
        assert_eq!(refused["result"]["isError"], true);
        assert_eq!(
            refused["result"]["structuredContent"]["error"]["code"],
            "CONFIRMATION_REQUIRED"
        );
        assert!(refused["result"]["structuredContent"]["error"]["hint"].is_string());

        // 6. Destructive delete with confirm=true succeeds
        send_msg(
            &mut write_half,
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "delete_host",
                    "arguments": { "host": "cloud-node-01", "confirm": true }
                }
            }),
        )
        .await;
        let deleted = recv_msg(&mut reader).await;
        assert_eq!(deleted["result"]["structuredContent"]["ok"], true);
        assert!(gui_vault.list_hosts().unwrap().is_empty());

        // 7. Shortcuts list / conflict / swap / reset roundtrip
        send_msg(
            &mut write_half,
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "list_shortcuts",
                    "arguments": {}
                }
            }),
        )
        .await;
        let sc_list = recv_msg(&mut reader).await;
        assert_eq!(sc_list["result"]["structuredContent"]["ok"], true);
        assert_eq!(
            sc_list["result"]["structuredContent"]["data"]["customized_count"],
            0
        );

        let palette_default = crate::ShortcutAction::CommandPalette
            .default_spec(crate::ShortcutPlatform::current())
            .unwrap();
        send_msg(
            &mut write_half,
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "set_shortcut",
                    "arguments": {
                        "action": "terminal.clear",
                        "key": palette_default
                    }
                }
            }),
        )
        .await;
        let conflict = recv_msg(&mut reader).await;
        assert_eq!(conflict["result"]["isError"], true);
        assert_eq!(
            conflict["result"]["structuredContent"]["error"]["code"],
            "CONFLICT"
        );

        send_msg(
            &mut write_half,
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "set_shortcut",
                    "arguments": {
                        "action": "terminal.clear",
                        "key": palette_default,
                        "swap": true
                    }
                }
            }),
        )
        .await;
        let swapped = recv_msg(&mut reader).await;
        assert_eq!(swapped["result"]["structuredContent"]["ok"], true);
        assert_eq!(
            swapped["result"]["structuredContent"]["data"]["conflict_resolution"],
            "swapped"
        );
        assert_eq!(
            gui_vault
                .load_settings()
                .unwrap()
                .resolve_shortcut(crate::ShortcutAction::TerminalClear)
                .binding
                .unwrap()
                .canonical(),
            palette_default
        );

        send_msg(
            &mut write_half,
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "reset_shortcuts",
                    "arguments": {}
                }
            }),
        )
        .await;
        let reset = recv_msg(&mut reader).await;
        assert_eq!(reset["result"]["structuredContent"]["ok"], true);
        assert_eq!(
            reset["result"]["structuredContent"]["data"]["customized_count"],
            0
        );

        let _ = write_half.shutdown().await;
        drop(write_half);
        drop(reader);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
            .await
            .expect("MCP server task did not exit after client EOF");
    }
}
