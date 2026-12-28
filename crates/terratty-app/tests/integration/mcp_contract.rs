//! Real-binary MCP contract test: spawn compiled `terratty` in an isolated `--profile`,
//! speak newline-delimited JSON-RPC over stdio (`protocolVersion: 2025-11-25`), assert
//! zero non-protocol noise on stdout, inspect all 16 tools and annotations, and exercise
//! every tool including `dry_run`, `confirm: true` gating, structured error `hint`, and
//! `audit` JSONL logging.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use uuid::Uuid;

struct TempProfile {
    path: PathBuf,
}

impl TempProfile {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "terratty-mcp-contract-{tag}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&path).expect("create temp profile");
        Self { path }
    }

    fn as_str(&self) -> &str {
        self.path.to_str().expect("utf8 path")
    }
}

impl Drop for TempProfile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn mcp_real_binary_lists_and_calls_all_tools_cleanly() {
    let profile = TempProfile::new("full");
    let mut child = Command::new(env!("CARGO_BIN_EXE_terratty"))
        .env_remove("TERRATTY_PROFILE")
        .args(["--profile", profile.as_str(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn terratty mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut send = |msg: Value| {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    };
    let mut recv = || -> Value {
        let mut line = String::new();
        let n = stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF from MCP stdout");
        serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("stdout emitted non-JSON-RPC noise ({e}): {line:?}"))
    };

    // 1. Initialize handshake (2025-11-25)
    send(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "mcp-contract-test", "version": "1.0" }
        }
    }));
    let init = recv();
    assert_eq!(init["result"]["serverInfo"]["name"], "terratty", "{init}");
    assert!(
        init["result"]["instructions"]
            .as_str()
            .unwrap_or_default()
            .contains("doctor"),
        "instructions must advise calling doctor first: {init}"
    );
    send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));

    // 2. tools/list verifies all 16 tools + annotations + inputSchema
    send(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }));
    let list = recv();
    let tools = list["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();

    let expected_read_only = [
        "doctor",
        "status",
        "tail_logs",
        "vault_info",
        "list_hosts",
        "list_groups",
        "list_scripts",
        "list_forwards",
        "list_known_hosts",
        "list_shortcuts",
    ];
    let expected_mutating = [
        "upsert_host",
        "upsert_group",
        "upsert_script",
        "upsert_forward",
        "set_shortcut",
        "reset_shortcuts",
    ];
    let expected_destructive = ["delete_host", "delete_script", "delete_forward"];

    assert_eq!(tools.len(), 19, "unexpected tool set: {names:?}");
    for name in expected_read_only {
        let tool = tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing read-only tool {name}"));
        assert_eq!(tool["annotations"]["readOnlyHint"], true, "{tool}");
    }
    for name in expected_mutating {
        let tool = tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing mutating tool {name}"));
        assert_eq!(tool["annotations"]["readOnlyHint"], false, "{tool}");
        assert_eq!(tool["annotations"]["destructiveHint"], false, "{tool}");
        assert!(tool["inputSchema"]["properties"]["dry_run"].is_object());
    }
    for name in expected_destructive {
        let tool = tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing destructive tool {name}"));
        assert_eq!(tool["annotations"]["readOnlyHint"], false, "{tool}");
        assert_eq!(tool["annotations"]["destructiveHint"], true, "{tool}");
        assert!(tool["inputSchema"]["properties"]["confirm"].is_object());
        assert!(tool["inputSchema"]["properties"]["dry_run"].is_object());
    }

    let mut next_id = 10;
    let mut call_tool = |name: &str, arguments: Value| -> Value {
        let id = next_id;
        next_id += 1;
        send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }));
        let resp = recv();
        assert_eq!(resp["id"], id);
        resp
    };

    // 3. Diagnostic & read-only tools
    let doc = call_tool("doctor", json!({}));
    assert_eq!(doc["result"]["structuredContent"]["ok"], true);
    assert_eq!(doc["result"]["structuredContent"]["data"]["healthy"], true);

    let st = call_tool("status", json!({}));
    assert_eq!(st["result"]["structuredContent"]["ok"], true);
    assert_eq!(
        st["result"]["structuredContent"]["data"]["counts"]["hosts"],
        0
    );

    let info = call_tool("vault_info", json!({}));
    assert_eq!(info["result"]["structuredContent"]["ok"], true);

    assert_eq!(
        call_tool("list_hosts", json!({}))["result"]["structuredContent"]["data"]["count"],
        0
    );
    assert_eq!(
        call_tool("list_groups", json!({}))["result"]["structuredContent"]["data"]["count"],
        0
    );
    assert_eq!(
        call_tool("list_scripts", json!({}))["result"]["structuredContent"]["data"]["count"],
        0
    );
    assert_eq!(
        call_tool("list_forwards", json!({}))["result"]["structuredContent"]["data"]["count"],
        0
    );
    assert_eq!(
        call_tool("list_known_hosts", json!({}))["result"]["structuredContent"]["data"]["count"],
        0
    );
    let sc_list = call_tool("list_shortcuts", json!({}));
    assert_eq!(sc_list["result"]["structuredContent"]["ok"], true);
    assert_eq!(
        sc_list["result"]["structuredContent"]["data"]["customized_count"],
        0
    );
    let sc_set = call_tool(
        "set_shortcut",
        json!({
            "action": "terminal.clear",
            "key": "cmd-shift-k",
            "dry_run": true
        }),
    );
    assert_eq!(sc_set["result"]["structuredContent"]["ok"], true);
    assert_eq!(
        sc_set["result"]["structuredContent"]["data"]["dry_run"],
        true
    );
    let sc_reset = call_tool("reset_shortcuts", json!({ "dry_run": true }));
    assert_eq!(sc_reset["result"]["structuredContent"]["ok"], true);

    // 4. dry_run preview does not write
    let dry_host = call_tool(
        "upsert_host",
        json!({
            "name": "dry-box",
            "hostname": "198.51.100.30",
            "dry_run": true
        }),
    );
    assert_eq!(dry_host["result"]["structuredContent"]["ok"], true);
    assert_eq!(
        dry_host["result"]["structuredContent"]["data"]["dry_run"],
        true
    );
    assert_eq!(
        call_tool("list_hosts", json!({}))["result"]["structuredContent"]["data"]["count"],
        0
    );

    // 5. Real mutations: group, host, script, forward
    assert_eq!(
        call_tool("upsert_group", json!({ "name": "Prod", "color": "rose" }))["result"]["structuredContent"]
            ["ok"],
        true
    );
    assert_eq!(
        call_tool(
            "upsert_host",
            json!({
                "name": "api-01",
                "hostname": "198.51.100.40",
                "username": "ubuntu",
                "group_name": "Prod",
                "os": "ubuntu"
            })
        )["result"]["structuredContent"]["ok"],
        true
    );
    assert_eq!(
        call_tool(
            "upsert_script",
            json!({
                "name": "Check Disk",
                "category": "Diagnostics",
                "body": "df -h {{mount}}"
            })
        )["result"]["structuredContent"]["ok"],
        true
    );
    assert_eq!(
        call_tool(
            "upsert_forward",
            json!({
                "host": "api-01",
                "name": "Metrics Local",
                "kind": "local",
                "bind_port": 19090,
                "target_port": 9090
            })
        )["result"]["structuredContent"]["ok"],
        true
    );

    // 6. Destructive tools reject missing confirm with structured error + hint, then succeed with confirm=true
    for (tool_name, args_no_confirm, args_confirm) in [
        (
            "delete_forward",
            json!({ "forward": "Metrics Local", "host": "api-01" }),
            json!({ "forward": "Metrics Local", "host": "api-01", "confirm": true }),
        ),
        (
            "delete_script",
            json!({ "script": "Check Disk" }),
            json!({ "script": "Check Disk", "confirm": true }),
        ),
        (
            "delete_host",
            json!({ "host": "api-01" }),
            json!({ "host": "api-01", "confirm": true }),
        ),
    ] {
        let refused = call_tool(tool_name, args_no_confirm);
        assert_eq!(refused["result"]["isError"], true, "{tool_name}: {refused}");
        assert_eq!(
            refused["result"]["structuredContent"]["error"]["code"], "CONFIRMATION_REQUIRED",
            "{tool_name}: {refused}"
        );
        assert!(
            !refused["result"]["structuredContent"]["error"]["hint"]
                .as_str()
                .unwrap_or_default()
                .is_empty()
        );

        let accepted = call_tool(tool_name, args_confirm);
        assert_eq!(
            accepted["result"]["structuredContent"]["ok"], true,
            "{tool_name}: {accepted}"
        );
        assert_eq!(
            accepted["result"]["structuredContent"]["data"]["deleted"], true,
            "{tool_name}: {accepted}"
        );
    }

    // Exercise tail_logs over MCP as well so all 16 tools are called in this contract test.
    let mcp_logs = call_tool("tail_logs", json!({ "lines": 20 }));
    assert_eq!(mcp_logs["result"]["structuredContent"]["ok"], true);
    assert!(mcp_logs["result"]["structuredContent"]["data"]["lines"].is_array());

    // 7. Close MCP server cleanly so the non-blocking JSONL log worker flushes, then verify audit logs
    drop(stdin);
    let output = child.wait_with_output().expect("wait mcp exit");
    assert!(
        output.status.success(),
        "mcp server exited non-zero: {output:?}"
    );

    // Verify audit entries from MCP mutations were persisted in <profile>/logs/app.jsonl.*
    let logs_out = Command::new(env!("CARGO_BIN_EXE_terratty"))
        .env_remove("TERRATTY_PROFILE")
        .args([
            "--profile",
            profile.as_str(),
            "--json",
            "logs",
            "--lines",
            "100",
        ])
        .output()
        .expect("tail logs after mcp");
    assert!(logs_out.status.success());
    let logs_v: Value = serde_json::from_slice(&logs_out.stdout).unwrap();
    let lines = logs_v["data"]["lines"].as_array().expect("lines array");
    for expected_action in [
        "upsert_host",
        "upsert_script",
        "upsert_forward",
        "delete_host",
    ] {
        let found = lines.iter().any(|l| {
            l["target"] == "audit"
                && l["fields"]["source"] == "mcp"
                && l["fields"]["action"] == expected_action
        });
        assert!(
            found,
            "missing MCP audit log for action '{expected_action}' in {logs_v}"
        );
    }
}
