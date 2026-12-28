//! Real-binary CLI contract tests: `--json` envelopes, exit codes `0`/`1`/`2`,
//! `--profile` / `TERRATTY_PROFILE` isolation, `doctor`/`status`/`logs`/`debug-bundle`,
//! `dry_run` & `--confirm` safety guards, `audit` JSONL logging, and legacy `cli` compatibility.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;
use uuid::Uuid;

struct TempProfile {
    path: PathBuf,
}

impl TempProfile {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "terratty-cli-contract-{tag}-{}",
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
fn cli_json_envelopes_exit_codes_audit_logs_and_debug_bundle() {
    let profile = TempProfile::new("main");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_terratty"))
            .env_remove("TERRATTY_PROFILE")
            .args(["--profile", profile.as_str(), "--json"])
            .args(args)
            .output()
            .expect("spawn terratty binary")
    };

    // 1. doctor --json -> exit 0, healthy=true, checks present, stdout is pure JSON envelope
    let doctor = run(&["doctor"]);
    assert_eq!(doctor.status.code(), Some(0), "{doctor:?}");
    let doctor_v: Value =
        serde_json::from_slice(&doctor.stdout).expect("doctor stdout must be valid JSON");
    assert_eq!(doctor_v["ok"], true);
    assert_eq!(doctor_v["data"]["healthy"], true);
    assert!(
        doctor_v["data"]["checks"]
            .as_array()
            .expect("checks array")
            .len()
            >= 4
    );

    // 2. status --json -> exit 0, version + profile + counts + settings
    let status = run(&["status"]);
    assert_eq!(status.status.code(), Some(0));
    let status_v: Value =
        serde_json::from_slice(&status.stdout).expect("status stdout must be valid JSON");
    assert_eq!(status_v["ok"], true);
    assert_eq!(status_v["data"]["counts"]["hosts"], 0);
    assert!(status_v["data"]["settings"].is_object());

    // 3. mcp --print-config -> valid paste-ready JSON
    let print_cfg = Command::new(env!("CARGO_BIN_EXE_terratty"))
        .args(["mcp", "--print-config"])
        .output()
        .expect("spawn mcp --print-config");
    assert_eq!(print_cfg.status.code(), Some(0));
    let cfg_v: Value = serde_json::from_slice(&print_cfg.stdout).expect("valid mcp config json");
    assert_eq!(cfg_v["mcpServers"]["terratty"]["args"][0], "mcp");

    // 4. Usage error -> exit code 2
    let usage_err = Command::new(env!("CARGO_BIN_EXE_terratty"))
        .args(["--profile", profile.as_str(), "--nonexistent-flag-xyz"])
        .output()
        .expect("spawn with unknown flag");
    assert_eq!(usage_err.status.code(), Some(2));

    // 5. Domain error -> exit code 1, structured {ok:false, error:{code,message,hint}}
    let domain_err = run(&["host", "upsert", "--name", "", "--hostname", "198.51.100.5"]);
    assert_eq!(domain_err.status.code(), Some(1));
    let err_v: Value =
        serde_json::from_slice(&domain_err.stdout).expect("error envelope on stdout");
    assert_eq!(err_v["ok"], false);
    assert_eq!(err_v["error"]["code"], "INVALID_ARGUMENT");
    assert!(
        !err_v["error"]["hint"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );

    // 6. dry_run preview must not write
    let dry = run(&[
        "host",
        "upsert",
        "--name",
        "preview-node",
        "--hostname",
        "198.51.100.11",
        "--dry-run",
    ]);
    assert_eq!(dry.status.code(), Some(0));
    let dry_v: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_v["data"]["dry_run"], true);
    let list_after_dry: Value = serde_json::from_slice(&run(&["host", "list"]).stdout).unwrap();
    assert_eq!(list_after_dry["data"]["count"], 0);

    // 7. Real write succeeds and emits an `audit` JSONL entry readable via `logs --lines N --json`
    let add = run(&[
        "host",
        "upsert",
        "--name",
        "prod-edge-01",
        "--hostname",
        "198.51.100.21",
        "--username",
        "ops",
        "--os",
        "ubuntu",
    ]);
    assert_eq!(add.status.code(), Some(0));
    let add_v: Value = serde_json::from_slice(&add.stdout).unwrap();
    assert_eq!(add_v["ok"], true);
    assert_eq!(add_v["data"]["action"], "created");

    let logs = run(&["logs", "--lines", "50"]);
    assert_eq!(logs.status.code(), Some(0));
    let logs_v: Value = serde_json::from_slice(&logs.stdout).unwrap();
    assert_eq!(logs_v["ok"], true);
    let audited = logs_v["data"]["lines"]
        .as_array()
        .expect("lines array")
        .iter()
        .any(|line| {
            line["target"] == "audit"
                && line["fields"]["source"] == "cli"
                && line["fields"]["action"] == "upsert_host"
                && line["fields"]["name"] == "prod-edge-01"
        });
    assert!(audited, "expected audit JSONL line in logs: {logs_v}");

    // 8. Destructive delete without --confirm fails with CONFIRMATION_REQUIRED (exit 1)
    let del_no_confirm = run(&["host", "delete", "prod-edge-01"]);
    assert_eq!(del_no_confirm.status.code(), Some(1));
    let del_err: Value = serde_json::from_slice(&del_no_confirm.stdout).unwrap();
    assert_eq!(del_err["ok"], false);
    assert_eq!(del_err["error"]["code"], "CONFIRMATION_REQUIRED");

    // 9. Destructive delete with --confirm succeeds (exit 0)
    let del_ok = run(&["host", "delete", "prod-edge-01", "--confirm"]);
    assert_eq!(del_ok.status.code(), Some(0));
    let del_v: Value = serde_json::from_slice(&del_ok.stdout).unwrap();
    assert_eq!(del_v["data"]["deleted"], true);

    // 9b. Shortcuts CLI list, conflict, swap, and reset
    let sc_list = run(&["shortcuts", "list"]);
    assert_eq!(sc_list.status.code(), Some(0));
    let sc_list_v: Value = serde_json::from_slice(&sc_list.stdout).unwrap();
    assert_eq!(sc_list_v["ok"], true);
    assert_eq!(sc_list_v["data"]["customized_count"], 0);

    let palette_key = if cfg!(target_os = "macos") {
        "cmd-k"
    } else {
        "ctrl-shift-k"
    };
    let sc_conflict = run(&[
        "shortcuts",
        "set",
        "--action",
        "terminal.clear",
        "--key",
        palette_key,
    ]);
    assert_eq!(sc_conflict.status.code(), Some(1));
    let sc_conflict_v: Value = serde_json::from_slice(&sc_conflict.stdout).unwrap();
    assert_eq!(sc_conflict_v["error"]["code"], "CONFLICT");

    let sc_swap = run(&[
        "shortcuts",
        "set",
        "--action",
        "terminal.clear",
        "--key",
        palette_key,
        "--swap",
    ]);
    assert_eq!(sc_swap.status.code(), Some(0));
    let sc_swap_v: Value = serde_json::from_slice(&sc_swap.stdout).unwrap();
    assert_eq!(sc_swap_v["ok"], true);
    assert_eq!(sc_swap_v["data"]["conflict_resolution"], "swapped");
    assert_eq!(sc_swap_v["data"]["customized_count"], 2);

    let sc_reset = run(&["shortcuts", "reset"]);
    assert_eq!(sc_reset.status.code(), Some(0));
    let sc_reset_v: Value = serde_json::from_slice(&sc_reset.stdout).unwrap();
    assert_eq!(sc_reset_v["ok"], true);
    assert_eq!(sc_reset_v["data"]["customized_count"], 0);

    // 10. debug-bundle --out <zip> produces a valid ZIP containing diagnostics & logs
    let bundle_path = profile.path.join("diag.zip");
    let bundle = run(&[
        "debug-bundle",
        "--out",
        bundle_path.to_str().expect("bundle path"),
    ]);
    assert_eq!(bundle.status.code(), Some(0));
    let bundle_v: Value = serde_json::from_slice(&bundle.stdout).unwrap();
    assert_eq!(bundle_v["ok"], true);
    assert!(bundle_path.is_file());

    let zip_file = fs::File::open(&bundle_path).unwrap();
    let mut archive = zip::ZipArchive::new(zip_file).unwrap();
    let mut entry_names = Vec::new();
    for i in 0..archive.len() {
        entry_names.push(archive.by_index(i).unwrap().name().to_string());
    }
    for required in [
        "version.json",
        "doctor.json",
        "status.json",
        "config_redacted.json",
    ] {
        assert!(
            entry_names.iter().any(|n| n == required),
            "debug bundle missing {required}: {entry_names:?}"
        );
    }
    assert!(
        entry_names.iter().any(|n| n.starts_with("logs/app.jsonl")),
        "debug bundle missing JSONL logs: {entry_names:?}"
    );
}

#[test]
fn env_profile_and_legacy_cli_subcommand_remain_compatible() {
    let profile = TempProfile::new("legacy");

    // TERRATTY_PROFILE env var works without passing --profile explicitly.
    let env_doctor = Command::new(env!("CARGO_BIN_EXE_terratty"))
        .env("TERRATTY_PROFILE", profile.as_str())
        .args(["--json", "doctor"])
        .output()
        .expect("spawn with TERRATTY_PROFILE");
    assert_eq!(env_doctor.status.code(), Some(0));
    let doc_v: Value = serde_json::from_slice(&env_doctor.stdout).unwrap();
    assert_eq!(doc_v["ok"], true);
    assert_eq!(doc_v["data"]["profile"], profile.as_str());

    // Legacy `terratty cli --data-dir <dir> ...` continues working cleanly.
    let legacy_add = Command::new(env!("CARGO_BIN_EXE_terratty"))
        .env_remove("TERRATTY_PROFILE")
        .args([
            "cli",
            "--data-dir",
            profile.as_str(),
            "host",
            "upsert",
            "--name",
            "legacy-box",
            "--hostname",
            "203.0.113.10",
        ])
        .output()
        .expect("legacy cli upsert");
    assert_eq!(legacy_add.status.code(), Some(0));
    let added: Value = serde_json::from_slice(&legacy_add.stdout).unwrap();
    assert_eq!(added["host"]["name"], "legacy-box");

    let legacy_info = Command::new(env!("CARGO_BIN_EXE_terratty"))
        .env_remove("TERRATTY_PROFILE")
        .args(["cli", "--data-dir", profile.as_str(), "info"])
        .output()
        .expect("legacy cli info");
    assert_eq!(legacy_info.status.code(), Some(0));
    let info_v: Value = serde_json::from_slice(&legacy_info.stdout).unwrap();
    assert_eq!(info_v["counts"]["hosts"], 1);
}
