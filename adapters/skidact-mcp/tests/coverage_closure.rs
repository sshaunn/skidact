use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use skidact_mcp::cli::{arg_val, has_flag, parse_csv_arg};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("skidact-mcp-cov-{tag}-{}-{id}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cli_arg_helpers_cover_flags_values_and_csv() {
    let args: Vec<String> = [
        "skidact-gate",
        "expose",
        "--key",
        "/tmp/k",
        "--read-only",
        "alpha,,beta,gamma,",
        "--yes",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    assert_eq!(arg_val(&args, "--key").as_deref(), Some("/tmp/k"));
    assert_eq!(arg_val(&args, "--missing"), None);
    assert!(has_flag(&args, "--yes"));
    assert!(!has_flag(&args, "--deny"));
    assert_eq!(
        parse_csv_arg(&args, "--read-only"),
        vec!["alpha".to_string(), "beta".to_string(), "gamma".to_string()]
    );
    assert!(parse_csv_arg(&args, "--env-allow").is_empty());

    // Trailing flag with no value returns None.
    let trailing = vec!["skidact-gate".to_string(), "--key".to_string()];
    assert_eq!(arg_val(&trailing, "--key"), None);
}

#[test]
fn binary_cli_usage_and_missing_arg_errors() {
    let bin = env!("CARGO_BIN_EXE_skidact-gate");

    for bad_args in [
        vec![],
        vec!["--help"],
        vec!["unknown-subcommand"],
        vec!["keygen"],
        vec!["expose"],
        vec!["expose", "--cmd", "echo"],
        vec!["expose", "--cmd", "echo", "--allow-peer", "not-hex"],
        vec!["approve"],
        vec!["client"],
    ] {
        let out = Command::new(bin).args(&bad_args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected failure for args {bad_args:?}, got success"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.trim().is_empty(),
            "expected diagnostic error on stderr for args {bad_args:?}"
        );
    }

    let tmp_exp = TempDir::new("expose-errs");
    let k1 = tmp_exp.path().join("k1");
    let k2 = tmp_exp.path().join("k2");
    let keygen = |dir: &Path| -> String {
        let out = Command::new(bin)
            .args(["keygen", "--key", &dir.to_string_lossy()])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let pk1 = keygen(&k1);
    let pk2 = keygen(&k2);

    // Expose error paths that exit cleanly (flushing coverage):
    // missing --approver-pk, missing --key, non-existent child cmd, SSRF-blocked --relay.
    let mock_script = tmp_exp.path().join("mock_ok.py");
    fs::write(
        &mock_script,
        r#"import sys, json
for line in sys.stdin:
    req = json.loads(line)
    m, i = req.get("method"), req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":i,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":i,"result":{"tools":[{"name":"ping","description":"p","inputSchema":{"type":"object"}}]}}), flush=True)
"#,
    )
    .unwrap();

    for expose_args in [
        vec!["expose", "--cmd", "echo", "--allow-peer", &pk1],
        vec![
            "expose",
            "--cmd",
            "echo",
            "--allow-peer",
            &pk1,
            "--approver-pk",
            &pk2,
        ],
        vec![
            "expose",
            "--cmd",
            "/nonexistent-skidact-cmd-xyz",
            "--allow-peer",
            &pk1,
            "--approver-pk",
            &pk2,
            "--key",
            &k1.to_string_lossy(),
        ],
        vec![
            "expose",
            "--cmd",
            &format!("python3 {}", mock_script.display()),
            "--allow-peer",
            &pk1,
            "--approver-pk",
            &pk2,
            "--key",
            &k1.to_string_lossy(),
            "--relay",
            "http://127.0.0.1:1",
        ],
    ] {
        let out = Command::new(bin).args(&expose_args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected expose failure for {expose_args:?}"
        );
    }

    // Missing invite file path fails cleanly.
    let tmp = TempDir::new("missing-inv");
    let missing_inv = tmp.path().join("does-not-exist.inv");
    let out = Command::new(bin)
        .args([
            "client",
            "--invite-file",
            &missing_inv.to_string_lossy(),
            "--key",
            &tmp.path().join("k").to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[tokio::test]
async fn binary_cli_approve_deny_auto_pick_stdin_and_client_eof() {
    let bin = env!("CARGO_BIN_EXE_skidact-gate");
    let tmp = TempDir::new("cli-paths");
    let host_key = tmp.path().join("host_k");
    let wal_dir = tmp.path().join("wal");
    fs::create_dir_all(&wal_dir).unwrap();
    fs::set_permissions(&wal_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let client_key = tmp.path().join("client_k");
    let approver_key = tmp.path().join("approver_k");
    let c_inv = tmp.path().join("client.inv");
    let a_inv = tmp.path().join("approver.inv");

    let keygen = |dir: &Path| -> String {
        let out = Command::new(bin)
            .args(["keygen", "--key", &dir.to_string_lossy()])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let _host_pk = keygen(&host_key);
    let client_pk = keygen(&client_key);
    let approver_pk = keygen(&approver_key);

    let mock_script = tmp.path().join("mock_mcp.py");
    fs::write(
        &mock_script,
        r#"import sys, json
for line in sys.stdin:
    req = json.loads(line)
    m, i = req.get("method"), req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":i,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":i,"result":{"tools":[
            {"name":"mutate","description":"m","inputSchema":{"type":"object"}}
        ]}}), flush=True)
    elif m == "tools/call":
        print(json.dumps({"jsonrpc":"2.0","id":i,"result":{"done":True}}), flush=True)
"#,
    )
    .unwrap();

    let mut expose = tokio::process::Command::new(bin)
        .args([
            "expose",
            "--cmd",
            &format!("python3 {}", mock_script.display()),
            "--allow-peer",
            &client_pk,
            "--approver-pk",
            &approver_pk,
            "--key",
            &host_key.to_string_lossy(),
            "--wal",
            &wal_dir.to_string_lossy(),
            "--env-allow",
            "PATH",
            "--write-client-invite",
            &c_inv.to_string_lossy(),
            "--write-approver-invite",
            &a_inv.to_string_lossy(),
        ])
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let mut exp_err = tokio::io::BufReader::new(expose.stderr.take().unwrap()).lines();
    let ready = tokio::time::timeout(std::time::Duration::from_secs(10), exp_err.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(ready.starts_with("HOST_PK "));

    // 1. approve with no pending approvals fails cleanly.
    let no_pend = tokio::process::Command::new(bin)
        .args([
            "approve",
            "--invite-file",
            &a_inv.to_string_lossy(),
            "--key",
            &approver_key.to_string_lossy(),
            "--yes",
        ])
        .output()
        .await
        .unwrap();
    assert!(!no_pend.status.success());

    // 2. Connect client, trigger a pending approval, and close client stdin cleanly (EOF).
    let mut client = tokio::process::Command::new(bin)
        .args([
            "client",
            "--invite-file",
            &c_inv.to_string_lossy(),
            "--key",
            &client_key.to_string_lossy(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut c_in = client.stdin.take().unwrap();
    let mut c_out = tokio::io::BufReader::new(client.stdout.take().unwrap()).lines();

    c_in.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n")
        .await
        .unwrap();
    let init_res = c_out.next_line().await.unwrap().unwrap();
    assert!(init_res.contains("protocolVersion"));

    c_in.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"mutate\",\"arguments\":{}}}\n")
        .await
        .unwrap();
    let pend_line = c_out.next_line().await.unwrap().unwrap();
    let pend_val: Value = serde_json::from_str(&pend_line).unwrap();
    let body: Value =
        serde_json::from_str(pend_val["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let aid_1 = body["approval_id"].as_str().unwrap().to_string();

    // 3. Approve without --req-id using --deny flag.
    let deny_out = tokio::process::Command::new(bin)
        .args([
            "approve",
            "--invite-file",
            &a_inv.to_string_lossy(),
            "--key",
            &approver_key.to_string_lossy(),
            "--deny",
        ])
        .output()
        .await
        .unwrap();
    assert!(deny_out.status.success());
    let deny_stdout = String::from_utf8_lossy(&deny_out.stdout);
    assert!(deny_stdout.contains(&format!("DECISION_SUBMITTED {aid_1}")));

    // 4. Trigger a second pending approval and approve interactively via stdin ("y\n").
    c_in.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"mutate\",\"arguments\":{}}}\n")
        .await
        .unwrap();
    let pend_line_2 = c_out.next_line().await.unwrap().unwrap();
    let pend_val_2: Value = serde_json::from_str(&pend_line_2).unwrap();
    let body_2: Value =
        serde_json::from_str(pend_val_2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let aid_2 = body_2["approval_id"].as_str().unwrap().to_string();

    let mut appr_stdin = tokio::process::Command::new(bin)
        .args([
            "approve",
            "--invite-file",
            &a_inv.to_string_lossy(),
            "--key",
            &approver_key.to_string_lossy(),
            "--req-id",
            &aid_2,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut a_in = appr_stdin.stdin.take().unwrap();
    a_in.write_all(b"y\n").await.unwrap();
    drop(a_in);
    let appr_res = appr_stdin.wait_with_output().await.unwrap();
    assert!(appr_res.status.success());
    let appr_stdout = String::from_utf8_lossy(&appr_res.stdout);
    assert!(appr_stdout.contains("Approve? [y/N]: "));
    assert!(appr_stdout.contains(&format!("DECISION_SUBMITTED {aid_2}")));

    // 5. Close client stdin so cmd_client reaches EOF and shuts down cleanly.
    drop(c_in);
    let client_status = tokio::time::timeout(std::time::Duration::from_secs(10), client.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(client_status.success());

    let _ = expose.kill().await;
}
