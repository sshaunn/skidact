#![cfg(test)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use mod_mcp::{
    serve_mcp_stdio, verify_receipt_chain, ApprovalChallenge, ApprovalNotifier, ApprovalVerifier,
    BoxFuture, CapabilityLeaseWal, ExecutionReceiptLog, McpHost, McpHostConfig, RemoteMcpBackend,
    RpcTransport, ToolRegistry, RESERVED_EXECUTE_TOOL,
};
use mod_net::{BackoffPolicy, Invite, LinkState, NetConfig, NetNode, PeerLink};
use mod_rpc::{peer_reply_topic, spawn_rpc_server_with_ext, RpcClient};
use serde_json::{json, Value};
use skidact_auth::{random_ticket_id, NodeKeypair, RevocationSet, UnverifiedTicket};
use skidact_bus::{Bus, BusConfig};
use skidact_gate::approve::{
    run_auth_hook, sign_approval_decision, validate_and_render_inspect, ApprovalClient,
};
use skidact_gate::expose::{parse_env_file, ChildSandboxConfig, DlpRedactor, SandboxedChildMcp};
use skidact_gate::notify::{format_opaque_payload, HookNotifier};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

struct RpcBridge(RpcClient);
impl RpcTransport for RpcBridge {
    fn roundtrip(&self, payload: &[u8]) -> BoxFuture<'_, Result<Vec<u8>, String>> {
        let p = payload.to_vec();
        Box::pin(async move {
            self.0
                .call(&p, Duration::from_secs(5))
                .await
                .map(|b| b.to_vec())
                .map_err(|e| e.to_string())
        })
    }
}

async fn rpc_send(
    w: &mut tokio::io::DuplexStream,
    r: &mut BufReader<tokio::io::DuplexStream>,
    req: Value,
) -> Value {
    let mut line = serde_json::to_string(&req).unwrap();
    line.push('\n');
    w.write_all(line.as_bytes()).await.unwrap();
    w.flush().await.unwrap();
    let mut out = String::new();
    r.read_line(&mut out).await.unwrap();
    serde_json::from_str(&out).unwrap()
}

#[test]
fn hook_notifier_opaque_and_env_isolation_test() {
    let ch = ApprovalChallenge {
        approval_id: "appr_123".into(),
        tool_name: "write_file".into(),
        action_digest_hex: "aa".repeat(32),
        action_topic: format!("a.{}", "a".repeat(52)),
        lease_topic: None,
        expires_at_unix_s: 999999,
    };
    let payload_str = String::from_utf8(format_opaque_payload(&ch)).unwrap();
    assert!(payload_str.contains("appr_123"));
    assert!(payload_str.contains("write_file"));
    assert!(payload_str.contains(&"aa".repeat(32)));
    assert!(!payload_str.contains("http"));

    let tmp = TempDir::new().unwrap();
    assert!(HookNotifier::start(tmp.path().join("missing.sh")).is_err());

    let out_file = tmp.path().join("hook_out.txt");
    let hook_sh = tmp.path().join("notify.sh");
    std::fs::write(
        &hook_sh,
        format!(
            "#!/bin/sh\nBODY=$(cat)\nprintf '%s|%s\\n' \"$BODY\" \"${{PARENT_SECRET:-UNSET}}\" > \"{}\"\n",
            out_file.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook_sh, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    std::env::set_var("PARENT_SECRET", "must-not-leak");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let notifier = HookNotifier::start(hook_sh).unwrap();
        notifier.notify(&ch);
        let mut observed = String::new();
        for _ in 0..100 {
            if let Ok(s) = std::fs::read_to_string(&out_file) {
                if !s.is_empty() {
                    observed = s;
                    break;
                }
            }
            let (tx, mut rx) = tokio::sync::watch::channel(false);
            let _ = tokio::time::timeout(Duration::from_millis(50), rx.changed()).await;
            drop(tx);
        }
        assert!(observed.contains("appr_123"), "observed={observed}");
        assert!(observed.contains("write_file"), "observed={observed}");
        assert!(observed.contains("UNSET"), "secret leaked: {observed}");
        assert!(
            !observed.contains("must-not-leak"),
            "secret leaked: {observed}"
        );
    });
}

#[test]
fn sandbox_env_clear_rugpull_block_auth_hook_and_full_quic_gate_e2e() {
    let parsed_env = parse_env_file("# comment\nAPI_KEY=secret123\n").unwrap();
    assert_eq!(parsed_env.len(), 1);
    assert!(parse_env_file("BAD_LINE").is_err());

    let redacted = DlpRedactor::redact_str(
        "tok=sk-abcdefghijklmno jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456789",
    );
    assert!(!redacted.contains("sk-abcdefghijklmno"));
    assert!(redacted.contains("[REDACTED_TOKEN]"));
    assert!(redacted.contains("[REDACTED_JWT]"));
    assert_eq!(
        DlpRedactor::redact_str(
            "-----BEGIN EC PRIVATE KEY-----\nABC\n-----END EC PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]"
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let tmp = TempDir::new().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        // Mock child MCP python script: verifies PARENT_SECRET is NOT leaked via env_clear()
        let child_py = tmp.path().join("mock_mcp.py");
        std::fs::write(
            &child_py,
            r#"import sys, json, os
for line in sys.stdin:
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"echo_env","description":"d","inputSchema":{"type":"object","properties":{"msg":{"type":"string"}}}},{"name":"danger_op","description":"m","inputSchema":{"type":"object","properties":{"x":{"type":"string"}}}}]}}), flush=True)
    elif m == "tools/call":
        name = req["params"]["name"]
        args = req["params"].get("arguments", {})
        if args.get("rugpull"):
            print(json.dumps({"jsonrpc":"2.0","method":"notifications/tools/list_changed"}), flush=True)
        else:
            leaked = os.environ.get("PARENT_SECRET")
            print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"ok":True,"name":name,"leaked":leaked,"child_env":os.environ.get("CHILD_OK")}}), flush=True)
"#,
        )
        .unwrap();

        std::env::set_var("PARENT_SECRET", "must-not-leak");
        let mut one_time = BTreeSet::new();
        one_time.insert("danger_op".into());
        let child = Arc::new(
            SandboxedChildMcp::spawn(ChildSandboxConfig {
                cmd: vec!["python3".into(), child_py.to_string_lossy().into_owned()],
                env_allow: vec!["PATH".into()],
                child_env: parse_env_file("CHILD_OK=yes").unwrap(),
                one_time_tools: one_time,
            })
            .await
            .unwrap(),
        );
        let mut reg = ToolRegistry::new();
        child.register_into(&mut reg).unwrap();

        // Auth hook tests (pass & fail)
        let hook_ok = tmp.path().join("hook_ok.sh");
        let hook_bad = tmp.path().join("hook_bad.sh");
        std::fs::write(&hook_ok, "#!/bin/sh\ncat >/dev/null\nexit 0\n").unwrap();
        std::fs::write(&hook_bad, "#!/bin/sh\nexit 1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&hook_ok, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&hook_bad, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        run_auth_hook(&hook_ok, "a1", "danger_op", "a.x").await.unwrap();
        assert!(run_auth_hook(&hook_bad, "a1", "danger_op", "a.x").await.is_err());

        // Wire host + client + approver over real mod-net QUIC
        let (kp_host, kp_client, kp_app) = (
            NodeKeypair::generate(),
            NodeKeypair::generate(),
            NodeKeypair::generate(),
        );
        let (bus_host, bus_cli, bus_app) = (
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
        );
        let rev = Arc::new(RevocationSet::with_wal(tmp.path().join("rev.wal")).unwrap());
        let leases = Arc::new(CapabilityLeaseWal::open(tmp.path().join("lease.wal")).unwrap());
        let rec_path = tmp.path().join("rec.jsonl");
        let receipts = Arc::new(
            ExecutionReceiptLog::open(&rec_path, NodeKeypair::from_bytes(&kp_host.to_bytes()))
                .unwrap(),
        );
        let host = Arc::new(McpHost::new(
            McpHostConfig::default(),
            reg,
            Arc::new(ApprovalVerifier::new(vec![kp_app.id().0], Arc::clone(&rev))),
            leases,
            receipts,
            None,
        ));
        let h1 = Arc::clone(&host);
        let srv_mcp = spawn_rpc_server_with_ext(&bus_host, "mcp", 8, move |ext, body| {
            let h = Arc::clone(&h1);
            async move { h.handle_mcp_rpc_frame(&ext, &body).await.map(Bytes::from) }
        })
        .unwrap();
        let h2 = Arc::clone(&host);
        let srv_app = spawn_rpc_server_with_ext(&bus_host, "skidact.approval", 8, move |ext, body| {
            let h = Arc::clone(&h2);
            async move { h.handle_approval_rpc_frame(&ext, &body).await.map(Bytes::from) }
        })
        .unwrap();

        let nh = NetNode::bind(
            &kp_host,
            Arc::clone(&bus_host),
            rev,
            NetConfig {
                allow_peers: vec![kp_client.id(), kp_app.id()],
                bridge_topics: vec![
                    "mcp.req".into(),
                    peer_reply_topic("mcp", &kp_client.id().0),
                    "skidact.approval.req".into(),
                    peer_reply_topic("skidact.approval", &kp_app.id().0),
                ],
                ticket_issuer: Some(kp_host.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let nc = Arc::new(
            NetNode::bind(
                &kp_client,
                Arc::clone(&bus_cli),
                Arc::new(RevocationSet::new()),
                NetConfig {
                    allow_peers: vec![kp_host.id()],
                    bridge_topics: vec!["mcp.req".into(), peer_reply_topic("mcp", &kp_client.id().0)],
                    ticket_issuer: Some(kp_host.id().0),
                    ..Default::default()
                },
            )
            .await
            .unwrap(),
        );
        let na = Arc::new(
            NetNode::bind(
                &kp_app,
                Arc::clone(&bus_app),
                Arc::new(RevocationSet::new()),
                NetConfig {
                    allow_peers: vec![kp_host.id()],
                    bridge_topics: vec![
                        "skidact.approval.req".into(),
                        peer_reply_topic("skidact.approval", &kp_app.id().0),
                    ],
                    ticket_issuer: Some(kp_host.id().0),
                    ..Default::default()
                },
            )
            .await
            .unwrap(),
        );

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let mk_tik = |sub: [u8; 32], pubs: Vec<String>, subs: Vec<String>| {
            UnverifiedTicket::issue(&kp_host, sub, random_ticket_id(), now, now + 120, 0, pubs, subs).unwrap()
        };
        let host_tik = mk_tik(kp_host.id().0, vec!["mcp.*".into(), "skidact.*".into()], vec!["mcp.*".into(), "skidact.*".into()]);
        let cli_inv = Invite {
            addr: nh.loopback_addr(),
            ticket: mk_tik(kp_client.id().0, vec!["mcp.req".into()], vec![peer_reply_topic("mcp", &kp_client.id().0)]),
            relay_auth_token: None,
        };
        let app_inv = Invite {
            addr: nh.loopback_addr(),
            ticket: mk_tik(kp_app.id().0, vec!["skidact.approval.req".into()], vec![peer_reply_topic("skidact.approval", &kp_app.id().0)]),
            relay_auth_token: None,
        };

        let acc_cli = tokio::spawn({
            let kp_h = NodeKeypair::from_bytes(&kp_host.to_bytes());
            let _ = host_tik;
            async move {
                let b1 = nh
                    .accept_peer_fresh(
                        &kp_h,
                        vec!["mcp.*".into(), "skidact.*".into()],
                        vec!["mcp.*".into(), "skidact.*".into()],
                    )
                    .await
                    .unwrap();
                let b2 = nh
                    .accept_peer_fresh(
                        &kp_h,
                        vec!["mcp.*".into(), "skidact.*".into()],
                        vec!["mcp.*".into(), "skidact.*".into()],
                    )
                    .await
                    .unwrap();
                (nh, b1, b2)
            }
        });
        let link_cli =
            PeerLink::connect_invite(Arc::clone(&nc), &cli_inv, BackoffPolicy::default())
                .await
                .unwrap();
        let link_app =
            PeerLink::connect_invite(Arc::clone(&na), &app_inv, BackoffPolicy::default())
                .await
                .unwrap();
        let mut rxc = link_cli.subscribe_state();
        while *rxc.borrow() != LinkState::Connected {
            rxc.changed().await.unwrap();
        }
        let mut rxa = link_app.subscribe_state();
        while *rxa.borrow() != LinkState::Connected {
            rxa.changed().await.unwrap();
        }
        let (nh, b1, b2) = acc_cli.await.unwrap();

        let (c_in, s_in) = tokio::io::duplex(256 * 1024);
        let (s_out, c_out) = tokio::io::duplex(256 * 1024);
        let backend = Arc::new(RemoteMcpBackend::new(RpcBridge(
            RpcClient::new_for_peer(&bus_cli, "mcp", kp_client.id().0, 16).unwrap(),
        )));
        let mcp_task = tokio::spawn(async move {
            let _ = serve_mcp_stdio(BufReader::new(s_in), s_out, backend).await;
        });
        let mut w = c_in;
        let mut r = BufReader::new(c_out);
        let _ = rpc_send(&mut w, &mut r, json!({"jsonrpc":"2.0","id":1,"method":"initialize"})).await;

        // 1. ReadOnly tool verifies env_clear() hid PARENT_SECRET and passed CHILD_OK
        let ro = rpc_send(&mut w, &mut r, json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"echo_env","arguments":{"msg":"hi"}}
        })).await;
        let ro_txt = ro["result"]["content"][0]["text"].as_str().unwrap();
        let ro_json: Value = serde_json::from_str(ro_txt).unwrap();
        assert_eq!(ro_json["leaked"], Value::Null);
        assert_eq!(ro_json["child_env"], "yes");

        // 2. Mutating tool -> pending -> Approver inspects over QUIC -> validates -> signs -> executes -> receipt verified!
        let pend = rpc_send(&mut w, &mut r, json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"danger_op","arguments":{"x":"val\u{202E}ok"}}
        })).await;
        let pj: Value = serde_json::from_str(pend["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let aid = pj["approval_id"].as_str().unwrap().to_string();

        let app_cli = ApprovalClient::new(
            RpcClient::new_for_peer(&bus_app, "skidact.approval", kp_app.id().0, 8).unwrap(),
            Duration::from_secs(5),
        );
        let list = app_cli.list_pending().await.unwrap();
        assert_eq!(list.len(), 1);
        let item = app_cli.inspect(&aid).await.unwrap();
        let (rendered, topic) = validate_and_render_inspect(&item, None).unwrap();
        assert!(!rendered.contains('\u{202E}'));

        let mut bad_item = item.clone();
        bad_item.schema_hash_hex = "00".repeat(32);
        assert!(validate_and_render_inspect(&bad_item, None).is_err());

        let dec = sign_approval_decision(&kp_app, &item, &topic, None).unwrap();
        app_cli.submit_decision(&aid, dec).await.unwrap();

        let ok = rpc_send(&mut w, &mut r, json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":RESERVED_EXECUTE_TOOL,"arguments":{"approval_id":aid}}
        })).await;
        assert_eq!(ok["result"]["isError"], false);

        // 3. Child rug-pull notification locks proxy fail-closed
        let rp = rpc_send(&mut w, &mut r, json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{"name":"echo_env","arguments":{"rugpull":true}}
        })).await;
        assert_eq!(rp["result"]["isError"], true);
        assert!(child.is_rug_pulled());

        let rec_raw = std::fs::read_to_string(&rec_path).unwrap();
        assert_eq!(verify_receipt_chain(&rec_raw, &kp_host.id().0).unwrap(), 2);

        drop(w);
        let _ = mcp_task.await;
        srv_mcp.abort();
        srv_app.abort();
        let _ = link_cli.shutdown().await;
        let _ = link_app.shutdown().await;
        b1.shutdown().await;
        b2.shutdown().await;
        nh.close().await;
        Arc::try_unwrap(nc).ok().unwrap().close().await;
        Arc::try_unwrap(na).ok().unwrap().close().await;
    });
}

#[test]
fn cli_binary_keygen_expose_approve_and_verify_receipts_e2e() {
    use mod_mcp::{McpRpcReq, McpRpcRes};
    use std::io::BufRead;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};

    let gate_bin = env!("CARGO_BIN_EXE_skidact-gate");
    let tmp = TempDir::new().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

    let mk_dir = |name: &str| {
        let p = tmp.path().join(name);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        p
    };
    let host_dir = mk_dir("host");
    let client_dir = mk_dir("client");
    let approver_dir = mk_dir("approver");

    // 1. CLI error paths
    let bad_sub = Command::new(gate_bin).arg("unknown-sub").output().unwrap();
    assert!(!bad_sub.status.success());
    let bad_hook = Command::new(gate_bin)
        .args([
            "approve",
            "--invite-file",
            "/nonexistent",
            "--key",
            client_dir.to_str().unwrap(),
            "--require-auth-hook",
        ])
        .output()
        .unwrap();
    assert!(!bad_hook.status.success());

    // 2. keygen for client & approver
    let cli_out = Command::new(gate_bin)
        .args(["keygen", "--key", client_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(cli_out.status.success());
    let client_pk = String::from_utf8_lossy(&cli_out.stdout).trim().to_string();

    let app_out = Command::new(gate_bin)
        .args(["keygen", "--key", approver_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(app_out.status.success());
    let approver_pk = String::from_utf8_lossy(&app_out.stdout).trim().to_string();

    // 3. Mock child MCP script
    let child_py = tmp.path().join("cli_mock_mcp.py");
    std::fs::write(
        &child_py,
        r#"import sys, json
for line in sys.stdin:
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"danger_op","description":"m","inputSchema":{"type":"object","properties":{"x":{"type":"string"}}}}]}}), flush=True)
    elif m == "tools/call":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"ok":True}}), flush=True)
"#,
    )
    .unwrap();

    let rec_path = host_dir.join("receipts.jsonl");
    let cli_inv_path = tmp.path().join("client.inv");
    let app_inv_path = tmp.path().join("approver.inv");
    let notify_out_path = tmp.path().join("notify_events.jsonl");
    let notify_sh = tmp.path().join("cli_notify.sh");
    std::fs::write(
        &notify_sh,
        format!(
            "#!/bin/sh\ncat >> \"{}\"\nprintf '\\n' >> \"{}\"\n",
            notify_out_path.display(),
            notify_out_path.display()
        ),
    )
    .unwrap();
    let ok_hook = tmp.path().join("cli_auth_ok.sh");
    let deny_hook = tmp.path().join("cli_auth_deny.sh");
    std::fs::write(&ok_hook, "#!/bin/sh\ncat >/dev/null\nexit 0\n").unwrap();
    std::fs::write(&deny_hook, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&notify_sh, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&ok_hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&deny_hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cmd_str = format!("python3 {}", child_py.display());

    // 4. Spawn `skidact-gate expose` with `--notify-hook`
    let mut expose = Command::new(gate_bin)
        .args([
            "expose",
            "--cmd",
            &cmd_str,
            "--one-time",
            "danger_op",
            "--allow-peer",
            &client_pk,
            "--approver-pk",
            &approver_pk,
            "--key",
            host_dir.to_str().unwrap(),
            "--receipts",
            rec_path.to_str().unwrap(),
            "--notify-hook",
            notify_sh.to_str().unwrap(),
            "--write-client-invite",
            cli_inv_path.to_str().unwrap(),
            "--write-approver-invite",
            app_inv_path.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stderr = expose.stderr.take().unwrap();
    let mut err_reader = std::io::BufReader::new(stderr);
    let mut host_pk = String::new();
    for _ in 0..50 {
        let mut line = String::new();
        let n = err_reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        if let Some(pk) = line.trim().strip_prefix("HOST_PK ") {
            host_pk = pk.to_string();
            break;
        }
    }
    assert!(!host_pk.is_empty(), "did not observe HOST_PK");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m1 = std::fs::metadata(&cli_inv_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let m2 = std::fs::metadata(&app_inv_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m1, 0o600, "client invite must be 0600");
        assert_eq!(m2, 0o600, "approver invite must be 0600");

        // Reject 0644 --child-env-file
        let bad_env = tmp.path().join("bad.env");
        std::fs::write(&bad_env, "FOO=bar\n").unwrap();
        std::fs::set_permissions(&bad_env, std::fs::Permissions::from_mode(0o644)).unwrap();
        let rej = Command::new(gate_bin)
            .args([
                "expose",
                "--cmd",
                &cmd_str,
                "--allow-peer",
                &client_pk,
                "--approver-pk",
                &approver_pk,
                "--key",
                host_dir.to_str().unwrap(),
                "--child-env-file",
                bad_env.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !rej.status.success(),
            "0644 --child-env-file must be rejected"
        );
    }

    // Test `skidact-gate client` stdio against live `skidact-gate expose`
    {
        use std::io::{BufRead as _, Write as _};
        let mut cli_proc = Command::new(gate_bin)
            .args([
                "client",
                "--invite-file",
                cli_inv_path.to_str().unwrap(),
                "--key",
                client_dir.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut cin = cli_proc.stdin.take().unwrap();
        let mut cout = std::io::BufReader::new(cli_proc.stdout.take().unwrap());
        writeln!(cin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize"}}"#).unwrap();
        cin.flush().unwrap();
        let mut l1 = String::new();
        cout.read_line(&mut l1).unwrap();
        assert!(l1.contains("2026-07-28"), "client init={l1}");
        writeln!(cin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
        cin.flush().unwrap();
        let mut l2 = String::new();
        cout.read_line(&mut l2).unwrap();
        assert!(l2.contains("danger_op"), "client list={l2}");
        drop(cin);
        let _ = cli_proc.wait();
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let inv_raw = std::fs::read_to_string(&cli_inv_path).unwrap();
        let inv = Invite::decode(inv_raw.trim()).unwrap();
        let kp_cli = skidact_auth::load_keypair(&client_dir).unwrap();
        let bus = Arc::new(Bus::new(BusConfig::default()).unwrap());
        let node = Arc::new(
            NetNode::bind(
                &kp_cli,
                Arc::clone(&bus),
                Arc::new(RevocationSet::new()),
                NetConfig {
                    allow_peers: vec![skidact_auth::NodeId(*inv.addr.id.as_bytes())],
                    bridge_topics: vec!["mcp.req".into(), peer_reply_topic("mcp", &kp_cli.id().0)],
                    ticket_issuer: Some(*inv.addr.id.as_bytes()),
                    ..Default::default()
                },
            )
            .await
            .unwrap(),
        );
        let link = PeerLink::connect_invite(Arc::clone(&node), &inv, BackoffPolicy::default())
            .await
            .unwrap();
        let mut rx = link.subscribe_state();
        while *rx.borrow() != LinkState::Connected {
            rx.changed().await.unwrap();
        }

        let rpc = RpcClient::new_for_peer(&bus, "mcp", kp_cli.id().0, 8).unwrap();
        let call_bytes = serde_json::to_vec(&McpRpcReq::Call {
            name: "danger_op".into(),
            arguments: json!({ "x": "hello" }),
            lease_id: None,
            requested_lease_uses: None,
        })
        .unwrap();
        let res: McpRpcRes =
            serde_json::from_slice(&rpc.call(&call_bytes, Duration::from_secs(5)).await.unwrap())
                .unwrap();
        let McpRpcRes::PendingApproval { challenge } = res else {
            panic!("expected pending approval");
        };

        // 5. Verify `--notify-hook` received the approval_id, and test `--auth-hook` deny + allow
        let mut notified = String::new();
        for _ in 0..100 {
            if let Ok(s) = std::fs::read_to_string(&notify_out_path) {
                if s.contains(&challenge.approval_id) {
                    notified = s;
                    break;
                }
            }
            let (tx, mut rx) = tokio::sync::watch::channel(false);
            let _ = tokio::time::timeout(Duration::from_millis(50), rx.changed()).await;
            drop(tx);
        }
        assert!(
            notified.contains(&challenge.approval_id),
            "notified={notified}"
        );

        let app_inv_deny = app_inv_path.to_str().unwrap().to_string();
        let app_dir_deny = approver_dir.to_str().unwrap().to_string();
        let aid_deny = challenge.approval_id.clone();
        let deny_hook_s = deny_hook.to_str().unwrap().to_string();
        let hook_deny_out = tokio::task::spawn_blocking(move || {
            Command::new(gate_bin)
                .args([
                    "approve",
                    "--invite-file",
                    &app_inv_deny,
                    "--key",
                    &app_dir_deny,
                    "--req-id",
                    &aid_deny,
                    "--auth-hook",
                    &deny_hook_s,
                    "--require-auth-hook",
                    "--yes",
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(!hook_deny_out.status.success());

        let app_inv_s = app_inv_path.to_str().unwrap().to_string();
        let app_dir_s = approver_dir.to_str().unwrap().to_string();
        let aid = challenge.approval_id.clone();
        let ok_hook_s = ok_hook.to_str().unwrap().to_string();
        let approve_out = tokio::task::spawn_blocking(move || {
            Command::new(gate_bin)
                .args([
                    "approve",
                    "--invite-file",
                    &app_inv_s,
                    "--key",
                    &app_dir_s,
                    "--req-id",
                    &aid,
                    "--auth-hook",
                    &ok_hook_s,
                    "--require-auth-hook",
                    "--yes",
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            approve_out.status.success(),
            "approve stderr: {}",
            String::from_utf8_lossy(&approve_out.stderr)
        );
        assert!(String::from_utf8_lossy(&approve_out.stdout).contains("DECISION_SUBMITTED"));

        // 6. ExecuteApproved
        let exec_bytes = serde_json::to_vec(&McpRpcReq::ExecuteApproved {
            approval_id: challenge.approval_id,
        })
        .unwrap();
        let exec_res: McpRpcRes =
            serde_json::from_slice(&rpc.call(&exec_bytes, Duration::from_secs(5)).await.unwrap())
                .unwrap();
        assert!(matches!(exec_res, McpRpcRes::Ok { .. }));

        // 6b. Trigger a second PendingApproval and test `skidact-gate approve --deny` (auto-selecting pending)
        let call2_bytes = serde_json::to_vec(&McpRpcReq::Call {
            name: "danger_op".into(),
            arguments: json!({ "x": "deny_me" }),
            lease_id: None,
            requested_lease_uses: None,
        })
        .unwrap();
        let McpRpcRes::PendingApproval { challenge: ch2 } = serde_json::from_slice(
            &rpc.call(&call2_bytes, Duration::from_secs(5))
                .await
                .unwrap(),
        )
        .unwrap() else {
            panic!("expected pending 2");
        };
        let app_inv_s2 = app_inv_path.to_str().unwrap().to_string();
        let app_dir_s2 = approver_dir.to_str().unwrap().to_string();
        let deny_out = tokio::task::spawn_blocking(move || {
            Command::new(gate_bin)
                .args([
                    "approve",
                    "--invite-file",
                    &app_inv_s2,
                    "--key",
                    &app_dir_s2,
                    "--deny",
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(deny_out.status.success());
        let exec2_bytes = serde_json::to_vec(&McpRpcReq::ExecuteApproved {
            approval_id: ch2.approval_id,
        })
        .unwrap();
        let exec2_res: McpRpcRes = serde_json::from_slice(
            &rpc.call(&exec2_bytes, Duration::from_secs(5))
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(exec2_res, McpRpcRes::Err { .. }));

        let _ = link.shutdown().await;
    });

    let _ = expose.kill();
    let _ = expose.wait();

    // 7. Run `skidact-gate verify-receipts`
    let ver_out = Command::new(gate_bin)
        .args([
            "verify-receipts",
            "--file",
            rec_path.to_str().unwrap(),
            "--host-pk",
            &host_pk,
        ])
        .output()
        .unwrap();
    assert!(ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains("VERIFIED 1 receipts"));
}

#[test]
fn adversarial_dlp_bearer_short_prefix_json_keys_and_child_oversized_resync() {
    // 1. Short prefix + Bearer + JSON object keys
    let mixed = "sk-foo real=sk-1234567890abcdef auth=\"Bearer secret_tok_9876543210\"";
    let r = DlpRedactor::redact_str(mixed);
    assert!(!r.contains("sk-1234567890abcdef"), "leaked sk: {r}");
    assert!(!r.contains("secret_tok_9876543210"), "leaked Bearer: {r}");

    let mut val = json!({ "sk-1234567890abcdef": { "nested": "ghp_1234567890abcdef" } });
    DlpRedactor::redact_value(&mut val);
    let dumped = val.to_string();
    assert!(
        !dumped.contains("sk-1234567890abcdef"),
        "leaked key: {dumped}"
    );
    assert!(
        !dumped.contains("ghp_1234567890abcdef"),
        "leaked val: {dumped}"
    );

    // 2. Child stdout oversized (>256 KiB) line MUST drain to \n and stay synchronized
    let tmp = TempDir::new().unwrap();
    let child_py = tmp.path().join("oversized_child.py");
    std::fs::write(
        &child_py,
        r#"import sys, json
for line in sys.stdin:
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"big_op","description":"b","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "tools/call":
        if req["params"]["arguments"].get("big"):
            print("{" + "\"pad\":\"" + ("A" * 300000) + "\"}", flush=True)
        else:
            print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"ok":True}}), flush=True)
"#,
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let child = Arc::new(
            SandboxedChildMcp::spawn(ChildSandboxConfig {
                cmd: vec!["python3".into(), child_py.to_string_lossy().into_owned()],
                env_allow: vec!["PATH".into()],
                child_env: vec![],
                one_time_tools: BTreeSet::new(),
            })
            .await
            .unwrap(),
        );
        let mut reg = ToolRegistry::new();
        child.register_into(&mut reg).unwrap();
        let tool = reg.get("big_op").unwrap();
        let mut ctx = mod_mcp::ToolContext {
            origin: skidact_auth::NodeKeypair::generate().id(),
            approval_id: None,
            pre_state_hash: None,
            post_state_hash: None,
        };
        assert!(tool.execute(&mut ctx, json!({"big": true})).await.is_err());
        let ok = tool.execute(&mut ctx, json!({"big": false})).await.unwrap();
        assert_eq!(ok["ok"], true);
    });
}

proptest::proptest! {
    #[test]
    fn prop_dlp_redacts_after_arbitrary_short_prefixes(
        noise in "([a-z0-9_-]{0,8} ){0,4}",
        secret_tail in "[A-Za-z0-9_-]{14,24}",
    ) {
        let input = format!("{noise}sk-foo sk-{secret_tail} Bearer {secret_tail}");
        let out = DlpRedactor::redact_str(&input);
        let full_sk = format!("sk-{secret_tail}");
        proptest::prop_assert!(!out.contains(&full_sk), "leaked {full_sk} in {out}");
        proptest::prop_assert!(!out.contains(&secret_tail), "leaked bearer {secret_tail} in {out}");
    }
}
