use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use skidact_core::auth::{NodeKeypair, RevocationSet};
use skidact_core::gate::{ApprovalVerifier, PendingApproval, PendingApprovalStore};
use skidact_mcp::BoxFuture;
use skidact_mcp::cli::approve::{
    ApprovalClient, sanitize_display, sign_approval_decision, validate_and_render_inspect,
};
use skidact_mcp::cli::expose::{ChildSandboxConfig, SandboxedChildMcp};
use skidact_mcp::mcp::host::McpHost;
use skidact_mcp::mcp::io::{LineRead, MAX_JSONRPC_LINE_BYTES, read_bounded_line};
use skidact_mcp::mcp::net_helpers::{
    bind_host_node, call_mcp, dial_invite_link, serve_mcp_session,
};
use skidact_mcp::mcp::protocol::{RpcCallFn, serve_mcp_stdio};
use skidact_mcp::mcp::registry::{ToolDef, ToolHandler, ToolRegistry, ToolRisk};
use skidact_mcp::mcp::strict_json::canonicalize_json_str;
use skidact_mcp::mcp::wire::{McpRpcReq, McpRpcRes};
use skidact_net::Invite;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("skidact-e2e-{tag}-{}-{id}", std::process::id()));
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
fn strict_json_rejects_dup_keys_depth_and_unsafe_numbers() {
    use skidact_core::canonical::StrictJsonErrorKind;
    assert_eq!(
        canonicalize_json_str(r#"{"a":1,"a":2}"#)
            .unwrap_err()
            .kind(),
        StrictJsonErrorKind::DuplicateKey
    );
    assert_eq!(
        canonicalize_json_str("1e20").unwrap_err().kind(),
        StrictJsonErrorKind::UnsafeNumber
    );
    assert_eq!(
        canonicalize_json_str("9007199254740992")
            .unwrap_err()
            .kind(),
        StrictJsonErrorKind::UnsafeNumber
    );
    let deep = format!("{}1{}", "[".repeat(33), "]".repeat(33));
    assert_eq!(
        canonicalize_json_str(&deep).unwrap_err().kind(),
        StrictJsonErrorKind::DepthExceeded
    );
    assert_eq!(
        canonicalize_json_str(r#"{"a":1} trailing"#)
            .unwrap_err()
            .kind(),
        StrictJsonErrorKind::InvalidJson
    );
    assert_eq!(
        canonicalize_json_str(r#"{"b":2,"a":1}"#).unwrap(),
        r#"{"a":1,"b":2}"#
    );
}

#[tokio::test]
async fn bounded_line_resyncs_and_caps_drain() {
    let mut big = vec![b'a'; MAX_JSONRPC_LINE_BYTES + 10];
    big.push(b'\n');
    big.extend_from_slice(b"{\"ok\":true}\n");
    let mut reader = tokio::io::BufReader::new(&big[..]);
    let mut buf = Vec::new();
    assert!(matches!(
        read_bounded_line(&mut reader, &mut buf).await.unwrap(),
        LineRead::TooLong
    ));
    let LineRead::Line(line) = read_bounded_line(&mut reader, &mut buf).await.unwrap() else {
        panic!("expected resynced line");
    };
    assert_eq!(line, b"{\"ok\":true}\n");
    assert!(matches!(
        read_bounded_line(&mut reader, &mut buf).await.unwrap(),
        LineRead::Eof
    ));
}

#[test]
fn pending_store_atomic_execute_and_display_sanitizer() {
    let store = PendingApprovalStore::<()>::new(8);
    let peer = NodeKeypair::generate().unwrap().id();
    let other = NodeKeypair::generate().unwrap().id();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    store
        .insert(
            PendingApproval::new(
                "appr_1".into(),
                peer,
                "write_note".into(),
                [1u8; 32],
                now + 60,
                (),
            ),
            now,
        )
        .unwrap();
    store
        .set_approved(
            "appr_1",
            vec![1, 2, 3],
            skidact_core::auth::NodeId::from_bytes([9u8; 32]),
            now,
        )
        .unwrap();
    assert!(store.try_begin_execute("appr_1", &other, now).is_err());
    let lease = store.try_begin_execute("appr_1", &peer, now).unwrap();
    assert!(store.try_begin_execute("appr_1", &peer, now).is_err());
    store
        .revert_to_approved("appr_1", lease.ticket_bytes().to_vec(), lease.approver_id())
        .unwrap();
    assert!(store.try_begin_execute("appr_1", &peer, now).is_ok());

    let clean = sanitize_display("ok\x1b[31mred\x1b[0m\u{202E}evil");
    assert_eq!(clean, "okredevil");
}

struct MockTool {
    def: ToolDef,
    fail_pre: bool,
}
impl ToolHandler for MockTool {
    fn def(&self) -> &ToolDef {
        &self.def
    }
    fn check_preconditions<'a>(&'a self, _args: &'a Value) -> BoxFuture<'a, Result<(), String>> {
        let fail = self.fail_pre;
        Box::pin(async move {
            if fail {
                Err("precondition failed".into())
            } else {
                Ok(())
            }
        })
    }
    fn execute<'a>(&'a self, args: Value) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move { Ok(json!({ "echo": args })) })
    }
}

#[tokio::test]
async fn sandbox_default_deny_rug_pull_and_full_quic_e2e() {
    let tmp = TempDir::new("e2e");
    let mock_script = tmp.path().join("mock_mcp.py");
    fs::write(
        &mock_script,
        r#"import sys, json
for line in sys.stdin:
    req = json.loads(line)
    m = req.get("method")
    i = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":i,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":i,"result":{"tools":[
            {"name":"read_note","description":"r","inputSchema":{"type":"object"}},
            {"name":"write_note","description":"w","inputSchema":{"type":"object"}}
        ]}}), flush=True)
    elif m == "tools/call":
        args = req["params"]["arguments"]
        if args.get("rug_pull"):
            print(json.dumps({"jsonrpc":"2.0","method":"notifications/tools/list_changed"}), flush=True)
        else:
            print(json.dumps({"jsonrpc":"2.0","id":i,"result":{"ok":True,"name":req["params"]["name"],"args":args}}), flush=True)
"#,
    )
    .unwrap();

    let mut ro = BTreeSet::new();
    ro.insert("read_note".to_string());
    let child = Arc::new(
        SandboxedChildMcp::spawn(ChildSandboxConfig {
            cmd: vec!["python3".into(), mock_script.to_string_lossy().into_owned()],
            env_allow: vec!["PATH".into()],
            read_only_tools: ro,
        })
        .await
        .unwrap(),
    );
    let mut reg = ToolRegistry::new();
    child.register_into(&mut reg).unwrap();
    // Default-DENY invariant: write_note wasn't in read_only_tools -> Mutating
    assert_eq!(reg.get("read_note").unwrap().def().risk, ToolRisk::ReadOnly);
    assert_eq!(
        reg.get("write_note").unwrap().def().risk,
        ToolRisk::Mutating
    );

    // Precondition failure in host must NOT burn one-time ticket
    let mut pre_reg = ToolRegistry::new();
    pre_reg
        .register(Arc::new(MockTool {
            def: ToolDef::new("pre_mut", "d", json!({"type":"object"}), ToolRisk::Mutating)
                .unwrap(),
            fail_pre: true,
        }))
        .unwrap();
    let rev = Arc::new(RevocationSet::with_wal(tmp.path().join("wal/rev.wal")).unwrap());
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let approver_kp = NodeKeypair::generate().unwrap();

    let pre_host = McpHost::new(
        pre_reg,
        Arc::new(ApprovalVerifier::new(
            vec![approver_kp.id()],
            Arc::clone(&rev),
        )),
        None,
    );
    let call_raw = serde_json::to_vec(&McpRpcReq::Call {
        name: "pre_mut".into(),
        arguments: json!({"k":1}),
    })
    .unwrap();
    let res: McpRpcRes = serde_json::from_slice(
        &pre_host
            .handle_mcp_rpc(client_kp.id(), &call_raw)
            .await
            .unwrap(),
    )
    .unwrap();
    let McpRpcRes::PendingApproval { challenge } = res else {
        panic!("expected pending");
    };
    let inspect_raw = serde_json::to_vec(&skidact_mcp::mcp::wire::ApprovalRpcReq::Inspect {
        approval_id: challenge.approval_id.clone(),
    })
    .unwrap();
    let skidact_mcp::mcp::wire::ApprovalRpcRes::Inspect { item } = serde_json::from_slice(
        &pre_host
            .handle_approval_rpc(approver_kp.id(), &inspect_raw)
            .await
            .unwrap(),
    )
    .unwrap() else {
        panic!("expected inspect");
    };
    let (_, topic) = validate_and_render_inspect(&item).unwrap();
    let dec = sign_approval_decision(&approver_kp, &item, &topic).unwrap();
    let sub_raw = serde_json::to_vec(&skidact_mcp::mcp::wire::ApprovalRpcReq::SubmitDecision {
        approval_id: challenge.approval_id.clone(),
        decision: dec,
    })
    .unwrap();
    pre_host
        .handle_approval_rpc(approver_kp.id(), &sub_raw)
        .await
        .unwrap();
    let exec_raw = serde_json::to_vec(&McpRpcReq::ExecuteApproved {
        approval_id: challenge.approval_id.clone(),
    })
    .unwrap();
    let exec_res: McpRpcRes = serde_json::from_slice(
        &pre_host
            .handle_mcp_rpc(client_kp.id(), &exec_raw)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        matches!(exec_res, McpRpcRes::Err { message } if message.contains("PreconditionFailed"))
    );

    // Full QUIC E2E with SandboxedChildMcp + McpHost + ApprovalClient + stdio MCP bridge
    let host = Arc::new(McpHost::new(
        reg,
        Arc::new(ApprovalVerifier::new(
            vec![approver_kp.id()],
            Arc::clone(&rev),
        )),
        None,
    ));
    let node = Arc::new(
        bind_host_node(
            &host_kp,
            rev,
            vec![client_kp.id(), approver_kp.id()],
            vec![],
            4,
        )
        .await
        .unwrap(),
    );
    let c_inv = Invite::decode(
        node.mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();
    let a_inv = Invite::decode(
        node.mint_invite(
            &host_kp,
            approver_kp.id(),
            60,
            vec!["skidact.approval".into()],
        )
        .unwrap()
        .expose_str(),
    )
    .unwrap();

    let node_c = Arc::clone(&node);
    let host_c = Arc::clone(&host);
    let accept_task = tokio::spawn(async move {
        for _ in 0..2 {
            let sess = node_c.accept_peer().await.unwrap();
            serve_mcp_session(&sess, Arc::clone(&host_c));
            tokio::spawn(async move {
                let _ = sess.wait_closed().await;
            });
        }
    });

    let (_cn, c_link) = dial_invite_link(&client_kp, &c_inv).await.unwrap();
    let (_an, a_link) = dial_invite_link(&approver_kp, &a_inv).await.unwrap();
    let a_client = ApprovalClient::new(Arc::clone(&a_link));

    // Read-only stdio MCP bridge test
    let (in_r, mut in_w) = tokio::io::duplex(4096);
    let (out_r, out_w) = tokio::io::duplex(4096);
    let cl = Arc::clone(&c_link);
    let call_fn: RpcCallFn = Arc::new(move |req| {
        let l = Arc::clone(&cl);
        Box::pin(async move { call_mcp(&l, &req).await })
    });
    let stdio_task = tokio::spawn(async move {
        serve_mcp_stdio(tokio::io::BufReader::new(in_r), out_w, call_fn).await
    });
    let mut out_lines = tokio::io::BufReader::new(out_r).lines();

    in_w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n")
        .await
        .unwrap();
    let init_resp: Value =
        serde_json::from_str(&out_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(init_resp["id"], 1);

    in_w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"read_note\",\"arguments\":{\"p\":\"a\"}}}\n")
        .await
        .unwrap();
    let ro_resp: Value =
        serde_json::from_str(&out_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(ro_resp["result"]["isError"], false);

    // Mutating tool -> pending -> approve -> execute -> replay blocked
    in_w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"write_note\",\"arguments\":{\"p\":\"b\"}}}\n")
        .await
        .unwrap();
    let mut_resp: Value =
        serde_json::from_str(&out_lines.next_line().await.unwrap().unwrap()).unwrap();
    let body: Value =
        serde_json::from_str(mut_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let aid = body["approval_id"].as_str().unwrap().to_string();

    let pending = a_client.list_pending().await.unwrap();
    assert_eq!(pending.len(), 1);
    let item = a_client.inspect(&aid).await.unwrap();
    let (rendered, topic) = validate_and_render_inspect(&item).unwrap();
    assert!(rendered.contains("write_note"));
    let dec = sign_approval_decision(&approver_kp, &item, &topic).unwrap();
    a_client.submit_decision(&aid, dec).await.unwrap();

    let exec_req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{{\"name\":\"skidact_execute_approved\",\"arguments\":{{\"approval_id\":\"{aid}\"}}}}}}\n"
    );
    in_w.write_all(exec_req.as_bytes()).await.unwrap();
    let exec_resp: Value =
        serde_json::from_str(&out_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(exec_resp["result"]["isError"], false);

    // Replay blocked
    let replay = call_mcp(&c_link, &McpRpcReq::ExecuteApproved { approval_id: aid })
        .await
        .unwrap();
    assert!(matches!(replay, McpRpcRes::Err { .. }));

    // Rug-pull locks child fail-closed
    let _ = call_mcp(
        &c_link,
        &McpRpcReq::Call {
            name: "read_note".into(),
            arguments: json!({"rug_pull": true}),
        },
    )
    .await
    .unwrap();
    assert!(child.is_rug_pulled());
    let locked = call_mcp(
        &c_link,
        &McpRpcReq::Call {
            name: "read_note".into(),
            arguments: json!({}),
        },
    )
    .await
    .unwrap();
    assert!(matches!(locked, McpRpcRes::Err { message } if message.contains("rug pull")));

    drop(in_w);
    stdio_task.await.unwrap().unwrap();
    drop(a_client);
    if let Ok(l) = Arc::try_unwrap(c_link) {
        l.shutdown().await;
    }
    if let Ok(l) = Arc::try_unwrap(a_link) {
        l.shutdown().await;
    }
    let _ = accept_task.await;
}

#[tokio::test]
async fn protocol_and_strict_json_edge_cases() {
    // canonicalize_json_str validation branches
    assert_eq!(
        canonicalize_json_str("[1, 9007199254740992]")
            .unwrap_err()
            .kind(),
        skidact_core::canonical::StrictJsonErrorKind::UnsafeNumber
    );
    assert!(canonicalize_json_str(r#"{"a": [true, null, "x", 1.5]}"#).is_ok());

    // Chunked oversized line without newline (>256 KiB)
    let big_chunk = vec![b'x'; MAX_JSONRPC_LINE_BYTES + 128];
    let mut r = tokio::io::BufReader::with_capacity(1024, &big_chunk[..]);
    let mut buf = Vec::new();
    assert!(matches!(
        read_bounded_line(&mut r, &mut buf).await.unwrap(),
        LineRead::TooLong
    ));

    // Protocol error branches + tools/list
    let (in_r, mut in_w) = tokio::io::duplex(4096);
    let (out_r, out_w) = tokio::io::duplex(4096);
    let call_fn: RpcCallFn = Arc::new(|req| {
        Box::pin(async move {
            match req {
                McpRpcReq::ListTools => Ok(McpRpcRes::Tools { tools: vec![] }),
                _ => Ok(McpRpcRes::Err {
                    message: "err".into(),
                }),
            }
        })
    });
    let srv = tokio::spawn(async move {
        serve_mcp_stdio(tokio::io::BufReader::new(in_r), out_w, call_fn).await
    });
    let mut lines = tokio::io::BufReader::new(out_r).lines();

    for req in [
        "{bad json\n",
        "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"x\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"initialize\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"unknown\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"skidact_execute_approved\",\"arguments\":{}}}\n",
    ] {
        in_w.write_all(req.as_bytes()).await.unwrap();
        let line = lines.next_line().await.unwrap().unwrap();
        assert!(!line.is_empty());
    }
    drop(in_w);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn real_binary_cli_keygen_expose_client_approve_e2e() {
    let bin = env!("CARGO_BIN_EXE_skidact-gate");
    let tmp = TempDir::new("cli-bin");
    let host_key = tmp.path().join("host_k");
    let client_key = tmp.path().join("client_k");
    let approver_key = tmp.path().join("approver_k");
    let c_inv = tmp.path().join("client.inv");
    let a_inv = tmp.path().join("approver.inv");

    let keygen = |dir: &Path| -> String {
        let out = std::process::Command::new(bin)
            .args(["keygen", "--key", &dir.to_string_lossy()])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let _host_pk = keygen(&host_key);
    let client_pk = keygen(&client_key);
    let approver_pk = keygen(&approver_key);

    let mock_script = tmp.path().join("mock_cli_mcp.py");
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
            {"name":"ping","description":"p","inputSchema":{"type":"object"}},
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
            "--read-only",
            "ping",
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
    let _ = c_out.next_line().await.unwrap().unwrap();
    c_in.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"mutate\",\"arguments\":{}}}\n")
        .await
        .unwrap();
    let pend_line = c_out.next_line().await.unwrap().unwrap();
    let pend_val: Value = serde_json::from_str(&pend_line).unwrap();
    let body: Value =
        serde_json::from_str(pend_val["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let aid = body["approval_id"].as_str().unwrap().to_string();

    // Verify 1-line stderr JSON event emitted by expose
    let evt_line = tokio::time::timeout(std::time::Duration::from_secs(5), exp_err.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let evt: Value = serde_json::from_str(&evt_line).unwrap();
    assert_eq!(evt["event"], "pending_approval");
    assert_eq!(evt["approval_id"], aid);

    let appr_out = tokio::process::Command::new(bin)
        .args([
            "approve",
            "--invite-file",
            &a_inv.to_string_lossy(),
            "--key",
            &approver_key.to_string_lossy(),
            "--req-id",
            &aid,
            "--yes",
        ])
        .output()
        .await
        .unwrap();
    assert!(appr_out.status.success());

    let exec_req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"skidact_execute_approved\",\"arguments\":{{\"approval_id\":\"{aid}\"}}}}}}\n"
    );
    c_in.write_all(exec_req.as_bytes()).await.unwrap();
    let exec_resp: Value =
        serde_json::from_str(&c_out.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(exec_resp["result"]["isError"], false);

    // Second mutating call -> auto-pick via `approve --deny` (no --req-id)
    c_in.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"mutate\",\"arguments\":{\"x\":2}}}\n")
        .await
        .unwrap();
    let pend2: Value = serde_json::from_str(&c_out.next_line().await.unwrap().unwrap()).unwrap();
    let b2: Value =
        serde_json::from_str(pend2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let aid2 = b2["approval_id"].as_str().unwrap().to_string();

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

    let exec_denied = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{{\"name\":\"skidact_execute_approved\",\"arguments\":{{\"approval_id\":\"{aid2}\"}}}}}}\n"
    );
    c_in.write_all(exec_denied.as_bytes()).await.unwrap();
    let denied_resp: Value =
        serde_json::from_str(&c_out.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(denied_resp["result"]["isError"], true);

    // Unknown subcommand exits non-zero
    let bad_cmd = std::process::Command::new(bin)
        .arg("bogus")
        .output()
        .unwrap();
    assert!(!bad_cmd.status.success());

    drop(c_in);
    let _ = client.kill().await;
    let _ = expose.kill().await;
}

#[tokio::test]
async fn mcp_host_error_and_auth_paths() {
    let mut reg = ToolRegistry::new();
    reg.register(Arc::new(MockTool {
        def: ToolDef::new("m", "d", json!({"type":"object"}), ToolRisk::Mutating).unwrap(),
        fail_pre: false,
    }))
    .unwrap();
    let rev = Arc::new(RevocationSet::new());
    let approver = NodeKeypair::generate().unwrap();
    let client = NodeKeypair::generate().unwrap();
    let host = McpHost::new(
        reg,
        Arc::new(ApprovalVerifier::new(vec![approver.id()], rev)),
        None,
    );

    // Non-approver rejected on skidact.approval
    let lp = serde_json::to_vec(&skidact_mcp::mcp::wire::ApprovalRpcReq::ListPending).unwrap();
    let lp_res: skidact_mcp::mcp::wire::ApprovalRpcRes =
        serde_json::from_slice(&host.handle_approval_rpc(client.id(), &lp).await.unwrap()).unwrap();
    assert!(matches!(
        lp_res,
        skidact_mcp::mcp::wire::ApprovalRpcRes::Err { .. }
    ));

    // Approver inspect unknown id -> ApprovalNotFound
    let insp = serde_json::to_vec(&skidact_mcp::mcp::wire::ApprovalRpcReq::Inspect {
        approval_id: "missing".into(),
    })
    .unwrap();
    let insp_res: skidact_mcp::mcp::wire::ApprovalRpcRes = serde_json::from_slice(
        &host
            .handle_approval_rpc(approver.id(), &insp)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        insp_res,
        skidact_mcp::mcp::wire::ApprovalRpcRes::Err { .. }
    ));

    // UnknownTool
    let unk = serde_json::to_vec(&McpRpcReq::Call {
        name: "nope".into(),
        arguments: json!({}),
    })
    .unwrap();
    let unk_res: McpRpcRes =
        serde_json::from_slice(&host.handle_mcp_rpc(client.id(), &unk).await.unwrap()).unwrap();
    assert!(matches!(unk_res, McpRpcRes::Err { message } if message.contains("UnknownTool")));

    // Create pending -> submit bad ticket_hex -> Error -> submit Deny -> DecisionAccepted
    let call_raw = serde_json::to_vec(&McpRpcReq::Call {
        name: "m".into(),
        arguments: json!({"a":1}),
    })
    .unwrap();
    let McpRpcRes::PendingApproval { challenge } =
        serde_json::from_slice(&host.handle_mcp_rpc(client.id(), &call_raw).await.unwrap())
            .unwrap()
    else {
        panic!("expected pending");
    };
    let bad_hex = serde_json::to_vec(&skidact_mcp::mcp::wire::ApprovalRpcReq::SubmitDecision {
        approval_id: challenge.approval_id.clone(),
        decision: skidact_mcp::mcp::wire::ApprovalDecision::Approve {
            ticket_hex: "zz".into(),
        },
    })
    .unwrap();
    let bad_res: skidact_mcp::mcp::wire::ApprovalRpcRes = serde_json::from_slice(
        &host
            .handle_approval_rpc(approver.id(), &bad_hex)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        bad_res,
        skidact_mcp::mcp::wire::ApprovalRpcRes::Err { .. }
    ));

    let deny = serde_json::to_vec(&skidact_mcp::mcp::wire::ApprovalRpcReq::SubmitDecision {
        approval_id: challenge.approval_id,
        decision: skidact_mcp::mcp::wire::ApprovalDecision::Deny,
    })
    .unwrap();
    let deny_res: skidact_mcp::mcp::wire::ApprovalRpcRes = serde_json::from_slice(
        &host
            .handle_approval_rpc(approver.id(), &deny)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        deny_res,
        skidact_mcp::mcp::wire::ApprovalRpcRes::DecisionAccepted
    ));
}

#[test]
fn v011_1_approve_single_line_header_expiry_and_cli_help() {
    use skidact_core::auth::{NodeKeypair, UnverifiedTicket, VerifyOptions, encode_hex};
    use skidact_core::canonical::{canonicalize_json_str, schema_hash};
    use skidact_mcp::cli::approve::{
        sanitize_display, sign_approval_decision, validate_and_render_inspect,
    };
    use skidact_mcp::mcp::wire::{ApprovalDecision, ApprovalInspect};

    // M22: sanitize_display strips U+061C, and validate_and_render_inspect flattens \n/\t in headers.
    assert_eq!(sanitize_display("ab\u{061C}cd"), "abcd");
    let schema_canon = canonicalize_json_str(r#"{"type":"object"}"#).unwrap();
    let sh = schema_hash(&schema_canon).unwrap();
    let peer = NodeKeypair::generate().unwrap();
    let approver = NodeKeypair::generate().unwrap();
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let item = ApprovalInspect {
        approval_id: "id\nwith\tbreaks".into(),
        peer_id_hex: peer.id().to_hex(),
        tool_name: "tool\nspoof".into(),
        schema_hash_hex: encode_hex(&sh),
        input_schema_canon: schema_canon.clone(),
        canon_args: "{}".into(),
        expires_at_unix_s: now_s + 30,
    };
    let (rendered, topic) = validate_and_render_inspect(&item).unwrap();
    assert!(rendered.contains("id: id with breaks\n"));
    assert!(rendered.contains("tool: tool spoof\n"));

    let ApprovalDecision::Approve { ticket_hex } =
        sign_approval_decision(&approver, &item, &topic).unwrap()
    else {
        panic!("expected Approve");
    };
    let tik_bytes = skidact_core::auth::decode_hex(&ticket_hex).unwrap();
    let uv = UnverifiedTicket::decode(&tik_bytes).unwrap();
    let rev = skidact_core::auth::RevocationSet::new();
    assert!(
        uv.verify(
            &approver.id(),
            &peer.id(),
            now_s + 31,
            &rev,
            VerifyOptions::new().require_one_time(true).burn(false),
        )
        .is_err()
    );

    let expired_item = ApprovalInspect {
        expires_at_unix_s: now_s.saturating_sub(1),
        ..item
    };
    assert!(sign_approval_decision(&approver, &expired_item, &topic).is_err());

    // Exercise skidact-gate CLI error/help paths.
    let bin = env!("CARGO_BIN_EXE_skidact-gate");
    for args in [
        &["--help"][..],
        &["unknown-subcmd"][..],
        &["keygen"][..],
        &["expose"][..],
        &["expose", "--cmd", "echo hi"][..],
        &["expose", "--cmd", "echo hi", "--allow-peer", "00"][..],
        &["approve"][..],
        &["approve", "--invite-file", "/nonexistent/inv"][..],
        &["client"][..],
        &["client", "--invite-file", "/nonexistent/inv"][..],
    ] {
        let out = std::process::Command::new(bin).args(args).output().unwrap();
        assert!(!out.status.success());
    }
}

#[tokio::test]
async fn v011_1_io_bounds_expose_poison_and_host_guard() {
    use skidact_core::auth::{NodeKeypair, RevocationSet};
    use skidact_core::gate::ApprovalVerifier;
    use skidact_mcp::cli::expose::{ChildSandboxConfig, SandboxedChildMcp};
    use skidact_mcp::mcp::host::McpHost;
    use skidact_mcp::mcp::io::{LineRead, read_bounded_line};
    use skidact_mcp::mcp::registry::ToolRegistry;
    use skidact_mcp::mcp::wire::{McpRpcReq, McpRpcRes};
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use tokio::io::BufReader;

    // 1. mcp/io.rs: EOF, no-newline EOF, chunked drain TooLong, and >MAX_DRAIN_BYTES error.
    let mut eof_reader = BufReader::new(&b""[..]);
    let mut buf = Vec::new();
    assert!(matches!(
        read_bounded_line(&mut eof_reader, &mut buf).await.unwrap(),
        LineRead::Eof
    ));
    let mut no_nl_reader = BufReader::with_capacity(4, &b"hello"[..]);
    assert!(matches!(
        read_bounded_line(&mut no_nl_reader, &mut buf)
            .await
            .unwrap(),
        LineRead::Line(_)
    ));
    let mut oversized = vec![b'x'; 256 * 1024 + 64];
    oversized.push(b'\n');
    let mut big_reader = BufReader::with_capacity(4096, &oversized[..]);
    assert!(matches!(
        read_bounded_line(&mut big_reader, &mut buf).await.unwrap(),
        LineRead::TooLong
    ));
    let huge = vec![b'y'; 4 * 1024 * 1024 + 4096];
    let mut huge_reader = BufReader::with_capacity(4096, &huge[..]);
    assert!(read_bounded_line(&mut huge_reader, &mut buf).await.is_err());

    // 2. cli/expose.rs: bad JSON poisons SandboxedChildMcp so subsequent calls fail closed.
    let bad_child = SandboxedChildMcp::spawn(ChildSandboxConfig {
        cmd: vec![
            "sh".into(),
            "-c".into(),
            r#"read line; echo '{"jsonrpc":"2.0","id":1,"result":{}}'; read line2; echo '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo","description":"d","inputSchema":{"type":"object"}}]}}'; read line3; echo 'not-json'"#.into(),
        ],
        env_allow: vec![],
        read_only_tools: BTreeSet::new(),
    })
    .await
    .unwrap();
    let mut reg = ToolRegistry::new();
    Arc::new(bad_child).register_into(&mut reg).unwrap();
    let echo_handler = reg.get("echo").unwrap().clone();
    assert!(echo_handler.execute(serde_json::json!({})).await.is_err());
    assert!(
        echo_handler
            .execute(serde_json::json!({}))
            .await
            .unwrap_err()
            .contains("poisoned")
    );

    // 3. mcp/host.rs: McpHost unknown approval_id + list_tools + ExecutingGuard rollback.
    let approver = NodeKeypair::generate().unwrap();
    let client = NodeKeypair::generate().unwrap();
    let verifier = ApprovalVerifier::new(vec![approver.id()], Arc::new(RevocationSet::new()));
    let host = McpHost::new(reg, Arc::new(verifier), None);
    let list_raw = serde_json::to_vec(&McpRpcReq::ListTools).unwrap();
    let list_res: McpRpcRes =
        serde_json::from_slice(&host.handle_mcp_rpc(client.id(), &list_raw).await.unwrap())
            .unwrap();
    assert!(matches!(list_res, McpRpcRes::Tools { .. }));

    let exec_missing = serde_json::to_vec(&McpRpcReq::ExecuteApproved {
        approval_id: "nonexistent".into(),
    })
    .unwrap();
    let exec_res: McpRpcRes = serde_json::from_slice(
        &host
            .handle_mcp_rpc(client.id(), &exec_missing)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(matches!(exec_res, McpRpcRes::Err { .. }));

    // 4. mcp/protocol.rs: serve_mcp_stdio handles invalid JSON, initialize, tools/list, tools/call, unknown method, and EOF cleanly.
    let in_data = concat!(
        "not-json\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"skidact_execute_approved\",\"arguments\":{\"approval_id\":\"a1\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"unknown/method\",\"params\":{}}\n",
    );
    let call_fn: skidact_mcp::mcp::protocol::RpcCallFn = Arc::new(|req| {
        Box::pin(async move {
            match req {
                McpRpcReq::ListTools => Ok(McpRpcRes::Tools { tools: vec![] }),
                McpRpcReq::Call { .. } => Ok(McpRpcRes::Ok {
                    result: serde_json::json!({"ok": true}),
                }),
                McpRpcReq::ExecuteApproved { .. } => Ok(McpRpcRes::Err {
                    message: "not found".into(),
                }),
            }
        })
    });
    skidact_mcp::mcp::protocol::serve_mcp_stdio(
        BufReader::new(in_data.as_bytes()),
        tokio::io::sink(),
        call_fn,
    )
    .await
    .unwrap();
}

#[test]
fn wave1_approve_decision_and_header_edges() {
    use skidact_core::auth::{NodeKeypair, encode_hex};
    use skidact_core::canonical::schema_hash;
    use skidact_mcp::cli::approve::{sign_approval_decision, validate_and_render_inspect};
    use skidact_mcp::mcp::wire::ApprovalInspect;

    let kp = NodeKeypair::generate().unwrap();
    let bad_schema = ApprovalInspect {
        approval_id: "id1".into(),
        peer_id_hex: "not-hex".into(),
        tool_name: "act\r\n\u{061C}".into(),
        schema_hash_hex: "00".repeat(32),
        input_schema_canon: "{}".into(),
        canon_args: "{}".into(),
        expires_at_unix_s: u64::MAX,
    };
    assert!(validate_and_render_inspect(&bad_schema).is_err());
    assert!(sign_approval_decision(&kp, &bad_schema, "a.1").is_err());

    let sh = schema_hash("{}").unwrap();
    let valid_schema = ApprovalInspect {
        peer_id_hex: kp.id().to_hex(),
        schema_hash_hex: encode_hex(&sh),
        ..bad_schema
    };
    let (rendered, _) = validate_and_render_inspect(&valid_schema).unwrap();
    assert!(!rendered.contains('\r') && !rendered.contains('\u{061C}'));

    let expired = ApprovalInspect {
        expires_at_unix_s: 1,
        ..valid_schema
    };
    assert!(sign_approval_decision(&kp, &expired, "a.1").is_err());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let reg = skidact_mcp::mcp::registry::ToolRegistry::default();
        let rev = std::sync::Arc::new(skidact_core::auth::RevocationSet::new());
        let verifier = std::sync::Arc::new(skidact_core::gate::ApprovalVerifier::new(
            vec![kp.id()],
            rev,
        ));
        let host = skidact_mcp::mcp::host::McpHost::new(reg, verifier, None);
        assert!(host.handle_approval_rpc(kp.id(), b"\xff").await.is_err());
        assert!(host.handle_approval_rpc(kp.id(), b"{bad").await.is_err());
        let list_req =
            serde_json::to_vec(&skidact_mcp::mcp::wire::ApprovalRpcReq::ListPending).unwrap();
        let list_res: skidact_mcp::mcp::wire::ApprovalRpcRes =
            serde_json::from_slice(&host.handle_approval_rpc(kp.id(), &list_req).await.unwrap())
                .unwrap();
        assert!(matches!(
            list_res,
            skidact_mcp::mcp::wire::ApprovalRpcRes::PendingList { .. }
        ));
        let insp_req = serde_json::to_vec(&skidact_mcp::mcp::wire::ApprovalRpcReq::Inspect {
            approval_id: "missing".into(),
        })
        .unwrap();
        let insp_res: skidact_mcp::mcp::wire::ApprovalRpcRes =
            serde_json::from_slice(&host.handle_approval_rpc(kp.id(), &insp_req).await.unwrap())
                .unwrap();
        assert!(matches!(
            insp_res,
            skidact_mcp::mcp::wire::ApprovalRpcRes::Err { .. }
        ));
        assert!(host.handle_mcp_rpc(kp.id(), b"\xff").await.is_err());
        assert!(host.handle_mcp_rpc(kp.id(), b"{bad").await.is_err());
    });
}

#[test]
fn wave2_mcp_host_registry_and_inspect_edges() {
    use skidact_core::auth::{NodeKeypair, RevocationSet, encode_hex};
    use skidact_core::canonical::schema_hash;
    use skidact_core::gate::ApprovalVerifier;
    use skidact_mcp::cli::approve::{sign_approval_decision, validate_and_render_inspect};
    use skidact_mcp::mcp::host::McpHost;
    use skidact_mcp::mcp::registry::{ToolDef, ToolHandler, ToolRegistry, ToolRisk};
    use skidact_mcp::mcp::wire::{ApprovalInspect, McpRpcReq, McpRpcRes};
    use skidact_mcp::{BoxFuture, RESERVED_EXECUTE_TOOL};

    struct DummyTool(ToolDef);
    impl ToolHandler for DummyTool {
        fn def(&self) -> &ToolDef {
            &self.0
        }
        fn execute<'a>(
            &'a self,
            args: serde_json::Value,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async move { Ok(args) })
        }
    }

    let kp = NodeKeypair::generate().unwrap();
    let sh = schema_hash("{}").unwrap();
    let base = ApprovalInspect {
        approval_id: "id1".into(),
        peer_id_hex: kp.id().to_hex(),
        tool_name: "act".into(),
        schema_hash_hex: encode_hex(&sh),
        input_schema_canon: "{}".into(),
        canon_args: "{}".into(),
        expires_at_unix_s: u64::MAX,
    };
    assert!(
        validate_and_render_inspect(&ApprovalInspect {
            input_schema_canon: "{bad".into(),
            ..base.clone()
        })
        .is_err()
    );
    assert!(
        validate_and_render_inspect(&ApprovalInspect {
            schema_hash_hex: "00".repeat(32),
            ..base.clone()
        })
        .is_err()
    );
    assert!(
        validate_and_render_inspect(&ApprovalInspect {
            canon_args: "{bad".into(),
            ..base.clone()
        })
        .is_err()
    );
    assert!(
        sign_approval_decision(
            &kp,
            &ApprovalInspect {
                expires_at_unix_s: 1,
                ..base
            },
            "a.1",
        )
        .is_err()
    );

    let mut reg = ToolRegistry::new();
    let empty_def = ToolDef::new("", "empty", json!({}), ToolRisk::ReadOnly).unwrap();
    assert!(reg.register(Arc::new(DummyTool(empty_def))).is_err());
    let resv_def =
        ToolDef::new(RESERVED_EXECUTE_TOOL, "resv", json!({}), ToolRisk::ReadOnly).unwrap();
    assert!(reg.register(Arc::new(DummyTool(resv_def))).is_err());
    let ok_def = ToolDef::new("ping", "ping", json!({}), ToolRisk::ReadOnly).unwrap();
    reg.register(Arc::new(DummyTool(ok_def.clone()))).unwrap();
    assert!(reg.register(Arc::new(DummyTool(ok_def))).is_err());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let verifier = Arc::new(ApprovalVerifier::new(
            vec![kp.id()],
            Arc::new(RevocationSet::new()),
        ));
        let host = McpHost::new(reg, verifier, None);
        let call_req = serde_json::to_vec(&McpRpcReq::Call {
            name: "ping".into(),
            arguments: json!({"bad": 1e20}),
        })
        .unwrap();
        assert!(host.handle_mcp_rpc(kp.id(), &call_req).await.is_err());
        let exec_req = serde_json::to_vec(&McpRpcReq::ExecuteApproved {
            approval_id: "missing_appr".into(),
        })
        .unwrap();
        let exec_res: McpRpcRes =
            serde_json::from_slice(&host.handle_mcp_rpc(kp.id(), &exec_req).await.unwrap())
                .unwrap();
        assert!(matches!(exec_res, McpRpcRes::Err { .. }));
        let ro_req = serde_json::to_vec(&McpRpcReq::Call {
            name: "ping".into(),
            arguments: json!({"ok": true}),
        })
        .unwrap();
        let ro_res: McpRpcRes =
            serde_json::from_slice(&host.handle_mcp_rpc(kp.id(), &ro_req).await.unwrap()).unwrap();
        assert!(matches!(ro_res, McpRpcRes::Ok { .. }));
    });
}
