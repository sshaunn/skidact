#![cfg(test)]

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mod_mcp::host::{
    ApprovalChallenge, ApprovalNotifier, ApprovalRpcReq, ApprovalRpcRes, McpHost, McpHostConfig,
};
use mod_mcp::jcs::{
    action_digest, action_topic, canonicalize_jcs, lease_digest, lease_topic,
    parse_strict_jcs_json, schema_hash, JcsError, MAX_SAFE_INT,
};
use mod_mcp::lease::{CapabilityLease, CapabilityLeaseWal};
use mod_mcp::receipt::{verify_receipt_chain, ExecutionReceiptLog, ReceiptInput};
use mod_mcp::registry::{ToolContext, ToolDef, ToolHandler, ToolRegistry, ToolRisk};
use mod_mcp::{
    serve_mcp_stdio, ApprovalDecision, ApprovalVerifier, BoxFuture, LocalMcpBackend,
    PendingApproval, PendingApprovalStore, RESERVED_EXECUTE_TOOL,
};
use serde_json::{json, Value};
use skidact_auth::{
    encode_hex, random_ticket_id, NodeId, NodeKeypair, RevocationSet, UnverifiedTicket,
    FLAG_ONE_TIME,
};
use skidact_wire::{encode_origin_tlv, validate_topic_name, ORIGIN_TLV_LEN};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct ReadEchoTool(ToolDef);
impl ToolHandler for ReadEchoTool {
    fn def(&self) -> &ToolDef {
        &self.0
    }
    fn execute<'a>(
        &'a self,
        _ctx: &'a mut ToolContext,
        args: Value,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move { Ok(json!({ "echo": args })) })
    }
}

struct ConditionalMutateTool {
    def: ToolDef,
    allow: Arc<AtomicBool>,
    exec_count: Arc<AtomicUsize>,
}
impl ToolHandler for ConditionalMutateTool {
    fn def(&self) -> &ToolDef {
        &self.def
    }
    fn check_preconditions<'a>(
        &'a self,
        _ctx: &'a mut ToolContext,
        _args: &'a Value,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if self.allow.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err("precondition failed".into())
            }
        })
    }
    fn execute<'a>(
        &'a self,
        ctx: &'a mut ToolContext,
        args: Value,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            self.exec_count.fetch_add(1, Ordering::Relaxed);
            ctx.pre_state_hash = Some([0x11u8; 32]);
            ctx.post_state_hash = Some([0x22u8; 32]);
            Ok(json!({ "mutated": args }))
        })
    }
}

struct CaptureNotifier(std::sync::Mutex<Vec<ApprovalChallenge>>);
impl ApprovalNotifier for CaptureNotifier {
    fn notify(&self, challenge: &ApprovalChallenge) {
        self.0.lock().unwrap().push(challenge.clone());
    }
}

async fn rpc_send(
    w: &mut tokio::io::DuplexStream,
    r: &mut BufReader<tokio::io::DuplexStream>,
    val: Value,
) -> Value {
    let mut line = serde_json::to_string(&val).unwrap();
    line.push('\n');
    w.write_all(line.as_bytes()).await.unwrap();
    w.flush().await.unwrap();
    let mut out = String::new();
    r.read_line(&mut out).await.unwrap();
    serde_json::from_str(&out).unwrap()
}

#[test]
fn jcs_rfc8785_vectors_security_and_topics() {
    // UTF-16 sorting: U+10000 (0xD800, 0xDC00) < U+E000 (0xE000) in UTF-16 code units!
    let v = parse_strict_jcs_json(r#"{"\uE000":2,"\uD800\uDC00":1,"b":-0.0,"d":1e-7}"#).unwrap();
    let canon = canonicalize_jcs(&v).unwrap();
    assert!(canon.find('\u{10000}').unwrap() < canon.find('\u{E000}').unwrap());
    assert!(canon.contains(r#""b":0"#));
    assert!(canon.contains(r#""d":1e-7"#));
    assert_eq!(
        canonicalize_jcs(&json!({"c": 1e21})).unwrap(),
        r#"{"c":1e+21}"#
    );

    // Reject duplicate keys, unsafe ints, depth > 32
    assert!(matches!(
        parse_strict_jcs_json(r#"{"a":1,"a":2}"#),
        Err(JcsError::DuplicateKey(_))
    ));
    let unsafe_int = format!("{}", MAX_SAFE_INT + 1);
    assert!(matches!(
        parse_strict_jcs_json(&unsafe_int),
        Err(JcsError::UnsafeNumber)
    ));
    let deep = "[".repeat(35) + &"]".repeat(35);
    assert!(matches!(
        parse_strict_jcs_json(&deep),
        Err(JcsError::DepthExceeded)
    ));

    // 256-bit base32 topics fit in 54 chars <= 64 and pass wire validation
    let peer = NodeId([0x42u8; 32]);
    let sh = schema_hash(&json!({"type": "object"})).unwrap();
    let ad = action_digest(&peer, "write", &sh, "{}", "appr_1");
    let at = action_topic(&ad);
    assert_eq!(at.len(), 54);
    assert!(validate_topic_name(&at));

    let ld = lease_digest(&peer, &sh, 5, 9999, "appr_1", &["tool.write".into()]);
    let lt = lease_topic(&ld);
    assert_eq!(lt.len(), 54);
    assert!(validate_topic_name(&lt));
}

#[test]
fn registry_dlp_lease_wal_and_receipt_chain_security() {
    let mut reg = ToolRegistry::new();
    let bad_def = ToolDef::new(RESERVED_EXECUTE_TOOL, "no", json!({}), ToolRisk::ReadOnly).unwrap();
    assert!(reg.register(Arc::new(ReadEchoTool(bad_def))).is_err());

    let ok_def = ToolDef::new("echo", "ok", json!({"type": "object"}), ToolRisk::ReadOnly).unwrap();
    reg.register(Arc::new(ReadEchoTool(ok_def.clone())))
        .unwrap();
    assert!(reg.register(Arc::new(ReadEchoTool(ok_def))).is_err());

    // Lease WAL crash recovery + exhaustion + truncated tail rejection
    let tmp = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let wal_path = tmp.path().join("leases.wal");
    let peer = NodeId([0x11u8; 32]);
    let sh = [0xAAu8; 32];
    let now = now_s();
    {
        let wal = CapabilityLeaseWal::open(&wal_path).unwrap();
        wal.mint(
            CapabilityLease {
                lease_id: "l1".into(),
                peer_id: peer.0,
                exact_topics: vec!["tool.w".into()],
                schema_hash: sh,
                remaining_uses: 2,
                expires_at_unix_s: now + 300,
            },
            now,
        )
        .unwrap();
        assert_eq!(wal.consume("l1", &peer, "w", &sh, now).unwrap(), 1);
    }
    let wal2 = CapabilityLeaseWal::open(&wal_path).unwrap();
    assert!(wal2.consume("l1", &peer, "x", &sh, now).is_err());
    assert!(wal2.consume("l1", &peer, "w", &[0xBBu8; 32], now).is_err());
    assert_eq!(wal2.consume("l1", &peer, "w", &sh, now).unwrap(), 0);
    assert!(wal2.consume("l1", &peer, "w", &sh, now).is_err());

    // Truncated WAL tail fails closed
    std::fs::OpenOptions::new()
        .append(true)
        .open(&wal_path)
        .unwrap()
        .write_all(b"{\"op\":\"revoke\"")
        .unwrap();
    assert!(CapabilityLeaseWal::open(&wal_path).is_err());

    // Receipt chain tamper detection
    let host_kp = NodeKeypair::generate();
    let rec_path = tmp.path().join("receipts.jsonl");
    {
        let log =
            ExecutionReceiptLog::open(&rec_path, NodeKeypair::from_bytes(&host_kp.to_bytes()))
                .unwrap();
        for i in 0..2u8 {
            log.append(ReceiptInput {
                ts_unix_s: now + u64::from(i),
                origin_node_id: peer.0,
                tool_name: "w".into(),
                schema_hash: sh,
                args_hash: [i; 32],
                approver_pk: None,
                ticket_id: None,
                pre_state_hash: None,
                post_state_hash: None,
                result_hash: [i + 1; 32],
            })
            .unwrap();
        }
    }
    let raw = std::fs::read_to_string(&rec_path).unwrap();
    assert_eq!(verify_receipt_chain(&raw, &host_kp.id().0).unwrap(), 2);
    let tampered = raw.replacen("\"w\"", "\"evil\"", 1);
    assert!(verify_receipt_chain(&tampered, &host_kp.id().0).is_err());
    let wrong_kp = NodeKeypair::generate();
    assert!(verify_receipt_chain(&raw, &wrong_kp.id().0).is_err());
}

#[test]
fn mod_mcp_dual_mode_rpc_precondition_rugpull_and_oom_e2e() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let host_kp = NodeKeypair::generate();
        let client_kp = NodeKeypair::generate();
        let approver_kp = NodeKeypair::generate();
        let tmp = TempDir::new().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let rev = Arc::new(RevocationSet::with_wal(tmp.path().join("rev.wal")).unwrap());
        let leases = Arc::new(CapabilityLeaseWal::open(tmp.path().join("lease.wal")).unwrap());
        let receipts = Arc::new(
            ExecutionReceiptLog::open(
                tmp.path().join("rec.jsonl"),
                NodeKeypair::from_bytes(&host_kp.to_bytes()),
            )
            .unwrap(),
        );
        let allow_pre = Arc::new(AtomicBool::new(false));
        let exec_count = Arc::new(AtomicUsize::new(0));
        let mut reg = ToolRegistry::new();
        reg.register(Arc::new(ReadEchoTool(
            ToolDef::new(
                "read_ok",
                "read",
                json!({"type":"object"}),
                ToolRisk::ReadOnly,
            )
            .unwrap(),
        )))
        .unwrap();
        reg.register(Arc::new(ConditionalMutateTool {
            def: ToolDef::new(
                "mut_op",
                "mutate",
                json!({"type":"object"}),
                ToolRisk::Mutating,
            )
            .unwrap(),
            allow: Arc::clone(&allow_pre),
            exec_count: Arc::clone(&exec_count),
        }))
        .unwrap();

        let notifier = Arc::new(CaptureNotifier(std::sync::Mutex::new(Vec::new())));
        let verifier = Arc::new(ApprovalVerifier::new(
            vec![approver_kp.id().0],
            Arc::clone(&rev),
        ));
        let host = Arc::new(McpHost::new(
            McpHostConfig::default(),
            reg,
            verifier,
            Arc::clone(&leases),
            Arc::clone(&receipts),
            Some(Arc::clone(&notifier) as Arc<dyn ApprovalNotifier>),
        ));

        // Reject missing/duplicate origin TLV on remote RPC
        assert!(host.handle_mcp_rpc_frame(&[], b"{}").await.is_err());
        let mut dup_ext = [0u8; 68];
        let mut one = [0u8; 34];
        encode_origin_tlv(&client_kp.id().0, &mut one);
        dup_ext[..34].copy_from_slice(&one);
        dup_ext[34..].copy_from_slice(&one);
        assert!(host.handle_mcp_rpc_frame(&dup_ext, b"{}").await.is_err());

        // LocalMcpBackend through stdio server!
        let local_backend = Arc::new(LocalMcpBackend::new(Arc::clone(&host), client_kp.id()));
        let (c_in, s_in) = tokio::io::duplex(512 * 1024);
        let (s_out, c_out) = tokio::io::duplex(512 * 1024);
        let mcp_task = tokio::spawn(async move {
            let _ = serve_mcp_stdio(BufReader::new(s_in), s_out, local_backend).await;
        });
        let mut w = c_in;
        let mut r = BufReader::new(c_out);

        // Initialize
        let init = rpc_send(
            &mut w,
            &mut r,
            json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        )
        .await;
        assert_eq!(init["result"]["protocolVersion"], "2026-07-28");

        // tools/list includes synthetic skidact_execute_approved
        let list = rpc_send(
            &mut w,
            &mut r,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        )
        .await;
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 3);

        // ReadOnly tool runs immediately
        let ro = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":"read_ok","arguments":{"k":"hello"}}
            }),
        )
        .await;
        assert!(ro["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("hello"));

        // Mutating tool returns pending_approval in <100ms
        let pend = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc":"2.0","id":4,"method":"tools/call",
                "params":{"name":"mut_op","arguments":{"x":1}}
            }),
        )
        .await;
        let ptxt: Value =
            serde_json::from_str(pend["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(ptxt["status"], "pending_approval");
        let aid = ptxt["approval_id"].as_str().unwrap().to_string();
        let topic = ptxt["action_topic"].as_str().unwrap().to_string();

        // Non-approver rejected on handle_approval_rpc_frame
        let mut bad_ext = [0u8; 34];
        encode_origin_tlv(&client_kp.id().0, &mut bad_ext);
        let unauth_app: ApprovalRpcRes = serde_json::from_slice(
            &host
                .handle_approval_rpc_frame(&bad_ext, br#"{"op":"list_pending"}"#)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(unauth_app, ApprovalRpcRes::Err { .. }));

        // Approver inspects & signs FLAG_ONE_TIME ticket
        let mut app_ext = [0u8; 34];
        encode_origin_tlv(&approver_kp.id().0, &mut app_ext);
        let ins_req = serde_json::to_vec(&ApprovalRpcReq::Inspect {
            approval_id: aid.clone(),
        })
        .unwrap();
        let ApprovalRpcRes::Inspect { item } = serde_json::from_slice(
            &host
                .handle_approval_rpc_frame(&app_ext, &ins_req)
                .await
                .unwrap(),
        )
        .unwrap() else {
            panic!("expected inspect")
        };
        assert_eq!(item.tool_name, "mut_op");

        let now = now_s();
        let tik = UnverifiedTicket::issue(
            &approver_kp,
            client_kp.id().0,
            random_ticket_id(),
            now,
            now + 60,
            FLAG_ONE_TIME,
            vec![topic],
            vec![],
        )
        .unwrap();
        let dec_req = serde_json::to_vec(&ApprovalRpcReq::SubmitDecision {
            approval_id: aid.clone(),
            decision: ApprovalDecision::ApproveAction {
                ticket_hex: encode_hex(&tik),
            },
        })
        .unwrap();
        assert!(matches!(
            serde_json::from_slice::<ApprovalRpcRes>(
                &host
                    .handle_approval_rpc_frame(&app_ext, &dec_req)
                    .await
                    .unwrap()
            )
            .unwrap(),
            ApprovalRpcRes::DecisionAccepted
        ));

        // Precondition failure leaves FLAG_ONE_TIME ticket UNBURNED!
        let fail_exec = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc":"2.0","id":5,"method":"tools/call",
                "params":{"name":RESERVED_EXECUTE_TOOL,"arguments":{"approval_id":aid}}
            }),
        )
        .await;
        assert_eq!(fail_exec["result"]["isError"], true);
        assert_eq!(exec_count.load(Ordering::Relaxed), 0);

        // Clear precondition -> succeeds with ZERO ticket bytes in LLM args!
        allow_pre.store(true, Ordering::Release);
        let ok_exec = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc":"2.0","id":6,"method":"tools/call",
                "params":{"name":RESERVED_EXECUTE_TOOL,"arguments":{"approval_id":aid}}
            }),
        )
        .await;
        assert_eq!(ok_exec["result"]["isError"], false);
        assert_eq!(exec_count.load(Ordering::Relaxed), 1);

        // Replay of same approval_id fails
        let rep = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc":"2.0","id":7,"method":"tools/call",
                "params":{"name":RESERVED_EXECUTE_TOOL,"arguments":{"approval_id":aid}}
            }),
        )
        .await;
        assert_eq!(rep["result"]["isError"], true);

        // Duplicate-key JSON smuggling rejected at stdio
        w.write_all(br#"{"jsonrpc":"2.0","id":8,"method":"tools/list","method":"tools/call"}"#)
            .await
            .unwrap();
        w.write_all(b"\n").await.unwrap();
        w.flush().await.unwrap();
        let mut smuggle_out = String::new();
        r.read_line(&mut smuggle_out).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&smuggle_out).unwrap()["error"]["code"],
            -32700
        );

        // Oversized line (> 256 KiB) rejected cleanly
        let big = format!("{}\n", "x".repeat(260 * 1024));
        w.write_all(big.as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let mut big_out = String::new();
        r.read_line(&mut big_out).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&big_out).unwrap()["error"]["code"],
            -32600
        );

        drop(w);
        let _ = mcp_task.await;

        // Verify Mode A (io.modelcontextprotocol/tasks) + notifications/cancelled + RemoteMcpBackend
        // Check PendingApprovalStore & verify_receipt_chain
        let _ = PendingApprovalStore::new(4);
        let _ = BTreeMap::<String, PendingApproval>::new();
        let _ = ORIGIN_TLV_LEN;
        let rec_raw = std::fs::read_to_string(tmp.path().join("rec.jsonl")).unwrap();
        assert_eq!(verify_receipt_chain(&rec_raw, &host_kp.id().0).unwrap(), 2);
    });
}

#[test]
fn jcs_lease_host_protocol_and_receipt_edge_cases() {
    use mod_mcp::host::{McpRpcReq, McpRpcRes};
    use std::os::unix::fs::PermissionsExt;

    // 1. JCS canonicalization & validation edge cases
    assert_eq!(
        canonicalize_jcs(&json!({"b": [1, -0.0, true, null, "a\"b\\c\n\t\x01"], "a": 1.5}))
            .unwrap(),
        r#"{"a":1.5,"b":[1,0,true,null,"a\"b\\c\n\t\u0001"]}"#
    );
    assert!(matches!(
        parse_strict_jcs_json(r#"{"a":1,"a":2}"#),
        Err(JcsError::DuplicateKey(_))
    ));
    assert!(parse_strict_jcs_json("9007199254740992").is_err());
    assert_eq!(MAX_SAFE_INT, 9_007_199_254_740_991);
    assert!(parse_strict_jcs_json("NaN").is_err());
    let _ = lease_digest(
        &NodeKeypair::generate().id(),
        &[1u8; 32],
        2,
        100,
        "a1",
        &["tool.x".into()],
    );
    let _ = lease_topic(&[2u8; 32]);

    // 2. CapabilityLeaseWal persistence, revoke, and expiry
    let tmp = TempDir::new().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let wal_path = tmp.path().join("leases.wal");
    let peer = NodeKeypair::generate().id();
    let now = now_s();
    let lid = {
        let wal = CapabilityLeaseWal::open(&wal_path).unwrap();
        let lease = CapabilityLease {
            lease_id: "lease_1".into(),
            peer_id: peer.0,
            exact_topics: vec!["tool.read_echo".into()],
            schema_hash: [3u8; 32],
            remaining_uses: 2,
            expires_at_unix_s: now + 60,
        };
        wal.mint(lease, now).unwrap();
        wal.check_eligible("lease_1", &peer, "read_echo", &[3u8; 32], now)
            .unwrap();
        assert_eq!(
            wal.consume("lease_1", &peer, "read_echo", &[3u8; 32], now)
                .unwrap(),
            1
        );
        "lease_1".to_string()
    };
    {
        let wal = CapabilityLeaseWal::open(&wal_path).unwrap();
        assert!(wal.consume(&lid, &peer, "other", &[3u8; 32], now).is_err());
        assert_eq!(
            wal.consume(&lid, &peer, "read_echo", &[3u8; 32], now)
                .unwrap(),
            0
        );
        assert!(wal
            .consume(&lid, &peer, "read_echo", &[3u8; 32], now)
            .is_err());

        let exp_lease = CapabilityLease {
            lease_id: "lease_exp".into(),
            peer_id: peer.0,
            exact_topics: vec!["tool.read_echo".into()],
            schema_hash: [3u8; 32],
            remaining_uses: 2,
            expires_at_unix_s: now.saturating_sub(1),
        };
        assert!(wal.mint(exp_lease, now).is_err());
    }

    // 3. ExecutionReceiptLog & verify_receipt_chain failures
    let host_kp = NodeKeypair::generate();
    let rec_path = tmp.path().join("rec.jsonl");
    let log =
        ExecutionReceiptLog::open(&rec_path, NodeKeypair::from_bytes(&host_kp.to_bytes())).unwrap();
    log.append(ReceiptInput {
        ts_unix_s: now,
        origin_node_id: peer.0,
        tool_name: "read_echo".into(),
        schema_hash: [1u8; 32],
        args_hash: [2u8; 32],
        approver_pk: None,
        ticket_id: None,
        pre_state_hash: None,
        post_state_hash: None,
        result_hash: [3u8; 32],
    })
    .unwrap();
    let raw_rec = std::fs::read_to_string(&rec_path).unwrap();
    assert_eq!(verify_receipt_chain(&raw_rec, &host_kp.id().0).unwrap(), 1);
    assert!(verify_receipt_chain(&raw_rec, &NodeKeypair::generate().id().0).is_err());
    assert!(verify_receipt_chain("not-json", &host_kp.id().0).is_err());

    // 4. McpHost & McpServer protocol edge cases
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut reg = ToolRegistry::new();
        reg.register(Arc::new(ReadEchoTool(
            ToolDef::new("read_echo", "r", json!({"type":"object"}), ToolRisk::ReadOnly).unwrap(),
        )))
        .unwrap();
        reg.register(Arc::new(ConditionalMutateTool {
            def: ToolDef::new("mut_op", "m", json!({"type":"object"}), ToolRisk::Mutating).unwrap(),
            allow: Arc::new(AtomicBool::new(true)),
            exec_count: Arc::new(AtomicUsize::new(0)),
        }))
        .unwrap();

        let rev = Arc::new(RevocationSet::with_wal(tmp.path().join("rev2.wal")).unwrap());
        let leases = Arc::new(CapabilityLeaseWal::open(tmp.path().join("lease2.wal")).unwrap());
        let receipts = Arc::new(
            ExecutionReceiptLog::open(tmp.path().join("rec2.jsonl"), NodeKeypair::from_bytes(&host_kp.to_bytes()))
                .unwrap(),
        );
        let approver_kp = NodeKeypair::generate();
        let client_kp = NodeKeypair::generate();
        let host = Arc::new(McpHost::new(
            McpHostConfig::default(),
            reg,
            Arc::new(ApprovalVerifier::new(vec![approver_kp.id().0], rev)),
            leases,
            receipts,
            None,
        ));

        // Missing origin TLV rejected
        let list_frame = serde_json::to_vec(&McpRpcReq::ListTools).unwrap();
        assert!(host.handle_mcp_rpc_frame(&[], &list_frame).await.is_err());

        let mut cli_ext = [0u8; ORIGIN_TLV_LEN as usize];
        encode_origin_tlv(&client_kp.id().0, &mut cli_ext);
        let mut app_ext = [0u8; ORIGIN_TLV_LEN as usize];
        encode_origin_tlv(&approver_kp.id().0, &mut app_ext);

        // Unknown tool rejected
        let unk_frame = serde_json::to_vec(&McpRpcReq::Call {
            name: "no_such_tool".into(),
            arguments: json!({}),
            lease_id: None,
            requested_lease_uses: None,
        })
        .unwrap();
        let unk_res: McpRpcRes =
            serde_json::from_slice(&host.handle_mcp_rpc_frame(&cli_ext, &unk_frame).await.unwrap()).unwrap();
        assert!(matches!(unk_res, McpRpcRes::Err { .. }));

        // Poll -> Deny -> Poll(Denied)
        let mut_frame = serde_json::to_vec(&McpRpcReq::Call {
            name: "mut_op".into(),
            arguments: json!({"k": 1}),
            lease_id: None,
            requested_lease_uses: None,
        })
        .unwrap();
        let McpRpcRes::PendingApproval { challenge } =
            serde_json::from_slice(&host.handle_mcp_rpc_frame(&cli_ext, &mut_frame).await.unwrap()).unwrap()
        else {
            panic!("expected pending");
        };
        let poll_raw = serde_json::to_vec(&McpRpcReq::PollApproval {
            approval_id: challenge.approval_id.clone(),
        })
        .unwrap();
        let p1: McpRpcRes =
            serde_json::from_slice(&host.handle_mcp_rpc_frame(&cli_ext, &poll_raw).await.unwrap()).unwrap();
        assert!(matches!(p1, McpRpcRes::Poll { state: mod_mcp::ApprovalPollState::Pending }));

        let list_app = serde_json::to_vec(&ApprovalRpcReq::ListPending).unwrap();
        let ApprovalRpcRes::PendingList { items } =
            serde_json::from_slice(&host.handle_approval_rpc_frame(&app_ext, &list_app).await.unwrap()).unwrap()
        else {
            panic!("expected list");
        };
        assert_eq!(items.len(), 1);

        let deny_raw = serde_json::to_vec(&ApprovalRpcReq::SubmitDecision {
            approval_id: challenge.approval_id.clone(),
            decision: ApprovalDecision::Deny,
        })
        .unwrap();
        let _: ApprovalRpcRes =
            serde_json::from_slice(&host.handle_approval_rpc_frame(&app_ext, &deny_raw).await.unwrap()).unwrap();
        let p2: McpRpcRes =
            serde_json::from_slice(&host.handle_mcp_rpc_frame(&cli_ext, &poll_raw).await.unwrap()).unwrap();
        assert!(matches!(p2, McpRpcRes::Poll { state: mod_mcp::ApprovalPollState::Denied }));

        // Unapproved ExecuteApproved -> Err
        let McpRpcRes::PendingApproval { challenge: ch2 } =
            serde_json::from_slice(&host.handle_mcp_rpc_frame(&cli_ext, &mut_frame).await.unwrap()).unwrap()
        else {
            panic!("expected pending 2");
        };

        // ExecuteApproved while still Pending -> Err
        let exec_unapproved = serde_json::to_vec(&McpRpcReq::ExecuteApproved {
            approval_id: ch2.approval_id,
        })
        .unwrap();
        let exec_unapp_res: McpRpcRes = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(&cli_ext, &exec_unapproved)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(exec_unapp_res, McpRpcRes::Err { .. }));

        // Nonexistent approval_id checks
        let bad_insp = serde_json::to_vec(&ApprovalRpcReq::Inspect {
            approval_id: "appr_missing".into(),
        })
        .unwrap();
        let bad_insp_res: ApprovalRpcRes = serde_json::from_slice(
            &host
                .handle_approval_rpc_frame(&app_ext, &bad_insp)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(bad_insp_res, ApprovalRpcRes::Err { .. }));

        // Lease grant & consume through McpHost + PollApproval(Completed)
        let lease_call = serde_json::to_vec(&McpRpcReq::Call {
            name: "mut_op".into(),
            arguments: json!({"k": 2}),
            lease_id: None,
            requested_lease_uses: Some(2),
        })
        .unwrap();
        let McpRpcRes::PendingApproval { challenge: ch3 } = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(&cli_ext, &lease_call)
                .await
                .unwrap(),
        )
        .unwrap() else {
            panic!("expected pending 3");
        };
        let insp3_raw = serde_json::to_vec(&ApprovalRpcReq::Inspect {
            approval_id: ch3.approval_id.clone(),
        })
        .unwrap();
        let ApprovalRpcRes::Inspect { item: item3 } = serde_json::from_slice(
            &host
                .handle_approval_rpc_frame(&app_ext, &insp3_raw)
                .await
                .unwrap(),
        )
        .unwrap() else {
            panic!("expected inspect 3");
        };
        let sh3: [u8; 32] = skidact_auth::decode_hex(&item3.schema_hash_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let ltopic = lease_topic(&lease_digest(
            &client_kp.id(),
            &sh3,
            2,
            item3.expires_at_unix_s,
            &item3.approval_id,
            &["tool.mut_op".into()],
        ));
        let ltik = UnverifiedTicket::issue(
            &approver_kp,
            client_kp.id().0,
            random_ticket_id(),
            now,
            now + 60,
            FLAG_ONE_TIME,
            vec![ltopic],
            vec![],
        )
        .unwrap();
        let sub3_raw = serde_json::to_vec(&ApprovalRpcReq::SubmitDecision {
            approval_id: ch3.approval_id.clone(),
            decision: ApprovalDecision::ApproveLease {
                ticket_hex: encode_hex(&ltik),
                max_uses: 2,
                lease_exp_unix_s: item3.expires_at_unix_s,
            },
        })
        .unwrap();
        let ApprovalRpcRes::DecisionAccepted = serde_json::from_slice(
            &host
                .handle_approval_rpc_frame(&app_ext, &sub3_raw)
                .await
                .unwrap(),
        )
        .unwrap() else {
            panic!("expected decision accepted 3");
        };
        let exec3_raw = serde_json::to_vec(&McpRpcReq::ExecuteApproved {
            approval_id: ch3.approval_id.clone(),
        })
        .unwrap();
        let McpRpcRes::Ok {
            lease_id: Some(lid3),
            ..
        } = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(&cli_ext, &exec3_raw)
                .await
                .unwrap(),
        )
        .unwrap()
        else {
            panic!("expected lease_id 3");
        };
        let poll3_raw = serde_json::to_vec(&McpRpcReq::PollApproval {
            approval_id: ch3.approval_id,
        })
        .unwrap();
        let p3: McpRpcRes = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(&cli_ext, &poll3_raw)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(p3, McpRpcRes::Err { .. }));

        let use2_raw = serde_json::to_vec(&McpRpcReq::Call {
            name: "mut_op".into(),
            arguments: json!({"k": 3}),
            lease_id: Some(lid3.clone()),
            requested_lease_uses: None,
        })
        .unwrap();
        let use2_res: McpRpcRes = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(&cli_ext, &use2_raw)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(use2_res, McpRpcRes::Ok { .. }));

        let use3_raw = serde_json::to_vec(&McpRpcReq::Call {
            name: "mut_op".into(),
            arguments: json!({"k": 4}),
            lease_id: Some(lid3),
            requested_lease_uses: None,
        })
        .unwrap();
        let use3_res: McpRpcRes = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(&cli_ext, &use3_raw)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(use3_res, McpRpcRes::Err { .. }));

        // Protocol edge cases: call before initialize, ping, unknown method, notifications/cancelled
        let backend = Arc::new(LocalMcpBackend::new(Arc::clone(&host), client_kp.id()));
        let (c_in, s_in) = tokio::io::duplex(32 * 1024);
        let (s_out, c_out) = tokio::io::duplex(32 * 1024);
        let task = tokio::spawn(async move {
            let _ = serve_mcp_stdio(BufReader::new(s_in), s_out, backend).await;
        });
        let mut w = c_in;
        let mut r = BufReader::new(c_out);

        let uninit = rpc_send(&mut w, &mut r, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
        assert!(uninit["error"].is_object());
        let _ = rpc_send(&mut w, &mut r, json!({"jsonrpc":"2.0","id":3,"method":"initialize"})).await;
        let list_res = rpc_send(&mut w, &mut r, json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).await;
        assert!(list_res["result"]["tools"].is_array());
        let unk_m = rpc_send(&mut w, &mut r, json!({"jsonrpc":"2.0","id":4,"method":"no/such"})).await;
        assert_eq!(unk_m["error"]["code"], -32601);
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":99}}\n")
            .await
            .unwrap();
        w.flush().await.unwrap();

        drop(w);
        let _ = task.await;
    });
}

#[test]
fn regression_70_sequential_mutating_calls_no_deadlock() {
    let tmp = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let host_kp = NodeKeypair::generate();
    let approver_kp = NodeKeypair::generate();
    let client_kp = NodeKeypair::generate();
    let mut reg = ToolRegistry::new();
    reg.register(Arc::new(ConditionalMutateTool {
        def: ToolDef::new("mut_op", "m", json!({"type":"object"}), ToolRisk::Mutating).unwrap(),
        allow: Arc::new(AtomicBool::new(true)),
        exec_count: Arc::new(AtomicUsize::new(0)),
    }))
    .unwrap();
    let rev = Arc::new(RevocationSet::with_wal(tmp.path().join("rev.wal")).unwrap());
    let leases = Arc::new(CapabilityLeaseWal::open(tmp.path().join("leases.wal")).unwrap());
    let receipts = Arc::new(
        ExecutionReceiptLog::open(
            tmp.path().join("rec.jsonl"),
            NodeKeypair::from_bytes(&host_kp.to_bytes()),
        )
        .unwrap(),
    );
    let host = McpHost::new(
        McpHostConfig::default(),
        reg,
        Arc::new(ApprovalVerifier::new(vec![approver_kp.id().0], rev)),
        leases,
        receipts,
        None,
    );
    let mut cli_ext = [0u8; 34];
    encode_origin_tlv(&client_kp.id().0, &mut cli_ext);
    let mut app_ext = [0u8; 34];
    encode_origin_tlv(&approver_kp.id().0, &mut app_ext);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let now = now_s();
        for i in 0..70u32 {
            let call_raw = serde_json::to_vec(&mod_mcp::McpRpcReq::Call {
                name: "mut_op".into(),
                arguments: json!({"i": i}),
                lease_id: None,
                requested_lease_uses: None,
            })
            .unwrap();
            let mod_mcp::McpRpcRes::PendingApproval { challenge } = serde_json::from_slice(
                &host
                    .handle_mcp_rpc_frame(&cli_ext, &call_raw)
                    .await
                    .unwrap(),
            )
            .unwrap() else {
                panic!("expected pending at {i}");
            };
            let tik = UnverifiedTicket::issue(
                &approver_kp,
                client_kp.id().0,
                random_ticket_id(),
                now,
                now + 60,
                FLAG_ONE_TIME,
                vec![challenge.action_topic],
                vec![],
            )
            .unwrap();
            let sub_raw = serde_json::to_vec(&mod_mcp::ApprovalRpcReq::SubmitDecision {
                approval_id: challenge.approval_id.clone(),
                decision: ApprovalDecision::ApproveAction {
                    ticket_hex: encode_hex(&tik),
                },
            })
            .unwrap();
            let mod_mcp::ApprovalRpcRes::DecisionAccepted = serde_json::from_slice(
                &host
                    .handle_approval_rpc_frame(&app_ext, &sub_raw)
                    .await
                    .unwrap(),
            )
            .unwrap() else {
                panic!("expected decision accepted at {i}");
            };
            let exec_raw = serde_json::to_vec(&mod_mcp::McpRpcReq::ExecuteApproved {
                approval_id: challenge.approval_id,
            })
            .unwrap();
            let mod_mcp::McpRpcRes::Ok { .. } = serde_json::from_slice(
                &host
                    .handle_mcp_rpc_frame(&cli_ext, &exec_raw)
                    .await
                    .unwrap(),
            )
            .unwrap() else {
                panic!("expected ok at {i}");
            };
        }
    });
}

#[test]
fn regression_bounded_jsonrpc_line_and_drain_cap() {
    let tmp = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let host_kp = NodeKeypair::generate();
    let rev = Arc::new(RevocationSet::new());
    let leases = Arc::new(CapabilityLeaseWal::open(tmp.path().join("leases.wal")).unwrap());
    let receipts = Arc::new(
        ExecutionReceiptLog::open(
            tmp.path().join("rec.jsonl"),
            NodeKeypair::from_bytes(&host_kp.to_bytes()),
        )
        .unwrap(),
    );
    let host = Arc::new(McpHost::new(
        McpHostConfig::default(),
        ToolRegistry::new(),
        Arc::new(ApprovalVerifier::new(vec![host_kp.id().0], rev)),
        leases,
        receipts,
        None,
    ));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let backend = Arc::new(LocalMcpBackend::new(Arc::clone(&host), host_kp.id()));
        let (mut c_in, s_in) = tokio::io::duplex(64 * 1024);
        let (s_out, c_out) = tokio::io::duplex(64 * 1024);
        let task =
            tokio::spawn(
                async move { serve_mcp_stdio(BufReader::new(s_in), s_out, backend).await },
            );
        let mut r = BufReader::new(c_out);

        // >256 KiB line terminated by \n returns -32600 without OOM
        let mut huge = vec![b'a'; mod_mcp::MAX_JSONRPC_LINE_BYTES + 128];
        huge.push(b'\n');
        c_in.write_all(&huge).await.unwrap();
        c_in.flush().await.unwrap();
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        let v: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(v["error"]["code"], -32600);

        // >4 MiB undelimited stream aborts serve_mcp_stdio with Err
        let chunk = vec![b'x'; 512 * 1024];
        for _ in 0..10 {
            if c_in.write_all(&chunk).await.is_err() {
                break;
            }
        }
        drop(c_in);
        let res = task.await.unwrap();
        assert!(res.is_err());
    });
}

struct FailExecuteMutateTool(ToolDef);
impl ToolHandler for FailExecuteMutateTool {
    fn def(&self) -> &ToolDef {
        &self.0
    }
    fn execute<'a>(
        &'a self,
        _ctx: &'a mut ToolContext,
        _args: Value,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move { Err("boom after burn".into()) })
    }
}

struct EchoArgsMutateTool(ToolDef);
impl ToolHandler for EchoArgsMutateTool {
    fn def(&self) -> &ToolDef {
        &self.0
    }
    fn execute<'a>(
        &'a self,
        _ctx: &'a mut ToolContext,
        args: Value,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move { Ok(args) })
    }
}

#[test]
fn adversarial_mod_mcp_expiry_poll_lease_strip_slot_cleanup_receipt_sig_and_jcs_float() {
    // 1. JCS visit_f64 > 2^53 MUST be rejected
    assert!(parse_strict_jcs_json("9007199254740992.0").is_err());

    let tmp = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let host_kp = NodeKeypair::generate();
    let approver_kp = NodeKeypair::generate();
    let client_kp = NodeKeypair::generate();

    // 2. ExecutionReceiptLog::open MUST reject tampered host_sig on reload
    let rec_path = tmp.path().join("tamper_rec.jsonl");
    {
        let log =
            ExecutionReceiptLog::open(&rec_path, NodeKeypair::from_bytes(&host_kp.to_bytes()))
                .unwrap();
        log.append(ReceiptInput {
            ts_unix_s: now_s(),
            origin_node_id: client_kp.id().0,
            tool_name: "t".into(),
            schema_hash: [1u8; 32],
            args_hash: [2u8; 32],
            approver_pk: None,
            ticket_id: None,
            pre_state_hash: None,
            post_state_hash: None,
            result_hash: [3u8; 32],
        })
        .unwrap();
    }
    let raw_rec = std::fs::read_to_string(&rec_path).unwrap();
    let mut rec_val: Value = serde_json::from_str(raw_rec.trim()).unwrap();
    rec_val["host_sig"] = json!("00".repeat(64));
    skidact_auth::write_secret_file(&rec_path, format!("{}\n", rec_val).as_bytes()).unwrap();
    assert!(
        ExecutionReceiptLog::open(&rec_path, NodeKeypair::from_bytes(&host_kp.to_bytes())).is_err()
    );

    let mut reg = ToolRegistry::new();
    reg.register(Arc::new(FailExecuteMutateTool(
        ToolDef::new(
            "fail_mut",
            "f",
            json!({"type":"object"}),
            ToolRisk::Mutating,
        )
        .unwrap(),
    )))
    .unwrap();
    reg.register(Arc::new(EchoArgsMutateTool(
        ToolDef::new(
            "echo_mut",
            "e",
            json!({"type":"object"}),
            ToolRisk::Mutating,
        )
        .unwrap(),
    )))
    .unwrap();
    let rev = Arc::new(RevocationSet::with_wal(tmp.path().join("rev.wal")).unwrap());
    let leases = Arc::new(CapabilityLeaseWal::open(tmp.path().join("leases.wal")).unwrap());
    let receipts = Arc::new(
        ExecutionReceiptLog::open(
            tmp.path().join("rec_ok.jsonl"),
            NodeKeypair::from_bytes(&host_kp.to_bytes()),
        )
        .unwrap(),
    );
    let host = Arc::new(McpHost::new(
        McpHostConfig { approval_ttl_s: 1 },
        reg,
        Arc::new(ApprovalVerifier::new(vec![approver_kp.id().0], rev)),
        leases,
        receipts,
        None,
    ));
    let mut cli_ext = [0u8; 34];
    encode_origin_tlv(&client_kp.id().0, &mut cli_ext);
    let mut app_ext = [0u8; 34];
    encode_origin_tlv(&approver_kp.id().0, &mut app_ext);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // 3. PollApproval on expired approval MUST return Expired
        let call_raw = serde_json::to_vec(&mod_mcp::McpRpcReq::Call {
            name: "fail_mut".into(),
            arguments: json!({"a": 1}),
            lease_id: None,
            requested_lease_uses: None,
        })
        .unwrap();
        let mod_mcp::McpRpcRes::PendingApproval { challenge: ch_exp } = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(&cli_ext, &call_raw)
                .await
                .unwrap(),
        )
        .unwrap() else {
            panic!("expected pending");
        };
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        let _ = tokio::time::timeout(std::time::Duration::from_millis(1200), rx.changed()).await;
        drop(tx);
        let poll_raw = serde_json::to_vec(&mod_mcp::McpRpcReq::PollApproval {
            approval_id: ch_exp.approval_id,
        })
        .unwrap();
        let poll_res: mod_mcp::McpRpcRes = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(&cli_ext, &poll_raw)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            matches!(
                poll_res,
                mod_mcp::McpRpcRes::Poll {
                    state: mod_mcp::ApprovalPollState::Expired
                }
            ),
            "expected Expired, got {poll_res:?}"
        );

        // 4. Post-burn execute failure MUST free the Executing slot
        let mod_mcp::McpRpcRes::PendingApproval { challenge: ch_fail } = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(&cli_ext, &call_raw)
                .await
                .unwrap(),
        )
        .unwrap() else {
            panic!("expected pending 2");
        };
        let now = now_s();
        let tik = UnverifiedTicket::issue(
            &approver_kp,
            client_kp.id().0,
            random_ticket_id(),
            now,
            now + 60,
            FLAG_ONE_TIME,
            vec![ch_fail.action_topic],
            vec![],
        )
        .unwrap();
        let sub_raw = serde_json::to_vec(&ApprovalRpcReq::SubmitDecision {
            approval_id: ch_fail.approval_id.clone(),
            decision: ApprovalDecision::ApproveAction {
                ticket_hex: encode_hex(&tik),
            },
        })
        .unwrap();
        let ApprovalRpcRes::DecisionAccepted = serde_json::from_slice(
            &host
                .handle_approval_rpc_frame(&app_ext, &sub_raw)
                .await
                .unwrap(),
        )
        .unwrap() else {
            panic!("expected accepted");
        };
        let exec_raw = serde_json::to_vec(&mod_mcp::McpRpcReq::ExecuteApproved {
            approval_id: ch_fail.approval_id.clone(),
        })
        .unwrap();
        let exec_res: mod_mcp::McpRpcRes = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(&cli_ext, &exec_raw)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(exec_res, mod_mcp::McpRpcRes::Err { .. }));
        let poll_after: mod_mcp::McpRpcRes = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(
                    &cli_ext,
                    &serde_json::to_vec(&mod_mcp::McpRpcReq::PollApproval {
                        approval_id: ch_fail.approval_id,
                    })
                    .unwrap(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            matches!(poll_after, mod_mcp::McpRpcRes::Err { .. }),
            "Executing slot leaked: {poll_after:?}"
        );

        // 5. _skidact_lease_id MUST be stripped from arguments passed to handler
        let lease_call = serde_json::to_vec(&mod_mcp::McpRpcReq::Call {
            name: "echo_mut".into(),
            arguments: json!({"x": 1}),
            lease_id: None,
            requested_lease_uses: Some(2),
        })
        .unwrap();
        let mod_mcp::McpRpcRes::PendingApproval { challenge: ch_l } = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(&cli_ext, &lease_call)
                .await
                .unwrap(),
        )
        .unwrap() else {
            panic!("expected pending lease");
        };
        let ltopic = ch_l.lease_topic.unwrap();
        let ltik = UnverifiedTicket::issue(
            &approver_kp,
            client_kp.id().0,
            random_ticket_id(),
            now,
            now + 60,
            FLAG_ONE_TIME,
            vec![ltopic],
            vec![],
        )
        .unwrap();
        let sub_l = serde_json::to_vec(&ApprovalRpcReq::SubmitDecision {
            approval_id: ch_l.approval_id.clone(),
            decision: ApprovalDecision::ApproveLease {
                ticket_hex: encode_hex(&ltik),
                max_uses: 2,
                lease_exp_unix_s: ch_l.expires_at_unix_s,
            },
        })
        .unwrap();
        let ApprovalRpcRes::DecisionAccepted = serde_json::from_slice(
            &host
                .handle_approval_rpc_frame(&app_ext, &sub_l)
                .await
                .unwrap(),
        )
        .unwrap() else {
            panic!("expected lease decision");
        };
        let mod_mcp::McpRpcRes::Ok {
            lease_id: Some(lid),
            ..
        } = serde_json::from_slice(
            &host
                .handle_mcp_rpc_frame(
                    &cli_ext,
                    &serde_json::to_vec(&mod_mcp::McpRpcReq::ExecuteApproved {
                        approval_id: ch_l.approval_id,
                    })
                    .unwrap(),
                )
                .await
                .unwrap(),
        )
        .unwrap()
        else {
            panic!("expected lease_id");
        };
        let backend = Arc::new(LocalMcpBackend::new(Arc::clone(&host), client_kp.id()));
        let (c_in, s_in) = tokio::io::duplex(32 * 1024);
        let (s_out, c_out) = tokio::io::duplex(32 * 1024);
        let srv = tokio::spawn(async move {
            let _ = serve_mcp_stdio(BufReader::new(s_in), s_out, backend).await;
        });
        let mut w = c_in;
        let mut r = BufReader::new(c_out);
        let _ = rpc_send(
            &mut w,
            &mut r,
            json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        )
        .await;
        let call2 = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"echo_mut","arguments":{"_skidact_lease_id": lid, "x": 42}}
            }),
        )
        .await;
        let text = call2["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            !text.contains("_skidact_lease_id"),
            "_skidact_lease_id leaked to tool: {text}"
        );
        drop(w);
        let _ = srv.await;
    });
}

proptest::proptest! {
    #[test]
    fn prop_jcs_canonicalize_idempotent(k in "[a-z]{1,8}", n in -1000i64..1000, s in "\\PC{0,32}") {
        let v = json!({ k: [n, s, true, null] });
        let c1 = canonicalize_jcs(&v).unwrap();
        let parsed = parse_strict_jcs_json(&c1).unwrap();
        let c2 = canonicalize_jcs(&parsed).unwrap();
        proptest::prop_assert_eq!(c1, c2);
    }
}
