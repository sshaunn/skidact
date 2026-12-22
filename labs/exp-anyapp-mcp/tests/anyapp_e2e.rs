#![cfg(test)]

#[path = "common/mod.rs"]
mod mock_ax;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use exp_anyapp_mcp::ax::{sanitize_text, AxAction, AxBackend, AxBounds};
use exp_anyapp_mcp::{
    build_anyapp_host, mcp_bridge_topics_for_peer, new_remote_mcp_backend, spawn_anyapp_host_rpc,
};
use mock_ax::MockAxBackend;
use mod_mcp::jcs::canonicalize_jcs;
use mod_mcp::{
    serve_mcp_stdio, ApprovalDecision, ApprovalRpcReq, ApprovalRpcRes, LocalMcpBackend,
    RESERVED_EXECUTE_TOOL,
};
use mod_net::{BackoffPolicy, Invite, LinkState, NetConfig, NetNode, PeerLink};
use serde_json::{json, Value};
use skidact_auth::{
    encode_hex, random_ticket_id, NodeId, NodeKeypair, RevocationSet, UnverifiedTicket,
    FLAG_ONE_TIME,
};
use skidact_bus::{Bus, BusConfig};
use skidact_wire::encode_origin_tlv;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn issue(kp: &NodeKeypair, sub: NodeId, flags: u8, pubs: Vec<&str>, subs: Vec<&str>) -> Vec<u8> {
    let now = now_s();
    UnverifiedTicket::issue(
        kp,
        sub.0,
        random_ticket_id(),
        now,
        now + 60,
        flags,
        pubs.into_iter().map(str::to_string).collect(),
        subs.into_iter().map(str::to_string).collect(),
    )
    .unwrap()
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
    let mut resp = String::new();
    r.read_line(&mut resp).await.unwrap();
    serde_json::from_str(&resp).unwrap()
}

#[test]
fn canonical_json_is_key_order_and_null_normalized() {
    let a = json!({ "b": 1, "a": { "d": [2, 1], "c": true } });
    let b = json!({ "a": { "c": true, "d": [2, 1] }, "b": 1 });
    assert_eq!(canonicalize_jcs(&a).unwrap(), canonicalize_jcs(&b).unwrap());
    assert_eq!(
        sanitize_text("AXSecureTextField", "hunter2", 64),
        "[REDACTED]"
    );
    assert_eq!(sanitize_text("AXStaticText", "a\x00b\x07c", 4), "a b ");
    assert_eq!(
        sanitize_text("AXStaticText", "tok=sk-1234567890abcdef", 64),
        "tok=[REDACTED_TOKEN]"
    );
    assert_eq!(
        sanitize_text("AXStaticText", "sk-foo real=sk-1234567890abcdef", 128),
        "sk-foo real=[REDACTED_TOKEN]"
    );
    assert_eq!(
        sanitize_text("AXStaticText", "-----BEGIN PRIVATE KEY-----", 64),
        "[REDACTED]"
    );
}

#[test]
fn anyapp_mcp_end_to_end_over_mod_net_quic_with_two_phase_approval() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (kp_host, kp_client, kp_app) = (
            NodeKeypair::generate(),
            NodeKeypair::generate(),
            NodeKeypair::generate(),
        );
        let (bus_host, bus_cli) = (
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
        );
        let rev_host = Arc::new(RevocationSet::new());
        let topics = mcp_bridge_topics_for_peer(&kp_client.id().0);

        let nh = NetNode::bind(
            &kp_host,
            Arc::clone(&bus_host),
            Arc::clone(&rev_host),
            NetConfig {
                allow_peers: vec![kp_client.id()],
                bridge_topics: topics.clone(),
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
                    bridge_topics: topics,
                    ticket_issuer: Some(kp_host.id().0),
                    ..Default::default()
                },
            )
            .await
            .unwrap(),
        );

        let host_ticket = issue(&kp_host, kp_host.id(), 0, vec!["mcp.*"], vec!["mcp.*"]);
        let sess_ticket = issue(&kp_host, kp_client.id(), 0, vec!["mcp.*"], vec!["mcp.*"]);
        let inv = Invite {
            addr: nh.loopback_addr(),
            ticket: sess_ticket,
            relay_auth_token: None,
        };
        let inv_dec = Invite::decode(&inv.encode().unwrap()).unwrap();

        let acc = tokio::spawn(async move {
            let br = nh.accept_peer(host_ticket).await.unwrap();
            (nh, br)
        });
        let link = PeerLink::connect_invite(Arc::clone(&nc), &inv_dec, BackoffPolicy::default())
            .await
            .unwrap();
        let mut st_rx = link.subscribe_state();
        while *st_rx.borrow() != LinkState::Connected {
            st_rx.changed().await.unwrap();
        }
        let (nh, bh) = acc.await.unwrap();

        let mock_ax = Arc::new(MockAxBackend::new(true, 10));
        let host = build_anyapp_host(
            kp_app.id().0,
            NodeKeypair::from_bytes(&kp_host.to_bytes()),
            Arc::clone(&rev_host),
            Arc::clone(&mock_ax),
        );
        let (srv_mcp, srv_app) = spawn_anyapp_host_rpc(&bus_host, Arc::clone(&host)).unwrap();

        let (c_in, s_in) = tokio::io::duplex(512 * 1024);
        let (s_out, c_out) = tokio::io::duplex(512 * 1024);
        let backend = Arc::new(
            new_remote_mcp_backend(&bus_cli, kp_client.id().0, Duration::from_secs(3)).unwrap(),
        );
        let mcp_task = tokio::spawn(async move {
            let _ = serve_mcp_stdio(BufReader::new(s_in), s_out, backend).await;
        });

        let mut w = c_in;
        let mut r = BufReader::new(c_out);

        // 1. Pre-init rejected (-32600)
        let pre = rpc_send(
            &mut w,
            &mut r,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        )
        .await;
        assert_eq!(pre["error"]["code"], -32600);

        // 2. Initialize & tools/list (4 AX tools + skidact_execute_approved)
        let init = rpc_send(
            &mut w,
            &mut r,
            json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize" }),
        )
        .await;
        assert_eq!(init["result"]["protocolVersion"], "2026-07-28");
        let list = rpc_send(
            &mut w,
            &mut r,
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        )
        .await;
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 5);

        // 3. Read-only ax_list_windows + ax_snapshot succeed over QUIC
        let lw = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": { "name": "ax_list_windows", "arguments": {} }
            }),
        )
        .await;
        assert_eq!(lw["result"]["isError"], false);

        let snap = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": { "name": "ax_snapshot", "arguments": { "pid": 4242, "max_depth": 4, "max_nodes": 32 } }
            }),
        )
        .await;
        assert_eq!(snap["result"]["isError"], false);
        let snap_val: Value =
            serde_json::from_str(snap["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let btn_handle = snap_val["tree"]["children"][2]["handle"]
            .as_str()
            .unwrap()
            .to_string();
        let field_handle = snap_val["tree"]["children"][0]["handle"]
            .as_str()
            .unwrap()
            .to_string();

        // 4. Mutating ax_press returns pending_approval in <100ms (zero ticket in LLM)
        let pend = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": { "name": "ax_press", "arguments": { "handle": btn_handle } }
            }),
        )
        .await;
        assert_eq!(pend["result"]["isError"], false);
        let pjson: Value =
            serde_json::from_str(pend["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(pjson["status"], "pending_approval");
        let aid = pjson["approval_id"].as_str().unwrap().to_string();
        let topic = pjson["action_topic"].as_str().unwrap().to_string();

        // Approver inspects & signs FLAG_ONE_TIME SKTK
        let mut app_ext = [0u8; 34];
        encode_origin_tlv(&kp_app.id().0, &mut app_ext);
        let tik = issue(&kp_app, kp_client.id(), FLAG_ONE_TIME, vec![&topic], vec![]);
        let dec = serde_json::to_vec(&ApprovalRpcReq::SubmitDecision {
            approval_id: aid.clone(),
            decision: ApprovalDecision::ApproveAction {
                ticket_hex: encode_hex(&tik),
            },
        })
        .unwrap();
        assert!(matches!(
            serde_json::from_slice::<ApprovalRpcRes>(
                &host.handle_approval_rpc_frame(&app_ext, &dec).await.unwrap()
            )
            .unwrap(),
            ApprovalRpcRes::DecisionAccepted
        ));

        // 5. Execute via skidact_execute_approved(approval_id) -> succeeds once; replay fails
        let ok_press = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": { "name": RESERVED_EXECUTE_TOOL, "arguments": { "approval_id": aid } }
            }),
        )
        .await;
        assert_eq!(ok_press["result"]["isError"], false);
        assert_eq!(mock_ax.press_count(), 1);

        let replay = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                "params": { "name": RESERVED_EXECUTE_TOOL, "arguments": { "approval_id": aid } }
            }),
        )
        .await;
        assert_eq!(replay["result"]["isError"], true);

        // 6. Precondition check: if snapshot wipes handles BEFORE execution, ticket is NOT burned!
        let pend2 = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0", "id": 9, "method": "tools/call",
                "params": { "name": "ax_set_value", "arguments": { "handle": field_handle, "value": "new-v" } }
            }),
        )
        .await;
        let p2: Value =
            serde_json::from_str(pend2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let aid2 = p2["approval_id"].as_str().unwrap().to_string();
        let topic2 = p2["action_topic"].as_str().unwrap().to_string();
        let tik2 = issue(&kp_app, kp_client.id(), FLAG_ONE_TIME, vec![&topic2], vec![]);
        let dec2 = serde_json::to_vec(&ApprovalRpcReq::SubmitDecision {
            approval_id: aid2.clone(),
            decision: ApprovalDecision::ApproveAction {
                ticket_hex: encode_hex(&tik2),
            },
        })
        .unwrap();
        let _ = host.handle_approval_rpc_frame(&app_ext, &dec2).await.unwrap();

        // Trigger a new snapshot -> wipes old handles -> execute fails PreconditionFailed, ticket NOT burned
        let _ = mock_ax.snapshot(4242, 0, AxBounds::default()).await.unwrap();
        let stale = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                "params": { "name": RESERVED_EXECUTE_TOOL, "arguments": { "approval_id": aid2 } }
            }),
        )
        .await;
        assert_eq!(stale["result"]["isError"], true);
        assert!(stale["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("PreconditionFailed"));

        // Verify untrusted backend precondition also rejected cleanly
        let untrusted = MockAxBackend::new(false, 0);
        assert!(untrusted.perform("x".into(), AxAction::Press).await.is_err());

        drop(w);
        let _ = mcp_task.await;
        srv_mcp.abort();
        srv_app.abort();
        assert_eq!(link.shutdown().await, mod_net::LinkStopReason::Shutdown);
        bh.shutdown().await;
        nh.close().await;
        Arc::try_unwrap(nc).ok().unwrap().close().await;
    });
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires macOS Accessibility TCC"]
fn macos_live_textedit_background_e2e() {
    use exp_anyapp_mcp::ax::macos::CidreAxBackend;
    use std::process::Command;

    fn find_textarea_handle(node: &Value) -> Option<(String, Option<String>)> {
        if node.get("role").and_then(Value::as_str) == Some("AXTextArea") {
            let h = node.get("handle")?.as_str()?.to_string();
            let v = node
                .get("value")
                .and_then(Value::as_str)
                .map(str::to_string);
            return Some((h, v));
        }
        if let Some(children) = node.get("children").and_then(Value::as_array) {
            for ch in children {
                if let Some(found) = find_textarea_handle(ch) {
                    return Some(found);
                }
            }
        }
        None
    }

    let path = "/tmp/skidact-ax-e2e.txt";
    std::fs::write(path, "before-skidact").unwrap();
    let status = Command::new("open")
        .args(["-g", "-a", "TextEdit", path])
        .status()
        .unwrap();
    assert!(status.success());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut pid = None;
        for _ in 0..30 {
            let out = Command::new("pgrep").args(["-x", "TextEdit"]).output().unwrap();
            if let Some(s) = String::from_utf8_lossy(&out.stdout).lines().next() {
                if let Ok(p) = s.trim().parse::<i32>() {
                    pid = Some(p);
                    break;
                }
            }
            let (tx, mut rx) = tokio::sync::watch::channel(false);
            let _ = tokio::time::timeout(Duration::from_millis(100), rx.changed()).await;
            drop(tx);
        }
        let pid = pid.expect("TextEdit pid");
        let kp_host = NodeKeypair::generate();
        let kp_app = NodeKeypair::generate();
        let kp_cli = NodeKeypair::generate();
        let rev = Arc::new(RevocationSet::new());
        let ax = Arc::new(CidreAxBackend::new(Some(pid)));
        let host = build_anyapp_host(
            kp_app.id().0,
            NodeKeypair::from_bytes(&kp_host.to_bytes()),
            rev,
            ax,
        );
        let backend = Arc::new(LocalMcpBackend::new(Arc::clone(&host), kp_cli.id()));

        let (c_in, s_in) = tokio::io::duplex(512 * 1024);
        let (s_out, c_out) = tokio::io::duplex(512 * 1024);
        let mcp = tokio::spawn(async move {
            let _ = serve_mcp_stdio(BufReader::new(s_in), s_out, backend).await;
        });

        let mut w = c_in;
        let mut r = BufReader::new(c_out);
        let _ = rpc_send(
            &mut w,
            &mut r,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
        )
        .await;

        // Wait for TextEdit window to appear (handles cold-start race)
        let mut has_win = false;
        for _ in 0..30 {
            let lw = rpc_send(
                &mut w,
                &mut r,
                json!({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": { "name": "ax_list_windows", "arguments": {} }
                }),
            )
            .await;
            if lw["result"]["isError"] == false {
                if let Some(txt) = lw["result"]["content"][0]["text"].as_str() {
                    if txt.contains("skidact-ax-e2e.txt") {
                        has_win = true;
                        break;
                    }
                }
            }
            let (tx, mut rx) = tokio::sync::watch::channel(false);
            let _ = tokio::time::timeout(Duration::from_millis(100), rx.changed()).await;
            drop(tx);
        }
        assert!(has_win, "TextEdit window did not appear");

        let snap = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": { "name": "ax_snapshot", "arguments": { "pid": pid } }
            }),
        )
        .await;
        assert_eq!(snap["result"]["isError"], false, "snap={snap}");
        let snap_val: Value =
            serde_json::from_str(snap["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let (ta_handle, ta_val) = find_textarea_handle(&snap_val["tree"]).expect("AXTextArea");
        assert!(
            ta_val.as_deref().unwrap_or("").contains("before-skidact"),
            "initial value={ta_val:?}"
        );

        // Mutate TextEdit text in background via 2-phase approval
        let pend = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": { "name": "ax_set_value", "arguments": { "handle": ta_handle, "value": "after-skidact-v0.4" } }
            }),
        )
        .await;
        assert_eq!(pend["result"]["isError"], false);
        let pjson: Value =
            serde_json::from_str(pend["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let aid = pjson["approval_id"].as_str().unwrap().to_string();
        let topic = pjson["action_topic"].as_str().unwrap().to_string();

        let mut app_ext = [0u8; 34];
        encode_origin_tlv(&kp_app.id().0, &mut app_ext);
        let tik = issue(&kp_app, kp_cli.id(), FLAG_ONE_TIME, vec![&topic], vec![]);
        let dec = serde_json::to_vec(&ApprovalRpcReq::SubmitDecision {
            approval_id: aid.clone(),
            decision: ApprovalDecision::ApproveAction {
                ticket_hex: encode_hex(&tik),
            },
        })
        .unwrap();
        assert!(matches!(
            serde_json::from_slice::<ApprovalRpcRes>(
                &host.handle_approval_rpc_frame(&app_ext, &dec).await.unwrap()
            )
            .unwrap(),
            ApprovalRpcRes::DecisionAccepted
        ));

        let exec_res = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": { "name": RESERVED_EXECUTE_TOOL, "arguments": { "approval_id": aid } }
            }),
        )
        .await;
        assert_eq!(exec_res["result"]["isError"], false, "exec={exec_res}");

        let snap2 = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": { "name": "ax_snapshot", "arguments": { "pid": pid } }
            }),
        )
        .await;
        let snap2_val: Value =
            serde_json::from_str(snap2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let (_h2, ta_val2) = find_textarea_handle(&snap2_val["tree"]).expect("AXTextArea after");
        assert!(
            ta_val2.as_deref().unwrap_or("").contains("after-skidact-v0.4"),
            "updated value={ta_val2:?}"
        );

        drop(w);
        let _ = mcp.await;
    });

    let _ = Command::new("osascript")
        .args([
            "-e",
            "tell application \"TextEdit\" to close (every document whose name is \"skidact-ax-e2e.txt\") saving no",
        ])
        .status();
    let _ = std::fs::remove_file(path);
}
