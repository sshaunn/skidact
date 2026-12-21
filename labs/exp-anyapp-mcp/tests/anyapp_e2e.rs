#![cfg(test)]

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use exp_anyapp_mcp::ax::mock::MockAxBackend;
use exp_anyapp_mcp::mcp::auth_gate::{approval_topic, canonical_json};
use exp_anyapp_mcp::mcp::protocol::{serve_mcp_stdio, MAX_JSONRPC_LINE_BYTES};
use exp_anyapp_mcp::{spawn_anyapp_host, RpcMcpBackend, MCP_BRIDGE_TOPICS};
use mod_net::{BackoffPolicy, Invite, LinkState, NetConfig, NetNode, PeerLink};
use serde_json::{json, Value};
use skidact_auth::{
    encode_hex, NodeId, NodeKeypair, RevocationSet, UnverifiedTicket, FLAG_ONE_TIME,
};
use skidact_bus::{Bus, BusConfig};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn issue(
    kp: &NodeKeypair,
    sub: NodeId,
    id_byte: u8,
    flags: u8,
    pubs: Vec<&str>,
    subs: Vec<&str>,
) -> Vec<u8> {
    let now = now_s();
    UnverifiedTicket::issue(
        kp,
        sub.0,
        [id_byte; 16],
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
    let line = serde_json::to_string(&req).unwrap();
    w.write_all(line.as_bytes()).await.unwrap();
    w.write_all(b"\n").await.unwrap();
    w.flush().await.unwrap();
    let mut resp = String::new();
    r.read_line(&mut resp).await.unwrap();
    serde_json::from_str(&resp).unwrap()
}

#[test]
fn canonical_json_is_key_order_and_null_normalized() {
    let a = json!({ "b": 2, "a": { "z": 1, "x": true } });
    let b = json!({ "a": { "x": true, "z": 1 }, "b": 2 });
    assert_eq!(canonical_json(&a), canonical_json(&b));
    assert_eq!(canonical_json(&Value::Null), "{}");
}

#[test]
fn anyapp_mcp_end_to_end_over_mod_net_quic_with_one_time_approval() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (kp_host, kp_client) = (NodeKeypair::generate(), NodeKeypair::generate());
        let (bus_host, bus_cli) = (
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
        );
        let rev_host = Arc::new(RevocationSet::new());
        let topics: Vec<String> = MCP_BRIDGE_TOPICS.into_iter().map(str::to_string).collect();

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

        let host_ticket = issue(&kp_host, kp_host.id(), 1, 0, vec!["mcp.*"], vec!["mcp.*"]);
        let sess_ticket = issue(
            &kp_host,
            kp_client.id(),
            2,
            0,
            vec!["mcp.*", "tool.ax_list_windows", "tool.ax_snapshot"],
            vec!["mcp.*"],
        );
        let inv = Invite {
            addr: nh.loopback_addr(),
            ticket: sess_ticket.clone(),
            relay_auth_token: None,
        };
        let inv_str = inv.encode().unwrap();
        let inv_dec = Invite::decode(&inv_str).unwrap();

        let acc = tokio::spawn(async move {
            let br = nh.accept_peer(host_ticket).await.unwrap();
            (nh, br)
        });
        let link = PeerLink::from_invite(Arc::clone(&nc), &inv_dec, BackoffPolicy::default());
        let mut st_rx = link.subscribe_state();
        while *st_rx.borrow() != LinkState::Connected {
            st_rx.changed().await.unwrap();
        }
        let (nh, bh) = acc.await.unwrap();

        let mock_ax = Arc::new(MockAxBackend::new(true, 10));
        let host_srv = spawn_anyapp_host(
            &bus_host,
            kp_host.id().0,
            Arc::clone(&rev_host),
            Arc::clone(&mock_ax),
            Some(encode_hex(&sess_ticket)),
        )
        .unwrap();

        let (c_in, s_in) = tokio::io::duplex(512 * 1024);
        let (s_out, c_out) = tokio::io::duplex(512 * 1024);
        let backend = Arc::new(RpcMcpBackend::new(&bus_cli, Duration::from_secs(3)).unwrap());
        let mcp_task = tokio::spawn(async move {
            let _ = serve_mcp_stdio(BufReader::new(s_in), s_out, backend).await;
        });

        let mut w = c_in;
        let mut r = BufReader::new(c_out);

        // 1. Pre-init tools/list rejected (-32600)
        let pre = rpc_send(
            &mut w,
            &mut r,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        )
        .await;
        assert_eq!(pre["error"]["code"], -32600);

        // 2. initialize + notification + ping + tools/list
        let init = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26" }
            }),
        )
        .await;
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();
        let ping = rpc_send(
            &mut w,
            &mut r,
            json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }),
        )
        .await;
        assert_eq!(ping["result"], json!({}));

        let list = rpc_send(
            &mut w,
            &mut r,
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list" }),
        )
        .await;
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 4);

        // 3. ax_list_windows + ax_snapshot (redacts AXSecureTextField, strips control chars, truncates)
        let wins = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "ax_list_windows", "arguments": {} }
            }),
        )
        .await;
        let wins_json: Value =
            serde_json::from_str(wins["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(wins_json["windows"][0]["pid"], 4242);

        let snap = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": { "name": "ax_snapshot", "arguments": { "pid": 4242, "max_nodes": 5 } }
            }),
        )
        .await;
        let snap_txt = snap["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!snap_txt.contains("super-secret-pw"));
        assert!(snap_txt.contains("[REDACTED]"));
        assert!(!snap_txt.contains('\x07'));
        let snap_val: Value = serde_json::from_str(snap_txt).unwrap();
        assert_eq!(snap_val["untrusted_ui_content"], true);
        assert_eq!(snap_val["truncated"], true);
        let text_area_handle = snap_val["tree"]["children"][0]["handle"]
            .as_str()
            .unwrap()
            .to_string();
        let btn_handle = snap_val["tree"]["children"][2]["handle"]
            .as_str()
            .unwrap()
            .to_string();

        // 4. Write tool without approval -> APPROVAL_REQUIRED challenge
        let set_args = json!({ "handle": text_area_handle, "value": "hello-mcp" });
        let denied = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": "ax_set_value", "arguments": set_args.clone() }
            }),
        )
        .await;
        assert_eq!(denied["result"]["isError"], true);
        let msg = denied["result"]["content"][0]["text"].as_str().unwrap();
        assert!(msg.starts_with("APPROVAL_REQUIRED tool=tool.ax_set_value."));

        // 5. Wildcard FLAG_ONE_TIME (`tool.*`) MUST be blocked by sentinel check
        let wild = issue(
            &kp_host,
            kp_client.id(),
            10,
            FLAG_ONE_TIME,
            vec!["tool.*"],
            vec![],
        );
        let wild_res = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "ax_set_value",
                    "arguments": set_args.clone(),
                    "_meta": { "skidact_approval_ticket": encode_hex(&wild) }
                }
            }),
        )
        .await;
        assert_eq!(wild_res["result"]["isError"], true);

        // 6. Exact argument-bound FLAG_ONE_TIME ticket succeeds ONCE, then replay fails
        let (exact_topic, _) = approval_topic("ax_set_value", &set_args).unwrap();
        let ok_tik = issue(
            &kp_host,
            kp_client.id(),
            11,
            FLAG_ONE_TIME,
            vec![&exact_topic],
            vec![],
        );
        let ok_hex = encode_hex(&ok_tik);
        let ok_res = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "ax_set_value",
                    "arguments": set_args.clone(),
                    "_meta": { "skidact_approval_ticket": ok_hex }
                }
            }),
        )
        .await;
        assert_eq!(ok_res["result"]["isError"], false);

        // Replay must fail!
        let replay_res = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "ax_set_value",
                    "arguments": set_args,
                    "_meta": { "skidact_approval_ticket": ok_hex }
                }
            }),
        )
        .await;
        assert_eq!(replay_res["result"]["isError"], true);

        // 7. New snapshot advances epoch -> old handle becomes StaleHandle
        let snap2 = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": { "name": "ax_snapshot", "arguments": { "pid": 4242 } }
            }),
        )
        .await;
        let snap2_txt = snap2["result"]["content"][0]["text"].as_str().unwrap();
        assert!(snap2_txt.contains("hello-mcp"));

        let stale_args = json!({ "handle": text_area_handle, "value": "stale" });
        let (stale_topic, _) = approval_topic("ax_set_value", &stale_args).unwrap();
        let stale_tik = issue(
            &kp_host,
            kp_client.id(),
            12,
            FLAG_ONE_TIME,
            vec![&stale_topic],
            vec![],
        );
        let stale_res = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "ax_set_value",
                    "arguments": stale_args,
                    "_meta": { "skidact_approval_ticket": encode_hex(&stale_tik) }
                }
            }),
        )
        .await;
        assert_eq!(stale_res["result"]["isError"], true);
        assert!(stale_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("stale"));

        // 8. Oversized > 256 KiB line returns -32600 without OOM and keeps connection alive
        let big = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"ping\",\"pad\":\"{}\"}}\n",
            "x".repeat(MAX_JSONRPC_LINE_BYTES + 128)
        );
        w.write_all(big.as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let mut big_resp = String::new();
        r.read_line(&mut big_resp).await.unwrap();
        let big_val: Value = serde_json::from_str(&big_resp).unwrap();
        assert_eq!(big_val["error"]["code"], -32600);

        let ping2 = rpc_send(
            &mut w,
            &mut r,
            json!({ "jsonrpc": "2.0", "id": 14, "method": "ping" }),
        )
        .await;
        assert_eq!(ping2["result"], json!({}));

        // 9. ax_press with exact FLAG_ONE_TIME approval increments press_count
        let snap3 = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": { "name": "ax_snapshot", "arguments": { "pid": 4242 } }
            }),
        )
        .await;
        let snap3_val: Value =
            serde_json::from_str(snap3["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let fresh_btn = snap3_val["tree"]["children"][2]["handle"]
            .as_str()
            .unwrap()
            .to_string();
        let press_args = json!({ "handle": fresh_btn });
        let (press_topic, _) = approval_topic("ax_press", &press_args).unwrap();
        let press_tik = issue(
            &kp_host,
            kp_client.id(),
            13,
            FLAG_ONE_TIME,
            vec![&press_topic],
            vec![],
        );
        let press_res = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 16,
                "method": "tools/call",
                "params": {
                    "name": "ax_press",
                    "arguments": press_args,
                    "_meta": { "skidact_approval_ticket": encode_hex(&press_tik) }
                }
            }),
        )
        .await;
        assert_eq!(press_res["result"]["isError"], false);
        assert_eq!(mock_ax.press_count(), 1);
        let _ = btn_handle;

        // 10. JSON-RPC error codes (-32700, -32601, -32602) & NotTrusted check
        w.write_all(b"{not-json\n").await.unwrap();
        w.flush().await.unwrap();
        let mut parse_err = String::new();
        r.read_line(&mut parse_err).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&parse_err).unwrap()["error"]["code"],
            -32700
        );
        let bad_meth = rpc_send(
            &mut w,
            &mut r,
            json!({ "jsonrpc": "2.0", "id": 17, "method": "nope" }),
        )
        .await;
        assert_eq!(bad_meth["error"]["code"], -32601);
        let bad_call = rpc_send(
            &mut w,
            &mut r,
            json!({ "jsonrpc": "2.0", "id": 18, "method": "tools/call", "params": {} }),
        )
        .await;
        assert_eq!(bad_call["error"]["code"], -32602);
        let untrusted = MockAxBackend::new(false, 0);
        let untrusted_err = exp_anyapp_mcp::ax::execute_ax_tool(
            &Arc::new(untrusted),
            "ax_list_windows",
            &json!({}),
        )
        .await;
        assert!(untrusted_err.is_err());

        drop(w);
        let _ = mcp_task.await;
        host_srv.abort();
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
        for _ in 0..20 {
            let out = Command::new("pgrep")
                .args(["-x", "TextEdit"])
                .output()
                .unwrap();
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
        let kp = NodeKeypair::generate();
        let bus = Arc::new(Bus::new(BusConfig::default()).unwrap());
        let rev = Arc::new(RevocationSet::new());
        let ax = Arc::new(CidreAxBackend::new(Some(pid)));
        let sess = issue(
            &kp,
            NodeId([0u8; 32]),
            1,
            0,
            vec!["tool.ax_list_windows", "tool.ax_snapshot"],
            vec![],
        );
        let srv = spawn_anyapp_host(
            &bus,
            kp.id().0,
            Arc::clone(&rev),
            ax,
            Some(encode_hex(&sess)),
        )
        .unwrap();

        let (c_in, s_in) = tokio::io::duplex(512 * 1024);
        let (s_out, c_out) = tokio::io::duplex(512 * 1024);
        let backend = Arc::new(RpcMcpBackend::new(&bus, Duration::from_secs(3)).unwrap());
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
        let mut snap_val = Value::Null;
        for _ in 0..15 {
            let snap = rpc_send(
                &mut w,
                &mut r,
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": { "name": "ax_snapshot", "arguments": { "pid": pid } }
                }),
            )
            .await;
            let snap_txt = snap["result"]["content"][0]["text"].as_str().unwrap();
            if snap["result"]["isError"] == false {
                snap_val = serde_json::from_str(snap_txt).unwrap();
                break;
            }
            let (tx, mut rx) = tokio::sync::watch::channel(false);
            let _ = tokio::time::timeout(Duration::from_millis(100), rx.changed()).await;
            drop(tx);
        }
        assert!(!snap_val.is_null(), "TextEdit window snapshot failed");
        fn find_textarea(n: &Value) -> Option<String> {
            if n["role"] == "AXTextArea" {
                return n["handle"].as_str().map(str::to_string);
            }
            if let Some(arr) = n["children"].as_array() {
                for ch in arr {
                    if let Some(h) = find_textarea(ch) {
                        return Some(h);
                    }
                }
            }
            None
        }
        let handle = find_textarea(&snap_val["tree"]).expect("AXTextArea handle");
        let args = json!({ "handle": handle, "value": "after-skidact-bg" });
        let (topic, _) = approval_topic("ax_set_value", &args).unwrap();
        let tik = issue(
            &kp,
            NodeId([0u8; 32]),
            2,
            FLAG_ONE_TIME,
            vec![&topic],
            vec![],
        );
        let res = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "ax_set_value",
                    "arguments": args,
                    "_meta": { "skidact_approval_ticket": encode_hex(&tik) }
                }
            }),
        )
        .await;
        assert_eq!(res["result"]["isError"], false);

        let snap2 = rpc_send(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "ax_snapshot", "arguments": { "pid": pid } }
            }),
        )
        .await;
        assert!(snap2["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("after-skidact-bg"));

        drop(w);
        let _ = mcp.await;
        srv.abort();
    });
    let _ = std::fs::remove_file(path);
}
