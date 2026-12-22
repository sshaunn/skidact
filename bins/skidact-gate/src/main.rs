use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncBufReadExt;

use bytes::Bytes;
use mod_mcp::{
    serve_mcp_stdio, verify_receipt_chain, ApprovalDecision, ApprovalVerifier, BoxFuture,
    CapabilityLeaseWal, ExecutionReceiptLog, McpHost, McpHostConfig, RemoteMcpBackend,
    RpcTransport, ToolRegistry,
};
use mod_net::{BackoffPolicy, Invite, LinkState, NetConfig, NetNode, PeerLink, TransportMode};
use mod_rpc::{peer_reply_topic, spawn_rpc_server_with_ext, RpcClient};
use skidact_auth::{
    load_or_create_keypair, read_secret_file, write_secret_file, NodeId, NodeKeypair, RevocationSet,
};
use skidact_bus::{Bus, BusConfig};
use skidact_gate::approve::{
    run_auth_hook, sign_approval_decision, validate_and_render_inspect, ApprovalClient,
};
use skidact_gate::expose::{parse_env_file, ChildSandboxConfig, SandboxedChildMcp};
use skidact_gate::notify::HookNotifier;

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w.first().is_some_and(|s| s == flag))
        .and_then(|w| w.get(1).cloned())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn load_or_create_key(dir: &str) -> Result<NodeKeypair, Box<dyn std::error::Error>> {
    Ok(load_or_create_keypair(&PathBuf::from(dir))?)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        match args.get(1).map(String::as_str) {
            Some("keygen") => cmd_keygen(&args),
            Some("verify-receipts") => cmd_verify_receipts(&args),
            Some("expose") => cmd_expose(&args).await,
            Some("approve") => cmd_approve(&args).await,
            Some("client") => cmd_client(&args).await,
            _ => {
                Err("usage: skidact-gate [keygen|expose|approve|client|verify-receipts] ...".into())
            }
        }
    })
}

fn cmd_keygen(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let dir = arg_val(args, "--key").ok_or("missing --key <dir>")?;
    let kp = load_or_create_key(&dir)?;
    writeln!(std::io::stdout().lock(), "{}", kp.id().to_hex())?;
    Ok(())
}

fn cmd_verify_receipts(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let file = arg_val(args, "--file").ok_or("missing --file <jsonl>")?;
    let pk_hex = arg_val(args, "--host-pk").ok_or("missing --host-pk <hex>")?;
    let host_pk = NodeId::from_hex(&pk_hex)?;
    let raw = std::fs::read_to_string(file)?;
    let count = verify_receipt_chain(&raw, &host_pk.0)?;
    writeln!(std::io::stdout().lock(), "VERIFIED {count} receipts")?;
    Ok(())
}

async fn cmd_expose(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let cmd_str = arg_val(args, "--cmd").ok_or("missing --cmd <command>")?;
    let peer = NodeId::from_hex(&arg_val(args, "--allow-peer").ok_or("missing --allow-peer")?)?;
    let approver =
        NodeId::from_hex(&arg_val(args, "--approver-pk").ok_or("missing --approver-pk")?)?;
    let key_dir = arg_val(args, "--key").ok_or("missing --key <dir>")?;
    let wal_dir = arg_val(args, "--wal").unwrap_or_else(|| key_dir.clone());
    let rec_path =
        arg_val(args, "--receipts").unwrap_or_else(|| format!("{wal_dir}/receipts.jsonl"));
    let kp = load_or_create_key(&key_dir)?;
    let one_time: BTreeSet<String> = arg_val(args, "--one-time")
        .map(|s| {
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let env_allow: Vec<String> = arg_val(args, "--env-allow")
        .map(|s| s.split(',').map(str::to_string).collect())
        .unwrap_or_default();
    let child_env = match arg_val(args, "--child-env-file") {
        Some(p) => parse_env_file(&read_secret_file(Path::new(&p))?)?,
        None => Vec::new(),
    };
    let notifier: Option<Arc<dyn mod_mcp::ApprovalNotifier>> = match arg_val(args, "--notify-hook")
    {
        Some(p) => Some(Arc::new(HookNotifier::start(PathBuf::from(p))?)),
        None => None,
    };
    let cmd_parts: Vec<String> = cmd_str.split_whitespace().map(str::to_string).collect();
    let child = Arc::new(
        SandboxedChildMcp::spawn(ChildSandboxConfig {
            cmd: cmd_parts,
            env_allow,
            child_env,
            one_time_tools: one_time,
        })
        .await?,
    );
    let mut reg = ToolRegistry::new();
    child.register_into(&mut reg)?;

    let wal_p = PathBuf::from(&wal_dir);
    let rev = Arc::new(RevocationSet::with_wal(wal_p.join("revocations.wal"))?);
    let leases = Arc::new(CapabilityLeaseWal::open(wal_p.join("leases.wal"))?);
    let receipts = Arc::new(ExecutionReceiptLog::open(
        rec_path,
        NodeKeypair::from_bytes(&kp.to_bytes()),
    )?);
    let verifier = Arc::new(ApprovalVerifier::new(vec![approver.0], Arc::clone(&rev)));
    let host = Arc::new(McpHost::new(
        McpHostConfig::default(),
        reg,
        verifier,
        leases,
        receipts,
        notifier,
    ));

    let bus = Arc::new(Bus::new(BusConfig::default())?);
    let relay = arg_val(args, "--relay");
    let token = match arg_val(args, "--token-file") {
        Some(p) => Some(read_secret_file(Path::new(&p))?.trim().to_string()),
        None => None,
    };
    let relay_urls: Vec<String> = relay.into_iter().collect();
    let bridge_topics = vec![
        "mcp.req".into(),
        peer_reply_topic("mcp", &peer.0),
        "skidact.approval.req".into(),
        peer_reply_topic("skidact.approval", &approver.0),
    ];
    let node = NetNode::bind(
        &kp,
        Arc::clone(&bus),
        rev,
        NetConfig {
            relay_urls: relay_urls.clone(),
            relay_auth_token: token.clone(),
            transport_mode: if relay_urls.is_empty() {
                TransportMode::DirectAndRelay
            } else {
                TransportMode::RelayOnly
            },
            allow_peers: vec![peer, approver],
            bridge_topics,
            ticket_issuer: Some(kp.id().0),
            ..Default::default()
        },
    )
    .await?;
    if !relay_urls.is_empty() {
        node.wait_online(Duration::from_secs(5)).await?;
    }

    let client_inv = node.mint_invite(
        &kp,
        peer,
        3600,
        vec!["mcp.req".into()],
        vec![peer_reply_topic("mcp", &peer.0)],
        token.clone(),
    )?;
    let approver_inv = node.mint_invite(
        &kp,
        approver,
        3600,
        vec!["skidact.approval.req".into()],
        vec![peer_reply_topic("skidact.approval", &approver.0)],
        token,
    )?;

    if let Some(p) = arg_val(args, "--write-client-invite") {
        write_secret_file(Path::new(&p), client_inv.as_bytes())?;
    }
    if let Some(p) = arg_val(args, "--write-approver-invite") {
        write_secret_file(Path::new(&p), approver_inv.as_bytes())?;
    }
    writeln!(std::io::stderr().lock(), "HOST_PK {}", kp.id().to_hex())?;

    let h1 = Arc::clone(&host);
    let _s1 = spawn_rpc_server_with_ext(&bus, "mcp", 16, move |ext, body| {
        let h = Arc::clone(&h1);
        async move { h.handle_mcp_rpc_frame(&ext, &body).await.map(Bytes::from) }
    })?;
    let h2 = Arc::clone(&host);
    let _s2 = spawn_rpc_server_with_ext(&bus, "skidact.approval", 8, move |ext, body| {
        let h = Arc::clone(&h2);
        async move {
            h.handle_approval_rpc_frame(&ext, &body)
                .await
                .map(Bytes::from)
        }
    })?;
    loop {
        if let Ok(_br) = node
            .accept_peer_fresh(
                &kp,
                vec!["mcp.*".into(), "skidact.*".into()],
                vec!["mcp.*".into(), "skidact.*".into()],
            )
            .await
        {}
    }
}

async fn cmd_approve(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let inv_path = arg_val(args, "--invite-file").ok_or("missing --invite-file")?;
    let inv_raw = read_secret_file(Path::new(&inv_path))?;
    let inv = Invite::decode(inv_raw.trim())?;
    let kp = load_or_create_key(&arg_val(args, "--key").ok_or("missing --key")?)?;
    let lease_uses = arg_val(args, "--lease-uses").and_then(|s| s.parse::<u32>().ok());
    let hook = arg_val(args, "--auth-hook").map(PathBuf::from);
    if has_flag(args, "--require-auth-hook") && hook.is_none() {
        return Err("--require-auth-hook set without --auth-hook".into());
    }

    let bus = Arc::new(Bus::new(BusConfig::default())?);
    let relay_urls: Vec<String> = inv.addr.relay_urls().map(ToString::to_string).collect();
    let node = Arc::new(
        NetNode::bind(
            &kp,
            Arc::clone(&bus),
            Arc::new(RevocationSet::new()),
            NetConfig {
                relay_urls: relay_urls.clone(),
                relay_auth_token: inv.relay_auth_token.clone(),
                transport_mode: if relay_urls.is_empty() {
                    TransportMode::DirectAndRelay
                } else {
                    TransportMode::RelayOnly
                },
                allow_peers: vec![NodeId(*inv.addr.id.as_bytes())],
                bridge_topics: vec![
                    "skidact.approval.req".into(),
                    peer_reply_topic("skidact.approval", &kp.id().0),
                ],
                ticket_issuer: Some(*inv.addr.id.as_bytes()),
                ..Default::default()
            },
        )
        .await?,
    );
    let link = PeerLink::connect_invite(Arc::clone(&node), &inv, BackoffPolicy::default()).await?;
    let mut rx = link.subscribe_state();
    while *rx.borrow() != LinkState::Connected {
        rx.changed().await?;
    }
    let client = ApprovalClient::new(
        RpcClient::new_for_peer(&bus, "skidact.approval", kp.id().0, 8)?,
        Duration::from_secs(5),
    );
    let aid = match arg_val(args, "--req-id") {
        Some(id) => id,
        None => {
            client
                .list_pending()
                .await?
                .into_iter()
                .next()
                .ok_or("no pending approvals")?
                .approval_id
        }
    };
    let item = client.inspect(&aid).await?;
    let (rendered, topic) = validate_and_render_inspect(&item, lease_uses)?;
    writeln!(std::io::stdout().lock(), "{rendered}")?;

    let approved = if has_flag(args, "--deny") {
        false
    } else if has_flag(args, "--yes") {
        true
    } else {
        write!(std::io::stdout().lock(), "Approve? [y/N]: ")?;
        std::io::stdout().lock().flush()?;
        let mut line = String::new();
        let mut stdin = tokio::io::BufReader::new(tokio::io::stdin());
        stdin.read_line(&mut line).await?;
        matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    };
    let decision = if approved {
        if let Some(h) = hook {
            run_auth_hook(&h, &item.approval_id, &item.tool_name, &topic).await?;
        }
        sign_approval_decision(&kp, &item, &topic, lease_uses)?
    } else {
        ApprovalDecision::Deny
    };
    client.submit_decision(&aid, decision).await?;
    writeln!(std::io::stdout().lock(), "DECISION_SUBMITTED {}", aid)?;
    let _ = link.shutdown().await;
    Ok(())
}

struct GateRpcTransport(RpcClient);
impl RpcTransport for GateRpcTransport {
    fn roundtrip(&self, payload: &[u8]) -> BoxFuture<'_, Result<Vec<u8>, String>> {
        let p = payload.to_vec();
        Box::pin(async move {
            self.0
                .call(&p, Duration::from_secs(30))
                .await
                .map(|b| b.to_vec())
                .map_err(|e| e.to_string())
        })
    }
}

async fn cmd_client(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let inv_path = arg_val(args, "--invite-file").ok_or("missing --invite-file")?;
    let inv_raw = read_secret_file(Path::new(&inv_path))?;
    let inv = Invite::decode(inv_raw.trim())?;
    let kp = load_or_create_key(&arg_val(args, "--key").ok_or("missing --key")?)?;

    let bus = Arc::new(Bus::new(BusConfig::default())?);
    let relay_urls: Vec<String> = inv.addr.relay_urls().map(ToString::to_string).collect();
    let node = Arc::new(
        NetNode::bind(
            &kp,
            Arc::clone(&bus),
            Arc::new(RevocationSet::new()),
            NetConfig {
                relay_urls: relay_urls.clone(),
                relay_auth_token: inv.relay_auth_token.clone(),
                transport_mode: if relay_urls.is_empty() {
                    TransportMode::DirectAndRelay
                } else {
                    TransportMode::RelayOnly
                },
                allow_peers: vec![NodeId(*inv.addr.id.as_bytes())],
                bridge_topics: vec!["mcp.req".into(), peer_reply_topic("mcp", &kp.id().0)],
                ticket_issuer: Some(*inv.addr.id.as_bytes()),
                ..Default::default()
            },
        )
        .await?,
    );
    let link = PeerLink::connect_invite(Arc::clone(&node), &inv, BackoffPolicy::default()).await?;
    let mut rx = link.subscribe_state();
    while *rx.borrow() != LinkState::Connected {
        rx.changed().await?;
    }
    let client = RpcClient::new_for_peer(&bus, "mcp", kp.id().0, 8)?;
    let backend = Arc::new(RemoteMcpBackend::new(GateRpcTransport(client)));
    serve_mcp_stdio(
        tokio::io::BufReader::new(tokio::io::stdin()),
        tokio::io::stdout(),
        backend,
    )
    .await?;
    let _ = link.shutdown().await;
    Ok(())
}
