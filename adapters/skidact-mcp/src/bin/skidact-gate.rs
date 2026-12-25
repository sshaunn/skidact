use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::json;
use tokio::io::AsyncBufReadExt;

use skidact_core::auth::{
    NodeId, NodeKeypair, RevocationSet, load_or_create_keypair, read_secret_file, write_secret_file,
};
use skidact_core::gate::ApprovalVerifier;
use skidact_mcp::cli::approve::{
    ApprovalClient, sign_approval_decision, validate_and_render_inspect,
};
use skidact_mcp::cli::expose::{ChildSandboxConfig, SandboxedChildMcp};
use skidact_mcp::mcp::host::{McpHost, OnPendingCb};
use skidact_mcp::mcp::net_helpers::{
    bind_host_node, call_mcp, dial_invite_link, serve_mcp_session,
};
use skidact_mcp::mcp::protocol::{RpcCallFn, serve_mcp_stdio};
use skidact_mcp::mcp::registry::ToolRegistry;
use skidact_net::Invite;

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
            Some("expose") => cmd_expose(&args).await,
            Some("approve") => cmd_approve(&args).await,
            Some("client") => cmd_client(&args).await,
            _ => Err("usage: skidact-gate [keygen|expose|approve|client] ...".into()),
        }
    })
}

fn cmd_keygen(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let dir = arg_val(args, "--key").ok_or("missing --key <dir>")?;
    let kp = load_or_create_key(&dir)?;
    writeln!(std::io::stdout().lock(), "{}", kp.id().to_hex())?;
    Ok(())
}

async fn cmd_expose(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let cmd_str = arg_val(args, "--cmd").ok_or("missing --cmd <command>")?;
    let peer = NodeId::from_hex(&arg_val(args, "--allow-peer").ok_or("missing --allow-peer")?)?;
    let approver =
        NodeId::from_hex(&arg_val(args, "--approver-pk").ok_or("missing --approver-pk")?)?;
    let key_dir = arg_val(args, "--key").ok_or("missing --key <dir>")?;
    let wal_dir = arg_val(args, "--wal").unwrap_or_else(|| key_dir.clone());
    let kp = load_or_create_key(&key_dir)?;
    let read_only_tools: BTreeSet<String> = arg_val(args, "--read-only")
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
    let cmd_parts: Vec<String> = cmd_str.split_whitespace().map(str::to_string).collect();
    let child = Arc::new(
        SandboxedChildMcp::spawn(ChildSandboxConfig {
            cmd: cmd_parts,
            env_allow,
            read_only_tools,
        })
        .await?,
    );
    let mut reg = ToolRegistry::new();
    child.register_into(&mut reg)?;

    let rev = Arc::new(RevocationSet::with_wal(
        PathBuf::from(&wal_dir).join("revocations.wal"),
    )?);
    let verifier = Arc::new(ApprovalVerifier::new(vec![approver], Arc::clone(&rev)));
    let on_pending: OnPendingCb = Arc::new(|approval_id, tool| {
        let line = json!({
            "event": "pending_approval",
            "approval_id": approval_id,
            "tool": tool,
        });
        let _ = writeln!(std::io::stderr().lock(), "{line}");
    });
    let host = Arc::new(McpHost::new(reg, verifier, Some(on_pending)));

    let relay_urls: Vec<String> = arg_val(args, "--relay").into_iter().collect();
    let node = bind_host_node(&kp, rev, vec![peer, approver], relay_urls, 4).await?;

    let client_inv = node.mint_invite(&kp, peer, 3600, vec!["mcp".into()])?;
    let approver_inv = node.mint_invite(&kp, approver, 3600, vec!["skidact.approval".into()])?;

    if let Some(p) = arg_val(args, "--write-client-invite") {
        write_secret_file(Path::new(&p), client_inv.as_bytes())?;
    }
    if let Some(p) = arg_val(args, "--write-approver-invite") {
        write_secret_file(Path::new(&p), approver_inv.as_bytes())?;
    }
    writeln!(std::io::stderr().lock(), "HOST_PK {}", kp.id().to_hex())?;

    loop {
        match node.accept_peer().await {
            Ok(sess) => {
                let h = Arc::clone(&host);
                tokio::spawn(async move {
                    serve_mcp_session(&sess, h);
                    let _ = sess.wait_closed().await;
                    sess.shutdown().await;
                });
            }
            Err(ref e) if e.kind() == skidact_net::NetErrorKind::Closed => break Ok(()),
            Err(_) => {}
        }
    }
}

async fn cmd_approve(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let inv_path = arg_val(args, "--invite-file").ok_or("missing --invite-file")?;
    let inv_raw = read_secret_file(Path::new(&inv_path))?;
    let inv = Invite::decode(inv_raw.expose_str().trim())?;
    let kp = load_or_create_key(&arg_val(args, "--key").ok_or("missing --key")?)?;

    let (_node, link) = dial_invite_link(&kp, &inv).await?;
    let client = ApprovalClient::new(Arc::clone(&link));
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
    let (rendered, topic) = validate_and_render_inspect(&item)?;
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
        sign_approval_decision(&kp, &item, &topic)?
    } else {
        skidact_mcp::mcp::wire::ApprovalDecision::Deny
    };
    client.submit_decision(&aid, decision).await?;
    writeln!(std::io::stdout().lock(), "DECISION_SUBMITTED {aid}")?;
    drop(client);
    if let Ok(l) = Arc::try_unwrap(link) {
        l.shutdown().await;
    }
    Ok(())
}

async fn cmd_client(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let inv_path = arg_val(args, "--invite-file").ok_or("missing --invite-file")?;
    let inv_raw = read_secret_file(Path::new(&inv_path))?;
    let inv = Invite::decode(inv_raw.expose_str().trim())?;
    let kp = load_or_create_key(&arg_val(args, "--key").ok_or("missing --key")?)?;

    let (_node, link) = dial_invite_link(&kp, &inv).await?;
    let link_c = Arc::clone(&link);
    let call_fn: RpcCallFn = Arc::new(move |req| {
        let l = Arc::clone(&link_c);
        Box::pin(async move { call_mcp(&l, &req).await })
    });
    serve_mcp_stdio(
        tokio::io::BufReader::new(tokio::io::stdin()),
        tokio::io::stdout(),
        call_fn,
    )
    .await?;
    if let Ok(l) = Arc::try_unwrap(link) {
        l.shutdown().await;
    }
    Ok(())
}
