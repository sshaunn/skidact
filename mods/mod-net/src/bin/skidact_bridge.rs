//! `skidact-bridge`: Layer-1 CLI bridging a local `skidact` Bus to remote peers via `mod-net`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mod_net::{NetConfig, NetNode, TransportMode};
use skidact_auth::{decode_hex, encode_hex, load_keypair, NodeId, RevocationSet, UnverifiedTicket};
use skidact_bus::{Bus, BusConfig};
use skidact_ipc::transport_unix::serve_unix;
use skidact_ipc::{BrokerConfig, BrokerState};
use tokio::sync::oneshot;

type CliRes = Result<(), Box<dyn std::error::Error>>;

fn default_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into())).join(".skidact")
}

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w.first().is_some_and(|s| s == flag))
        .and_then(|w| w.get(1).cloned())
}

fn cmd_ticket(dir: &Path, args: &[String]) -> CliRes {
    let kp = load_keypair(dir)?;
    let sub_hex = arg_val(args, "--subject").ok_or("missing --subject <node_id_hex>")?;
    let sub = NodeId::from_hex(&sub_hex)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let ttl: u64 = arg_val(args, "--ttl")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3600);
    let pubs = arg_val(args, "--pub")
        .map(|s| s.split(',').map(str::to_string).collect())
        .unwrap_or_default();
    let subs = arg_val(args, "--sub")
        .map(|s| s.split(',').map(str::to_string).collect())
        .unwrap_or_default();
    let mut tid = [0u8; 16];
    let (a, b) = tid.split_at_mut(8);
    a.copy_from_slice(&now.to_le_bytes());
    b.copy_from_slice(&u64::from(std::process::id()).to_le_bytes());
    let raw = UnverifiedTicket::issue(&kp, sub.0, tid, now, now + ttl, 0, pubs, subs)?;
    writeln!(std::io::stdout().lock(), "{}", encode_hex(&raw))?;
    Ok(())
}

fn cmd_up(dir: &Path, sock: &Path, args: &[String]) -> CliRes {
    let kp = load_keypair(dir)?;
    let peer = NodeId::from_hex(&arg_val(args, "--peer").ok_or("missing --peer")?)?;
    let ticket = decode_hex(&arg_val(args, "--ticket").ok_or("missing --ticket")?)?;
    let topics: Vec<String> = arg_val(args, "--topics")
        .ok_or("missing --topics")?
        .split(',')
        .map(str::to_string)
        .collect();
    let cfg = NetConfig {
        relay_urls: arg_val(args, "--relay").into_iter().collect(),
        relay_auth_token: arg_val(args, "--token"),
        transport_mode: if args.iter().any(|a| a == "--relay-only") {
            TransportMode::RelayOnly
        } else {
            TransportMode::DirectAndRelay
        },
        allow_peers: vec![peer],
        bridge_topics: topics,
        ticket_issuer: arg_val(args, "--issuer")
            .map(|h| NodeId::from_hex(&h))
            .transpose()?
            .map(|id| id.0),
        ..Default::default()
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let bus = Arc::new(Bus::new(BusConfig::default())?);
        let rev = Arc::new(RevocationSet::new());
        let node = NetNode::bind(&kp, Arc::clone(&bus), Arc::clone(&rev), cfg).await?;
        writeln!(std::io::stdout().lock(), "NODE {}", node.node_id().to_hex())?;
        let state = Arc::new(BrokerState::new(
            kp.id().0,
            bus,
            rev,
            BrokerConfig::default(),
        ));
        let (rtx, rrx) = oneshot::channel();
        let (dir_p, sock_p) = (dir.to_path_buf(), sock.to_path_buf());
        let ipc = tokio::spawn(async move {
            let _ = serve_unix(&dir_p, &sock_p, state, Some(rtx), async {}).await;
        });
        let _ = rrx.await;
        writeln!(std::io::stdout().lock(), "READY {}", sock.display())?;
        let _bridge = node.accept_peer(ticket).await?;
        let _ = ipc.await;
        Ok::<_, Box<dyn std::error::Error>>(())
    })
}

fn main() -> CliRes {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let dir = arg_val(&args, "--dir").map_or_else(default_dir, PathBuf::from);
    let sock = arg_val(&args, "--sock").map_or_else(|| dir.join("bridge.sock"), PathBuf::from);
    match cmd {
        "ticket" => cmd_ticket(&dir, &args),
        "up" => cmd_up(&dir, &sock, &args),
        _ => Err("usage: skidact-bridge [ticket|up]".into()),
    }
}
