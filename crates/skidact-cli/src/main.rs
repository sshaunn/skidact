//! `skidact` Layer-0 microkernel CLI (`init`, `ticket`, `up`, `pub`, `sub`).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use skidact_auth::{
    decode_hex, encode_hex, load_keypair, random_ticket_id, save_keypair, NodeKeypair,
    RevocationSet, UnverifiedTicket, FLAG_ONE_TIME,
};
use skidact_bus::{Bus, BusConfig};
use skidact_ipc::transport_unix::serve_unix;
use skidact_ipc::{BrokerConfig, BrokerState, Client};
use skidact_wire::FrameKind;
use tokio::runtime::Runtime;
use tokio::sync::oneshot;

type CliRes = Result<(), Box<dyn std::error::Error>>;

fn default_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into())).join(".skidact")
}

fn load_ticket_arg(args: &[String]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if args.iter().any(|a| a == "--ticket-stdin") {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        return Ok(decode_hex(s.trim())?);
    }
    if let Some(p) = arg_val(args, "--ticket-file") {
        let raw = std::fs::read_to_string(p)?;
        return Ok(decode_hex(raw.trim())?);
    }
    let hex =
        arg_val(args, "--ticket").ok_or("missing --ticket-stdin, --ticket-file, or --ticket")?;
    Ok(decode_hex(&hex)?)
}

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w.first().is_some_and(|s| s == flag))
        .and_then(|w| w.get(1).cloned())
}

fn cmd_ticket(dir: &Path, args: &[String]) -> CliRes {
    let kp = load_keypair(dir)?;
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
    let flags = if args.iter().any(|a| a == "--one-time") {
        FLAG_ONE_TIME
    } else {
        0
    };
    let tid = random_ticket_id();
    let raw = UnverifiedTicket::issue(&kp, [0u8; 32], tid, now, now + ttl, flags, pubs, subs)?;
    writeln!(std::io::stdout().lock(), "{}", encode_hex(&raw))?;
    Ok(())
}

fn cmd_up(rt: &Runtime, dir: &Path, sock: &Path) -> CliRes {
    let kp = load_keypair(dir)?;
    let bus = Arc::new(Bus::new(BusConfig::default())?);
    let state = Arc::new(BrokerState::new(
        kp.id().0,
        bus,
        Arc::new(RevocationSet::new()),
        BrokerConfig::default(),
    ));
    let (rtx, rrx) = oneshot::channel();
    let sock_echo = sock.to_path_buf();
    rt.block_on(async move {
        let echo = tokio::spawn(async move {
            if rrx.await.is_ok() {
                let _ = writeln!(std::io::stdout().lock(), "READY {}", sock_echo.display());
                let _ = std::io::stdout().lock().flush();
            }
        });
        let res = serve_unix(dir, sock, state, Some(rtx), async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
        let _ = echo.await;
        res
    })?;
    Ok(())
}

fn cmd_pub(rt: &Runtime, sock: &Path, args: &[String]) -> CliRes {
    let ticket = load_ticket_arg(args)?;
    let topic = args
        .get(args.len().saturating_sub(2))
        .ok_or("missing topic")?
        .clone();
    let payload = args.last().ok_or("missing payload")?.as_bytes().to_vec();
    rt.block_on(async move {
        let mut c = Client::connect_unix(sock).await?;
        c.auth(&ticket).await?;
        let tid = c.bind_pub(&topic).await?;
        c.publish(tid, 0, &payload).await
    })?;
    Ok(())
}

fn cmd_sub(rt: &Runtime, sock: &Path, args: &[String]) -> CliRes {
    let ticket = load_ticket_arg(args)?;
    let since_ms: u64 = arg_val(args, "--since-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let count: usize = arg_val(args, "--count")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let topic = args.last().ok_or("missing topic")?.clone();
    rt.block_on(async move {
        let mut c = Client::connect_unix(sock).await?;
        c.auth(&ticket).await?;
        let _ = c.subscribe(&topic, since_ms).await?;
        let mut got = 0usize;
        while got < count {
            let Some((hdr, pl)) = c.recv().await? else {
                break;
            };
            if hdr.kind == FrameKind::Data {
                let mut out = std::io::stdout().lock();
                out.write_all(&pl)?;
                out.write_all(b"\n")?;
                out.flush()?;
                got += 1;
            }
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })
}

fn main() -> CliRes {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let dir = arg_val(&args, "--dir").map_or_else(default_dir, PathBuf::from);
    let sock = arg_val(&args, "--sock").map_or_else(|| dir.join("bus.sock"), PathBuf::from);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    match cmd {
        "init" => {
            let kp = NodeKeypair::generate();
            save_keypair(&dir, &kp)?;
            writeln!(std::io::stdout().lock(), "{}", kp.id().to_hex())?;
            Ok(())
        }
        "ticket" => cmd_ticket(&dir, &args),
        "up" => cmd_up(&rt, &dir, &sock),
        "pub" => cmd_pub(&rt, &sock, &args),
        "sub" => cmd_sub(&rt, &sock, &args),
        _ => Err("usage: skidact [init|ticket|up|pub|sub]".into()),
    }
}
