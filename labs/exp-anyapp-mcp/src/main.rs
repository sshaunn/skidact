use std::sync::Arc;

use exp_anyapp_mcp::build_anyapp_host;
use mod_mcp::{serve_mcp_stdio, LocalMcpBackend};
use skidact_auth::{NodeKeypair, RevocationSet};
use tokio::io::BufReader;

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w.first().is_some_and(|s| s == flag))
        .and_then(|w| w.get(1).cloned())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let pid: Option<i32> = arg_val(&args, "--pid").and_then(|s| s.parse().ok());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_stdio(pid))
}

#[cfg(target_os = "macos")]
async fn run_stdio(pid: Option<i32>) -> Result<(), Box<dyn std::error::Error>> {
    let kp = NodeKeypair::generate();
    let rev = Arc::new(RevocationSet::new());
    let ax = Arc::new(exp_anyapp_mcp::ax::macos::CidreAxBackend::new(pid));
    let host = build_anyapp_host(kp.id().0, kp, rev, ax);
    let backend = Arc::new(LocalMcpBackend::new(host, NodeKeypair::generate().id()));
    serve_mcp_stdio(
        BufReader::new(tokio::io::stdin()),
        tokio::io::stdout(),
        backend,
    )
    .await?;
    Ok(())
}

#[cfg(not(target_os = "macos"))]
async fn run_stdio(_pid: Option<i32>) -> Result<(), Box<dyn std::error::Error>> {
    Err("exp-anyapp-mcp live AX server requires macOS".into())
}
