use std::hint::black_box;
use std::io::Write;
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use skidact_core::auth::{
    NodeId, NodeKeypair, RevocationSet, TicketId, UnverifiedTicket, VerifyOptions,
};
use skidact_core::canonical::{action_digest, canonicalize_json_str, schema_hash};
use skidact_core::gate::{
    ApprovalVerifier, MAX_APPROVAL_TTL_S, PendingApproval, PendingApprovalStore,
};

fn percentile_ns(sorted: &[u64], pct: f64) -> u64 {
    let n = sorted.len();
    if n == 0 {
        return 0;
    }
    let rank = ((pct / 100.0) * (n as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(n.saturating_sub(1));
    sorted.get(idx).copied().unwrap_or(0)
}

fn fmt_ns(ns: u64) -> String {
    if ns >= 1_000_000 {
        format!("{:.2}ms", (ns as f64) / 1_000_000.0)
    } else if ns >= 1_000 {
        format!("{:.2}us", (ns as f64) / 1_000.0)
    } else {
        format!("{ns}ns")
    }
}

fn report_row(
    out: &mut impl Write,
    name: &str,
    mut samples: Vec<u64>,
    total_ns: u64,
) -> Result<(), String> {
    let n = samples.len();
    samples.sort_unstable();
    let p50 = percentile_ns(&samples, 50.0);
    let p95 = percentile_ns(&samples, 95.0);
    let p99 = percentile_ns(&samples, 99.0);
    let p9995 = percentile_ns(&samples, 99.95);
    let max = samples.last().copied().unwrap_or(0);
    let ops = if total_ns > 0 {
        (n as f64) / ((total_ns as f64) / 1_000_000_000.0)
    } else {
        0.0
    };
    writeln!(
        out,
        "{name:<28} | {n:>6} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>10.0}/s",
        fmt_ns(p50),
        fmt_ns(p95),
        fmt_ns(p99),
        fmt_ns(p9995),
        fmt_ns(max),
        ops,
    )
    .map_err(|e| format!("stdout write failed: {e}"))
}

fn bench_loop<F>(
    out: &mut impl Write,
    name: &str,
    warmup: usize,
    iters: usize,
    mut f: F,
) -> Result<(), String>
where
    F: FnMut(usize) -> Result<(), String>,
{
    for i in 0..warmup {
        f(i)?;
    }
    let mut samples = Vec::with_capacity(iters);
    let suite_start = Instant::now();
    for i in 0..iters {
        let t0 = Instant::now();
        f(warmup + i)?;
        samples.push(t0.elapsed().as_nanos().min(u64::MAX as u128) as u64);
    }
    let total_ns = suite_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    report_row(out, name, samples, total_ns)
}

#[cfg(unix)]
struct TempDir(std::path::PathBuf);

#[cfg(unix)]
impl TempDir {
    fn new() -> Result<Self, String> {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("skidact-core-perf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).map_err(|e| format!("create temp dir: {e}"))?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod temp dir: {e}"))?;
        Ok(Self(p))
    }
}

#[cfg(unix)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run() -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "=== skidact-core performance (release) ===\n{:<28} | {:>6} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>11}",
        "benchmark", "N", "p50", "p95", "p99", "p99.95", "max", "throughput"
    )
    .map_err(|e| format!("stdout write failed: {e}"))?;

    let issuer = NodeKeypair::generate().map_err(|e| format!("keygen: {e}"))?;
    let subject = NodeKeypair::generate()
        .map_err(|e| format!("keygen: {e}"))?
        .id();
    let issuer_id = issuer.id();
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let exp_s = now_s + 3600;
    let topics = vec!["bench.echo".to_string()];

    bench_loop(&mut out, "sktk_issue", 500, 20_000, |i| {
        let mut tid = [0u8; 16];
        if let Some((a, b)) = tid.split_at_mut_checked(8) {
            a.copy_from_slice(&(i as u64).to_le_bytes());
            b.copy_from_slice(&0xDEAD_BEEF_u64.to_le_bytes());
        }
        let bytes = UnverifiedTicket::issue(
            &issuer,
            subject,
            TicketId::from_bytes(tid),
            now_s,
            exp_s,
            0,
            topics.clone(),
        )
        .map_err(|e| format!("issue failed: {e:?}"))?;
        black_box(bytes);
        Ok(())
    })?;

    let ro_bytes = UnverifiedTicket::issue(
        &issuer,
        subject,
        TicketId::from_bytes([1u8; 16]),
        now_s,
        exp_s,
        0,
        topics.clone(),
    )
    .map_err(|e| format!("ro issue failed: {e:?}"))?;
    let empty_rev = RevocationSet::new();

    bench_loop(&mut out, "sktk_verify_readonly", 500, 20_000, |_| {
        let uv = UnverifiedTicket::decode(ro_bytes.expose_bytes())
            .map_err(|e| format!("decode: {e:?}"))?;
        let vt = uv
            .verify(
                &issuer_id,
                &subject,
                now_s + 1,
                &empty_rev,
                VerifyOptions::new(),
            )
            .map_err(|e| format!("verify: {e:?}"))?;
        black_box(vt);
        Ok(())
    })?;

    let mut mem_tickets = Vec::with_capacity(20_500);
    for i in 0..20_500usize {
        let mut tid = [0u8; 16];
        if let Some((a, _)) = tid.split_at_mut_checked(8) {
            a.copy_from_slice(&(i as u64).to_le_bytes());
        }
        let bytes = UnverifiedTicket::issue(
            &issuer,
            subject,
            TicketId::from_bytes(tid),
            now_s,
            exp_s,
            1,
            topics.clone(),
        )
        .map_err(|e| format!("mem ticket issue: {e:?}"))?;
        mem_tickets.push(bytes);
    }
    let mut mem_rev = RevocationSet::new();
    let mut mem_count = 0usize;
    bench_loop(&mut out, "revocation_burn_mem", 500, 20_000, |i| {
        if mem_count >= 3_500 {
            mem_rev = RevocationSet::new();
            mem_count = 0;
        }
        let raw = mem_tickets
            .get(i)
            .ok_or_else(|| "missing ticket".to_string())?;
        let uv =
            UnverifiedTicket::decode(raw.expose_bytes()).map_err(|e| format!("decode: {e:?}"))?;
        let vt = uv
            .verify(
                &issuer_id,
                &subject,
                now_s + 1,
                &mem_rev,
                VerifyOptions::new().require_one_time(true).burn(true),
            )
            .map_err(|e| format!("burn mem: {e:?}"))?;
        mem_count += 1;
        black_box(vt);
        Ok(())
    })?;

    #[cfg(unix)]
    {
        let dir = TempDir::new()?;
        let wal_rev = RevocationSet::with_wal(dir.0.join("burn.wal"))
            .map_err(|e| format!("with_wal: {e:?}"))?;
        let mut wal_tickets = Vec::with_capacity(520);
        for i in 0..520usize {
            let mut tid = [0u8; 16];
            if let Some((a, b)) = tid.split_at_mut_checked(8) {
                a.copy_from_slice(&(i as u64).to_le_bytes());
                b.copy_from_slice(&0xCAFE_BABE_u64.to_le_bytes());
            }
            let bytes = UnverifiedTicket::issue(
                &issuer,
                subject,
                TicketId::from_bytes(tid),
                now_s,
                exp_s,
                1,
                topics.clone(),
            )
            .map_err(|e| format!("wal ticket issue: {e:?}"))?;
            wal_tickets.push(bytes);
        }
        bench_loop(&mut out, "revocation_burn_wal_fsync", 20, 500, |i| {
            let raw = wal_tickets
                .get(i)
                .ok_or_else(|| "missing wal ticket".to_string())?;
            let uv = UnverifiedTicket::decode(raw.expose_bytes())
                .map_err(|e| format!("decode: {e:?}"))?;
            let vt = uv
                .verify(
                    &issuer_id,
                    &subject,
                    now_s + 1,
                    &wal_rev,
                    VerifyOptions::new().require_one_time(true).burn(true),
                )
                .map_err(|e| format!("burn wal: {e:?}"))?;
            black_box(vt);
            Ok(())
        })?;
    }

    let store: PendingApprovalStore<()> = PendingApprovalStore::new(128);
    let verifier =
        ApprovalVerifier::new(vec![issuer_id], std::sync::Arc::new(RevocationSet::new()));
    let mut gate_tickets = Vec::with_capacity(20_500);
    for i in 0..20_500usize {
        let mut tid = [0u8; 16];
        if let Some((a, b)) = tid.split_at_mut_checked(8) {
            a.copy_from_slice(&(i as u64).to_le_bytes());
            b.copy_from_slice(&0xFACE_B00C_u64.to_le_bytes());
        }
        let bytes = UnverifiedTicket::issue(
            &issuer,
            subject,
            TicketId::from_bytes(tid),
            now_s,
            exp_s,
            1,
            topics.clone(),
        )
        .map_err(|e| format!("gate ticket issue: {e:?}"))?;
        gate_tickets.push(bytes);
    }
    let sh = [7u8; 32];
    bench_loop(&mut out, "approval_store_lifecycle", 500, 20_000, |i| {
        let aid = format!("appr_{i}");
        let item = PendingApproval::new(
            aid.clone(),
            subject,
            "bench.echo".to_string(),
            sh,
            now_s + MAX_APPROVAL_TTL_S,
            (),
        );
        store
            .insert(item, now_s)
            .map_err(|e| format!("insert: {e}"))?;
        let raw = gate_tickets
            .get(i)
            .ok_or_else(|| "missing gate ticket".to_string())?
            .clone();
        store
            .set_approved(&aid, raw, issuer_id, now_s + 1)
            .map_err(|e| format!("set_approved: {e}"))?;
        let lease = store
            .try_begin_execute(&aid, &subject, now_s + 2)
            .map_err(|e| format!("try_begin_execute: {e}"))?;
        let approved = verifier
            .dry_run_verify(lease.ticket_bytes(), &subject, "bench.echo", now_s + 2)
            .map_err(|e| format!("dry_run: {e}"))?;
        store
            .remove_completed(&aid)
            .map_err(|e| format!("remove_completed: {e}"))?;
        black_box(approved);
        Ok(())
    })?;

    let sample_json = r#"{"tool":"ax_set_value","args":{"handle":"e1:n42","value":"hello","nested":{"a":1,"b":[true,false,"ok"]}},"nonce":987654}"#;
    let peer = NodeId::from_bytes([3u8; 32]);
    bench_loop(&mut out, "canonical_json_blake3", 500, 20_000, |_| {
        let canon = canonicalize_json_str(sample_json).map_err(|e| format!("canon: {e}"))?;
        let sh = schema_hash(sample_json).map_err(|e| format!("schema_hash: {e}"))?;
        let digest = action_digest(&peer, "ax_set_value", &sh, &canon, "appr_1")
            .map_err(|e| format!("action_digest: {e}"))?;
        black_box(digest);
        Ok(())
    })?;

    Ok(())
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        let mut out = std::io::stderr().lock();
        let _ = writeln!(out, "core_perf failed: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
