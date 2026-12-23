#![cfg(target_os = "macos")]
#![allow(clippy::expect_used, reason = "dogfooding spike test")]

use std::io::Write as _;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use skidact_core::auth::{
    random_ticket_id, NodeKeypair, RevocationSet, UnverifiedTicket, FLAG_ONE_TIME,
};
use skidact_core::canonical::{action_digest, action_topic, parse_strict_json, schema_hash};
use skidact_core::gate::{ApprovalStatus, ApprovalVerifier, PendingApproval, PendingApprovalStore};
use skidact_net::{Invite, NetConfig, NetNode, UniBackpressure};
use skidact_os::ax::{AxAction, AxBounds, AxNode, BackgroundAx, NativeAx, WindowId};
use skidact_os::capture::{CaptureOptions, CaptureTarget, NativeScreenCapture, ScreenCapture};
use skidact_os::clipboard::{
    Clipboard, ClipboardSensitivity, ClipboardWriteOptions, MacOsClipboard,
};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn is_safe_press_title(role: &str, title: Option<&str>) -> bool {
    let Some(t) = title.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let lower = t.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "close" | "minimize" | "zoom" | "full screen" | "quit" | "delete" | "remove"
    ) {
        return false;
    }
    role == "AXRadioButton" || role == "AXButton"
}

fn find_pressable_nodes<'a>(node: &'a AxNode, out: &mut Vec<&'a AxNode>) {
    if is_safe_press_title(&node.role, node.title.as_deref())
        && node.actions.iter().any(|a| a == "AXPress")
        && !node.handle.is_empty()
    {
        out.push(node);
    }
    for ch in &node.children {
        find_pressable_nodes(ch, out);
    }
}

struct AppGuard {
    pid: i32,
    launched_by_us: bool,
}

impl Drop for AppGuard {
    fn drop(&mut self) {
        if self.launched_by_us {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(self.pid.to_string())
                .status();
        }
    }
}

fn find_app_pid(name: &str) -> Option<i32> {
    let out = Command::new("pgrep").arg("-x").arg(name).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().next()?.trim().parse::<i32>().ok()
}

async fn ensure_background_app(ax: &NativeAx, app_name: &str) -> Option<(AppGuard, WindowId)> {
    let existing = find_app_pid(app_name);
    let launched_by_us = existing.is_none();
    if launched_by_us {
        let status = Command::new("open")
            .arg("-g")
            .arg("-a")
            .arg(app_name)
            .status()
            .ok()?;
        if !status.success() {
            return None;
        }
    }

    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if let Some(pid) = find_app_pid(app_name) {
            if let Ok(wins) = ax.list_windows(Some(pid)) {
                if let Some(w) = wins.first() {
                    return Some((
                        AppGuard {
                            pid,
                            launched_by_us,
                        },
                        w.id,
                    ));
                }
            }
        }
        tokio::task::yield_now().await;
    }
    if launched_by_us {
        if let Some(pid) = find_app_pid(app_name) {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(pid.to_string())
                .status();
        }
    }
    None
}

#[tokio::test]
#[ignore = "requires live macOS TCC and real Clock.app/Calculator.app"]
async fn dogfood_20_rounds_real_macos_app() {
    let require_tcc = std::env::var("SKIDACT_REQUIRE_LIVE_TCC").as_deref() == Ok("1");
    let ax = NativeAx::new().expect("spawn NativeAx worker");
    let cap = NativeScreenCapture::new();
    if !ax.is_trusted() || !cap.is_permitted() {
        if require_tcc {
            panic!("SKIDACT_REQUIRE_LIVE_TCC=1 set, but Accessibility/ScreenCapture TCC missing");
        }
        return;
    }

    let pid_before = ax.focused_app_pid().expect("focused_app_pid before");

    // Prefer Clock.app; fallback to Calculator.app if Clock has no pressable background button.
    let (mut _app_guard, mut target_win, app_label) =
        if let Some((guard, win)) = ensure_background_app(&ax, "Clock").await {
            let snap = ax.snapshot(win, AxBounds::default()).ok();
            let has_btn = snap.as_ref().is_some_and(|s| {
                let mut btns = Vec::new();
                find_pressable_nodes(&s.root, &mut btns);
                !btns.is_empty()
            });
            if has_btn {
                (guard, win, "Clock.app")
            } else {
                drop(guard);
                let (g2, w2) = ensure_background_app(&ax, "Calculator")
                    .await
                    .expect("launch background Calculator.app");
                (g2, w2, "Calculator.app")
            }
        } else {
            let (g2, w2) = ensure_background_app(&ax, "Calculator")
                .await
                .expect("launch background Calculator.app");
            (g2, w2, "Calculator.app")
        };

    // Assert launching in background did NOT steal focus.
    let pid_after_launch = ax.focused_app_pid().expect("focused_app_pid after launch");
    assert_eq!(
        pid_after_launch, pid_before,
        "background app launch stole focus!"
    );

    // Wire skidact-net Host + Client + UniReceiver
    let host_kp = NodeKeypair::generate();
    let client_kp = NodeKeypair::generate();
    let approver_kp = NodeKeypair::generate();
    let rev = Arc::new(RevocationSet::new());

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::clone(&rev),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id().0)
                .with_max_uni_streams(16)
                .with_max_uni_bytes(4 * 1024 * 1024),
        )
        .await
        .expect("bind host NetNode"),
    );
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::clone(&rev),
            NetConfig::default()
                .with_allow_peers(vec![host_kp.id()])
                .with_ticket_issuer(host_kp.id().0)
                .with_max_uni_streams(16)
                .with_max_uni_bytes(4 * 1024 * 1024),
        )
        .await
        .expect("bind client NetNode"),
    );

    let inv_str = host
        .mint_invite(
            &host_kp,
            client_kp.id(),
            300,
            vec!["mcp".into(), "video.frame".into()],
        )
        .expect("mint_invite");
    let inv = Invite::decode(&inv_str).expect("decode invite");

    let host_c = Arc::clone(&host);
    let accept_task = tokio::spawn(async move { host_c.accept_peer().await });
    let mut csess = client.connect_invite(&inv).await.expect("connect_invite");
    let mut hsess = accept_task
        .await
        .expect("accept join")
        .expect("accept_peer");
    let mut uni_rx = hsess.open_uni_receiver(UniBackpressure::DropOldest { capacity: 8 });

    // Wire skidact-core PendingApprovalStore + ApprovalVerifier + ephemeral clipboard
    let store = PendingApprovalStore::new(32);
    let verifier = ApprovalVerifier::new(vec![approver_kp.id().0], Arc::clone(&rev));
    let ephemeral_cb = MacOsClipboard::unique_ephemeral();
    let act_schema_val = parse_strict_json(r#"{"type":"object"}"#).expect("schema json");
    let act_schema = schema_hash(&act_schema_val).expect("schema_hash");

    let mut latencies_ms: Vec<u128> = Vec::with_capacity(20);
    let mut successes = 0usize;
    let mut focus_steals = 0usize;

    for round in 0..20usize {
        let t_round = Instant::now();

        // 1. Background ax.list_windows + ax.snapshot
        let wins = ax.list_windows(Some(target_win.pid)).expect("list_windows");
        if let Some(w) = wins.first() {
            target_win = w.id;
        }
        let snap = ax
            .snapshot(target_win, AxBounds::default())
            .expect("ax.snapshot");
        let mut btns = Vec::new();
        find_pressable_nodes(&snap.root, &mut btns);
        let btn = btns
            .get(round % btns.len().max(1))
            .copied()
            .expect("at least one pressable node in target app");

        // 2. NativeScreenCapture.capture -> send_uni -> UniReceiver::recv
        let frame = cap
            .capture(
                CaptureTarget::Window {
                    pid: target_win.pid,
                    os_window_id: target_win.os_window_id,
                },
                CaptureOptions {
                    max_width: 640,
                    max_height: 640,
                    ..Default::default()
                },
            )
            .expect("capture window");
        assert!(frame.width > 0 && frame.height > 0);
        assert!(
            frame.data.iter().any(|&b| b != 0),
            "captured frame had all-zero pixels"
        );
        csess
            .send_uni("video.frame", frame.data.clone())
            .await
            .expect("send_uni frame");
        let recv_frame = tokio::time::timeout(Duration::from_secs(3), uni_rx.recv())
            .await
            .expect("uni recv timeout")
            .expect("uni frame");
        assert_eq!(recv_frame.payload, frame.data);

        // 3. MacOsClipboard::unique_ephemeral() Transient write + CAS restore_if_unchanged
        let _c = ephemeral_cb
            .write_text(
                &format!("dogfood-round-{round}"),
                ClipboardWriteOptions {
                    sensitivity: ClipboardSensitivity::Transient,
                },
            )
            .expect("ephemeral clipboard write");
        let cb_snap = ephemeral_cb
            .snapshot(64 * 1024)
            .expect("ephemeral clipboard snapshot");
        assert!(cb_snap.complete);
        assert!(ephemeral_cb
            .restore_if_unchanged(&cb_snap)
            .expect("CAS restore_if_unchanged"));

        // 4. One-time SKTK verify_and_burn -> ax.perform(Press)
        let now = now_s();
        let appr_id = PendingApprovalStore::<()>::new_approval_id();
        let digest = action_digest(
            &client_kp.id(),
            "ax.press",
            &act_schema,
            &format!(r#"{{"round":{round}}}"#),
            &appr_id,
        );
        let topic = action_topic(&digest);
        let ticket = UnverifiedTicket::issue(
            &approver_kp,
            client_kp.id().0,
            random_ticket_id(),
            now.saturating_sub(1),
            now + 60,
            FLAG_ONE_TIME,
            vec![topic.clone()],
        )
        .expect("issue one-time SKTK");

        store
            .insert(
                PendingApproval {
                    approval_id: appr_id.clone(),
                    peer_id: client_kp.id(),
                    action_name: "ax.press".into(),
                    schema_hash: act_schema,
                    expires_at_unix_s: now + 60,
                    meta: (),
                    status: ApprovalStatus::Pending,
                },
                now,
            )
            .expect("store.insert");
        store
            .set_approved(&appr_id, ticket, approver_kp.id().0, now)
            .expect("store.set_approved");
        let (_meta, tok, _pk) = store
            .try_begin_execute(&appr_id, &client_kp.id(), now)
            .expect("store.try_begin_execute");
        verifier
            .verify_and_burn(&tok, &client_kp.id(), &topic, now)
            .expect("verify_and_burn one-time SKTK");

        let press_res = ax.perform(&btn.handle, AxAction::Press);
        if press_res.is_ok() {
            successes += 1;
        }

        // 5. Assert zero focus steals on EVERY round
        let pid_now = ax.focused_app_pid().expect("focused_app_pid round");
        if pid_now != pid_before {
            focus_steals += 1;
        }
        assert_eq!(
            pid_now, pid_before,
            "focus stolen on round {round} ({app_label})"
        );

        latencies_ms.push(t_round.elapsed().as_millis());
    }

    let mut sorted = latencies_ms.clone();
    sorted.sort_unstable();
    let min_ms = sorted.first().copied().unwrap_or(0);
    let median_ms = sorted.get(sorted.len() / 2).copied().unwrap_or(0);
    let p95_ms = sorted.get((sorted.len() * 95) / 100).copied().unwrap_or(0);
    let max_ms = sorted.last().copied().unwrap_or(0);

    let report = format!(
        "DOGFOOD_20_ROUNDS app={app_label} successes={successes}/20 focus_steals={focus_steals} min_ms={min_ms} median_ms={median_ms} p95_ms={p95_ms} max_ms={max_ms} per_round_ms={latencies_ms:?}\n"
    );
    let _ = std::io::stdout().write_all(report.as_bytes());

    assert!(
        successes >= 19,
        "expected >= 19/20 successful rounds, got {successes}/20"
    );
    assert!(
        median_ms < 2000,
        "expected median < 2000ms, got {median_ms}ms"
    );
    assert_eq!(focus_steals, 0, "expected 0 focus steals");

    csess.shutdown().await;
    hsess.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}
