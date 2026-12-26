#![cfg(any(
    all(
        feature = "ax",
        feature = "capture",
        feature = "clipboard",
        feature = "foreground-input",
        feature = "mock"
    ),
    all(target_os = "macos", feature = "ax")
))]

use std::process::Command;

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn open_fd_count() -> Result<usize, String> {
    #[cfg(target_os = "macos")]
    let dir = "/dev/fd";
    #[cfg(target_os = "linux")]
    let dir = "/proc/self/fd";

    let entries = std::fs::read_dir(dir).map_err(|e| format!("read_dir({dir}): {e}"))?;
    Ok(entries.count())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn open_fd_count() -> Result<usize, String> {
    Ok(0)
}

#[cfg(unix)]
fn current_rss_kib() -> Result<u64, String> {
    let pid = std::process::id().to_string();
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .map_err(|e| format!("ps -o rss=: {e}"))?;
    if !out.status.success() {
        return Err(format!("ps exited with {}", out.status));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim()
        .parse::<u64>()
        .map_err(|e| format!("parse rss '{text}': {e}"))
}

#[cfg(not(unix))]
fn current_rss_kib() -> Result<u64, String> {
    Ok(0)
}

#[cfg(all(
    feature = "ax",
    feature = "capture",
    feature = "clipboard",
    feature = "foreground-input",
    feature = "mock"
))]
#[test]
fn soak_mock_os_2000_cycles_bounded_fds_and_rss() {
    use std::sync::Arc;

    use skidact_core::clock::FakeClock;
    use skidact_os::Rect;
    use skidact_os::ax::{
        AxAction, AxBounds, AxNode, AxRole, BackgroundAx, ElementHandle, WindowId, WindowInfo,
    };
    use skidact_os::capture::{CaptureOptions, CaptureTarget, DisplayId, ScreenCapture};
    use skidact_os::clipboard::{Clipboard, ClipboardWriteOptions};
    use skidact_os::input::{
        DEFAULT_STUCK_KEY_TIMEOUT_MS, ForegroundFocusConsent, InputSession, KeyCode,
    };
    use skidact_os::mock::{MockCapture, MockClipboard, MockInputBackend, MockOs};

    const WARMUP_CYCLES: usize = 64;
    const SOAK_CYCLES: usize = 2_500;
    const MAX_DELTA_FDS: usize = 2;
    const MAX_DELTA_RSS_KIB: u64 = 64 * 1024;

    let run_one_cycle = |i: usize| -> Result<(), String> {
        let mock_os = MockOs::new();
        let wid = WindowId::new(100, (i as u64) + 1);
        let root = AxNode {
            handle: ElementHandle::default(),
            role: "AXWindow".to_string(),
            canonical_role: AxRole::Window,
            title: Some("SoakWin".to_string()),
            children: vec![AxNode {
                handle: ElementHandle::default(),
                role: "AXButton".to_string(),
                canonical_role: AxRole::Button,
                title: Some("OK".to_string()),
                actions: vec!["AXPress".to_string()],
                ..AxNode::default()
            }],
            ..AxNode::default()
        };
        mock_os.add_window(
            WindowInfo {
                id: wid,
                title: "SoakWin".to_string(),
                app_name: "SoakApp".to_string(),
                bounds: Rect {
                    x: 0,
                    y: 0,
                    width: 800,
                    height: 600,
                },
            },
            root,
        );

        let snap = mock_os
            .snapshot(wid, AxBounds::default())
            .map_err(|e| format!("snapshot: {e}"))?;
        let btn = snap
            .root
            .children
            .first()
            .ok_or_else(|| "missing child button".to_string())?;
        mock_os
            .perform(&btn.handle, AxAction::Press)
            .map_err(|e| format!("perform: {e}"))?;

        let cap = MockCapture::new();
        let cap_opts = CaptureOptions {
            max_width: 64,
            max_height: 64,
            ..CaptureOptions::default()
        };
        let frame = cap
            .capture(CaptureTarget::Display(DisplayId::from_raw(1)), cap_opts)
            .map_err(|e| format!("capture: {e}"))?;
        if frame.width == 0 || frame.height == 0 {
            return Err("empty captured frame".to_string());
        }

        let cb = MockClipboard::new();
        let payload = format!("soak-cycle-{i}");
        cb.write_text(&payload, ClipboardWriteOptions::default())
            .map_err(|e| format!("write_text: {e}"))?;
        let (_, read_back) = cb
            .read_text_with_revision()
            .map_err(|e| format!("read_text_with_revision: {e}"))?;
        if read_back.as_deref() != Some(payload.as_str()) {
            return Err("clipboard roundtrip mismatch".to_string());
        }

        let clock = Arc::new(FakeClock::new(1_000, 0));
        let mut session = InputSession::open(
            MockInputBackend::new(),
            clock,
            ForegroundFocusConsent::acknowledge_focus_steal(),
            DEFAULT_STUCK_KEY_TIMEOUT_MS,
        )
        .map_err(|e| format!("InputSession::open: {e}"))?;
        session
            .key_down(KeyCode::A)
            .map_err(|e| format!("key_down: {e}"))?;
        session.release_all();
        drop(session);

        Ok(())
    };

    for i in 0..WARMUP_CYCLES {
        assert!(run_one_cycle(i).is_ok());
    }

    let fd_before = open_fd_count().unwrap_or(0);
    let rss_before = current_rss_kib().unwrap_or(0);

    for i in 0..SOAK_CYCLES {
        let res = run_one_cycle(i + WARMUP_CYCLES);
        assert!(res.is_ok(), "soak cycle {i} failed: {res:?}");
    }

    let fd_after = open_fd_count().unwrap_or(0);
    let rss_after = current_rss_kib().unwrap_or(0);

    let delta_fds = fd_after.saturating_sub(fd_before);
    let delta_rss_kib = rss_after.saturating_sub(rss_before);

    assert!(
        delta_fds <= MAX_DELTA_FDS,
        "FD leak detected in MockOs soak: before={fd_before}, after={fd_after}, delta={delta_fds}"
    );
    assert!(
        delta_rss_kib <= MAX_DELTA_RSS_KIB,
        "RSS growth exceeded bound in MockOs soak: before={rss_before} KiB, after={rss_after} KiB, delta={delta_rss_kib} KiB"
    );
}

#[cfg(all(target_os = "macos", feature = "ax"))]
#[test]
fn soak_macos_native_ax_new_shutdown_bounded_fds_and_rss() {
    use skidact_os::ax::{BackgroundAx, NativeAx};
    use skidact_os::error::OsError;

    const WARMUP_CYCLES: usize = 4;
    const SOAK_CYCLES: usize = 200;
    const MAX_DELTA_FDS: usize = 2;
    const MAX_DELTA_RSS_KIB: u64 = 32 * 1024;

    let probe = NativeAx::new();
    assert!(probe.is_ok(), "NativeAx::new probe failed: {probe:?}");
    let Ok(probe) = probe else {
        return;
    };
    if !probe.is_trusted() {
        assert_eq!(probe.list_windows(None), Err(OsError::NotTrusted));
        probe.shutdown();
        return;
    }
    probe.shutdown();

    for _ in 0..WARMUP_CYCLES {
        let ax = NativeAx::new();
        assert!(ax.is_ok(), "NativeAx::new warmup failed: {ax:?}");
        if let Ok(ax) = ax {
            let _ = ax.is_trusted();
            ax.shutdown();
            ax.shutdown();
        }
    }

    let fd_before = open_fd_count().unwrap_or(0);
    let rss_before = current_rss_kib().unwrap_or(0);

    for i in 0..SOAK_CYCLES {
        let ax = NativeAx::new();
        assert!(ax.is_ok(), "NativeAx::new cycle {i} failed: {ax:?}");
        if let Ok(ax) = ax {
            assert!(ax.is_trusted());
            ax.shutdown();
        }
    }

    let fd_after = open_fd_count().unwrap_or(0);
    let rss_after = current_rss_kib().unwrap_or(0);

    let delta_fds = fd_after.saturating_sub(fd_before);
    let delta_rss_kib = rss_after.saturating_sub(rss_before);

    assert!(
        delta_fds <= MAX_DELTA_FDS,
        "FD leak detected in NativeAx soak: before={fd_before}, after={fd_after}, delta={delta_fds}"
    );
    assert!(
        delta_rss_kib <= MAX_DELTA_RSS_KIB,
        "RSS growth exceeded bound in NativeAx soak: before={rss_before} KiB, after={rss_after} KiB, delta={delta_rss_kib} KiB"
    );
}
