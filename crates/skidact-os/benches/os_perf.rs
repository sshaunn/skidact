use std::hint::black_box;
use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use skidact_core::clock::FakeClock;
use skidact_os::ax::{
    sanitize_text, AxAction, AxBounds, AxNode, BackgroundAx, WindowBounds, WindowId, WindowInfo,
};
use skidact_os::capture::{CaptureOptions, CaptureTarget, DisplayId, ScreenCapture};
use skidact_os::input::{
    ForegroundFocusConsent, InputSession, KeyCode, DEFAULT_STUCK_KEY_TIMEOUT_MS,
};
use skidact_os::mock::{MockCapture, MockInputBackend, MockOs};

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

fn run_tier1(out: &mut impl Write) -> Result<(), String> {
    let raw = "Header\x07 value=sk-1234567890abcdef token=ghp_abcdef1234567890 normal text payload";
    bench_loop(out, "sanitize_text_512b", 500, 20_000, |_| {
        let s = sanitize_text("AXTextField", raw, 512);
        black_box(s);
        Ok(())
    })?;

    let mock = MockOs::new();
    let wid = WindowId {
        pid: 42,
        os_window_id: 100,
    };
    mock.add_window(
        WindowInfo {
            id: wid,
            title: "BenchWin".to_string(),
            app_name: "BenchApp".to_string(),
            bounds: WindowBounds {
                x: 0,
                y: 0,
                width: 800,
                height: 600,
            },
        },
        AxNode {
            handle: String::new(),
            role: "AXWindow".to_string(),
            title: Some("BenchWin".to_string()),
            value: None,
            actions: Vec::new(),
            children: vec![AxNode {
                handle: String::new(),
                role: "AXButton".to_string(),
                title: Some("OK".to_string()),
                value: None,
                actions: vec!["AXPress".to_string()],
                children: Vec::new(),
                ..AxNode::default()
            }],
            ..AxNode::default()
        },
    );
    bench_loop(out, "mock_ax_snapshot_perform", 500, 20_000, |_| {
        let snap = mock
            .snapshot(wid, AxBounds::default())
            .map_err(|e| format!("mock snapshot: {e}"))?;
        let btn = snap
            .root
            .children
            .first()
            .ok_or_else(|| "missing mock btn".to_string())?;
        mock.perform(&btn.handle, AxAction::Press)
            .map_err(|e| format!("mock perform: {e}"))?;
        Ok(())
    })?;

    let clock = Arc::new(FakeClock::new(1_000, 1_000));
    let mut sess = InputSession::open(
        MockInputBackend::new(),
        Arc::clone(&clock),
        ForegroundFocusConsent::acknowledge_focus_steal(),
        DEFAULT_STUCK_KEY_TIMEOUT_MS,
    )
    .map_err(|e| format!("input session open: {e}"))?;
    bench_loop(out, "input_session_key_sweep", 500, 20_000, |_| {
        sess.key_down(KeyCode::A)
            .map_err(|e| format!("key_down: {e}"))?;
        sess.key_up(KeyCode::A)
            .map_err(|e| format!("key_up: {e}"))?;
        let _ = sess.sweep_stuck();
        Ok(())
    })?;

    let cap = MockCapture::new();
    bench_loop(out, "mock_capture_1080p", 50, 500, |_| {
        let frame = cap
            .capture(
                CaptureTarget::Display(DisplayId(1)),
                CaptureOptions::default(),
            )
            .map_err(|e| format!("mock capture: {e}"))?;
        black_box(frame);
        Ok(())
    })?;
    Ok(())
}

#[cfg(target_os = "macos")]
mod macos_live {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use cidre::{cf, cg};
    use skidact_core::clock::FakeClock;
    use skidact_os::ax::{AxAction, AxBounds, AxNode, BackgroundAx, NativeAx, WindowId};
    use skidact_os::capture::{CaptureOptions, CaptureTarget, NativeScreenCapture, ScreenCapture};
    use skidact_os::clipboard::{Clipboard, ClipboardWriteOptions, MacOsClipboard};
    use skidact_os::doctor::{NativeOsDoctor, OsDoctor, PermissionStatus};
    use skidact_os::input::{
        ForegroundFocusConsent, InputSession, KeyCode, MacOsInputBackend,
        DEFAULT_STUCK_KEY_TIMEOUT_MS,
    };

    use super::bench_loop;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Result<Self, String> {
            use std::os::unix::fs::PermissionsExt;
            let p = std::env::temp_dir().join(format!("skidact-os-perf-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).map_err(|e| format!("mkdir: {e}"))?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod: {e}"))?;
            Ok(Self(p))
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct ChildGuard {
        child: Child,
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            drop(self.child.stdin.take());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    const SWIFT_APP: &str = r#"
import Cocoa
import CoreGraphics
import Foundation

final class AppDelegate: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    var timer: Timer?

    @objc func onPress() {
        print("PRESSED")
        fflush(stdout)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let content = NSView(frame: NSRect(x: 0, y: 0, width: 280, height: 140))
        let button = NSButton(title: "Trigger", target: self, action: #selector(onPress))
        button.frame = NSRect(x: 20, y: 70, width: 120, height: 32)
        content.addSubview(button)
        let field = NSTextField(frame: NSRect(x: 20, y: 24, width: 220, height: 24))
        field.stringValue = "initial"
        content.addSubview(field)
        window = NSWindow(
            contentRect: NSRect(x: 120, y: 120, width: 280, height: 140),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        window.title = "SkidactPerfWindow"
        window.contentView = content
        window.orderBack(nil)
        let pid = getpid()
        timer = Timer.scheduledTimer(withTimeInterval: 0.02, repeats: true) { [weak self] t in
            guard let self = self else { return }
            let opts: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
            guard let list = CGWindowListCopyWindowInfo(opts, kCGNullWindowID) as? [[String: Any]] else { return }
            for entry in list {
                let owner = entry[kCGWindowOwnerPID as String] as? Int32
                let layer = entry[kCGWindowLayer as String] as? Int32
                let winNum = entry[kCGWindowNumber as String] as? Int
                if owner == pid && layer == 0, let winNum = winNum, winNum > 0, winNum == self.window.windowNumber {
                    t.invalidate()
                    self.timer = nil
                    print("READY \(pid) \(winNum)")
                    fflush(stdout)
                    return
                }
            }
        }
        DispatchQueue.global(qos: .background).async {
            _ = try? FileHandle.standardInput.readToEnd()
            DispatchQueue.main.async { NSApp.terminate(nil) }
        }
    }
}
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
"#;

    fn find_handle(node: &AxNode, role: &str) -> Option<String> {
        if node.role == role {
            return Some(node.handle.clone());
        }
        for ch in &node.children {
            if let Some(h) = find_handle(ch, role) {
                return Some(h);
            }
        }
        None
    }

    static ACTIVE_MAGIC: AtomicI64 = AtomicI64::new(0);
    static TAP_NEEDS_REENABLE: AtomicBool = AtomicBool::new(false);
    static ACTIVE_TAP: Mutex<Option<mpsc::SyncSender<cg::EventType>>> = Mutex::new(None);
    const TEST_TAP_MASK: cg::EventMask = cg::EventType::KEY_DOWN.mask()
        | cg::EventType::KEY_UP.mask()
        | cg::EventType::FLAGS_CHANGED.mask()
        | cg::EventType::MOUSE_MOVED.mask()
        | cg::EventType::LEFT_MOUSE_DOWN.mask()
        | cg::EventType::LEFT_MOUSE_UP.mask()
        | cg::EventType::RIGHT_MOUSE_DOWN.mask()
        | cg::EventType::RIGHT_MOUSE_UP.mask()
        | cg::EventType::OHTER_MOUSE_DOWN.mask()
        | cg::EventType::OHTER_MOUSE_UP.mask()
        | cg::EventType::SCROLL_WHEEL.mask();

    extern "C" fn tap_callback(
        _proxy: *mut cg::EventTapProxy,
        ev_type: cg::EventType,
        event: &mut cg::Event,
        _user_info: *mut std::ffi::c_void,
    ) -> Option<&cg::Event> {
        if ev_type == cg::EventType::TAP_DISABLED_BY_TIMEOUT
            || ev_type == cg::EventType::TAP_DISABLED_BY_USER_INPUT
        {
            TAP_NEEDS_REENABLE.store(true, Ordering::Release);
            return Some(event);
        }
        let magic = ACTIVE_MAGIC.load(Ordering::Acquire);
        if magic == 0 || event.field_i64(cg::EventField::EVENT_SOURCE_USER_DATA) != magic {
            return Some(event);
        }
        if let Ok(guard) = ACTIVE_TAP.lock() {
            if let Some(tx) = guard.as_ref() {
                let _ = tx.try_send(ev_type);
            }
        }
        None
    }

    struct TapGuard {
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl TapGuard {
        fn start(magic: i64) -> Result<(Self, mpsc::Receiver<cg::EventType>), String> {
            let (tx, rx) = mpsc::sync_channel::<cg::EventType>(64);
            let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), ()>>(1);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = Arc::clone(&stop);
            if let Ok(mut g) = ACTIVE_TAP.lock() {
                *g = Some(tx);
            }
            ACTIVE_MAGIC.store(magic, Ordering::Release);
            let handle = std::thread::Builder::new()
                .name("skidact-perf-tap".to_string())
                .spawn(move || {
                    let Some(mut tap) = cg::EventTap::new::<std::ffi::c_void>(
                        cg::EventTapLocation::Hid,
                        cg::EventTapPlacement::HeadInsert,
                        cg::EventTapOpts::DEFAULT,
                        TEST_TAP_MASK,
                        tap_callback,
                        std::ptr::null_mut(),
                    ) else {
                        let _ = ready_tx.send(Err(()));
                        return;
                    };
                    let Some(src) = tap.run_loop_src(0) else {
                        let _ = ready_tx.send(Err(()));
                        return;
                    };
                    let rl = cf::RunLoop::current();
                    rl.add_src(&src, cf::RunLoopMode::common());
                    let _ = ready_tx.send(Ok(()));
                    while !stop_c.load(Ordering::Acquire) {
                        if TAP_NEEDS_REENABLE.swap(false, Ordering::AcqRel) {
                            tap.set_enabled(true);
                        }
                        let _ = cf::RunLoop::run_in_mode(cf::RunLoopMode::default(), 0.05, true);
                    }
                    rl.remove_src(&src, cf::RunLoopMode::common());
                })
                .map_err(|e| format!("spawn tap thread: {e}"))?;
            match ready_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => Ok((
                    Self {
                        stop,
                        handle: Some(handle),
                    },
                    rx,
                )),
                _ => {
                    ACTIVE_MAGIC.store(0, Ordering::Release);
                    if let Ok(mut g) = ACTIVE_TAP.lock() {
                        *g = None;
                    }
                    stop.store(true, Ordering::Release);
                    let _ = handle.join();
                    Err("event tap setup failed".to_string())
                }
            }
        }
    }

    impl Drop for TapGuard {
        fn drop(&mut self) {
            ACTIVE_MAGIC.store(0, Ordering::Release);
            if let Ok(mut g) = ACTIVE_TAP.lock() {
                *g = None;
            }
            self.stop.store(true, Ordering::Release);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    pub(super) fn run_live(out: &mut impl std::io::Write) -> Result<(), String> {
        let require_tcc = std::env::var("SKIDACT_REQUIRE_LIVE_TCC").as_deref() == Ok("1");
        let report = NativeOsDoctor.check();
        if report.accessibility != PermissionStatus::Granted {
            if require_tcc {
                return Err("SKIDACT_REQUIRE_LIVE_TCC=1 but accessibility not granted".into());
            }
            let _ = writeln!(
                out,
                "macos_ax_*                   |   SKIP (no Accessibility TCC)"
            );
        } else {
            let dir = TempDir::new()?;
            let src = dir.0.join("main.swift");
            let bin = dir.0.join("PassiveWindow");
            fs::write(&src, SWIFT_APP).map_err(|e| format!("write swift: {e}"))?;
            let mut cmd = Command::new("swiftc");
            cmd.arg(&src).arg("-o").arg(&bin);
            if std::env::var_os("SDKROOT").is_none()
                && Path::new("/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk").exists()
            {
                cmd.env(
                    "SDKROOT",
                    "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk",
                );
            }
            let compiled = cmd.output().map_err(|e| format!("swiftc: {e}"))?;
            if !compiled.status.success() {
                return Err(format!(
                    "swiftc failed: {}",
                    String::from_utf8_lossy(&compiled.stderr)
                ));
            }
            let mut child = Command::new(&bin)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("spawn PassiveWindow: {e}"))?;
            let stdout = child.stdout.take().ok_or_else(|| "no stdout".to_string())?;
            let (line_tx, line_rx) = mpsc::channel::<String>();
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    if line_tx.send(line).is_err() {
                        break;
                    }
                }
            });
            let _guard = ChildGuard { child };
            let ready = line_rx
                .recv_timeout(Duration::from_secs(10))
                .map_err(|e| format!("READY timeout: {e}"))?;
            let mut parts = ready.split_whitespace();
            let _ = parts.next();
            let pid: i32 = parts
                .next()
                .ok_or_else(|| "missing pid".to_string())?
                .parse()
                .map_err(|e| format!("bad pid: {e}"))?;
            let win_num: u64 = parts
                .next()
                .ok_or_else(|| "missing win".to_string())?
                .parse()
                .map_err(|e| format!("bad win: {e}"))?;
            let wid = WindowId {
                pid,
                os_window_id: win_num,
            };

            let ax = NativeAx::new().map_err(|e| format!("NativeAx::new: {e}"))?;
            let pid_before = ax
                .focused_app_pid()
                .map_err(|e| format!("focused before: {e}"))?;
            bench_loop(out, "macos_ax_list_windows", 10, 200, |_| {
                let wins = ax
                    .list_windows(Some(pid))
                    .map_err(|e| format!("list_windows: {e}"))?;
                if wins.is_empty() {
                    return Err("empty windows".into());
                }
                Ok(())
            })?;
            bench_loop(out, "macos_ax_snapshot", 10, 200, |_| {
                let snap = ax
                    .snapshot(wid, AxBounds::default())
                    .map_err(|e| format!("snapshot: {e}"))?;
                if snap.root.children.is_empty() {
                    return Err("empty snapshot".into());
                }
                Ok(())
            })?;
            let snap = ax
                .snapshot(wid, AxBounds::default())
                .map_err(|e| format!("setup snapshot: {e}"))?;
            let btn_h = find_handle(&snap.root, "AXButton")
                .ok_or_else(|| "missing AXButton".to_string())?;
            let field_h = find_handle(&snap.root, "AXTextField")
                .ok_or_else(|| "missing AXTextField".to_string())?;
            bench_loop(out, "macos_ax_perform_press", 10, 200, |_| {
                ax.perform(&btn_h, AxAction::Press)
                    .map_err(|e| format!("perform press: {e}"))?;
                let _ = line_rx
                    .recv_timeout(Duration::from_secs(3))
                    .map_err(|e| format!("PRESSED timeout: {e}"))?;
                Ok(())
            })?;
            bench_loop(out, "macos_ax_perform_set_value", 10, 200, |i| {
                ax.perform(&field_h, AxAction::SetValue(format!("v{i}")))
                    .map_err(|e| format!("perform set_value: {e}"))?;
                Ok(())
            })?;
            let pid_after = ax
                .focused_app_pid()
                .map_err(|e| format!("focused after: {e}"))?;
            if pid_before != pid_after {
                return Err(format!(
                    "focus stolen during ax bench: {pid_before:?} -> {pid_after:?}"
                ));
            }
        }

        if report.input_post != PermissionStatus::Granted
            || report.input_listen != PermissionStatus::Granted
        {
            if require_tcc {
                return Err("SKIDACT_REQUIRE_LIVE_TCC=1 but input TCC not granted".into());
            }
            let _ = writeln!(out, "macos_input_key_roundtrip  |   SKIP (no Input TCC)");
        } else {
            let magic = 0x534B_5045_0000_0001i64 ^ i64::from(std::process::id());
            let (_tap, rx) = TapGuard::start(magic)?;
            let consent = ForegroundFocusConsent::acknowledge_focus_steal();
            let backend = MacOsInputBackend::with_user_data(&consent, magic);
            let clock = Arc::new(FakeClock::new(1_000, 0));
            let mut session =
                InputSession::open(backend, clock, consent, DEFAULT_STUCK_KEY_TIMEOUT_MS)
                    .map_err(|e| format!("open InputSession: {e}"))?;
            bench_loop(out, "macos_input_key_roundtrip", 20, 500, |_| {
                session
                    .key_down(KeyCode::Raw(0xFE))
                    .map_err(|e| format!("key_down: {e}"))?;
                let _ = rx
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(|e| format!("tap key_down timeout: {e}"))?;
                session
                    .key_up(KeyCode::Raw(0xFE))
                    .map_err(|e| format!("key_up: {e}"))?;
                let _ = rx
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(|e| format!("tap key_up timeout: {e}"))?;
                Ok(())
            })?;
        }

        if report.screen_capture != PermissionStatus::Granted {
            if require_tcc {
                return Err("SKIDACT_REQUIRE_LIVE_TCC=1 but ScreenCapture TCC not granted".into());
            }
            let _ = writeln!(
                out,
                "macos_capture_display        |   SKIP (no ScreenCapture TCC)"
            );
        } else {
            let cap = NativeScreenCapture::new();
            let displays = cap
                .list_displays()
                .map_err(|e| format!("list_displays: {e}"))?;
            let primary = displays
                .iter()
                .find(|d| d.is_primary)
                .or_else(|| displays.first())
                .ok_or_else(|| "no displays found".to_string())?;
            let opts = CaptureOptions {
                max_width: 1280,
                max_height: 1280,
                ..Default::default()
            };
            bench_loop(out, "macos_capture_display", 3, 20, |_| {
                let frame = cap
                    .capture(CaptureTarget::Display(primary.id), opts)
                    .map_err(|e| format!("capture display: {e}"))?;
                std::hint::black_box(frame);
                Ok(())
            })?;
        }

        let cb = MacOsClipboard::unique_ephemeral();
        bench_loop(out, "macos_clipboard_ephemeral", 20, 500, |i| {
            let msg = format!("bench-{i}");
            let _ = cb
                .write_text(&msg, ClipboardWriteOptions::default())
                .map_err(|e| format!("write_text: {e}"))?;
            let read = cb.read_text().map_err(|e| format!("read_text: {e}"))?;
            std::hint::black_box(read);
            Ok(())
        })?;
        Ok(())
    }
}

fn run() -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "=== skidact-os performance (release) ===\n{:<28} | {:>6} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>11}",
        "benchmark", "N", "p50", "p95", "p99", "p99.95", "max", "throughput"
    )
    .map_err(|e| format!("stdout write failed: {e}"))?;
    run_tier1(&mut out)?;
    #[cfg(target_os = "macos")]
    macos_live::run_live(&mut out)?;
    Ok(())
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        let mut out = std::io::stderr().lock();
        let _ = writeln!(out, "os_perf failed: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
