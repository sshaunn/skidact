#![cfg(target_os = "macos")]

#[cfg(any(
    feature = "doctor",
    feature = "ax",
    feature = "foreground-input",
    feature = "capture",
    feature = "clipboard"
))]
use std::sync::Mutex;

#[cfg(any(
    feature = "doctor",
    feature = "ax",
    feature = "foreground-input",
    feature = "capture",
    feature = "clipboard"
))]
static LIVE_LOCK: Mutex<()> = Mutex::new(());

#[cfg(any(feature = "ax", feature = "foreground-input", feature = "capture"))]
fn require_live_tcc() -> bool {
    std::env::var("SKIDACT_REQUIRE_LIVE_TCC").as_deref() == Ok("1")
}

#[cfg(feature = "doctor")]
#[test]
fn live_macos_doctor_report() {
    let _guard = LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use skidact_os::doctor::{NativeOsDoctor, OsDoctor};

    let report = NativeOsDoctor.check();
    let _ = (
        report.accessibility(),
        report.screen_capture(),
        report.input_post(),
        report.input_listen(),
    );
}

#[cfg(feature = "ax")]
mod ax_e2e {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use skidact_os::ax::{AxAction, AxBounds, AxNode, BackgroundAx, NativeAx};
    use skidact_os::error::OsErrorKind;

    use super::{LIVE_LOCK, require_live_tcc};

    static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        #[allow(clippy::expect_used, reason = "test helper")]
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;
            let id = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("skidact-live-ax-{}-{id}", std::process::id()));
            fs::create_dir_all(&p).expect("create temp dir");
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700))
                .expect("chmod 0o700 temp dir");
            Self(p)
        }

        fn path(&self) -> &Path {
            &self.0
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
        let content = NSView(frame: NSRect(x: 0, y: 0, width: 320, height: 220))

        let secure = NSSecureTextField(frame: NSRect(x: 20, y: 160, width: 260, height: 24))
        secure.stringValue = "top-secret-password"
        content.addSubview(secure)

        let label = NSTextField(labelWithString: "token=sk-secret999999 done")
        label.frame = NSRect(x: 20, y: 120, width: 260, height: 24)
        content.addSubview(label)

        let button = NSButton(title: "Trigger", target: self, action: #selector(onPress))
        button.frame = NSRect(x: 20, y: 75, width: 120, height: 32)
        content.addSubview(button)

        let field = NSTextField(frame: NSRect(x: 20, y: 30, width: 260, height: 24))
        field.stringValue = "initial"
        content.addSubview(field)

        window = NSWindow(
            contentRect: NSRect(x: 120, y: 120, width: 320, height: 220),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        window.title = "SkidactPassiveWindow"
        window.contentView = content
        window.orderBack(nil)

        let pid = getpid()
        timer = Timer.scheduledTimer(withTimeInterval: 0.02, repeats: true) { [weak self] t in
            guard let self = self else { return }
            let opts: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
            guard let list = CGWindowListCopyWindowInfo(opts, kCGNullWindowID) as? [[String: Any]] else {
                return
            }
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
            DispatchQueue.main.async {
                NSApp.terminate(nil)
            }
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
"#;

    fn find_node<'a>(node: &'a AxNode, pred: &dyn Fn(&AxNode) -> bool) -> Option<&'a AxNode> {
        if pred(node) {
            return Some(node);
        }
        for ch in node.children() {
            if let Some(found) = find_node(ch, pred) {
                return Some(found);
            }
        }
        None
    }

    #[allow(clippy::expect_used, reason = "test helper")]
    fn compile_passive_window(dir: &Path) -> PathBuf {
        let src = dir.join("main.swift");
        let bin = dir.join("PassiveWindow");
        fs::write(&src, SWIFT_APP).expect("write swift source");

        let mut cmd = Command::new("swiftc");
        cmd.arg(&src).arg("-o").arg(&bin);
        if std::env::var_os("SDKROOT").is_none() {
            let fallback = "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk";
            if Path::new(fallback).exists() {
                cmd.env("SDKROOT", fallback);
            }
        }
        let out = cmd.output().expect("invoke swiftc");
        assert!(
            out.status.success(),
            "swiftc failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        bin
    }

    #[test]
    fn live_macos_background_ax_e2e_preserves_focus() {
        let _guard = LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ax = NativeAx::new().expect("spawn ax worker");
        if !ax.is_trusted() {
            if require_live_tcc() {
                panic!("SKIDACT_REQUIRE_LIVE_TCC=1 set, but Accessibility TCC is not granted");
            }
            assert_eq!(
                ax.list_windows(None).unwrap_err().kind(),
                OsErrorKind::NotTrusted
            );
            return;
        }

        let tmp = TempDir::new();
        let bin = compile_passive_window(tmp.path());
        let mut child = Command::new(&bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn PassiveWindow");

        let stdout = child.stdout.take().expect("take stdout");
        let (line_tx, line_rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if line_tx.send(line).is_err() {
                    break;
                }
            }
        });
        let _child_guard = ChildGuard { child };

        let ready_line = line_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("PassiveWindow READY line");
        let parts: Vec<&str> = ready_line.split_whitespace().collect();
        assert_eq!(parts.first().copied(), Some("READY"));
        let fpid: u32 = parts[1].parse().expect("parse pid");
        let win_num: u32 = parts[2].parse().expect("parse windowNumber");

        let pid_before = ax.focused_app_pid().expect("focused_app_pid before");
        let windows = ax
            .list_windows(Some(fpid))
            .expect("list_windows(Some(fpid))");
        let target_win = windows
            .iter()
            .find(|w| {
                skidact_os::platform::macos::cg_window_id(w.id()).map(|(_, id)| id) == Some(win_num)
            })
            .expect("PassiveWindow in list_windows");

        let snap = {
            let (_pause_tx, pause_rx) = mpsc::channel::<()>();
            let mut attempt = 0;
            loop {
                match ax.snapshot(target_win.id(), AxBounds::default()) {
                    Ok(snap) => break snap,
                    Err(ref err) if err.kind() == OsErrorKind::WindowNotFound && attempt < 20 => {
                        attempt += 1;
                        let _ = pause_rx.recv_timeout(Duration::from_millis(50));
                    }
                    Err(err) => panic!("snapshot PassiveWindow: {err:?}"),
                }
            }
        };

        let secure_node = find_node(snap.root(), &|n| n.raw_role() == Some("AXSecureTextField"))
            .expect("AXSecureTextField node");
        assert_eq!(secure_node.value(), Some("[REDACTED]"));

        let label_node = find_node(snap.root(), &|n| {
            *n.role() == skidact_os::ax::AxRole::StaticText
                && n.value()
                    .is_some_and(|v| v.contains("token=[REDACTED] done"))
        })
        .expect("redacted static text node");
        assert_eq!(label_node.value(), Some("token=[REDACTED] done"));

        let btn_node = find_node(snap.root(), &|n| {
            *n.role() == skidact_os::ax::AxRole::Button && n.title() == Some("Trigger")
        })
        .expect("Trigger button node");
        ax.perform(btn_node.handle(), AxAction::Press)
            .expect("press Trigger button");
        let pressed_line = line_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("PRESSED output");
        assert_eq!(pressed_line, "PRESSED");

        let field_node = find_node(snap.root(), &|n| {
            *n.role() == skidact_os::ax::AxRole::TextField && n.value() == Some("initial")
        })
        .expect("editable text field node");
        ax.perform(
            field_node.handle(),
            AxAction::SetValue("skidact-updated".to_string()),
        )
        .expect("set_value on text field");

        let snap2 = ax
            .snapshot(target_win.id(), AxBounds::default())
            .expect("re-snapshot PassiveWindow");
        let updated_node = find_node(snap2.root(), &|n| {
            *n.role() == skidact_os::ax::AxRole::TextField && n.value() == Some("skidact-updated")
        })
        .expect("updated text field value");
        assert_eq!(updated_node.value(), Some("skidact-updated"));

        assert_eq!(
            ax.perform(field_node.handle(), AxAction::Press)
                .unwrap_err()
                .kind(),
            OsErrorKind::StaleHandle
        );
        assert_eq!(
            ax.snapshot(
                &skidact_os::platform::macos::window_id(fpid as i32, u32::MAX),
                AxBounds::default()
            )
            .unwrap_err()
            .kind(),
            OsErrorKind::WindowNotFound
        );

        let pid_after = ax.focused_app_pid().expect("focused_app_pid after");
        assert_eq!(
            pid_before, pid_after,
            "BackgroundAx must never change focused_app_pid"
        );
    }
}

#[cfg(feature = "foreground-input")]
mod input_e2e {
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use cidre::{ax, cf, cg};
    use skidact_core::clock::FakeClock;
    use skidact_os::error::{OsErrorKind, PermissionKind};
    use skidact_os::input::{
        DEFAULT_STUCK_KEY_TIMEOUT_MS, ForegroundFocusConsent, ForegroundInputBackend, InputEvent,
        InputSession, KeyCode, MouseButton,
    };
    use skidact_os::platform::macos::MacOsInputBackend;

    use super::{LIVE_LOCK, require_live_tcc};

    #[derive(Debug, Clone, Copy)]
    struct CapturedEvent {
        ev_type: cg::EventType,
        keycode: cg::KeyCode,
        location: cg::Point,
        scroll_dy: i64,
    }

    static ACTIVE_MAGIC: AtomicI64 = AtomicI64::new(0);
    static TAP_NEEDS_REENABLE: AtomicBool = AtomicBool::new(false);
    static ACTIVE_TAP: Mutex<Option<mpsc::SyncSender<CapturedEvent>>> = Mutex::new(None);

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
        let captured = CapturedEvent {
            ev_type,
            keycode: event.kb_key_code(),
            location: event.location(),
            scroll_dy: event.scroll_wheel_point_delta_axis1(),
        };
        if let Ok(guard) = ACTIVE_TAP.lock()
            && let Some(tx) = guard.as_ref()
        {
            let _ = tx.try_send(captured);
        }
        None
    }

    struct TapGuard {
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl TapGuard {
        fn start(magic: i64) -> Result<(Self, mpsc::Receiver<CapturedEvent>), ()> {
            let (tx, rx) = mpsc::sync_channel::<CapturedEvent>(64);
            let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), ()>>(1);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = Arc::clone(&stop);

            if let Ok(mut g) = ACTIVE_TAP.lock() {
                *g = Some(tx);
            }
            ACTIVE_MAGIC.store(magic, Ordering::Release);

            let handle = std::thread::Builder::new()
                .name("skidact-live-event-tap".to_string())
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
                .map_err(|_| ())?;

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
                    Err(())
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

    fn current_cursor_pos() -> cg::Point {
        cg::Event::with_src(None)
            .map(|e| e.location())
            .unwrap_or_else(cg::Point::zero)
    }

    fn current_focused_pid() -> Option<i32> {
        if !ax::is_process_trusted() {
            return None;
        }
        ax::UiElement::sys_wide()
            .focused_app()
            .ok()
            .and_then(|app| app.pid().ok())
    }

    #[allow(clippy::expect_used, reason = "test helper")]
    fn recv_ev(rx: &mpsc::Receiver<CapturedEvent>) -> CapturedEvent {
        rx.recv_timeout(Duration::from_secs(3))
            .expect("captured synthetic event")
    }

    #[test]
    fn live_macos_foreground_input_via_swallowing_event_tap() {
        let _guard = LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let magic = 0x534B_4944_0000_0001i64 ^ i64::from(std::process::id());
        let consent = ForegroundFocusConsent::acknowledge_focus_steal();
        let backend = MacOsInputBackend::with_user_data(&consent, magic);

        if !backend.is_permitted() || !cg::event::access::listen_preflight() {
            if require_live_tcc() {
                panic!("SKIDACT_REQUIRE_LIVE_TCC=1 set, but InputPost/Listen TCC is not granted");
            }
            if !backend.is_permitted() {
                assert_eq!(
                    backend
                        .send_event(InputEvent::KeyDown(KeyCode::A))
                        .unwrap_err()
                        .kind(),
                    OsErrorKind::PermissionDenied(PermissionKind::InputPost)
                );
            }
            return;
        }

        let Ok((_tap_guard, rx)) = TapGuard::start(magic) else {
            if require_live_tcc() {
                panic!("SKIDACT_REQUIRE_LIVE_TCC=1 set, but CGEventTapCreate failed");
            }
            return;
        };

        let cursor_before = current_cursor_pos();
        let focused_before = current_focused_pid();
        let clock = Arc::new(FakeClock::new(1000, 0));

        let mut session = InputSession::open(
            backend.clone(),
            Arc::clone(&clock),
            consent,
            DEFAULT_STUCK_KEY_TIMEOUT_MS,
        )
        .expect("open live InputSession");

        // Exercise all 6 MacOsInputBackend methods.
        session.key_down(KeyCode::A).expect("key_down");
        let e1 = recv_ev(&rx);
        assert_eq!(e1.ev_type, cg::EventType::KEY_DOWN);
        assert_eq!(e1.keycode, cg::key_code::ANSI_A);

        session.key_up(KeyCode::A).expect("key_up");
        let e2 = recv_ev(&rx);
        assert_eq!(e2.ev_type, cg::EventType::KEY_UP);
        assert_eq!(e2.keycode, cg::key_code::ANSI_A);

        let target_pt = cursor_before;
        session
            .mouse_move(target_pt.x, target_pt.y)
            .expect("mouse_move");
        let e3 = recv_ev(&rx);
        assert_eq!(e3.ev_type, cg::EventType::MOUSE_MOVED);
        assert!((e3.location.x - target_pt.x).abs() < 1.0);
        assert!((e3.location.y - target_pt.y).abs() < 1.0);

        session
            .mouse_down(MouseButton::Left, target_pt.x, target_pt.y)
            .expect("mouse_down");
        let e4 = recv_ev(&rx);
        assert_eq!(e4.ev_type, cg::EventType::LEFT_MOUSE_DOWN);

        session
            .mouse_up(MouseButton::Left, target_pt.x, target_pt.y)
            .expect("mouse_up");
        let e5 = recv_ev(&rx);
        assert_eq!(e5.ev_type, cg::EventType::LEFT_MOUSE_UP);

        session.scroll(0, 7).expect("scroll");
        let e6 = recv_ev(&rx);
        assert_eq!(e6.ev_type, cg::EventType::SCROLL_WHEEL);
        assert_eq!(e6.scroll_dy, 7);

        // 3s FakeClock watchdog sweep releases stuck key and button.
        session.key_down(KeyCode::B).expect("stuck key_down");
        let _ = recv_ev(&rx);
        session
            .mouse_down(MouseButton::Right, target_pt.x, target_pt.y)
            .expect("stuck mouse_down");
        let _ = recv_ev(&rx);
        clock.advance_ms(DEFAULT_STUCK_KEY_TIMEOUT_MS);
        let swept = session.sweep_stuck();
        assert_eq!(swept.keys(), &[KeyCode::B]);
        assert_eq!(swept.buttons(), &[MouseButton::Right]);
        let mut sweep_types = [recv_ev(&rx).ev_type, recv_ev(&rx).ev_type];
        sweep_types.sort_by_key(|t| t.0);
        assert!(sweep_types.contains(&cg::EventType::KEY_UP));
        assert!(sweep_types.contains(&cg::EventType::RIGHT_MOUSE_UP));
        drop(session);

        // Panic catch_unwind exercises RAII Drop release_all.
        let clock2 = Arc::new(FakeClock::new(2000, 0));
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut s = InputSession::open(
                backend,
                clock2,
                ForegroundFocusConsent::acknowledge_focus_steal(),
                DEFAULT_STUCK_KEY_TIMEOUT_MS,
            )
            .expect("open panic session");
            s.key_down(KeyCode::C).expect("panic key_down");
            s.mouse_down(MouseButton::Middle, target_pt.x, target_pt.y)
                .expect("panic mouse_down");
            panic!("intentional panic for RAII Drop");
        }));
        assert!(panic_res.is_err());
        let mut seen = Vec::new();
        for _ in 0..4 {
            seen.push(recv_ev(&rx).ev_type);
        }
        assert!(seen.contains(&cg::EventType::KEY_UP));
        assert!(seen.contains(&cg::EventType::OHTER_MOUSE_UP));

        let cursor_after = current_cursor_pos();
        assert!(
            (cursor_after.x - cursor_before.x).abs() <= 0.5
                && (cursor_after.y - cursor_before.y).abs() <= 0.5,
            "swallowed synthetic events must not move cursor: before={cursor_before:?}, after={cursor_after:?}"
        );
        let focused_after = current_focused_pid();
        assert_eq!(
            focused_before, focused_after,
            "swallowed synthetic input must not change focused_app_pid"
        );
    }
}

#[cfg(feature = "capture")]
mod capture_e2e {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use skidact_os::capture::{CaptureOptions, CaptureTarget, NativeScreenCapture, ScreenCapture};
    use skidact_os::error::{OsErrorKind, PermissionKind};

    use super::{LIVE_LOCK, require_live_tcc};

    static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        #[allow(clippy::expect_used, reason = "test helper")]
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;
            let id = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("skidact-live-cap-{}-{id}", std::process::id()));
            fs::create_dir_all(&p).expect("create temp dir");
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700))
                .expect("chmod 0o700 temp dir");
            Self(p)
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

    const PASSIVE_WIN_SWIFT: &str = r#"
import Cocoa
import CoreGraphics
import Foundation

final class AppDelegate: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    var timer: Timer?
    func applicationDidFinishLaunching(_ notification: Notification) {
        window = NSWindow(
            contentRect: NSRect(x: 120, y: 120, width: 240, height: 160),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        window.title = "SkidactCapturePassive"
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

    #[test]
    fn live_macos_capture_display_and_passive_window() {
        let _guard = LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cap = NativeScreenCapture::new();
        let displays = cap.active_displays().expect("active_displays");
        assert!(!displays.is_empty());
        if !cap.is_permitted() {
            if require_live_tcc() {
                panic!("SKIDACT_REQUIRE_LIVE_TCC=1 set, but ScreenCapture TCC is not granted");
            }
            assert_eq!(
                cap.capture(
                    CaptureTarget::Display(displays[0].id().clone()),
                    CaptureOptions::default()
                )
                .unwrap_err()
                .kind(),
                OsErrorKind::PermissionDenied(PermissionKind::ScreenCapture)
            );
            return;
        }
        let primary = displays
            .iter()
            .find(|d| d.is_primary())
            .unwrap_or(&displays[0]);
        assert!(primary.width_px() >= primary.bounds().width());
        assert!(primary.height_px() >= primary.bounds().height());
        assert!(primary.scale_factor_milli() >= 1000);

        let frame = cap
            .capture(
                CaptureTarget::Display(primary.id().clone()),
                CaptureOptions::default()
                    .with_max_width(640)
                    .with_max_height(640),
            )
            .expect("capture primary display");
        assert!(frame.width() > 0 && frame.height() > 0);
        assert_eq!(frame.bytes_per_row(), frame.width() * 4);
        assert_eq!(
            frame.data().len(),
            (frame.bytes_per_row() as usize) * (frame.height() as usize)
        );

        let tmp = TempDir::new();
        let src = tmp.0.join("main.swift");
        let bin = tmp.0.join("PassiveCapWindow");
        fs::write(&src, PASSIVE_WIN_SWIFT).expect("write swift");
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
        let compiled = cmd.output().expect("swiftc");
        assert!(compiled.status.success(), "swiftc failed");

        let mut child = Command::new(&bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn PassiveCapWindow");
        let stdout = child.stdout.take().expect("stdout");
        let (tx, rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let _child = ChildGuard { child };

        let ready = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("READY line");
        let parts: Vec<&str> = ready.split_whitespace().collect();
        let pid: i32 = parts[1].parse().expect("pid");
        let win_num: u32 = parts[2].parse().expect("win_num");

        let wframe = cap
            .capture(
                CaptureTarget::Window(skidact_os::platform::macos::window_id(pid, win_num)),
                CaptureOptions::default(),
            )
            .expect("capture PassiveCapWindow");
        assert!(wframe.width() > 0 && wframe.height() > 0);
        assert_eq!(
            cap.capture(
                CaptureTarget::Window(skidact_os::platform::macos::window_id(pid, u32::MAX)),
                CaptureOptions::default()
            )
            .unwrap_err()
            .kind(),
            OsErrorKind::WindowNotFound
        );
    }
}

#[cfg(feature = "clipboard")]
mod clipboard_e2e {
    use skidact_os::clipboard::{
        Clipboard, ClipboardEntry, ClipboardSensitivity, ClipboardWriteOptions,
        DEFAULT_MAX_CLIPBOARD_BYTES,
    };
    use skidact_os::error::OsErrorKind;
    use skidact_os::platform::macos::MacOsClipboard;

    use super::LIVE_LOCK;

    #[test]
    fn live_macos_ephemeral_clipboard_roundtrip_and_cas() {
        let _guard = LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cb = MacOsClipboard::unique_ephemeral();

        let oversized = "a".repeat(DEFAULT_MAX_CLIPBOARD_BYTES + 1);
        assert_eq!(
            cb.write_text(&oversized, ClipboardWriteOptions::default())
                .unwrap_err()
                .kind(),
            OsErrorKind::InvalidInput
        );

        let c1 = cb
            .write_text("skidact-ephemeral", ClipboardWriteOptions::default())
            .expect("write_text");
        assert_eq!(
            cb.read_text().expect("read_text").as_deref(),
            Some("skidact-ephemeral")
        );

        let snap = cb.snapshot(64 * 1024).expect("snapshot");
        assert_eq!(snap.revision(), c1);
        assert!(snap.complete());
        assert!(!snap.entries().is_empty());

        assert!(
            cb.restore_if_unchanged(&snap)
                .expect("restore_if_unchanged matches")
        );

        let c2 = cb
            .write_text(
                "transient-secret",
                ClipboardWriteOptions::new(ClipboardSensitivity::Transient),
            )
            .expect("write transient");
        assert!(c2 > c1);
        assert!(
            !cb.restore_if_unchanged(&snap)
                .expect("restore_if_unchanged rejects stale")
        );

        let c3 = cb
            .write_text(
                "concealed-secret",
                ClipboardWriteOptions::new(ClipboardSensitivity::Concealed),
            )
            .expect("write concealed");
        assert!(c3 > c2);
        let snap_concealed = cb.snapshot(64 * 1024).expect("snapshot concealed");
        assert!(
            snap_concealed
                .entries()
                .iter()
                .any(|e| e.mime() == "application/x-apple-uti.org.nspasteboard.ConcealedType")
        );
        assert!(
            snap_concealed
                .entries()
                .iter()
                .any(|e| e.mime() == "application/x-apple-uti.org.nspasteboard.TransientType")
        );

        let _ = cb.clear().expect("clear");
        assert_eq!(cb.read_text().expect("read after clear"), None);

        let _ = cb
            .write_entries(&[ClipboardEntry::new(
                "text/plain",
                b"m4-uti-entry".to_vec().into(),
            )])
            .expect("write_entries");
        assert_eq!(
            cb.read_format("text/plain").expect("read_uti"),
            Some(skidact_core::SharedBytes::from_static(b"m4-uti-entry"))
        );
        let incomplete = cb.snapshot(2).expect("truncated snapshot");
        assert!(!incomplete.complete());
        let inc_err = cb
            .restore_if_unchanged(&incomplete)
            .expect_err("incomplete restore returns InvalidInput");
        assert_eq!(inc_err.kind(), skidact_os::error::OsErrorKind::InvalidInput);

        // A7: CAS restore_if_change_count after intermediate write_text.
        let c_orig = cb
            .write_text("orig-live", ClipboardWriteOptions::default())
            .expect("write orig-live");
        let snap_orig = cb.snapshot(64 * 1024).expect("snap orig");
        assert_eq!(snap_orig.revision(), c_orig);
        let c_temp = cb
            .write_text("temp-live", ClipboardWriteOptions::default())
            .expect("write temp-live");
        assert!(
            cb.restore_if_revision(&snap_orig, c_temp)
                .expect("restore_if_change_count succeeds")
        );
        assert_eq!(
            cb.read_text().expect("restored").as_deref(),
            Some("orig-live")
        );

        // M5: atomic change-count reads & write_entries_with_options(Concealed).
        let c_m5 = cb
            .write_entries_with_options(
                &[ClipboardEntry::new(
                    "text/plain",
                    b"m5-live-secret".to_vec().into(),
                )],
                ClipboardWriteOptions::new(ClipboardSensitivity::Concealed),
            )
            .expect("write_entries_with_options");
        let fmts = cb.available_formats().expect("available_utis");
        assert_eq!(fmts.revision(), c_m5);
        assert!(
            fmts.formats()
                .iter()
                .any(|u| u == "application/x-apple-uti.org.nspasteboard.ConcealedType")
        );
        let txt = cb.read_text_with_revision().expect("read_text_with_count");
        assert_eq!(txt.revision(), c_m5);
        assert_eq!(txt.text(), Some("m5-live-secret"));
        let raw = cb
            .read_format_with_revision("text/plain")
            .expect("read_uti_with_count");
        assert_eq!(raw.revision(), c_m5);
        assert_eq!(
            raw.into_data(),
            Some(skidact_core::SharedBytes::from_static(b"m5-live-secret"))
        );
    }
}

#[cfg(all(target_os = "macos", feature = "foreground-input"))]
mod m4_live_input_tests {
    use skidact_os::input::{ForegroundFocusConsent, ForegroundInputBackend};
    use skidact_os::platform::macos::MacOsInputBackend;

    #[test]
    fn live_macos_cursor_position_reads_without_posting() {
        let consent = ForegroundFocusConsent::acknowledge_focus_steal();
        let backend = MacOsInputBackend::new(&consent);
        let pos = backend.cursor_position().expect("cursor_position");
        assert!(pos.x().is_finite() && pos.y().is_finite());
    }
}

#[cfg(all(target_os = "macos", feature = "capture"))]
mod m5_live_capture_display_tests {
    use skidact_os::capture::{NativeScreenCapture, ScreenCapture};

    #[test]
    fn live_macos_active_displays_without_tcc() {
        let cap = NativeScreenCapture::new();
        let displays = cap.active_displays().expect("active_displays");
        assert!(!displays.is_empty());
        assert!(
            displays
                .iter()
                .all(|d| d.bounds().width() > 0 && d.width_px() > 0)
        );
    }
}
