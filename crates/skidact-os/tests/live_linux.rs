#![cfg(target_os = "linux")]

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

#[cfg(feature = "ax")]
fn require_live_wayland_env() -> bool {
    std::env::var("SKIDACT_REQUIRE_LIVE_WAYLAND").as_deref() == Ok("1")
}

#[cfg(any(feature = "ax", feature = "foreground-input", feature = "capture"))]
fn require_live_env() -> bool {
    std::env::var("SKIDACT_REQUIRE_LIVE_LINUX").as_deref() == Ok("1")
        || std::env::var("SKIDACT_REQUIRE_LIVE_TCC").as_deref() == Ok("1")
}

#[cfg(feature = "doctor")]
#[test]
fn live_linux_doctor_report() {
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

#[cfg(any(feature = "ax", feature = "capture"))]
mod linux_fixture {
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    pub struct ChildGuard {
        pub child: Child,
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            drop(self.child.stdin.take());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    const PY_APP: &str = r#"
import sys
try:
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk, GLib

    win = Gtk.Window(title="Skidact Live Linux Fixture")
    win.set_default_size(360, 220)
    win.set_accept_focus(False)
    win.set_focus_on_map(False)
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
    win.add(box)

    lbl = Gtk.Label(label="Skidact Linux Label")
    box.pack_start(lbl, False, False, 0)

    vis = Gtk.Entry()
    vis.set_text("initial-visible")
    box.pack_start(vis, False, False, 0)

    pwd = Gtk.Entry()
    pwd.set_visibility(False)
    pwd.set_text("super-secret-pass")
    box.pack_start(pwd, False, False, 0)

    btn = Gtk.Button(label="Skidact Action Button")
    btn.connect("clicked", lambda *_: sys.stdout.write("BUTTON_CLICKED\n") and sys.stdout.flush())
    box.pack_start(btn, False, False, 0)

    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    GLib.idle_add(lambda: (sys.stdout.write("READY\n"), sys.stdout.flush(), False)[2])
    Gtk.main()
except Exception:
    import tkinter as tk
    root = tk.Tk()
    root.title("Skidact Live Linux Fixture")
    root.geometry("360x220")
    tk.Label(root, text="Skidact Linux Label").pack()
    e1 = tk.Entry(root)
    e1.insert(0, "initial-visible")
    e1.pack()
    e2 = tk.Entry(root, show="*")
    e2.insert(0, "super-secret-pass")
    e2.pack()
    tk.Button(root, text="Skidact Action Button", command=lambda: print("BUTTON_CLICKED", flush=True)).pack()
    root.after(100, lambda: print("READY", flush=True))
    root.mainloop()
"#;

    const PY_GTK_WAYLAND_APP: &str = r#"
import sys
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib

win = Gtk.Window(title="Skidact Live Wayland Fixture")
win.set_default_size(360, 220)
box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
win.add(box)

lbl = Gtk.Label(label="Skidact Wayland Label")
box.pack_start(lbl, False, False, 0)

pwd = Gtk.Entry()
pwd.set_visibility(False)
pwd.set_text("super-secret-pass")
box.pack_start(pwd, False, False, 0)

btn = Gtk.Button(label="Skidact Wayland Button")
btn.connect("clicked", lambda *_: sys.stdout.write("BUTTON_CLICKED\n") and sys.stdout.flush())
box.pack_start(btn, False, False, 0)

win.connect("destroy", Gtk.main_quit)
win.show_all()
GLib.idle_add(lambda: (sys.stdout.write("READY\n"), sys.stdout.flush(), False)[2])
Gtk.main()
"#;

    fn spawn_python_fixture(script: &str, wayland_only: bool) -> Option<(ChildGuard, i32)> {
        let mut cmd = Command::new("python3");
        cmd.arg("-c")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if wayland_only {
            cmd.env("GDK_BACKEND", "wayland").env_remove("DISPLAY");
        }
        let mut child = cmd.spawn().ok()?;
        let pid = i32::try_from(child.id()).ok()?;
        let stdout = child.stdout.take()?;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if line.trim() == "READY" {
                    let _ = tx.send(());
                    break;
                }
                line.clear();
            }
        });
        if rx.recv_timeout(Duration::from_secs(5)).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        Some((ChildGuard { child }, pid))
    }

    pub fn spawn_passive_window() -> Option<(ChildGuard, i32)> {
        spawn_python_fixture(PY_APP, false)
    }

    #[cfg(feature = "ax")]
    pub fn spawn_wayland_gtk_window() -> Option<(ChildGuard, i32)> {
        spawn_python_fixture(PY_GTK_WAYLAND_APP, true)
    }
}

#[cfg(feature = "ax")]
mod ax_e2e {
    use std::sync::Arc;
    use std::time::Duration;

    use skidact_os::ax::{AxAction, AxBounds, AxFilter, AxNode, AxRole, BackgroundAx, NativeAx};

    use super::{
        LIVE_LOCK,
        linux_fixture::{spawn_passive_window, spawn_wayland_gtk_window},
        require_live_env, require_live_wayland_env,
    };

    fn find_node(node: &AxNode, role: AxRole) -> Option<&AxNode> {
        if *node.role() == role {
            return Some(node);
        }
        for child in node.children() {
            if let Some(found) = find_node(child, role.clone()) {
                return Some(found);
            }
        }
        None
    }

    fn contains_plaintext(node: &AxNode, needle: &str) -> bool {
        if node.value().is_some_and(|v| v.contains(needle))
            || node.title().is_some_and(|t| t.contains(needle))
        {
            return true;
        }
        node.children()
            .iter()
            .any(|c| contains_plaintext(c, needle))
    }

    #[test]
    fn live_linux_ax_passive_window_and_shutdown() {
        let _guard = LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ax = Arc::new(NativeAx::new().expect("NativeAx::new"));
        if !ax.is_trusted() {
            if require_live_env() {
                panic!("AT-SPI2 not available");
            }
            ax.shutdown();
            return;
        }
        let Some((_child, pid)) = spawn_passive_window() else {
            if require_live_env() {
                panic!("failed to spawn Python fixture window");
            }
            ax.shutdown();
            return;
        };

        let before_focus = ax.focused_app_pid().ok().flatten();
        let (_tx, rx) = std::sync::mpsc::channel::<()>();
        let pid_u32 = u32::try_from(pid).expect("pid u32");
        let mut windows = Vec::new();
        for _ in 0..30 {
            windows = ax.list_windows(Some(pid_u32)).expect("list_windows");
            if !windows.is_empty() {
                break;
            }
            let _ = rx.recv_timeout(Duration::from_millis(100));
        }
        assert!(
            !windows.is_empty(),
            "expected fixture window in list_windows"
        );
        let wid = windows[0].id().clone();

        let mut snap = None;
        for attempt in 0..20 {
            let s = ax.snapshot(&wid, AxBounds::default()).expect("snapshot");
            let ready = find_node(s.root(), AxRole::Button).is_some();
            snap = Some(s);
            if ready {
                break;
            }
            if attempt + 1 < 20 {
                let _ = rx.recv_timeout(Duration::from_millis(100));
            }
        }
        let snap = snap.expect("snapshot");
        assert!(!contains_plaintext(snap.root(), "super-secret-pass"));

        let btn = find_node(snap.root(), AxRole::Button)
            .unwrap_or_else(|| panic!("expected Button node in fixture; root: {:#?}", snap.root()));
        ax.perform(btn.handle(), AxAction::Press)
            .expect("AxAction::Press on Button");
        assert!(
            ax.perform(btn.handle(), AxAction::Custom("nonexistent".to_string()),)
                .is_err(),
            "unmatched AxAction::Custom must return Err"
        );

        let bad_wid = skidact_os::platform::linux::window_id(pid, 0xffff_ffff);
        let bad_err = ax
            .snapshot(&bad_wid, AxBounds::default())
            .expect_err("invalid WindowId must fail");
        assert_eq!(
            bad_err.kind(),
            skidact_os::error::OsErrorKind::WindowNotFound
        );

        let filtered = ax
            .snapshot_filtered(
                &wid,
                AxBounds::default(),
                &AxFilter::new().with_role(AxRole::Button),
            )
            .expect("snapshot_filtered");
        assert!(
            find_node(filtered.root(), AxRole::Button).is_some(),
            "expected non-empty Button in snapshot_filtered"
        );

        let after_focus = ax.focused_app_pid().ok().flatten();
        let focus_steals =
            usize::from(after_focus == Some(pid_u32) && before_focus != Some(pid_u32));
        assert_eq!(focus_steals, 0, "background AX must not steal focus");

        let mut joiners = Vec::new();
        for _ in 0..4 {
            let ax_c = Arc::clone(&ax);
            joiners.push(std::thread::spawn(move || ax_c.shutdown()));
        }
        for j in joiners {
            j.join().expect("shutdown join");
        }
    }

    #[test]
    fn live_linux_wayland_atspi_window_and_snapshot() {
        let _guard = LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            if require_live_wayland_env() {
                panic!("WAYLAND_DISPLAY not set for Wayland AT-SPI2 live test");
            }
            return;
        }
        let ax = Arc::new(NativeAx::new().expect("NativeAx::new"));
        if !ax.is_trusted() {
            if require_live_wayland_env() {
                panic!("AT-SPI2 not available on Wayland");
            }
            ax.shutdown();
            return;
        }
        let Some((_child, pid)) = spawn_wayland_gtk_window() else {
            if require_live_wayland_env() {
                panic!("failed to spawn GTK3 Wayland fixture window");
            }
            ax.shutdown();
            return;
        };

        let (_tx, rx) = std::sync::mpsc::channel::<()>();
        let pid_u32 = u32::try_from(pid).expect("pid u32");
        let mut windows = Vec::new();
        for _ in 0..30 {
            windows = ax.list_windows(Some(pid_u32)).expect("list_windows");
            if !windows.is_empty() {
                break;
            }
            let _ = rx.recv_timeout(Duration::from_millis(100));
        }
        assert!(
            !windows.is_empty(),
            "expected Wayland GTK3 fixture window in list_windows"
        );
        let wid = windows[0].id().clone();
        assert!(
            wid.as_str().starts_with("atspi:"),
            "expected atspi: WindowId on Wayland, got {}",
            wid
        );

        let mut snap = None;
        for attempt in 0..20 {
            let s = ax.snapshot(&wid, AxBounds::default()).expect("snapshot");
            let ready = find_node(s.root(), AxRole::Button).is_some();
            snap = Some(s);
            if ready {
                break;
            }
            if attempt + 1 < 20 {
                let _ = rx.recv_timeout(Duration::from_millis(100));
            }
        }
        let snap = snap.expect("snapshot");
        assert!(!contains_plaintext(snap.root(), "super-secret-pass"));

        let btn = find_node(snap.root(), AxRole::Button).unwrap_or_else(|| {
            panic!(
                "expected Button node in Wayland fixture; root: {:#?}",
                snap.root()
            )
        });
        ax.perform(btn.handle(), AxAction::Press)
            .expect("AxAction::Press on Wayland Button");

        let bad_wid: skidact_os::WindowId = "atspi::1.999999:/org/a11y/atspi/accessible/999999"
            .parse()
            .expect("valid atspi WindowId");
        let bad_err = ax
            .snapshot(&bad_wid, AxBounds::default())
            .expect_err("nonexistent atspi WindowId must fail");
        assert_eq!(
            bad_err.kind(),
            skidact_os::error::OsErrorKind::WindowNotFound
        );

        let _ = ax
            .focused_app_pid()
            .expect("focused_app_pid on Wayland must not error");
        ax.shutdown();
    }
}

#[cfg(feature = "capture")]
#[test]
fn live_linux_screen_capture() {
    let _guard = LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use skidact_os::capture::{CaptureOptions, CaptureTarget, NativeScreenCapture, ScreenCapture};

    let cap = NativeScreenCapture::new();
    if !cap.is_permitted() {
        if require_live_env() {
            panic!("X11 display not available for capture");
        }
        return;
    }
    let displays = cap.active_displays().expect("active_displays");
    assert!(!displays.is_empty(), "expected at least one display");
    let frame = cap
        .capture(
            CaptureTarget::Display(displays[0].id().clone()),
            CaptureOptions::default(),
        )
        .expect("capture display");
    assert!(frame.width() > 0 && frame.height() > 0);
}

#[cfg(feature = "clipboard")]
#[test]
fn live_linux_clipboard_roundtrip_and_cas() {
    let _guard = LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use skidact_os::clipboard::{Clipboard, ClipboardWriteOptions};
    use skidact_os::platform::linux::LinuxClipboard;

    if std::env::var_os("DISPLAY").is_none() {
        return;
    }
    let cb = LinuxClipboard::general();
    let Ok(snap) = cb.snapshot(1024 * 1024) else {
        return;
    };
    let r1 = cb
        .write_text("skidact-linux-clip", ClipboardWriteOptions::default())
        .expect("write_text");
    let read = cb
        .read_text_with_revision()
        .expect("read_text_with_revision");
    assert_eq!(read.text(), Some("skidact-linux-clip"));
    assert_eq!(read.revision(), r1);

    assert!(
        !cb.restore_if_revision(&snap, snap.revision())
            .expect("cas mismatch")
    );

    let big = "x".repeat(600 * 1024);
    let r_big = cb
        .write_text(&big, ClipboardWriteOptions::default())
        .expect("write_text INCR");
    let read_big = cb
        .read_text_with_revision()
        .expect("read_text_with_revision INCR");
    assert_eq!(read_big.text(), Some(big.as_str()));
    assert_eq!(read_big.revision(), r_big);

    let incomplete = skidact_os::clipboard::ClipboardSnapshot::new(r_big, Vec::new(), false);
    let inc_err = cb
        .restore_if_revision(&incomplete, r_big)
        .expect_err("incomplete snapshot must be rejected");
    assert_eq!(inc_err.kind(), skidact_os::error::OsErrorKind::InvalidInput);

    assert!(cb.restore_if_revision(&snap, r_big).expect("cas match"));
    cb.shutdown();
}

#[cfg(feature = "foreground-input")]
#[test]
fn live_linux_input_session() {
    let _guard = LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use skidact_os::input::{ForegroundFocusConsent, ForegroundInputBackend, InputSession};
    use skidact_os::platform::linux::LinuxInputBackend;

    let consent = ForegroundFocusConsent::acknowledge_focus_steal();
    let backend = LinuxInputBackend::new(&consent);
    if !backend.is_permitted() {
        if require_live_env() {
            panic!("X11 XTEST not available");
        }
        return;
    }
    let mut session = InputSession::new(backend, consent).expect("InputSession::new");
    let pos = session.cursor_position().expect("cursor_position");
    session.mouse_move(pos.x(), pos.y()).expect("mouse_move");
    session
        .key_down(skidact_os::input::KeyCode::Shift)
        .expect("key_down Shift");
    assert_eq!(session.held_key_count(), 1);
    drop(session);
}
