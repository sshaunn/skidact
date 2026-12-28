#[cfg(all(feature = "ax", any(target_os = "macos", feature = "test-util")))]
use skidact_os::ax::{AxAction, BackgroundAx, WindowId};
#[cfg(all(feature = "ax", feature = "test-util"))]
use skidact_os::ax::{AxActionKind, AxNode, AxRole, ElementHandle, WindowBounds, WindowInfo};
#[cfg(feature = "ax")]
use skidact_os::ax::{AxBounds, sanitize_text};
#[cfg(all(feature = "doctor", any(target_os = "macos", feature = "test-util")))]
use skidact_os::doctor::OsDoctor;
#[cfg(all(feature = "doctor", feature = "test-util"))]
use skidact_os::doctor::{DoctorReport, PermissionStatus};
use skidact_os::error::{OsError, OsErrorKind, PermissionKind};
#[cfg(all(feature = "test-util", any(feature = "ax", feature = "doctor")))]
use skidact_os::mock::MockOs;
#[cfg(all(feature = "test-util", feature = "ax"))]
use skidact_os::mock::RecordedAxAction;

#[cfg(all(feature = "doctor", feature = "test-util"))]
#[test]
fn tck_doctor_report_and_helpers() {
    let mock = MockOs::new();
    let r = mock.check();
    assert!(r.can_ax());
    assert!(r.can_input());
    assert!(r.can_capture());

    mock.set_doctor_report(DoctorReport::new(
        PermissionStatus::Denied,
        PermissionStatus::Granted,
        PermissionStatus::NotApplicable,
        PermissionStatus::Denied,
    ));
    let r2 = mock.check();
    assert!(!r2.can_ax());
    assert!(!r2.can_input());
    assert!(r2.can_capture());
    assert_eq!(r2.screen_capture(), PermissionStatus::Granted);
}

#[test]
fn tck_error_display_and_eq() {
    use std::error::Error as _;

    let kinds = [
        PermissionKind::Accessibility,
        PermissionKind::ScreenCapture,
        PermissionKind::InputPost,
        PermissionKind::InputListen,
    ];
    for kind in kinds {
        assert!(!kind.to_string().is_empty());
        assert!(!OsError::permission_denied(kind).to_string().is_empty());
    }
    let errs = [
        OsError::not_trusted(),
        OsError::window_not_found(),
        OsError::stale_handle(),
        OsError::unsupported_platform(),
        OsError::invalid_input("bad"),
        OsError::watchdog_triggered(),
        OsError::timeout(),
        OsError::action_failed("boom"),
    ];
    for err in errs {
        assert!(!err.to_string().is_empty());
    }
    assert_eq!(OsError::not_trusted().kind(), OsErrorKind::NotTrusted);

    let io_err = std::io::Error::other("disk");
    let wrapped = OsError::with_source(OsErrorKind::ActionFailed, "io failed", io_err);
    assert_eq!(wrapped.kind(), OsErrorKind::ActionFailed);
    assert!(wrapped.source().is_some());
}

#[cfg(all(target_os = "macos", feature = "doctor"))]
#[test]
fn tck_native_doctor_check_runs() {
    use skidact_os::doctor::NativeOsDoctor;
    let report = NativeOsDoctor.check();
    let _ = (report.can_ax(), report.can_input(), report.input_listen());
}

#[cfg(all(target_os = "macos", feature = "ax"))]
#[test]
fn tck_native_ax_worker_and_untrusted_contract() {
    use skidact_os::ax::NativeAx;
    let ax = NativeAx::new().expect("spawn ax worker");
    if !ax.is_trusted() {
        assert_eq!(
            ax.list_windows(None).unwrap_err().kind(),
            OsErrorKind::NotTrusted
        );
        assert_eq!(
            ax.snapshot(&"mock:1".parse::<WindowId>().unwrap(), AxBounds::default())
                .unwrap_err()
                .kind(),
            OsErrorKind::NotTrusted
        );
        assert_eq!(
            ax.perform(
                &skidact_os::ax::ElementHandle::new("e1:n0"),
                AxAction::Press
            )
            .unwrap_err()
            .kind(),
            OsErrorKind::NotTrusted
        );
        assert_eq!(
            ax.focused_app_pid().unwrap_err().kind(),
            OsErrorKind::NotTrusted
        );
    }
}

#[cfg(all(feature = "ax", feature = "test-util"))]
#[test]
fn tck_mock_os_focused_pid_window_not_found_and_perform_fault() {
    let mock = MockOs::default();
    assert_eq!(mock.focused_app_pid().unwrap(), None);
    mock.set_focused_pid(Some(1234));
    assert_eq!(mock.focused_app_pid().unwrap(), Some(1234));
    assert_eq!(
        mock.snapshot(&skidact_os::mock::window_id(999), AxBounds::default())
            .unwrap_err()
            .kind(),
        OsErrorKind::WindowNotFound
    );
    mock.set_fault_flags(false, true);
    assert_eq!(
        mock.perform(
            &skidact_os::ax::ElementHandle::new("e1:n0"),
            AxAction::Press
        )
        .unwrap_err()
        .kind(),
        OsErrorKind::ActionFailed
    );
}

#[cfg(all(feature = "ax", feature = "test-util"))]
fn sample_window(pid: u32, os_window_id: u64, title: &str) -> WindowInfo {
    WindowInfo::new(
        skidact_os::mock::window_id(os_window_id),
        title,
        "TestApp",
        WindowBounds::new(10, 20, 800, 600),
    )
    .with_pid(Some(pid))
}

#[cfg(all(feature = "ax", feature = "test-util"))]
#[test]
fn tck_ax_untrusted_rejected_everywhere() {
    let mock = MockOs::new();
    let win = sample_window(42, 100, "Main");
    mock.add_window(
        win.clone(),
        AxNode::new(ElementHandle::default(), AxRole::Window).with_title(Some("Main".into())),
    );
    mock.set_trusted(false);
    assert!(!mock.is_trusted());
    assert_eq!(
        mock.list_windows(None).unwrap_err().kind(),
        OsErrorKind::NotTrusted
    );
    assert_eq!(
        mock.snapshot(win.id(), AxBounds::default())
            .unwrap_err()
            .kind(),
        OsErrorKind::NotTrusted
    );
    assert_eq!(
        mock.perform(&ElementHandle::new("e1:n0"), AxAction::Press)
            .unwrap_err()
            .kind(),
        OsErrorKind::NotTrusted
    );
    assert_eq!(
        mock.focused_app_pid().unwrap_err().kind(),
        OsErrorKind::NotTrusted
    );
}

#[cfg(all(feature = "ax", feature = "test-util"))]
#[test]
fn tck_ax_list_windows_and_fault_injection() {
    let mock = MockOs::new();
    mock.add_window(
        sample_window(10, 1, "One"),
        AxNode::new(ElementHandle::default(), AxRole::Window).with_title(Some("One".into())),
    );
    mock.add_window(
        sample_window(20, 2, "Two"),
        AxNode::new(ElementHandle::default(), AxRole::Window).with_title(Some("Two".into())),
    );

    assert_eq!(mock.list_windows(None).unwrap().len(), 2);
    let filtered = mock.list_windows(Some(20)).unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].pid(), Some(20));

    mock.set_fault_flags(true, false);
    assert_eq!(
        mock.list_windows(None).unwrap_err().kind(),
        OsErrorKind::ActionFailed
    );
}

#[cfg(feature = "ax")]
#[test]
fn tck_ax_bounds_clamping() {
    let clamped = AxBounds::new(0, 99_999, 1).clamp();
    assert_eq!(clamped.max_depth(), 1);
    assert_eq!(clamped.max_nodes(), skidact_os::ax::MAX_HANDLES_PER_WINDOW);
    assert_eq!(clamped.max_text_bytes(), 16);
}

#[cfg(all(feature = "ax", feature = "test-util"))]
#[test]
fn tck_ax_snapshot_bounds_clamping_and_truncation() {
    let mock = MockOs::new();
    let win = sample_window(10, 1, "Tree");
    mock.add_window(
        win.clone(),
        AxNode::new(ElementHandle::default(), AxRole::Window)
            .with_title(Some("Root".into()))
            .with_children(vec![
                AxNode::new(ElementHandle::default(), AxRole::Button)
                    .with_title(Some("B1".into()))
                    .with_actions(vec![AxActionKind::Press]),
                AxNode::new(ElementHandle::default(), AxRole::Button)
                    .with_title(Some("B2".into()))
                    .with_actions(vec![AxActionKind::Press]),
            ]),
    );

    let snap_depth = mock.snapshot(win.id(), AxBounds::new(1, 100, 64)).unwrap();
    assert!(snap_depth.truncated());
    assert!(snap_depth.root().children().is_empty());

    let snap_nodes = mock.snapshot(win.id(), AxBounds::new(8, 2, 64)).unwrap();
    assert!(snap_nodes.truncated());
    assert_eq!(snap_nodes.root().children().len(), 1);
}

#[cfg(feature = "ax")]
#[test]
fn tck_sanitize_text_redaction_control_chars_and_utf8() {
    assert_eq!(
        sanitize_text("AXSecureTextField", "hunter2", 128),
        "[REDACTED]"
    );
    assert_eq!(sanitize_text("PasswordField", "hunter2", 128), "[REDACTED]");
    assert_eq!(
        sanitize_text(
            "AXTextArea",
            "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
            128
        ),
        "[REDACTED]"
    );
    assert_eq!(
        sanitize_text("AXStaticText", "key=sk-proj1234567890 done", 128),
        "key=[REDACTED] done"
    );
    assert_eq!(
        sanitize_text("AXStaticText", "ghp_abcdef123456 AKIAIOSFODNN7EXAMPLE", 128),
        "[REDACTED] [REDACTED]"
    );
    assert_eq!(
        sanitize_text(
            "AXStaticText",
            "Authorization: Bearer secret.jwt.token!",
            128
        ),
        "Authorization: [REDACTED]!"
    );

    let ctrl = sanitize_text("AXStaticText", "a\x00b\x07c\nd\te\x1bf", 128);
    assert_eq!(ctrl, "abc\nd\tef");

    // Multi-byte UTF-8 boundary: "🦀" is 4 bytes.
    let utf8 = sanitize_text("AXStaticText", "ab🦀cd", 5);
    assert_eq!(utf8, "ab");
    assert!(utf8.len() <= 5);
    let utf8_exact = sanitize_text("AXStaticText", "ab🦀cd", 6);
    assert_eq!(utf8_exact, "ab🦀");

    // Non-token prefixes and zero max_bytes
    assert_eq!(
        sanitize_text("AXStaticText", "Bearer   ! sk-!", 64),
        "Bearer   ! sk-!"
    );
    assert_eq!(sanitize_text("AXStaticText", "hello", 0), "");

    // P0 #6: strip DEL/C1/BiDi before PEM/secret checks, case-insensitive PEM & bearer\t,
    // and non-alphanumeric boundary before sk-/ghp_/AKIA.
    assert_eq!(
        sanitize_text("AXStaticText", "-----begin\u{202E} private key-----", 128),
        "[REDACTED]"
    );
    assert_eq!(
        sanitize_text(
            "AXStaticText",
            "a\x7Fb\u{0085}c\u{2066}d\u{200E}e\u{061C}f",
            128
        ),
        "abcdef"
    );
    assert_eq!(
        sanitize_text("AXStaticText", "bearer\tmy.jwt.token", 128),
        "[REDACTED]"
    );
    assert_eq!(
        sanitize_text("AXStaticText", "ask-cancel ask-confirm", 128),
        "ask-cancel ask-confirm"
    );
}

#[cfg(all(feature = "ax", feature = "test-util"))]
#[test]
fn tck_ax_max_text_bytes_consistency_and_stale_handles() {
    let mock = MockOs::new();
    let win = sample_window(55, 9, "Editor");
    let long_title = "This button title is definitely longer than twenty four bytes";
    mock.add_window(
        win.clone(),
        AxNode::new(ElementHandle::default(), AxRole::Window)
            .with_title(Some("Editor".into()))
            .with_children(vec![
                AxNode::new(ElementHandle::default(), AxRole::Button)
                    .with_title(Some(long_title.into()))
                    .with_actions(vec![AxActionKind::Press]),
                AxNode::new(ElementHandle::default(), AxRole::TextField)
                    .with_title(Some("Input".into()))
                    .with_value(Some("old".into())),
            ]),
    );

    let snap = mock.snapshot(win.id(), AxBounds::new(8, 64, 24)).unwrap();
    let btn_handle = snap.root().children()[0].handle();
    let field_handle = snap.root().children()[1].handle();
    assert_eq!(snap.root().children()[0].title().unwrap().len(), 24);

    // Regression: perform must re-validate with stored max_text_bytes (24), not hardcoded 512.
    mock.perform(btn_handle, AxAction::Press).unwrap();
    mock.perform(field_handle, AxAction::SetValue("hello".into()))
        .unwrap();

    assert_eq!(
        mock.action_log(),
        vec![
            RecordedAxAction::Press {
                handle: btn_handle.to_string()
            },
            RecordedAxAction::SetValue {
                handle: field_handle.to_string(),
                value: "hello".into()
            }
        ]
    );

    // Unknown handle -> StaleHandle
    assert_eq!(
        mock.perform(&ElementHandle::new("e999:n0"), AxAction::Press)
            .unwrap_err()
            .kind(),
        OsErrorKind::StaleHandle
    );

    // Live title mutation -> StaleHandle
    mock.mutate_live_title(btn_handle.as_str(), Some("Changed Title".into()));
    assert_eq!(
        mock.perform(btn_handle, AxAction::Press)
            .unwrap_err()
            .kind(),
        OsErrorKind::StaleHandle
    );

    // Re-snapshot invalidates previous epoch handles
    let snap2 = mock.snapshot(win.id(), AxBounds::default()).unwrap();
    assert!(snap2.epoch() > snap.epoch());
    assert_eq!(
        mock.perform(field_handle, AxAction::Press)
            .unwrap_err()
            .kind(),
        OsErrorKind::StaleHandle
    );
}

#[cfg(all(feature = "ax", feature = "test-util"))]
#[test]
fn tck_ax_unlabeled_perform_bypass_and_window_scoping() {
    let mock = MockOs::new();
    let win_a = sample_window(10, 1, "WinA");
    let win_b = sample_window(10, 2, "WinB");
    mock.add_window(
        win_a.clone(),
        AxNode::new(ElementHandle::default(), AxRole::Window)
            .with_title(Some("WinA".into()))
            .with_children(vec![
                AxNode::new(ElementHandle::default(), AxRole::Button)
                    .with_actions(vec![AxActionKind::Press]),
            ]),
    );
    mock.add_window(
        win_b.clone(),
        AxNode::new(ElementHandle::default(), AxRole::Window)
            .with_title(Some("WinB".into()))
            .with_children(vec![
                AxNode::new(ElementHandle::default(), AxRole::Button)
                    .with_title(Some("Other".into()))
                    .with_actions(vec![AxActionKind::Press]),
            ]),
    );

    let snap_a = mock.snapshot(win_a.id(), AxBounds::default()).unwrap();
    let snap_b = mock.snapshot(win_b.id(), AxBounds::default()).unwrap();
    let btn_a = snap_a.root().children()[0].handle();
    let btn_b = snap_b.root().children()[0].handle();

    // Snapshotting WinB must NOT clobber WinA's handles.
    mock.perform(btn_a, AxAction::Press).unwrap();
    mock.perform(btn_b, AxAction::Press).unwrap();

    // Mutating an unlabeled node's live title to Some(...) must fail with StaleHandle.
    mock.mutate_live_title(btn_a.as_str(), Some("Injected".into()));
    assert_eq!(
        mock.perform(btn_a, AxAction::Press).unwrap_err().kind(),
        OsErrorKind::StaleHandle
    );
}

#[cfg(feature = "foreground-input")]
mod input_tck {
    #[cfg(feature = "test-util")]
    use std::sync::Arc;

    #[cfg(feature = "test-util")]
    use skidact_core::clock::FakeClock;
    use skidact_os::error::{OsErrorKind, PermissionKind};
    #[cfg(feature = "test-util")]
    use skidact_os::input::{DEFAULT_STUCK_KEY_TIMEOUT_MS, InputSession};
    use skidact_os::input::{
        ForegroundFocusConsent, ForegroundInputBackend, InputEvent, KeyCode, MouseButton,
    };
    #[cfg(feature = "test-util")]
    use skidact_os::mock::{MockInputBackend, RecordedInputEvent};

    #[cfg(feature = "test-util")]
    #[test]
    fn tck_input_permission_and_clamp() {
        let backend = MockInputBackend::new();
        backend.set_permitted(false);
        let clock = Arc::new(FakeClock::new(1000, 0));
        let err = InputSession::open(
            backend.clone(),
            clock,
            ForegroundFocusConsent::acknowledge_focus_steal(),
            DEFAULT_STUCK_KEY_TIMEOUT_MS,
        )
        .err()
        .unwrap();
        assert_eq!(
            err.kind(),
            OsErrorKind::PermissionDenied(PermissionKind::InputPost)
        );

        backend.set_permitted(true);
        let clock2 = Arc::new(FakeClock::new(1000, 0));
        let s = InputSession::open(
            backend,
            clock2,
            ForegroundFocusConsent::acknowledge_focus_steal(),
            1,
        )
        .unwrap();
        assert_eq!(s.stuck_timeout_ms(), 100);
    }

    #[cfg(feature = "test-util")]
    #[test]
    fn tck_input_raii_drop_even_on_panic() {
        let backend = MockInputBackend::new();
        let clock = Arc::new(FakeClock::new(1000, 0));
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut session = InputSession::open(
                backend.clone(),
                Arc::clone(&clock),
                ForegroundFocusConsent::acknowledge_focus_steal(),
                DEFAULT_STUCK_KEY_TIMEOUT_MS,
            )
            .unwrap();
            session.key_down(KeyCode::Shift).unwrap();
            session.mouse_move(100.0, 200.0).unwrap();
            session.mouse_down(MouseButton::Left, 100.0, 200.0).unwrap();
            assert_eq!(session.held_key_count(), 1);
            assert_eq!(session.held_button_count(), 1);
            panic!("simulated caller panic");
        }));
        assert!(res.is_err());

        let events = backend.events();
        assert!(events.contains(&RecordedInputEvent::KeyUp(KeyCode::Shift)));
        assert!(events.contains(&RecordedInputEvent::MouseUp {
            button: MouseButton::Left,
            x: 100.0,
            y: 200.0,
        }));
    }

    #[cfg(feature = "test-util")]
    #[test]
    fn tck_input_3s_stuck_watchdog_sweep() {
        let backend = MockInputBackend::new();
        let clock = Arc::new(FakeClock::new(1000, 100));
        let mut session = InputSession::open(
            backend.clone(),
            Arc::clone(&clock),
            ForegroundFocusConsent::acknowledge_focus_steal(),
            DEFAULT_STUCK_KEY_TIMEOUT_MS,
        )
        .unwrap();

        session.key_down(KeyCode::A).unwrap();
        session.mouse_down(MouseButton::Right, 50.0, 60.0).unwrap();
        session.scroll(0, -10).unwrap();

        clock.advance_ms(2999);
        let swept1 = session.sweep_stuck();
        assert!(swept1.is_empty());
        assert_eq!(session.held_key_count(), 1);
        assert_eq!(session.held_button_count(), 1);

        clock.advance_ms(1);
        let swept2 = session.sweep_stuck();
        assert_eq!(swept2.keys(), &[KeyCode::A]);
        assert_eq!(swept2.buttons(), &[MouseButton::Right]);
        assert_eq!(session.held_key_count(), 0);
        assert_eq!(session.held_button_count(), 0);

        let events = backend.events();
        assert!(events.contains(&RecordedInputEvent::KeyUp(KeyCode::A)));
        assert!(events.contains(&RecordedInputEvent::MouseUp {
            button: MouseButton::Right,
            x: 50.0,
            y: 60.0,
        }));

        // Also cover key_up, mouse_up, fault injection, and MacOsInputBackend preflight.
        session.key_down(KeyCode::B).unwrap();
        session.key_up(KeyCode::B).unwrap();
        session.mouse_down(MouseButton::Middle, 10.0, 20.0).unwrap();
        session.mouse_up(MouseButton::Middle, 10.0, 20.0).unwrap();
        assert_eq!(session.held_key_count(), 0);
        assert_eq!(session.held_button_count(), 0);

        backend.set_fail_events(true);
        assert_eq!(
            session.key_down(KeyCode::C).unwrap_err().kind(),
            OsErrorKind::ActionFailed
        );
        backend.set_fail_events(false);
        session.key_down(KeyCode::D).unwrap();
        session.mouse_down(MouseButton::Left, 1.0, 2.0).unwrap();
        session.release_all();
        assert_eq!(session.held_key_count(), 0);
        assert_eq!(session.held_button_count(), 0);

        let b_default = MockInputBackend::default();
        b_default.set_permitted(false);
        assert_eq!(
            b_default
                .send_event(InputEvent::KeyDown(KeyCode::E))
                .unwrap_err()
                .kind(),
            OsErrorKind::PermissionDenied(PermissionKind::InputPost)
        );
    }

    #[cfg(feature = "test-util")]
    #[test]
    fn tck_input_repeat_does_not_reset_watchdog_and_failed_sweep_keeps_held() {
        let backend = MockInputBackend::new();
        let clock = Arc::new(FakeClock::new(1000, 0));
        let mut session = InputSession::open(
            backend.clone(),
            Arc::clone(&clock),
            ForegroundFocusConsent::acknowledge_focus_steal(),
            DEFAULT_STUCK_KEY_TIMEOUT_MS,
        )
        .unwrap();

        session.key_down(KeyCode::A).unwrap();
        session.mouse_down(MouseButton::Left, 10.0, 20.0).unwrap();

        // Repeating key_down/mouse_down after 2000ms must NOT reset down_ms.
        clock.advance_ms(2000);
        session.key_down(KeyCode::A).unwrap();
        session.mouse_down(MouseButton::Left, 10.0, 20.0).unwrap();

        // At +1000ms (total 3000ms from first press), watchdog must fire.
        clock.advance_ms(1000);
        backend.set_fail_events(true);
        let swept_fail = session.sweep_stuck();
        assert!(swept_fail.is_empty());
        assert_eq!(session.held_key_count(), 1);
        assert_eq!(session.held_button_count(), 1);

        backend.set_fail_events(false);
        let swept_ok = session.sweep_stuck();
        assert_eq!(swept_ok.keys(), &[KeyCode::A]);
        assert_eq!(swept_ok.buttons(), &[MouseButton::Left]);
        assert_eq!(session.held_key_count(), 0);
        assert_eq!(session.held_button_count(), 0);
    }

    #[cfg(feature = "test-util")]
    #[test]
    fn tck_input_rejects_non_finite_coords() {
        let backend = MockInputBackend::new();
        let clock = Arc::new(FakeClock::new(1000, 0));
        let mut session = InputSession::open(
            backend,
            clock,
            ForegroundFocusConsent::acknowledge_focus_steal(),
            DEFAULT_STUCK_KEY_TIMEOUT_MS,
        )
        .unwrap();

        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                session.mouse_move(bad, 1.0).unwrap_err().kind(),
                OsErrorKind::InvalidInput
            );
            assert_eq!(
                session
                    .mouse_down(MouseButton::Left, 1.0, bad)
                    .unwrap_err()
                    .kind(),
                OsErrorKind::InvalidInput
            );
            assert_eq!(
                session
                    .mouse_up(MouseButton::Left, bad, bad)
                    .unwrap_err()
                    .kind(),
                OsErrorKind::InvalidInput
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn tck_native_input_unpermitted_contract() {
        use skidact_os::platform::macos::MacOsInputBackend;
        let consent = ForegroundFocusConsent::acknowledge_focus_steal();
        let native = MacOsInputBackend::new(&consent);
        if !native.is_permitted() {
            for ev in [
                InputEvent::KeyDown(KeyCode::A),
                InputEvent::KeyUp(KeyCode::A),
                InputEvent::MouseMove { x: 0.0, y: 0.0 },
                InputEvent::MouseDown {
                    button: MouseButton::Left,
                    x: 0.0,
                    y: 0.0,
                    click_count: 1,
                },
                InputEvent::MouseUp {
                    button: MouseButton::Left,
                    x: 0.0,
                    y: 0.0,
                },
                InputEvent::Scroll {
                    dx: 0,
                    dy: 1,
                    unit: skidact_os::input::ScrollUnit::Pixel,
                },
            ] {
                assert_eq!(
                    native.send_event(ev).unwrap_err().kind(),
                    OsErrorKind::PermissionDenied(PermissionKind::InputPost)
                );
            }
        }
    }
}

#[cfg(all(feature = "capture", feature = "test-util"))]
mod capture_tck {
    use skidact_os::capture::{
        CaptureOptions, CaptureTarget, ColorSpace, PixelFormat, ScreenCapture,
    };
    use skidact_os::error::{OsError, OsErrorKind, PermissionKind};
    use skidact_os::mock::MockCapture;

    #[test]
    fn tck_capture_options_clamp_and_mock_capture() {
        let clamped = CaptureOptions::default()
            .with_pixel_format(PixelFormat::Bgra8)
            .with_color_space(ColorSpace::DisplayP3)
            .with_include_cursor(true)
            .with_max_width(0)
            .with_max_height(99_999)
            .with_max_bytes(1)
            .with_timeout_ms(1)
            .clamp();
        assert_eq!(clamped.max_width(), 1);
        assert_eq!(clamped.max_height(), 8192);
        assert_eq!(clamped.max_bytes(), 4);
        assert_eq!(clamped.timeout_ms(), 50);

        let cap = MockCapture::new();
        assert!(cap.is_permitted());
        let displays = cap.active_displays().expect("active_displays");
        assert_eq!(displays.len(), 1);
        let d = &displays[0];
        assert!(d.is_primary());

        let frame = cap
            .capture(
                CaptureTarget::Display(d.id().clone()),
                CaptureOptions::default(),
            )
            .expect("capture display");
        assert_eq!(frame.width(), 1920);
        assert_eq!(frame.height(), 1080);
        assert_eq!(frame.bytes_per_row(), 1920 * 4);
        assert_eq!(frame.data().len(), 1920 * 1080 * 4);

        let scaled = cap
            .capture(
                CaptureTarget::Display(d.id().clone()),
                CaptureOptions::default()
                    .with_max_width(960)
                    .with_max_height(960),
            )
            .expect("scaled capture");
        assert_eq!(scaled.width(), 960);
        assert_eq!(scaled.height(), 540);

        let mock_win = skidact_os::mock::window_id(1);
        assert_eq!(
            cap.capture(
                CaptureTarget::Window(mock_win.clone()),
                CaptureOptions::default()
            )
            .unwrap_err()
            .kind(),
            OsErrorKind::WindowNotFound
        );

        cap.add_window(mock_win.clone(), 320, 240);
        let wframe = cap
            .capture(CaptureTarget::Window(mock_win), CaptureOptions::default())
            .expect("window capture");
        assert_eq!(wframe.width(), 320);
        assert_eq!(wframe.height(), 240);

        assert_eq!(
            cap.capture(
                CaptureTarget::Display(skidact_os::mock::display_id(1)),
                CaptureOptions::default().with_max_bytes(16),
            )
            .unwrap_err()
            .kind(),
            OsErrorKind::InvalidInput
        );

        cap.set_fault(Some(OsError::timeout()));
        assert_eq!(
            cap.capture(
                CaptureTarget::Display(d.id().clone()),
                CaptureOptions::default()
            )
            .unwrap_err()
            .kind(),
            OsErrorKind::Timeout
        );
        cap.set_fault(None);

        cap.set_permitted(false);
        assert!(!cap.is_permitted());
        assert_eq!(
            cap.capture(
                CaptureTarget::Display(d.id().clone()),
                CaptureOptions::default()
            )
            .unwrap_err()
            .kind(),
            OsErrorKind::PermissionDenied(PermissionKind::ScreenCapture)
        );
    }

    #[cfg(feature = "ax")]
    #[test]
    fn tck_capture_target_from_window_id() {
        let wid = skidact_os::mock::window_id(777);
        let target = CaptureTarget::from(wid.clone());
        assert_eq!(target, CaptureTarget::Window(wid));
    }
}

#[cfg(all(feature = "clipboard", feature = "test-util"))]
mod clipboard_tck {
    use skidact_os::clipboard::{Clipboard, ClipboardSensitivity, ClipboardWriteOptions};
    use skidact_os::error::OsErrorKind;
    use skidact_os::mock::MockClipboard;

    #[test]
    fn tck_mock_clipboard_sensitivity_snapshot_and_cas() {
        let cb = MockClipboard::new();
        let c0 = cb.revision().expect("initial count");
        assert_eq!(cb.read_text().expect("empty read"), None);

        let c1 = cb
            .write_text("alpha", ClipboardWriteOptions::default())
            .expect("write normal");
        assert!(c1 > c0);
        assert_eq!(
            cb.read_text().expect("read alpha").as_deref(),
            Some("alpha")
        );

        let snap = cb.snapshot(4096).expect("snapshot");
        assert!(snap.complete());
        assert_eq!(snap.revision(), c1);

        let trunc = cb.snapshot(2).expect("truncated snapshot");
        assert!(!trunc.complete());
        assert!(trunc.entries().is_empty());

        assert!(cb.restore_if_unchanged(&snap).expect("cas restore ok"));

        let _ = cb
            .write_text(
                "secret",
                ClipboardWriteOptions::new(ClipboardSensitivity::Concealed),
            )
            .expect("write concealed");
        assert!(
            cb.current_utis()
                .contains(&"org.nspasteboard.ConcealedType".to_string())
        );
        assert!(
            cb.current_utis()
                .contains(&"org.nspasteboard.TransientType".to_string())
        );
        assert!(!cb.restore_if_unchanged(&snap).expect("cas stale rejected"));

        let oversized = "x".repeat(skidact_os::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES + 1);
        assert_eq!(
            cb.write_text(&oversized, ClipboardWriteOptions::default())
                .unwrap_err()
                .kind(),
            OsErrorKind::InvalidInput
        );

        let _ = cb
            .write_text(
                "temp",
                ClipboardWriteOptions::new(ClipboardSensitivity::Transient),
            )
            .expect("write transient");
        assert!(
            cb.current_utis()
                .contains(&"org.nspasteboard.TransientType".to_string())
        );

        cb.set_has_promise(true);
        assert!(!cb.snapshot(4096).expect("promise snapshot").complete());

        let _ = cb.clear().expect("clear");
        assert_eq!(cb.read_text().expect("after clear"), None);
    }
}

#[cfg(all(feature = "foreground-input", feature = "test-util"))]
mod m4_input_tck {
    use skidact_core::clock::FakeClock;
    use skidact_os::error::OsErrorKind;
    use skidact_os::input::{
        CursorPosition, ForegroundFocusConsent, InputSession, KeyCode, MouseButton, ScrollUnit,
    };
    use skidact_os::mock::{MockInputBackend, RecordedInputEvent};
    use std::sync::Arc;

    #[test]
    fn tck_m4_drag_watchdog_clicks_scroll_unit_type_text_and_cursor() {
        let backend = MockInputBackend::new();
        let clock = Arc::new(FakeClock::new(1000, 0));
        let mut sess = InputSession::open(
            backend.clone(),
            Arc::clone(&clock),
            ForegroundFocusConsent::acknowledge_focus_steal(),
            500,
        )
        .unwrap();

        sess.mouse_down_with_clicks(MouseButton::Left, 10.0, 20.0, 2)
            .unwrap();
        clock.advance_ms(400);
        // Dragging refreshes watchdog deadline so sweep_stuck at 600ms does NOT release.
        sess.mouse_move(50.0, 60.0).unwrap();
        clock.advance_ms(200);
        let swept = sess.sweep_stuck();
        assert!(swept.buttons().is_empty());
        assert_eq!(sess.held_button_count(), 1);
        assert_eq!(
            sess.cursor_position().unwrap(),
            CursorPosition::new(50.0, 60.0)
        );

        sess.mouse_up(MouseButton::Left, 50.0, 60.0).unwrap();
        sess.scroll_with_unit(1, -3, ScrollUnit::Line).unwrap();
        sess.type_text("Hello 世界!").unwrap();
        assert_eq!(
            sess.type_text("bad\0nul").unwrap_err().kind(),
            OsErrorKind::InvalidInput
        );
        sess.key_down(KeyCode::F5).unwrap();
        sess.key_up(KeyCode::F5).unwrap();

        let evs = backend.events();
        assert!(
            evs.iter()
                .any(|e| matches!(e, RecordedInputEvent::MouseDown { click_count: 2, .. }))
        );
        assert!(evs.iter().any(|e| matches!(
            e,
            RecordedInputEvent::Scroll {
                unit: ScrollUnit::Line,
                ..
            }
        )));
        assert!(evs.contains(&RecordedInputEvent::TypeText("Hello 世界!".into())));
    }
}

#[cfg(all(feature = "ax", feature = "test-util"))]
mod m4_ax_tck {
    use skidact_os::ax::{
        AxAction, AxActionKind, AxBounds, AxFilter, AxNode, AxRole, AxValue, BackgroundAx,
        ElementHandle, MAX_HANDLES_PER_WINDOW, WindowBounds, WindowInfo, sanitize_text,
    };
    use skidact_os::mock::MockOs;

    #[test]
    fn tck_m4_ax_metadata_subtree_filtered_actions_and_sanitize() {
        let mock = MockOs::new();
        let win = WindowInfo::new(
            skidact_os::mock::window_id(999),
            "M4",
            "App",
            WindowBounds::new(0, 0, 800, 600),
        )
        .with_pid(Some(77));
        mock.add_window(
            win.clone(),
            AxNode::new(ElementHandle::default(), AxRole::Window).with_children(vec![
                AxNode::new(ElementHandle::default(), AxRole::Group)
                    .with_identifier(Some("grp.1".into()))
                    .with_children(vec![
                        AxNode::new(ElementHandle::default(), AxRole::CheckBox)
                            .with_title(Some("Enable".into()))
                            .with_typed_value(Some(AxValue::Bool(true)))
                            .with_enabled(Some(true))
                            .with_selected(Some(false))
                            .with_actions(vec![AxActionKind::Press]),
                    ]),
                AxNode::new(ElementHandle::default(), AxRole::StaticText)
                    .with_title(Some("sk-short".into())),
            ]),
        );

        assert_eq!(
            AxBounds::default().with_max_depth(64).clamp().max_depth(),
            32
        );
        let filtered = mock
            .snapshot_filtered(
                win.id(),
                AxBounds::default(),
                &AxFilter::new()
                    .with_role(AxRole::CheckBox)
                    .with_interactive_only(true),
            )
            .unwrap();
        assert_eq!(filtered.root().children().len(), 1);
        assert_eq!(
            filtered.root().children()[0].children()[0].typed_value(),
            Some(&AxValue::Bool(true))
        );
        assert_eq!(
            filtered.root().children()[0].children()[0].role(),
            &AxRole::CheckBox
        );

        let full = mock.snapshot(win.id(), AxBounds::default()).unwrap();
        let sub = mock
            .snapshot_subtree(full.root().children()[0].handle(), AxBounds::default())
            .unwrap();
        assert_eq!(sub.root().identifier(), Some("grp.1"));
        mock.perform(sub.root().children()[0].handle(), AxAction::SetBool(false))
            .unwrap();
        mock.perform(sub.root().children()[0].handle(), AxAction::ScrollToVisible)
            .unwrap();

        // >= 12-char secret tail redacts; short "sk-short" is preserved.
        assert_eq!(sanitize_text("AXStaticText", "sk-short", 64), "sk-short");
        assert_eq!(
            sanitize_text("AXStaticText", "sk-1234567890ab", 64),
            "[REDACTED]"
        );
        let _ = MAX_HANDLES_PER_WINDOW;
    }
}

#[cfg(all(feature = "capture", feature = "clipboard", feature = "test-util"))]
mod m4_capture_clipboard_tck {
    use skidact_os::capture::{CaptureOptions, CaptureTarget, DisplayBounds, ScreenCapture};
    use skidact_os::clipboard::{Clipboard, ClipboardEntry};
    use skidact_os::mock::{MockCapture, MockClipboard};

    #[test]
    fn tck_m4_capture_crop_and_clipboard_uti_and_incomplete_guard() {
        let cap = MockCapture::new();
        let d = &cap.active_displays().unwrap()[0];
        assert_eq!(d.refresh_hz(), Some(60));

        let crop = DisplayBounds::new(10, 20, 320, 240);
        let frame = cap
            .capture(
                CaptureTarget::Display(d.id().clone()),
                CaptureOptions::default().with_source_rect(Some(crop)),
            )
            .unwrap();
        assert_eq!(frame.width(), 320);
        assert_eq!(frame.height(), 240);
        assert_eq!(frame.content_rect_points(), Some(crop));
        assert_eq!(frame.scale_factor_milli(), 1000);

        let cb = MockClipboard::new();
        let _ = cb
            .write_entries(&[ClipboardEntry::new(
                "text/plain",
                b"uti-bytes".to_vec().into(),
            )])
            .unwrap();
        assert_eq!(
            cb.read_format("text/plain").unwrap(),
            Some(skidact_core::SharedBytes::from_static(b"uti-bytes"))
        );

        cb.set_has_promise(true);
        let incomplete = cb.snapshot(4096).unwrap();
        assert!(!incomplete.complete());
        assert_eq!(
            cb.restore_if_unchanged(&incomplete).unwrap_err().kind(),
            skidact_os::error::OsErrorKind::InvalidInput
        );
    }
}

#[cfg(all(feature = "ax", feature = "test-util"))]
mod m4_hotfix_ax_tck {
    use skidact_os::ax::{
        AxAction, AxActionKind, AxBounds, AxFilter, AxNode, AxRole, BackgroundAx, ElementHandle,
        WindowBounds, WindowInfo,
    };
    use skidact_os::mock::MockOs;

    #[test]
    fn tck_a6_filtered_pre_walk_and_subtree_preserves_siblings() {
        let mock = MockOs::new();
        let win = WindowInfo::new(
            skidact_os::mock::window_id(888),
            "Electron",
            "Electron",
            WindowBounds::new(0, 0, 800, 600),
        );
        // 300 wrapper AXGroup nodes before the target AXButton (> MAX_HANDLES_PER_WINDOW=256).
        let mut children: Vec<AxNode> = (0..300)
            .map(|i| {
                AxNode::new(ElementHandle::default(), AxRole::Group)
                    .with_title(Some(format!("wrapper-{i}")))
            })
            .collect();
        children.push(
            AxNode::new(ElementHandle::default(), AxRole::Button)
                .with_title(Some("Submit".into()))
                .with_actions(vec![AxActionKind::Press]),
        );
        mock.add_window(
            win.clone(),
            AxNode::new(ElementHandle::default(), AxRole::Window).with_children(children),
        );

        let filtered = mock
            .snapshot_filtered(
                win.id(),
                AxBounds::new(8, 256, 64),
                &AxFilter::new()
                    .with_role(AxRole::Button)
                    .with_interactive_only(true),
            )
            .unwrap();
        assert_eq!(filtered.root().children().len(), 1);
        assert_eq!(filtered.root().children()[0].title(), Some("Submit"));

        // Subtree snapshot must preserve sibling handles in the same window.
        let full = mock.snapshot(win.id(), AxBounds::new(8, 16, 64)).unwrap();
        let sibling_handle = full.root().children()[0].handle().clone();
        let sub_handle = full.root().children()[1].handle().clone();
        let _sub = mock
            .snapshot_subtree(&sub_handle, AxBounds::default())
            .unwrap();
        assert!(mock.perform(&sibling_handle, AxAction::Press).is_ok());
    }
}

#[cfg(all(feature = "clipboard", feature = "test-util"))]
mod m4_hotfix_clipboard_tck {
    use skidact_os::clipboard::{
        Clipboard, ClipboardEntry, ClipboardWriteOptions, DEFAULT_MAX_CLIPBOARD_BYTES,
    };
    use skidact_os::error::OsErrorKind;
    use skidact_os::mock::MockClipboard;

    #[test]
    fn tck_a7_restore_if_change_count_and_size_caps() {
        let cb = MockClipboard::new();
        let _ = cb
            .write_text("original", ClipboardWriteOptions::default())
            .unwrap();
        let snap = cb.snapshot(4096).unwrap();
        let c1 = cb
            .write_text("temp-paste", ClipboardWriteOptions::default())
            .unwrap();
        assert!(!cb.restore_if_unchanged(&snap).unwrap());
        assert!(cb.restore_if_revision(&snap, c1).unwrap());
        assert_eq!(cb.read_text().unwrap().as_deref(), Some("original"));

        let oversized = ClipboardEntry::new(
            "text/plain",
            vec![b'a'; DEFAULT_MAX_CLIPBOARD_BYTES + 1].into(),
        );
        assert_eq!(
            cb.write_entries(&[oversized]).unwrap_err().kind(),
            OsErrorKind::InvalidInput
        );
    }

    #[test]
    fn tck_m5_privacy_clipboard_atomic_counts_and_sensitivity_entries() {
        use skidact_os::clipboard::ClipboardSensitivity;
        let cb = MockClipboard::new();
        let c1 = cb
            .write_entries_with_options(
                &[ClipboardEntry::new(
                    "text/plain",
                    b"secret-blob".to_vec().into(),
                )],
                ClipboardWriteOptions::new(ClipboardSensitivity::Concealed),
            )
            .unwrap();
        let fmts = cb.available_formats().unwrap();
        assert_eq!(fmts.revision(), c1);
        assert!(fmts.formats().contains(&"text/plain".to_string()));
        assert!(
            fmts.formats()
                .contains(&"application/x-apple-uti.org.nspasteboard.ConcealedType".to_string())
        );
        assert!(
            fmts.formats()
                .contains(&"application/x-apple-uti.org.nspasteboard.TransientType".to_string())
        );

        let txt = cb.read_text_with_revision().unwrap();
        assert_eq!(txt.revision(), c1);
        assert_eq!(txt.text(), Some("secret-blob"));

        let raw = cb.read_format_with_revision("text/plain").unwrap();
        assert_eq!(raw.revision(), c1);
        assert_eq!(
            raw.into_data(),
            Some(skidact_core::SharedBytes::from_static(b"secret-blob"))
        );
    }
}

#[cfg(all(
    feature = "ax",
    feature = "foreground-input",
    feature = "capture",
    feature = "test-util"
))]
mod m5_ergonomics_tck {
    use skidact_core::clock::FakeClock;
    use skidact_os::ax::{
        AxAction, AxBounds, AxConfig, AxNode, AxRole, BackgroundAx, ElementHandle, WindowBounds,
        WindowInfo,
    };
    use skidact_os::capture::ScreenCapture;
    use skidact_os::error::OsErrorKind;
    use skidact_os::input::{ForegroundFocusConsent, InputSession};
    use skidact_os::mock::{MockCapture, MockInputBackend, MockOs, RecordedInputEvent};

    #[test]
    fn tck_m5_ax_config_nodes_identifier_fallback_and_new_actions() {
        let mock = MockOs::with_ax_config(AxConfig::new(64, 32));
        let win = WindowInfo::new(
            skidact_os::mock::window_id(9),
            "Main",
            "Demo",
            WindowBounds::new(0, 0, 800, 600),
        );
        let root = AxNode::new(ElementHandle::default(), AxRole::Window)
            .with_title(Some("Main".into()))
            .with_children(vec![
                AxNode::new(ElementHandle::default(), AxRole::TextField)
                    .with_title(Some("InitialTitle".into()))
                    .with_identifier(Some("stable-field-id".into()))
                    .with_placeholder(Some("Enter query".into()))
                    .with_help(Some("Search box".into()))
                    .with_url(Some("https://example.com".into()))
                    .with_focused(Some(true)),
                AxNode::new(ElementHandle::default(), AxRole::Button)
                    .with_title(Some("NoIdButton".into())),
            ]);
        mock.add_window(win.clone(), root);
        let snap = mock.snapshot(win.id(), AxBounds::default()).unwrap();
        let field = &snap.root().children()[0];
        assert_eq!(field.placeholder(), Some("Enter query"));
        assert_eq!(field.help(), Some("Search box"));
        assert_eq!(field.url(), Some("https://example.com"));
        assert_eq!(field.focused(), Some(true));

        // Dynamic title mutation succeeds when AXIdentifier matches, fails closed without AXIdentifier.
        mock.mutate_live_title(field.handle().as_str(), Some("UpdatedTitle".into()));
        assert!(mock.perform(field.handle(), AxAction::SetInt(42)).is_ok());
        assert!(
            mock.perform(field.handle(), AxAction::SetFloat(3.5))
                .is_ok()
        );
        assert!(
            mock.perform(field.handle(), AxAction::SetPosition { x: 10.0, y: 20.0 })
                .is_ok()
        );
        assert!(
            mock.perform(
                field.handle(),
                AxAction::SetSize {
                    width: 120.0,
                    height: 32.0
                }
            )
            .is_ok()
        );
        assert!(
            mock.perform(field.handle(), AxAction::Custom("AXConfirm".into()))
                .is_ok()
        );

        // Reject invalid/disallowed custom or non-finite actions.
        assert_eq!(
            mock.perform(field.handle(), AxAction::SetFloat(f64::NAN))
                .unwrap_err()
                .kind(),
            OsErrorKind::InvalidInput
        );
        assert_eq!(
            mock.perform(field.handle(), AxAction::Custom("   ".into()))
                .unwrap_err()
                .kind(),
            OsErrorKind::InvalidInput
        );
        assert_eq!(
            mock.perform(
                field.handle(),
                AxAction::Custom(concat!("AX", "Raise").into())
            )
            .unwrap_err()
            .kind(),
            OsErrorKind::InvalidInput
        );

        let no_id_btn = &snap.root().children()[1];
        mock.mutate_live_title(no_id_btn.handle().as_str(), Some("Mutated".into()));
        assert_eq!(
            mock.perform(no_id_btn.handle(), AxAction::Press)
                .unwrap_err()
                .kind(),
            OsErrorKind::StaleHandle
        );
    }

    #[test]
    fn tck_m5_input_relative_move_and_capture_active_displays() {
        let backend = MockInputBackend::new();
        let clock = FakeClock::new(100, 100);
        let mut sess = InputSession::open(
            backend.clone(),
            clock,
            ForegroundFocusConsent::acknowledge_focus_steal(),
            1000,
        )
        .unwrap();
        sess.mouse_move(100.0, 200.0).unwrap();
        sess.mouse_move_relative(15, -25).unwrap();
        assert!(
            backend
                .events()
                .contains(&RecordedInputEvent::MouseMoveRelative { dx: 15, dy: -25 })
        );

        let cap = MockCapture::new();
        cap.set_permitted(false);
        let d = &cap.active_displays().unwrap()[0];
        assert!(
            cap.capture(
                skidact_os::capture::CaptureTarget::Display(d.id().clone()),
                skidact_os::capture::CaptureOptions::default()
            )
            .is_err()
        );
    }

    #[test]
    fn tck_v011_1_ax_preorder_root_handle_epoch10_eviction_empty_id_and_mock_capture_bounds() {
        // M13: Window with > max_handles_per_window children still assigns valid root.handle ("e1:n0").
        let mock = MockOs::with_ax_config(AxConfig::new(32, 16));
        let win = WindowInfo::new(
            skidact_os::mock::window_id(91),
            "Big",
            "Demo",
            WindowBounds::new(0, 0, 800, 600),
        );
        let children: Vec<AxNode> = (0..20)
            .map(|i| {
                AxNode::new(ElementHandle::default(), AxRole::Button)
                    .with_title(Some(format!("B{i}")))
                    .with_identifier(if i == 0 { Some(String::new()) } else { None })
            })
            .collect();
        mock.add_window(
            win.clone(),
            AxNode::new(ElementHandle::default(), AxRole::Window)
                .with_title(Some("Big".into()))
                .with_children(children),
        );
        let snap = mock.snapshot(win.id(), AxBounds::new(8, 16, 64)).unwrap();
        assert_eq!(snap.root().handle().as_str(), "e1:n0");
        assert!(snap.truncated());
        assert!(
            mock.perform(
                snap.root().handle(),
                AxAction::SetPosition { x: 1.0, y: 2.0 }
            )
            .is_ok()
        );

        // M15: Empty AXIdentifier ("") must fail closed on title change.
        let b0 = &snap.root().children()[0];
        assert!(b0.identifier().is_none());
        mock.mutate_live_title(b0.handle().as_str(), Some("Delete".into()));
        assert_eq!(
            mock.perform(b0.handle(), AxAction::Press)
                .unwrap_err()
                .kind(),
            OsErrorKind::StaleHandle
        );

        // M14: At epoch >= 10, snapshot_subtree keeps brand-new handles and evicts oldest epoch.
        let mut sub_target = snap.root().children()[1].handle().clone();
        for _ in 0..9 {
            sub_target = mock
                .snapshot_subtree(&sub_target, AxBounds::default())
                .unwrap()
                .root()
                .handle()
                .clone();
        }
        let sub11 = mock
            .snapshot_subtree(&sub_target, AxBounds::default())
            .unwrap();
        assert!(sub11.epoch() >= 10);
        assert!(mock.perform(sub11.root().handle(), AxAction::Press).is_ok());

        // M17: MockCapture rejects OOB source_rect and preserves display origin.
        let cap = MockCapture::new();
        assert_eq!(
            cap.capture(
                skidact_os::capture::CaptureTarget::Display(skidact_os::mock::display_id(1)),
                skidact_os::capture::CaptureOptions::default().with_source_rect(Some(
                    skidact_os::capture::DisplayBounds::new(1900, 0, 100, 100),
                )),
            )
            .unwrap_err()
            .kind(),
            OsErrorKind::InvalidInput
        );
    }

    #[test]
    fn tck_g16_blanket_impls_and_non_generic_input_session() {
        use skidact_os::clipboard::Clipboard;
        use skidact_os::doctor::OsDoctor;
        use skidact_os::input::ForegroundInputBackend;
        use skidact_os::mock::MockClipboard;
        use std::sync::Arc;

        let mock_os = Arc::new(MockOs::new());
        let doc_ref: &dyn OsDoctor = &*mock_os;
        assert!(doc_ref.check().can_ax());
        let ax_box: Box<dyn BackgroundAx> = Box::new(Arc::clone(&mock_os));
        assert!(ax_box.is_trusted());

        let cap_arc = Arc::new(MockCapture::new());
        let cap_ref: &dyn ScreenCapture = &cap_arc;
        assert!(cap_ref.is_permitted());

        let cb_box: Box<dyn Clipboard> = Box::new(MockClipboard::new());
        assert!(cb_box.revision().is_ok());

        let inp_arc = Arc::new(MockInputBackend::new());
        let inp_ref: &dyn ForegroundInputBackend = &inp_arc;
        assert!(inp_ref.is_permitted());

        let mut sess: InputSession = InputSession::new(
            MockInputBackend::new(),
            ForegroundFocusConsent::acknowledge_focus_steal(),
        )
        .unwrap();
        sess.key_down(skidact_os::input::KeyCode::A).unwrap();
        assert_eq!(sess.held_key_count(), 1);
    }
}

#[cfg(feature = "ax")]
#[test]
fn wave1_sanitize_redacts_skinv_invites_without_false_positives() {
    use skidact_os::ax::sanitize_text;
    assert_eq!(
        sanitize_text("AXTextField", "use skinv2_abcdefghijkl123456 now", 256),
        "use [REDACTED] now"
    );
    assert_eq!(
        sanitize_text("AXTextField", "skinv10_ABCDEFGHIJKL", 256),
        "[REDACTED]"
    );
    assert_eq!(
        sanitize_text("AXWindow", "skinvalue_abcdefghijkl skinv2_short", 256),
        "skinvalue_abcdefghijkl skinv2_short"
    );
}

#[cfg(all(feature = "clipboard", feature = "test-util"))]
#[test]
fn wave1_clipboard_snapshot_clamps_usize_max_without_oom() {
    use skidact_os::clipboard::{Clipboard, ClipboardWriteOptions};
    use skidact_os::mock::MockClipboard;

    let cb = MockClipboard::new();
    cb.write_text("hello", ClipboardWriteOptions::default())
        .unwrap();
    let snap = cb.snapshot(usize::MAX).unwrap();
    assert!(snap.complete());
    assert_eq!(snap.entries().len(), 1);
}

#[cfg(all(
    feature = "test-util",
    feature = "ax",
    feature = "capture",
    feature = "clipboard",
    feature = "doctor",
    feature = "foreground-input"
))]
#[test]
fn v3_blanket_pointer_impls_and_builders_coverage_closure() {
    use skidact_os::ax::{AxNode, AxSnapshot, AxValue, BackgroundAx, ElementHandle, WindowBounds};
    use skidact_os::capture::{
        CaptureOptions, CaptureTarget, ColorSpace, PixelFormat, ScreenCapture,
    };
    use skidact_os::clipboard::{
        Clipboard, ClipboardEntry, ClipboardFormats, ClipboardRead, ClipboardRevision,
        ClipboardSensitivity, ClipboardSnapshot, ClipboardText, ClipboardWriteOptions,
    };
    use skidact_os::doctor::OsDoctor;
    use skidact_os::input::{ForegroundInputBackend, InputEvent, KeyCode};
    use skidact_os::mock::{MockCapture, MockClipboard, MockInputBackend, MockOs};
    use std::sync::Arc;

    // 1. Blanket pointer impls (&T, Box<T>, Arc<T>) across all 5 traits:
    // OsDoctor
    let doc_raw = MockOs::new();
    let doc_ref: &MockOs = &doc_raw;
    let doc_box: Box<MockOs> = Box::new(MockOs::new());
    let doc_arc: Arc<MockOs> = Arc::new(MockOs::new());
    assert!(OsDoctor::check(&doc_ref).can_ax());
    assert!(OsDoctor::check(&doc_box).can_ax());
    assert!(OsDoctor::check(&doc_arc).can_ax());

    // BackgroundAx
    let win = sample_window(55, 505, "Blanket");
    let root = AxNode::new(ElementHandle::new("e1:n0"), AxRole::Window)
        .with_raw_role(Some("AXWindow".into()))
        .with_title(Some("Blanket".into()))
        .with_value(Some("val".into()))
        .with_typed_value(Some(AxValue::Text("typed".into())))
        .with_bounds(Some(WindowBounds::new(0, 0, 100, 100)))
        .with_subrole(Some("AXStandardWindow".into()))
        .with_identifier(Some("id-1".into()))
        .with_enabled(Some(true))
        .with_selected(Some(false))
        .with_placeholder(Some("ph".into()))
        .with_help(Some("help".into()))
        .with_url(Some("https://example.com".into()))
        .with_focused(Some(true))
        .with_actions(vec![AxActionKind::Press])
        .with_children(vec![AxNode::new(
            ElementHandle::new("e1:n1"),
            AxRole::Button,
        )]);

    assert_eq!(root.handle().as_str(), "e1:n0");
    assert_eq!(root.role(), &AxRole::Window);
    assert_eq!(root.raw_role(), Some("AXWindow"));
    assert_eq!(root.title(), Some("Blanket"));
    assert_eq!(root.value(), Some("val"));
    assert!(root.typed_value().is_some());
    assert!(root.bounds().is_some());
    assert_eq!(root.subrole(), Some("AXStandardWindow"));
    assert_eq!(root.identifier(), Some("id-1"));
    assert_eq!(root.enabled(), Some(true));
    assert_eq!(root.selected(), Some(false));
    assert_eq!(root.placeholder(), Some("ph"));
    assert_eq!(root.help(), Some("help"));
    assert_eq!(root.url(), Some("https://example.com"));
    assert_eq!(root.focused(), Some(true));
    assert_eq!(root.actions(), &[AxActionKind::Press]);
    assert_eq!(root.children().len(), 1);

    let ax_snap = AxSnapshot::new(win.id().clone(), 1, false, root.clone());
    assert_eq!(ax_snap.window(), win.id());
    assert_eq!(ax_snap.epoch(), 1);
    assert!(!ax_snap.truncated());
    assert_eq!(ax_snap.root().role(), &AxRole::Window);
    assert_eq!(ax_snap.into_root().role(), &AxRole::Window);

    doc_raw.add_window(win.clone(), root.clone());
    let ax_ref: &MockOs = &doc_raw;
    let ax_box: Box<MockOs> = Box::new(MockOs::new());
    ax_box.add_window(win.clone(), root.clone());
    let ax_arc: Arc<MockOs> = Arc::new(MockOs::new());
    ax_arc.add_window(win.clone(), root);
    for ax in [
        ax_ref as &dyn BackgroundAx,
        &*ax_box as &dyn BackgroundAx,
        &*ax_arc as &dyn BackgroundAx,
    ] {
        assert!(ax.is_trusted());
        assert_eq!(ax.list_windows(None).unwrap().len(), 1);
        assert!(ax.snapshot(win.id(), AxBounds::default()).is_ok());
        assert!(
            ax.perform(&ElementHandle::new("e1:n1"), AxAction::Press)
                .is_ok()
        );
        assert_eq!(ax.focused_app_pid().unwrap(), None);
    }

    // ScreenCapture
    let cap_raw = MockCapture::new();
    let cap_ref: &MockCapture = &cap_raw;
    let cap_box: Box<MockCapture> = Box::new(MockCapture::new());
    let cap_arc: Arc<MockCapture> = Arc::new(MockCapture::new());
    let cap_opts = CaptureOptions::default()
        .with_pixel_format(PixelFormat::Bgra8)
        .with_color_space(ColorSpace::DisplayP3)
        .with_include_cursor(true)
        .with_source_rect(Some(WindowBounds::new(0, 0, 10, 10)))
        .with_max_width(0)
        .with_max_height(99_999)
        .with_max_bytes(1)
        .with_timeout_ms(1)
        .clamp();
    assert_eq!(cap_opts.pixel_format(), PixelFormat::Bgra8);
    assert_eq!(cap_opts.color_space(), ColorSpace::DisplayP3);
    assert!(cap_opts.include_cursor());
    assert!(cap_opts.source_rect().is_some());
    assert_eq!(cap_opts.max_width(), 1);
    assert_eq!(cap_opts.max_height(), 8192);
    assert_eq!(cap_opts.max_bytes(), 4);
    assert_eq!(cap_opts.timeout_ms(), 50);

    let default_opts = CaptureOptions::default();
    for cap in [
        cap_ref as &dyn ScreenCapture,
        &*cap_box as &dyn ScreenCapture,
        &*cap_arc as &dyn ScreenCapture,
    ] {
        assert!(cap.is_permitted());
        let displays = cap.active_displays().unwrap();
        assert!(!displays.is_empty());
        assert!(!cap.active_displays().unwrap().is_empty());
        let target = CaptureTarget::Display(displays[0].id().clone());
        assert!(cap.capture(target, default_opts.clone()).is_ok());
    }

    // Clipboard
    let cb_raw = MockClipboard::new();
    let cb_ref: &MockClipboard = &cb_raw;
    let cb_box: Box<MockClipboard> = Box::new(MockClipboard::new());
    let cb_arc: Arc<MockClipboard> = Arc::new(MockClipboard::new());
    let write_opts = ClipboardWriteOptions::new(ClipboardSensitivity::Concealed)
        .with_sensitivity(ClipboardSensitivity::Transient);
    assert_eq!(write_opts.sensitivity(), ClipboardSensitivity::Transient);
    let entry = ClipboardEntry::new("text/plain", skidact_core::SharedBytes::from_static(b"hi"));
    assert_eq!(entry.mime(), "text/plain");
    assert_eq!(entry.data().as_slice(), b"hi");
    assert_eq!(entry.clone().into_data().as_slice(), b"hi");

    for cb in [
        cb_ref as &dyn Clipboard,
        &*cb_box as &dyn Clipboard,
        &*cb_arc as &dyn Clipboard,
    ] {
        let rev0 = cb.revision().unwrap();
        let _ = ClipboardRevision::from_raw(rev0.as_raw()).to_string();
        let _ = cb.write_text("hello", write_opts.clone()).unwrap();
        assert_eq!(cb.read_text().unwrap().as_deref(), Some("hello"));
        let tr = cb.read_text_with_revision().unwrap();
        assert_eq!(tr.text(), Some("hello"));
        let _ = cb.read_format("text/plain").unwrap();
        let fr = cb.read_format_with_revision("text/plain").unwrap();
        assert!(fr.data().is_some());
        let fmts = cb.available_formats().unwrap();
        assert!(!fmts.formats().is_empty());
        let snap = cb.snapshot(1024).unwrap();
        assert!(snap.complete());
        assert!(cb.restore_if_unchanged(&snap).unwrap());
        assert!(
            !cb.restore_if_revision(&snap, ClipboardRevision::from_raw(999_999))
                .unwrap()
        );
        let _ = cb.write_entries(std::slice::from_ref(&entry)).unwrap();
        let _ = cb
            .write_entries_with_options(std::slice::from_ref(&entry), write_opts.clone())
            .unwrap();
        let _ = cb.clear().unwrap();
    }

    // ClipboardSnapshot edge cases (0-byte cap -> incomplete)
    cb_raw
        .write_text("nonempty", ClipboardWriteOptions::default())
        .unwrap();
    let zero_snap = cb_raw.snapshot(0).unwrap();
    assert!(!zero_snap.complete());
    let _ = ClipboardSnapshot::new(ClipboardRevision::default(), vec![], true);
    let _ = ClipboardFormats::new(ClipboardRevision::default(), vec!["a".into()]).into_formats();
    let _ = ClipboardText::new(ClipboardRevision::default(), Some("x".into())).revision();
    let _ = ClipboardRead::new(ClipboardRevision::default(), None).revision();

    // ForegroundInputBackend
    let inp_raw = MockInputBackend::new();
    let inp_ref: &MockInputBackend = &inp_raw;
    let inp_box: Box<MockInputBackend> = Box::new(MockInputBackend::new());
    let inp_arc: Arc<MockInputBackend> = Arc::new(MockInputBackend::new());
    for inp in [
        inp_ref as &dyn ForegroundInputBackend,
        &*inp_box as &dyn ForegroundInputBackend,
        &*inp_arc as &dyn ForegroundInputBackend,
    ] {
        assert!(inp.is_permitted());
        assert!(inp.send_event(InputEvent::KeyDown(KeyCode::A)).is_ok());
        assert!(inp.cursor_position().is_ok());
    }
}

#[cfg(all(feature = "ax", feature = "test-util"))]
#[test]
fn tck_unified_walker_root_depth_one_and_incomplete_clipboard_rejects() {
    use skidact_os::ax::{
        AxBounds, AxConfig, AxNode, AxRole, BackgroundAx, ElementHandle, WindowInfo,
    };
    use skidact_os::mock::{self, MockOs};

    let mock = MockOs::with_ax_config(AxConfig::default());
    let wid = mock::window_id(42);
    let root = AxNode::new(ElementHandle::default(), AxRole::Window).with_children(vec![
        AxNode::new(ElementHandle::default(), AxRole::Button).with_title(Some("Click".into())),
    ]);
    mock.add_window(
        WindowInfo::new(
            wid.clone(),
            "Test",
            "App",
            skidact_os::Rect::new(0, 0, 100, 100),
        ),
        root,
    );
    let snap = mock
        .snapshot(&wid, AxBounds::default().with_max_depth(1))
        .expect("depth 1 snapshot");
    assert!(
        snap.truncated(),
        "root at depth 1 with children must truncate"
    );
    assert!(snap.root().children().is_empty());

    #[cfg(feature = "clipboard")]
    {
        use skidact_os::clipboard::{
            Clipboard, ClipboardRevision, ClipboardSnapshot, ClipboardWriteOptions,
        };
        use skidact_os::error::OsErrorKind;
        use skidact_os::mock::MockClipboard;

        let cb = MockClipboard::new();
        let rev = cb
            .write_text("hello", ClipboardWriteOptions::default())
            .expect("default write_text");
        let incomplete = ClipboardSnapshot::new(rev, vec![], false);
        assert_eq!(
            cb.restore_if_revision(&incomplete, rev)
                .expect_err("incomplete snapshot must fail")
                .kind(),
            OsErrorKind::InvalidInput
        );
        assert_eq!(
            cb.restore_if_revision(&incomplete, ClipboardRevision::from_raw(999))
                .expect_err("incomplete snapshot must fail even on rev mismatch")
                .kind(),
            OsErrorKind::InvalidInput
        );
    }
}

#[cfg(all(feature = "ax", feature = "test-util"))]
#[test]
fn tck_track_a_ids_coordinate_space_and_action_filter() {
    use skidact_os::{CoordOrigin, CoordUnit, CoordinateSpace, DisplayId};

    let wid: WindowId = "mock:42".parse().expect("valid WindowId");
    let did: DisplayId = "mock:1".parse().expect("valid DisplayId");
    assert_eq!(wid.as_str(), "mock:42");
    assert_eq!(did.as_str(), "mock:1");

    let vl = CoordinateSpace::virtual_logical();
    assert_eq!(vl.origin(), &CoordOrigin::VirtualDesktop);
    assert_eq!(vl.unit(), CoordUnit::LogicalPoints);
    let vp = CoordinateSpace::virtual_physical();
    assert_eq!(vp.origin(), &CoordOrigin::VirtualDesktop);
    assert_eq!(vp.unit(), CoordUnit::PhysicalPixels);
    let ds = CoordinateSpace::display(did.clone(), CoordUnit::PhysicalPixels);
    assert_eq!(ds.origin(), &CoordOrigin::Display(did));
    let ws = CoordinateSpace::window(wid.clone(), CoordUnit::LogicalPoints);
    assert_eq!(ws.origin(), &CoordOrigin::Window(wid.clone()));

    assert_eq!(
        AxActionKind::from_platform_action("AXPress"),
        AxActionKind::Press
    );
    assert_eq!(
        AxActionKind::from_platform_action("show-menu"),
        AxActionKind::ShowMenu
    );
    assert_eq!(
        AxActionKind::from_platform_action("CustomAct"),
        AxActionKind::Custom("CustomAct".to_string())
    );

    let mock = MockOs::new();
    let win = WindowInfo::new(
        wid.clone(),
        "TrackA",
        "App",
        WindowBounds::new(0, 0, 400, 300),
    )
    .with_pid(Some(77));
    assert_eq!(win.pid(), Some(77));
    assert_eq!(win.coordinate_space(), &vl);
    mock.add_window(
        win,
        AxNode::new(ElementHandle::default(), AxRole::Window).with_children(vec![
            AxNode::new(ElementHandle::default(), AxRole::Button)
                .with_title(Some("MenuBtn".into()))
                .with_actions(vec![AxActionKind::ShowMenu]),
            AxNode::new(ElementHandle::default(), AxRole::Button)
                .with_title(Some("PressBtn".into()))
                .with_actions(vec![AxActionKind::Press]),
        ]),
    );
    let filtered = mock
        .snapshot_filtered(
            &wid,
            AxBounds::default(),
            &skidact_os::ax::AxFilter::new().with_action(AxActionKind::ShowMenu),
        )
        .expect("filtered by action");
    assert_eq!(filtered.root().children().len(), 1);
    assert_eq!(filtered.root().children()[0].title(), Some("MenuBtn"));
    assert_eq!(filtered.coordinate_space(), &vl);

    #[cfg(target_os = "macos")]
    {
        let cg_wid = skidact_os::platform::macos::window_id(123, 456);
        assert_eq!(
            skidact_os::platform::macos::cg_window_id(&cg_wid),
            Some((123, 456))
        );
        let cg_did = skidact_os::platform::macos::display_id(99);
        assert_eq!(
            skidact_os::platform::macos::cg_display_id(&cg_did),
            Some(99)
        );
    }
}
