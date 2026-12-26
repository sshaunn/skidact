#[cfg(all(feature = "ax", any(target_os = "macos", feature = "mock")))]
use skidact_os::ax::{AxAction, BackgroundAx, WindowId};
#[cfg(feature = "ax")]
use skidact_os::ax::{AxBounds, sanitize_text};
#[cfg(all(feature = "ax", feature = "mock"))]
use skidact_os::ax::{AxNode, WindowBounds, WindowInfo};
#[cfg(all(feature = "doctor", any(target_os = "macos", feature = "mock")))]
use skidact_os::doctor::OsDoctor;
#[cfg(all(feature = "doctor", feature = "mock"))]
use skidact_os::doctor::{DoctorReport, PermissionStatus};
use skidact_os::error::{OsError, PermissionKind};
#[cfg(all(feature = "mock", any(feature = "ax", feature = "doctor")))]
use skidact_os::mock::MockOs;
#[cfg(all(feature = "mock", feature = "ax"))]
use skidact_os::mock::RecordedAxAction;

#[cfg(all(feature = "doctor", feature = "mock"))]
#[test]
fn tck_doctor_report_and_helpers() {
    let mock = MockOs::new();
    let r = mock.check();
    assert!(r.can_ax());
    assert!(r.can_input());
    assert!(r.can_capture());

    mock.set_doctor_report(DoctorReport {
        accessibility: PermissionStatus::Denied,
        screen_capture: PermissionStatus::Granted,
        input_post: PermissionStatus::NotApplicable,
        input_listen: PermissionStatus::Denied,
    });
    let r2 = mock.check();
    assert!(!r2.can_ax());
    assert!(!r2.can_input());
    assert!(r2.can_capture());
    assert_eq!(r2.screen_capture, PermissionStatus::Granted);
}

#[test]
fn tck_error_display_and_eq() {
    let kinds = [
        PermissionKind::Accessibility,
        PermissionKind::ScreenCapture,
        PermissionKind::InputPost,
        PermissionKind::InputListen,
    ];
    for kind in kinds {
        assert!(!kind.to_string().is_empty());
        assert!(!OsError::PermissionDenied(kind).to_string().is_empty());
    }
    let errs = [
        OsError::NotTrusted,
        OsError::WindowNotFound,
        OsError::StaleHandle,
        OsError::UnsupportedPlatform,
        OsError::InvalidInput("bad".into()),
        OsError::WatchdogTriggered,
        OsError::Timeout,
        OsError::ActionFailed("boom".into()),
    ];
    for err in errs {
        assert!(!err.to_string().is_empty());
    }
    assert_eq!(OsError::NotTrusted, OsError::NotTrusted);
}

#[cfg(all(target_os = "macos", feature = "doctor"))]
#[test]
fn tck_native_doctor_check_runs() {
    use skidact_os::doctor::NativeOsDoctor;
    let report = NativeOsDoctor.check();
    let _ = (report.can_ax(), report.can_input(), report.input_listen);
}

#[cfg(all(target_os = "macos", feature = "ax"))]
#[test]
fn tck_native_ax_worker_and_untrusted_contract() {
    use skidact_os::ax::NativeAx;
    let ax = NativeAx::new().expect("spawn ax worker");
    if !ax.is_trusted() {
        assert_eq!(ax.list_windows(None), Err(OsError::NotTrusted));
        assert_eq!(
            ax.snapshot(WindowId::new(1, 1), AxBounds::default()),
            Err(OsError::NotTrusted)
        );
        assert_eq!(
            ax.perform(
                &skidact_os::ax::ElementHandle::new("e1:n0"),
                AxAction::Press
            ),
            Err(OsError::NotTrusted)
        );
        assert_eq!(ax.focused_app_pid(), Err(OsError::NotTrusted));
    }
}

#[cfg(all(feature = "ax", feature = "mock"))]
#[test]
fn tck_mock_os_focused_pid_window_not_found_and_perform_fault() {
    let mock = MockOs::default();
    assert_eq!(mock.focused_app_pid(), Ok(None));
    mock.set_focused_pid(Some(1234));
    assert_eq!(mock.focused_app_pid(), Ok(Some(1234)));
    assert_eq!(
        mock.snapshot(WindowId::new(999, 999), AxBounds::default()),
        Err(OsError::WindowNotFound)
    );
    mock.set_fault_flags(false, true);
    assert!(matches!(
        mock.perform(
            &skidact_os::ax::ElementHandle::new("e1:n0"),
            AxAction::Press
        ),
        Err(OsError::ActionFailed(_))
    ));
}

#[cfg(all(feature = "ax", feature = "mock"))]
fn sample_window(pid: i32, os_window_id: u64, title: &str) -> WindowInfo {
    WindowInfo {
        id: WindowId::new(pid, os_window_id),
        title: title.to_string(),
        app_name: "TestApp".to_string(),
        bounds: WindowBounds {
            x: 10,
            y: 20,
            width: 800,
            height: 600,
        },
    }
}

#[cfg(all(feature = "ax", feature = "mock"))]
#[test]
fn tck_ax_untrusted_rejected_everywhere() {
    let mock = MockOs::new();
    let win = sample_window(42, 100, "Main");
    mock.add_window(
        win.clone(),
        AxNode {
            handle: String::new().into(),
            role: "AXWindow".into(),
            title: Some("Main".into()),
            value: None,
            actions: vec![],
            children: vec![],
            ..AxNode::default()
        },
    );
    mock.set_trusted(false);
    assert!(!mock.is_trusted());
    assert_eq!(mock.list_windows(None), Err(OsError::NotTrusted));
    assert_eq!(
        mock.snapshot(win.id, AxBounds::default()),
        Err(OsError::NotTrusted)
    );
    assert_eq!(
        mock.perform(
            &skidact_os::ax::ElementHandle::new("e1:n0"),
            AxAction::Press
        ),
        Err(OsError::NotTrusted)
    );
    assert_eq!(mock.focused_app_pid(), Err(OsError::NotTrusted));
}

#[cfg(all(feature = "ax", feature = "mock"))]
#[test]
fn tck_ax_list_windows_and_fault_injection() {
    let mock = MockOs::new();
    mock.add_window(
        sample_window(10, 1, "One"),
        AxNode {
            handle: String::new().into(),
            role: "AXWindow".into(),
            title: Some("One".into()),
            value: None,
            actions: vec![],
            children: vec![],
            ..AxNode::default()
        },
    );
    mock.add_window(
        sample_window(20, 2, "Two"),
        AxNode {
            handle: String::new().into(),
            role: "AXWindow".into(),
            title: Some("Two".into()),
            value: None,
            actions: vec![],
            children: vec![],
            ..AxNode::default()
        },
    );

    assert_eq!(mock.list_windows(None).unwrap().len(), 2);
    let filtered = mock.list_windows(Some(20)).unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id.os_window_id(), 2);

    mock.set_fault_flags(true, false);
    assert!(matches!(
        mock.list_windows(None),
        Err(OsError::ActionFailed(_))
    ));
}

#[cfg(feature = "ax")]
#[test]
fn tck_ax_bounds_clamping() {
    let clamped = AxBounds {
        max_depth: 0,
        max_nodes: 99_999,
        max_text_bytes: 1,
    }
    .clamp();
    assert_eq!(clamped.max_depth, 1);
    assert_eq!(clamped.max_nodes, skidact_os::ax::MAX_HANDLES_PER_WINDOW);
    assert_eq!(clamped.max_text_bytes, 16);
}

#[cfg(all(feature = "ax", feature = "mock"))]
#[test]
fn tck_ax_snapshot_bounds_clamping_and_truncation() {
    let mock = MockOs::new();
    let win = sample_window(10, 1, "Tree");
    mock.add_window(
        win.clone(),
        AxNode {
            handle: String::new().into(),
            role: "AXWindow".into(),
            title: Some("Root".into()),
            value: None,
            actions: vec![],
            children: vec![
                AxNode {
                    handle: String::new().into(),
                    role: "AXButton".into(),
                    title: Some("B1".into()),
                    value: None,
                    actions: vec!["AXPress".into()],
                    children: vec![],
                    ..AxNode::default()
                },
                AxNode {
                    handle: String::new().into(),
                    role: "AXButton".into(),
                    title: Some("B2".into()),
                    value: None,
                    actions: vec!["AXPress".into()],
                    children: vec![],
                    ..AxNode::default()
                },
            ],
            ..AxNode::default()
        },
    );

    let snap_depth = mock
        .snapshot(
            win.id,
            AxBounds {
                max_depth: 1,
                max_nodes: 100,
                max_text_bytes: 64,
            },
        )
        .unwrap();
    assert!(snap_depth.truncated);
    assert!(snap_depth.root.children.is_empty());

    let snap_nodes = mock
        .snapshot(
            win.id,
            AxBounds {
                max_depth: 8,
                max_nodes: 2,
                max_text_bytes: 64,
            },
        )
        .unwrap();
    assert!(snap_nodes.truncated);
    assert_eq!(snap_nodes.root.children.len(), 1);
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

#[cfg(all(feature = "ax", feature = "mock"))]
#[test]
fn tck_ax_max_text_bytes_consistency_and_stale_handles() {
    let mock = MockOs::new();
    let win = sample_window(55, 9, "Editor");
    let long_title = "This button title is definitely longer than twenty four bytes";
    mock.add_window(
        win.clone(),
        AxNode {
            handle: String::new().into(),
            role: "AXWindow".into(),
            title: Some("Editor".into()),
            value: None,
            actions: vec![],
            children: vec![
                AxNode {
                    handle: String::new().into(),
                    role: "AXButton".into(),
                    title: Some(long_title.into()),
                    value: None,
                    actions: vec!["AXPress".into()],
                    children: vec![],
                    ..AxNode::default()
                },
                AxNode {
                    handle: String::new().into(),
                    role: "AXTextField".into(),
                    title: Some("Input".into()),
                    value: Some("old".into()),
                    actions: vec![],
                    children: vec![],
                    ..AxNode::default()
                },
            ],
            ..AxNode::default()
        },
    );

    let snap = mock
        .snapshot(
            win.id,
            AxBounds {
                max_depth: 8,
                max_nodes: 64,
                max_text_bytes: 24,
            },
        )
        .unwrap();
    let btn_handle = &snap.root.children[0].handle;
    let field_handle = &snap.root.children[1].handle;
    assert_eq!(snap.root.children[0].title.as_deref().unwrap().len(), 24);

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
        mock.perform(
            &skidact_os::ax::ElementHandle::new("e999:n0"),
            AxAction::Press
        ),
        Err(OsError::StaleHandle)
    );

    // Live title mutation -> StaleHandle
    mock.mutate_live_title(btn_handle.as_str(), Some("Changed Title".into()));
    assert_eq!(
        mock.perform(btn_handle, AxAction::Press),
        Err(OsError::StaleHandle)
    );

    // Re-snapshot invalidates previous epoch handles
    let snap2 = mock.snapshot(win.id, AxBounds::default()).unwrap();
    assert!(snap2.epoch > snap.epoch);
    assert_eq!(
        mock.perform(field_handle, AxAction::Press),
        Err(OsError::StaleHandle)
    );
}

#[cfg(all(feature = "ax", feature = "mock"))]
#[test]
fn tck_ax_unlabeled_perform_bypass_and_window_scoping() {
    let mock = MockOs::new();
    let win_a = sample_window(10, 1, "WinA");
    let win_b = sample_window(10, 2, "WinB");
    mock.add_window(
        win_a.clone(),
        AxNode {
            handle: String::new().into(),
            role: "AXWindow".into(),
            title: Some("WinA".into()),
            value: None,
            actions: vec![],
            children: vec![AxNode {
                handle: String::new().into(),
                role: "AXButton".into(),
                title: None,
                value: None,
                actions: vec!["AXPress".into()],
                children: vec![],
                ..AxNode::default()
            }],
            ..AxNode::default()
        },
    );
    mock.add_window(
        win_b.clone(),
        AxNode {
            handle: String::new().into(),
            role: "AXWindow".into(),
            title: Some("WinB".into()),
            value: None,
            actions: vec![],
            children: vec![AxNode {
                handle: String::new().into(),
                role: "AXButton".into(),
                title: Some("Other".into()),
                value: None,
                actions: vec!["AXPress".into()],
                children: vec![],
                ..AxNode::default()
            }],
            ..AxNode::default()
        },
    );

    let snap_a = mock.snapshot(win_a.id, AxBounds::default()).unwrap();
    let snap_b = mock.snapshot(win_b.id, AxBounds::default()).unwrap();
    let btn_a = &snap_a.root.children[0].handle;
    let btn_b = &snap_b.root.children[0].handle;

    // Snapshotting WinB must NOT clobber WinA's handles.
    mock.perform(btn_a, AxAction::Press).unwrap();
    mock.perform(btn_b, AxAction::Press).unwrap();

    // Mutating an unlabeled node's live title to Some(...) must fail with StaleHandle.
    mock.mutate_live_title(btn_a.as_str(), Some("Injected".into()));
    assert_eq!(
        mock.perform(btn_a, AxAction::Press),
        Err(OsError::StaleHandle)
    );
}

#[cfg(feature = "foreground-input")]
mod input_tck {
    #[cfg(feature = "mock")]
    use std::sync::Arc;

    #[cfg(feature = "mock")]
    use skidact_core::clock::FakeClock;
    use skidact_os::error::{OsError, PermissionKind};
    #[cfg(feature = "mock")]
    use skidact_os::input::{DEFAULT_STUCK_KEY_TIMEOUT_MS, InputSession};
    use skidact_os::input::{ForegroundFocusConsent, ForegroundInputBackend, KeyCode, MouseButton};
    #[cfg(feature = "mock")]
    use skidact_os::mock::{MockInputBackend, RecordedInputEvent};

    #[cfg(feature = "mock")]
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
        assert_eq!(err, OsError::PermissionDenied(PermissionKind::InputPost));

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

    #[cfg(feature = "mock")]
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

    #[cfg(feature = "mock")]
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
        let (k1, b1) = session.sweep_stuck();
        assert!(k1.is_empty());
        assert!(b1.is_empty());
        assert_eq!(session.held_key_count(), 1);
        assert_eq!(session.held_button_count(), 1);

        clock.advance_ms(1);
        let (k2, b2) = session.sweep_stuck();
        assert_eq!(k2, vec![KeyCode::A]);
        assert_eq!(b2, vec![MouseButton::Right]);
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
        assert!(matches!(
            session.key_down(KeyCode::C),
            Err(OsError::ActionFailed(_))
        ));
        backend.set_fail_events(false);
        session.key_down(KeyCode::D).unwrap();
        session.mouse_down(MouseButton::Left, 1.0, 2.0).unwrap();
        session.release_all();
        assert_eq!(session.held_key_count(), 0);
        assert_eq!(session.held_button_count(), 0);

        let b_default = MockInputBackend::default();
        b_default.set_permitted(false);
        assert_eq!(
            b_default.key_down(KeyCode::E),
            Err(OsError::PermissionDenied(PermissionKind::InputPost))
        );
    }

    #[cfg(feature = "mock")]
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
        let (k_fail, b_fail) = session.sweep_stuck();
        assert!(k_fail.is_empty());
        assert!(b_fail.is_empty());
        assert_eq!(session.held_key_count(), 1);
        assert_eq!(session.held_button_count(), 1);

        backend.set_fail_events(false);
        let (k_ok, b_ok) = session.sweep_stuck();
        assert_eq!(k_ok, vec![KeyCode::A]);
        assert_eq!(b_ok, vec![MouseButton::Left]);
        assert_eq!(session.held_key_count(), 0);
        assert_eq!(session.held_button_count(), 0);
    }

    #[cfg(feature = "mock")]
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
            assert!(matches!(
                session.mouse_move(bad, 1.0),
                Err(OsError::InvalidInput(_))
            ));
            assert!(matches!(
                session.mouse_down(MouseButton::Left, 1.0, bad),
                Err(OsError::InvalidInput(_))
            ));
            assert!(matches!(
                session.mouse_up(MouseButton::Left, bad, bad),
                Err(OsError::InvalidInput(_))
            ));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn tck_native_input_unpermitted_contract() {
        use skidact_os::input::MacOsInputBackend;
        let consent = ForegroundFocusConsent::acknowledge_focus_steal();
        let native = MacOsInputBackend::new(&consent);
        if !native.is_permitted() {
            assert_eq!(
                native.key_down(KeyCode::A),
                Err(OsError::PermissionDenied(PermissionKind::InputPost))
            );
            assert_eq!(
                native.key_up(KeyCode::A),
                Err(OsError::PermissionDenied(PermissionKind::InputPost))
            );
            assert_eq!(
                native.mouse_move(0.0, 0.0),
                Err(OsError::PermissionDenied(PermissionKind::InputPost))
            );
            assert_eq!(
                native.mouse_down(MouseButton::Left, 0.0, 0.0),
                Err(OsError::PermissionDenied(PermissionKind::InputPost))
            );
            assert_eq!(
                native.mouse_up(MouseButton::Left, 0.0, 0.0),
                Err(OsError::PermissionDenied(PermissionKind::InputPost))
            );
            assert_eq!(
                native.scroll(0, 1),
                Err(OsError::PermissionDenied(PermissionKind::InputPost))
            );
        }
    }
}

#[cfg(all(feature = "capture", feature = "mock"))]
mod capture_tck {
    use skidact_os::capture::{
        CaptureOptions, CaptureTarget, ColorSpace, DisplayId, PixelFormat, ScreenCapture,
    };
    use skidact_os::error::{OsError, PermissionKind};
    use skidact_os::mock::MockCapture;

    #[test]
    fn tck_capture_options_clamp_and_mock_capture() {
        let clamped = CaptureOptions {
            pixel_format: PixelFormat::Bgra8,
            color_space: ColorSpace::DisplayP3,
            include_cursor: true,
            max_width: 0,
            max_height: 99_999,
            max_bytes: 1,
            timeout_ms: 1,
            ..CaptureOptions::default()
        }
        .clamp();
        assert_eq!(clamped.max_width, 1);
        assert_eq!(clamped.max_height, 8192);
        assert_eq!(clamped.max_bytes, 4);
        assert_eq!(clamped.timeout_ms, 50);

        let cap = MockCapture::new();
        assert!(cap.is_permitted());
        let displays = cap.list_displays().expect("list_displays");
        assert_eq!(displays.len(), 1);
        let d = &displays[0];
        assert!(d.is_primary);

        let frame = cap
            .capture(CaptureTarget::Display(d.id), CaptureOptions::default())
            .expect("capture display");
        assert_eq!(frame.width, 1920);
        assert_eq!(frame.height, 1080);
        assert_eq!(frame.bytes_per_row, 1920 * 4);
        assert_eq!(frame.data.len(), 1920 * 1080 * 4);

        let scaled = cap
            .capture(
                CaptureTarget::Display(d.id),
                CaptureOptions {
                    max_width: 960,
                    max_height: 960,
                    ..Default::default()
                },
            )
            .expect("scaled capture");
        assert_eq!(scaled.width, 960);
        assert_eq!(scaled.height, 540);

        assert_eq!(
            cap.capture(
                CaptureTarget::Window {
                    pid: 99,
                    os_window_id: 1
                },
                CaptureOptions::default()
            ),
            Err(OsError::WindowNotFound)
        );

        cap.add_window(99, 1, 320, 240);
        let wframe = cap
            .capture(
                CaptureTarget::Window {
                    pid: 99,
                    os_window_id: 1,
                },
                CaptureOptions::default(),
            )
            .expect("window capture");
        assert_eq!(wframe.width, 320);
        assert_eq!(wframe.height, 240);

        assert!(matches!(
            cap.capture(
                CaptureTarget::Display(DisplayId::from_raw(1)),
                CaptureOptions {
                    max_bytes: 16,
                    ..Default::default()
                }
            ),
            Err(OsError::InvalidInput(_))
        ));

        cap.set_fault(Some(OsError::Timeout));
        assert_eq!(
            cap.capture(CaptureTarget::Display(d.id), CaptureOptions::default()),
            Err(OsError::Timeout)
        );
        cap.set_fault(None);

        cap.set_permitted(false);
        assert!(!cap.is_permitted());
        assert_eq!(
            cap.list_displays(),
            Err(OsError::PermissionDenied(PermissionKind::ScreenCapture))
        );
        assert_eq!(
            cap.capture(CaptureTarget::Display(d.id), CaptureOptions::default()),
            Err(OsError::PermissionDenied(PermissionKind::ScreenCapture))
        );
    }

    #[cfg(feature = "ax")]
    #[test]
    fn tck_capture_target_from_window_id() {
        use skidact_os::ax::WindowId;
        let target = CaptureTarget::from(WindowId::new(42, 777));
        assert_eq!(
            target,
            CaptureTarget::Window {
                pid: 42,
                os_window_id: 777
            }
        );
    }
}

#[cfg(all(feature = "clipboard", feature = "mock"))]
mod clipboard_tck {
    use skidact_os::clipboard::{Clipboard, ClipboardSensitivity, ClipboardWriteOptions};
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
        assert!(snap.complete);
        assert_eq!(snap.revision, c1);

        let trunc = cb.snapshot(2).expect("truncated snapshot");
        assert!(!trunc.complete);
        assert!(trunc.entries.is_empty());

        assert!(cb.restore_if_unchanged(&snap).expect("cas restore ok"));

        let _ = cb
            .write_text(
                "secret",
                ClipboardWriteOptions {
                    sensitivity: ClipboardSensitivity::Concealed,
                },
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
        assert!(matches!(
            cb.write_text(&oversized, ClipboardWriteOptions::default()),
            Err(skidact_os::error::OsError::InvalidInput(_))
        ));

        let _ = cb
            .write_text(
                "temp",
                ClipboardWriteOptions {
                    sensitivity: ClipboardSensitivity::Transient,
                },
            )
            .expect("write transient");
        assert!(
            cb.current_utis()
                .contains(&"org.nspasteboard.TransientType".to_string())
        );

        cb.set_has_promise(true);
        assert!(!cb.snapshot(4096).expect("promise snapshot").complete);

        let _ = cb.clear().expect("clear");
        assert_eq!(cb.read_text().expect("after clear"), None);
    }
}

#[cfg(all(feature = "foreground-input", feature = "mock"))]
mod m4_input_tck {
    use skidact_core::clock::FakeClock;
    use skidact_os::error::OsError;
    use skidact_os::input::{
        ForegroundFocusConsent, InputSession, KeyCode, MouseButton, ScrollUnit,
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
        let (_, released) = sess.sweep_stuck();
        assert!(released.is_empty());
        assert_eq!(sess.held_button_count(), 1);
        assert_eq!(sess.cursor_position().unwrap(), (50.0, 60.0));

        sess.mouse_up(MouseButton::Left, 50.0, 60.0).unwrap();
        sess.scroll_with_unit(1, -3, ScrollUnit::Line).unwrap();
        sess.type_text("Hello 世界!").unwrap();
        assert!(matches!(
            sess.type_text("bad\0nul"),
            Err(OsError::InvalidInput(_))
        ));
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

#[cfg(all(feature = "ax", feature = "mock"))]
mod m4_ax_tck {
    use skidact_os::ax::{
        AxAction, AxBounds, AxFilter, AxNode, AxValue, BackgroundAx, MAX_HANDLES_PER_WINDOW,
        WindowBounds, WindowId, WindowInfo, sanitize_text,
    };
    use skidact_os::mock::MockOs;

    #[test]
    fn tck_m4_ax_metadata_subtree_filtered_actions_and_sanitize() {
        let mock = MockOs::new();
        let win = WindowInfo {
            id: WindowId::new(77, 999),
            title: "M4".into(),
            app_name: "App".into(),
            bounds: WindowBounds {
                x: 0,
                y: 0,
                width: 800,
                height: 600,
            },
        };
        mock.add_window(
            win.clone(),
            AxNode {
                role: "AXWindow".into(),
                children: vec![
                    AxNode {
                        role: "AXGroup".into(),
                        identifier: Some("grp.1".into()),
                        children: vec![AxNode {
                            role: "AXCheckBox".into(),
                            title: Some("Enable".into()),
                            typed_value: Some(AxValue::Bool(true)),
                            enabled: Some(true),
                            selected: Some(false),
                            actions: vec!["AXPress".into()],
                            ..AxNode::default()
                        }],
                        ..AxNode::default()
                    },
                    AxNode {
                        role: "AXStaticText".into(),
                        title: Some("sk-short".into()),
                        ..AxNode::default()
                    },
                ],
                ..AxNode::default()
            },
        );

        assert_eq!(
            AxBounds {
                max_depth: 64,
                ..AxBounds::default()
            }
            .clamp()
            .max_depth,
            32
        );
        let filtered = mock
            .snapshot_filtered(
                win.id,
                AxBounds::default(),
                &AxFilter {
                    roles: vec!["AXCheckBox".into()],
                    interactive_only: true,
                },
            )
            .unwrap();
        assert_eq!(filtered.root.children.len(), 1);
        assert_eq!(
            filtered.root.children[0].children[0].typed_value,
            Some(AxValue::Bool(true))
        );

        let full = mock.snapshot(win.id, AxBounds::default()).unwrap();
        let sub = mock
            .snapshot_subtree(&full.root.children[0].handle, AxBounds::default())
            .unwrap();
        assert_eq!(sub.root.identifier.as_deref(), Some("grp.1"));
        mock.perform(&sub.root.children[0].handle, AxAction::SetBool(false))
            .unwrap();
        mock.perform(&sub.root.children[0].handle, AxAction::ScrollToVisible)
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

#[cfg(all(feature = "capture", feature = "clipboard", feature = "mock"))]
mod m4_capture_clipboard_tck {
    use skidact_os::capture::{CaptureOptions, CaptureTarget, DisplayBounds, ScreenCapture};
    use skidact_os::clipboard::{Clipboard, ClipboardEntry};
    use skidact_os::mock::{MockCapture, MockClipboard};

    #[test]
    fn tck_m4_capture_crop_and_clipboard_uti_and_incomplete_guard() {
        let cap = MockCapture::new();
        let d = &cap.list_displays().unwrap()[0];
        assert_eq!(d.refresh_hz, Some(60));

        let crop = DisplayBounds {
            x: 10,
            y: 20,
            width: 320,
            height: 240,
        };
        let frame = cap
            .capture(
                CaptureTarget::Display(d.id),
                CaptureOptions {
                    source_rect: Some(crop),
                    ..CaptureOptions::default()
                },
            )
            .unwrap();
        assert_eq!(frame.width, 320);
        assert_eq!(frame.height, 240);
        assert_eq!(frame.content_rect_points, Some(crop));
        assert_eq!(frame.scale_factor_milli, 1000);

        let cb = MockClipboard::new();
        let _ = cb
            .write_entries(&[ClipboardEntry {
                mime: "text/plain".into(),
                data: b"uti-bytes".to_vec().into(),
            }])
            .unwrap();
        assert_eq!(
            cb.read_format("text/plain").unwrap(),
            Some(skidact_core::SharedBytes::from_static(b"uti-bytes"))
        );

        cb.set_has_promise(true);
        let incomplete = cb.snapshot(4096).unwrap();
        assert!(!incomplete.complete);
        assert!(!cb.restore_if_unchanged(&incomplete).unwrap());
    }
}

#[cfg(all(feature = "ax", feature = "mock"))]
mod m4_hotfix_ax_tck {
    use skidact_os::ax::{
        AxAction, AxBounds, AxFilter, AxNode, BackgroundAx, WindowBounds, WindowId, WindowInfo,
    };
    use skidact_os::mock::MockOs;

    #[test]
    fn tck_a6_filtered_pre_walk_and_subtree_preserves_siblings() {
        let mock = MockOs::new();
        let win = WindowInfo {
            id: WindowId::new(88, 888),
            title: "Electron".into(),
            app_name: "Electron".into(),
            bounds: WindowBounds {
                x: 0,
                y: 0,
                width: 800,
                height: 600,
            },
        };
        // 300 wrapper AXGroup nodes before the target AXButton (> MAX_HANDLES_PER_WINDOW=256).
        let mut children: Vec<AxNode> = (0..300)
            .map(|i| AxNode {
                role: "AXGroup".into(),
                title: Some(format!("wrapper-{i}")),
                ..AxNode::default()
            })
            .collect();
        children.push(AxNode {
            role: "AXButton".into(),
            title: Some("Submit".into()),
            actions: vec!["AXPress".into()],
            ..AxNode::default()
        });
        mock.add_window(
            win.clone(),
            AxNode {
                role: "AXWindow".into(),
                children,
                ..AxNode::default()
            },
        );

        let filtered = mock
            .snapshot_filtered(
                win.id,
                AxBounds {
                    max_depth: 8,
                    max_nodes: 256,
                    max_text_bytes: 64,
                },
                &AxFilter {
                    roles: vec!["AXButton".into()],
                    interactive_only: true,
                },
            )
            .unwrap();
        assert_eq!(filtered.root.children.len(), 1);
        assert_eq!(filtered.root.children[0].title.as_deref(), Some("Submit"));

        // Subtree snapshot must preserve sibling handles in the same window.
        let full = mock
            .snapshot(
                win.id,
                AxBounds {
                    max_depth: 8,
                    max_nodes: 16,
                    max_text_bytes: 64,
                },
            )
            .unwrap();
        let sibling_handle = full.root.children[0].handle.clone();
        let sub_handle = full.root.children[1].handle.clone();
        let _sub = mock
            .snapshot_subtree(&sub_handle, AxBounds::default())
            .unwrap();
        assert!(mock.perform(&sibling_handle, AxAction::Press).is_ok());
    }
}

#[cfg(all(feature = "clipboard", feature = "mock"))]
mod m4_hotfix_clipboard_tck {
    use skidact_os::clipboard::{
        Clipboard, ClipboardEntry, ClipboardWriteOptions, DEFAULT_MAX_CLIPBOARD_BYTES,
    };
    use skidact_os::error::OsError;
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

        let oversized = ClipboardEntry {
            mime: "text/plain".into(),
            data: vec![b'a'; DEFAULT_MAX_CLIPBOARD_BYTES + 1].into(),
        };
        assert!(matches!(
            cb.write_entries(&[oversized]),
            Err(OsError::InvalidInput(_))
        ));
    }

    #[test]
    fn tck_m5_privacy_clipboard_atomic_counts_and_sensitivity_entries() {
        use skidact_os::clipboard::ClipboardSensitivity;
        let cb = MockClipboard::new();
        let c1 = cb
            .write_entries_with_options(
                &[ClipboardEntry {
                    mime: "text/plain".into(),
                    data: b"secret-blob".to_vec().into(),
                }],
                ClipboardWriteOptions {
                    sensitivity: ClipboardSensitivity::Concealed,
                },
            )
            .unwrap();
        let (cc_utis, utis) = cb.available_formats().unwrap();
        assert_eq!(cc_utis, c1);
        assert!(utis.contains(&"text/plain".to_string()));
        assert!(
            utis.contains(&"application/x-apple-uti.org.nspasteboard.ConcealedType".to_string())
        );
        assert!(
            utis.contains(&"application/x-apple-uti.org.nspasteboard.TransientType".to_string())
        );

        let (cc_text, text) = cb.read_text_with_revision().unwrap();
        assert_eq!(cc_text, c1);
        assert_eq!(text.as_deref(), Some("secret-blob"));

        let (cc_uti, raw) = cb.read_format_with_revision("text/plain").unwrap();
        assert_eq!(cc_uti, c1);
        assert_eq!(
            raw,
            Some(skidact_core::SharedBytes::from_static(b"secret-blob"))
        );
    }
}

#[cfg(all(
    feature = "ax",
    feature = "foreground-input",
    feature = "capture",
    feature = "mock"
))]
mod m5_ergonomics_tck {
    use skidact_core::clock::FakeClock;
    use skidact_os::ax::{
        AxAction, AxBounds, AxConfig, AxNode, BackgroundAx, WindowBounds, WindowId, WindowInfo,
    };
    use skidact_os::capture::ScreenCapture;
    use skidact_os::error::OsError;
    use skidact_os::input::{ForegroundFocusConsent, InputSession};
    use skidact_os::mock::{MockCapture, MockInputBackend, MockOs, RecordedInputEvent};

    #[test]
    fn tck_m5_ax_config_nodes_identifier_fallback_and_new_actions() {
        let mock = MockOs::with_ax_config(AxConfig {
            max_handles: 64,
            max_handles_per_window: 32,
        });
        let win = WindowInfo {
            id: WindowId::new(90, 9),
            title: "Main".into(),
            app_name: "Demo".into(),
            bounds: WindowBounds {
                x: 0,
                y: 0,
                width: 800,
                height: 600,
            },
        };
        let root = AxNode {
            role: "AXWindow".into(),
            title: Some("Main".into()),
            children: vec![
                AxNode {
                    role: "AXTextField".into(),
                    title: Some("InitialTitle".into()),
                    identifier: Some("stable-field-id".into()),
                    placeholder: Some("Enter query".into()),
                    help: Some("Search box".into()),
                    url: Some("https://example.com".into()),
                    focused: Some(true),
                    ..AxNode::default()
                },
                AxNode {
                    role: "AXButton".into(),
                    title: Some("NoIdButton".into()),
                    ..AxNode::default()
                },
            ],
            ..AxNode::default()
        };
        mock.add_window(win.clone(), root);
        let snap = mock.snapshot(win.id, AxBounds::default()).unwrap();
        let field = &snap.root.children[0];
        assert_eq!(field.placeholder.as_deref(), Some("Enter query"));
        assert_eq!(field.help.as_deref(), Some("Search box"));
        assert_eq!(field.url.as_deref(), Some("https://example.com"));
        assert_eq!(field.focused, Some(true));

        // Dynamic title mutation succeeds when AXIdentifier matches, fails closed without AXIdentifier.
        mock.mutate_live_title(field.handle.as_str(), Some("UpdatedTitle".into()));
        assert!(mock.perform(&field.handle, AxAction::SetInt(42)).is_ok());
        assert!(mock.perform(&field.handle, AxAction::SetFloat(3.5)).is_ok());
        assert!(
            mock.perform(&field.handle, AxAction::SetPosition { x: 10.0, y: 20.0 })
                .is_ok()
        );
        assert!(
            mock.perform(
                &field.handle,
                AxAction::SetSize {
                    width: 120.0,
                    height: 32.0
                }
            )
            .is_ok()
        );
        assert!(
            mock.perform(&field.handle, AxAction::Custom("AXConfirm".into()))
                .is_ok()
        );

        // Reject invalid/disallowed custom or non-finite actions.
        assert!(matches!(
            mock.perform(&field.handle, AxAction::SetFloat(f64::NAN)),
            Err(OsError::InvalidInput(_))
        ));
        assert!(matches!(
            mock.perform(&field.handle, AxAction::Custom("   ".into())),
            Err(OsError::InvalidInput(_))
        ));
        assert!(matches!(
            mock.perform(
                &field.handle,
                AxAction::Custom(concat!("AX", "Raise").into())
            ),
            Err(OsError::InvalidInput(_))
        ));

        let no_id_btn = &snap.root.children[1];
        mock.mutate_live_title(no_id_btn.handle.as_str(), Some("Mutated".into()));
        assert!(matches!(
            mock.perform(&no_id_btn.handle, AxAction::Press),
            Err(OsError::StaleHandle)
        ));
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
        assert!(cap.list_displays().is_err());
        assert!(!cap.active_displays().unwrap().is_empty());
    }

    #[test]
    fn tck_v011_1_ax_preorder_root_handle_epoch10_eviction_empty_id_and_mock_capture_bounds() {
        // M13: Window with > max_handles_per_window children still assigns valid root.handle ("e1:n0").
        let mock = MockOs::with_ax_config(AxConfig {
            max_handles: 32,
            max_handles_per_window: 16,
        });
        let win = WindowInfo {
            id: WindowId::new(91, 1),
            title: "Big".into(),
            app_name: "Demo".into(),
            bounds: WindowBounds {
                x: 0,
                y: 0,
                width: 800,
                height: 600,
            },
        };
        let children: Vec<AxNode> = (0..20)
            .map(|i| AxNode {
                role: "AXButton".into(),
                title: Some(format!("B{i}")),
                identifier: if i == 0 { Some(String::new()) } else { None },
                ..AxNode::default()
            })
            .collect();
        mock.add_window(
            win.clone(),
            AxNode {
                role: "AXWindow".into(),
                title: Some("Big".into()),
                children,
                ..AxNode::default()
            },
        );
        let snap = mock
            .snapshot(
                win.id,
                AxBounds {
                    max_depth: 8,
                    max_nodes: 16,
                    max_text_bytes: 64,
                },
            )
            .unwrap();
        assert_eq!(snap.root.handle.as_str(), "e1:n0");
        assert!(snap.truncated);
        assert!(
            mock.perform(&snap.root.handle, AxAction::SetPosition { x: 1.0, y: 2.0 })
                .is_ok()
        );

        // M15: Empty AXIdentifier ("") must fail closed on title change.
        let b0 = &snap.root.children[0];
        assert!(b0.identifier.is_none());
        mock.mutate_live_title(b0.handle.as_str(), Some("Delete".into()));
        assert!(matches!(
            mock.perform(&b0.handle, AxAction::Press),
            Err(OsError::StaleHandle)
        ));

        // M14: At epoch >= 10, snapshot_subtree keeps brand-new handles and evicts oldest epoch.
        let mut sub_target = snap.root.children[1].handle.clone();
        for _ in 0..9 {
            sub_target = mock
                .snapshot_subtree(&sub_target, AxBounds::default())
                .unwrap()
                .root
                .handle;
        }
        let sub11 = mock
            .snapshot_subtree(&sub_target, AxBounds::default())
            .unwrap();
        assert!(sub11.epoch >= 10);
        assert!(mock.perform(&sub11.root.handle, AxAction::Press).is_ok());

        // M17: MockCapture rejects OOB source_rect and preserves display origin.
        let cap = MockCapture::new();
        assert!(matches!(
            cap.capture(
                skidact_os::capture::CaptureTarget::Display(
                    skidact_os::capture::DisplayId::from_raw(1)
                ),
                skidact_os::capture::CaptureOptions {
                    source_rect: Some(skidact_os::capture::DisplayBounds {
                        x: 1900,
                        y: 0,
                        width: 100,
                        height: 100,
                    }),
                    ..Default::default()
                },
            ),
            Err(OsError::InvalidInput(_))
        ));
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
        sanitize_text("AXWindow", "skinvalue_abcdefghijkl skinv2_short", 256),
        "skinvalue_abcdefghijkl skinv2_short"
    );
}

#[cfg(all(feature = "clipboard", feature = "mock"))]
#[test]
fn wave1_clipboard_snapshot_clamps_usize_max_without_oom() {
    use skidact_os::clipboard::{Clipboard, ClipboardWriteOptions};
    use skidact_os::mock::MockClipboard;

    let cb = MockClipboard::new();
    cb.write_text("hello", ClipboardWriteOptions::default())
        .unwrap();
    let snap = cb.snapshot(usize::MAX).unwrap();
    assert!(snap.complete);
    assert_eq!(snap.entries.len(), 1);
}
