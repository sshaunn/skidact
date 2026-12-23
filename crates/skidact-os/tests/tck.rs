#[cfg(feature = "ax")]
use skidact_os::ax::{sanitize_text, AxAction, AxBounds, BackgroundAx, WindowId, MAX_HANDLES};
#[cfg(all(feature = "ax", feature = "mock"))]
use skidact_os::ax::{AxNode, WindowBounds, WindowInfo};
#[cfg(feature = "doctor")]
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

    mock.set_doctor_report(DoctorReport {
        accessibility: PermissionStatus::Denied,
        screen_capture: PermissionStatus::Granted,
        input_post: PermissionStatus::NotApplicable,
        input_listen: PermissionStatus::Denied,
    });
    let r2 = mock.check();
    assert!(!r2.can_ax());
    assert!(!r2.can_input());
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
            ax.snapshot(
                WindowId {
                    pid: 1,
                    os_window_id: 1
                },
                AxBounds::default()
            ),
            Err(OsError::NotTrusted)
        );
        assert_eq!(
            ax.perform("e1:n0", AxAction::Press),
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
        mock.snapshot(
            WindowId {
                pid: 999,
                os_window_id: 999
            },
            AxBounds::default()
        ),
        Err(OsError::WindowNotFound)
    );
    mock.set_fault_flags(false, true);
    assert!(matches!(
        mock.perform("e1:n0", AxAction::Press),
        Err(OsError::ActionFailed(_))
    ));
}

#[cfg(all(feature = "ax", feature = "mock"))]
fn sample_window(pid: i32, os_window_id: u64, title: &str) -> WindowInfo {
    WindowInfo {
        id: WindowId { pid, os_window_id },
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
            handle: String::new(),
            role: "AXWindow".into(),
            title: Some("Main".into()),
            value: None,
            actions: vec![],
            children: vec![],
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
        mock.perform("e1:n0", AxAction::Press),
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
            handle: String::new(),
            role: "AXWindow".into(),
            title: Some("One".into()),
            value: None,
            actions: vec![],
            children: vec![],
        },
    );
    mock.add_window(
        sample_window(20, 2, "Two"),
        AxNode {
            handle: String::new(),
            role: "AXWindow".into(),
            title: Some("Two".into()),
            value: None,
            actions: vec![],
            children: vec![],
        },
    );

    assert_eq!(mock.list_windows(None).unwrap().len(), 2);
    let filtered = mock.list_windows(Some(20)).unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id.os_window_id, 2);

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
    assert_eq!(clamped.max_nodes, MAX_HANDLES);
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
            handle: String::new(),
            role: "AXWindow".into(),
            title: Some("Root".into()),
            value: None,
            actions: vec![],
            children: vec![
                AxNode {
                    handle: String::new(),
                    role: "AXButton".into(),
                    title: Some("B1".into()),
                    value: None,
                    actions: vec!["AXPress".into()],
                    children: vec![],
                },
                AxNode {
                    handle: String::new(),
                    role: "AXButton".into(),
                    title: Some("B2".into()),
                    value: None,
                    actions: vec!["AXPress".into()],
                    children: vec![],
                },
            ],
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
            handle: String::new(),
            role: "AXWindow".into(),
            title: Some("Editor".into()),
            value: None,
            actions: vec![],
            children: vec![
                AxNode {
                    handle: String::new(),
                    role: "AXButton".into(),
                    title: Some(long_title.into()),
                    value: None,
                    actions: vec!["AXPress".into()],
                    children: vec![],
                },
                AxNode {
                    handle: String::new(),
                    role: "AXTextField".into(),
                    title: Some("Input".into()),
                    value: Some("old".into()),
                    actions: vec![],
                    children: vec![],
                },
            ],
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
                handle: btn_handle.clone()
            },
            RecordedAxAction::SetValue {
                handle: field_handle.clone(),
                value: "hello".into()
            }
        ]
    );

    // Unknown handle -> StaleHandle
    assert_eq!(
        mock.perform("e999:n0", AxAction::Press),
        Err(OsError::StaleHandle)
    );

    // Live title mutation -> StaleHandle
    mock.mutate_live_title(btn_handle, Some("Changed Title".into()));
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
            handle: String::new(),
            role: "AXWindow".into(),
            title: Some("WinA".into()),
            value: None,
            actions: vec![],
            children: vec![AxNode {
                handle: String::new(),
                role: "AXButton".into(),
                title: None,
                value: None,
                actions: vec!["AXPress".into()],
                children: vec![],
            }],
        },
    );
    mock.add_window(
        win_b.clone(),
        AxNode {
            handle: String::new(),
            role: "AXWindow".into(),
            title: Some("WinB".into()),
            value: None,
            actions: vec![],
            children: vec![AxNode {
                handle: String::new(),
                role: "AXButton".into(),
                title: Some("Other".into()),
                value: None,
                actions: vec!["AXPress".into()],
                children: vec![],
            }],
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
    mock.mutate_live_title(btn_a, Some("Injected".into()));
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
    use skidact_os::input::{ForegroundFocusConsent, ForegroundInputBackend, KeyCode, MouseButton};
    #[cfg(feature = "mock")]
    use skidact_os::input::{InputSession, DEFAULT_STUCK_KEY_TIMEOUT_MS};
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
