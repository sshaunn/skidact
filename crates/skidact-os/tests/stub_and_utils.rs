#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod stub_tests {
    #[cfg(any(
        feature = "ax",
        feature = "capture",
        feature = "clipboard",
        feature = "foreground-input"
    ))]
    use skidact_os::error::OsErrorKind;

    #[cfg(any(
        feature = "ax",
        feature = "capture",
        feature = "clipboard",
        feature = "foreground-input"
    ))]
    macro_rules! assert_unsup {
        ($($expr:expr),+ $(,)?) => {
            $(assert_eq!($expr.unwrap_err().kind(), OsErrorKind::UnsupportedPlatform);)+
        };
    }

    #[test]
    fn stubs_return_unsupported_platform() {
        #[cfg(feature = "doctor")]
        {
            use skidact_os::doctor::{NativeOsDoctor, OsDoctor, PermissionStatus};
            let rep = NativeOsDoctor.check();
            assert_eq!(rep.accessibility(), PermissionStatus::NotApplicable);
            assert!(!rep.can_ax());
        }
        #[cfg(feature = "ax")]
        {
            use skidact_os::ax::{
                AxAction, AxBounds, AxConfig, AxFilter, BackgroundAx, ElementHandle, NativeAx,
                WindowId,
            };
            let ax = NativeAx::new().unwrap_err();
            assert_eq!(ax.kind(), OsErrorKind::UnsupportedPlatform);
            assert_eq!(
                NativeAx::with_config(AxConfig::default())
                    .unwrap_err()
                    .kind(),
                OsErrorKind::UnsupportedPlatform
            );
            let ax = NativeAx;
            ax.shutdown();
            assert!(!ax.is_trusted());
            let wid: WindowId = "mock:1".parse().unwrap();
            assert_unsup!(
                ax.list_windows(None),
                ax.snapshot(&wid, AxBounds::default()),
                ax.snapshot_subtree(&ElementHandle::new("h"), AxBounds::default()),
                ax.snapshot_filtered(&wid, AxBounds::default(), &AxFilter::default()),
                ax.perform(&ElementHandle::new("h"), AxAction::Press),
                ax.focused_app_pid(),
            );
        }
        #[cfg(feature = "capture")]
        {
            use skidact_os::capture::{
                CaptureOptions, CaptureTarget, DisplayId, NativeScreenCapture, ScreenCapture,
            };
            let cap = NativeScreenCapture::new();
            assert!(!cap.is_permitted());
            let did: DisplayId = "mock:1".parse().unwrap();
            assert_unsup!(
                cap.active_displays(),
                cap.capture(CaptureTarget::Display(did), CaptureOptions::default()),
            );
        }
        #[cfg(feature = "clipboard")]
        {
            use skidact_os::clipboard::{
                Clipboard, ClipboardRevision, ClipboardSnapshot, ClipboardWriteOptions,
                NativeClipboard,
            };
            let cb = NativeClipboard::general();
            let snap = ClipboardSnapshot::new(ClipboardRevision::from_raw(0), vec![], true);
            assert_unsup!(
                cb.revision(),
                cb.available_formats(),
                cb.read_text_with_revision(),
                cb.read_format_with_revision("text/plain"),
                cb.write_text("hi", ClipboardWriteOptions::default()),
                cb.write_entries_with_options(&[], ClipboardWriteOptions::default()),
                cb.clear(),
                cb.snapshot(1024),
                cb.restore_if_unchanged(&snap),
            );
        }
        #[cfg(feature = "foreground-input")]
        {
            use skidact_os::input::{
                ForegroundFocusConsent, ForegroundInputBackend, InputEvent, KeyCode,
                NativeInputBackend,
            };
            let inp = NativeInputBackend::new(&ForegroundFocusConsent::acknowledge_focus_steal());
            assert!(!inp.is_permitted());
            assert_unsup!(
                inp.send_event(InputEvent::KeyDown(KeyCode::A)),
                inp.cursor_position(),
            );
        }
    }
}

#[cfg(feature = "ax")]
#[test]
fn ax_role_normalizes_cross_platform_names() {
    use skidact_os::ax::{AxRole, ElementHandle};

    assert_eq!(AxRole::from_platform_role("AXButton"), AxRole::Button);
    assert_eq!(AxRole::from_platform_role("push-button"), AxRole::Button);
    assert_eq!(AxRole::from_platform_role("push button"), AxRole::Button);
    assert_eq!(AxRole::from_platform_role("button"), AxRole::Button);
    assert_eq!(AxRole::from_platform_role("check-box"), AxRole::CheckBox);
    assert_eq!(AxRole::from_platform_role("check box"), AxRole::CheckBox);
    assert_eq!(
        AxRole::from_platform_role("radio-button"),
        AxRole::RadioButton
    );
    assert_eq!(
        AxRole::from_platform_role("radio button"),
        AxRole::RadioButton
    );
    assert_eq!(AxRole::from_platform_role("combo box"), AxRole::ComboBox);
    assert_eq!(AxRole::from_platform_role("menu item"), AxRole::MenuItem);
    assert_eq!(AxRole::from_platform_role("list item"), AxRole::ListItem);
    assert_eq!(AxRole::from_platform_role("tree item"), AxRole::ListItem);
    assert_eq!(AxRole::from_platform_role("table cell"), AxRole::Cell);
    assert_eq!(
        AxRole::from_platform_role("page tab list"),
        AxRole::TabGroup
    );
    assert_eq!(AxRole::from_platform_role("page tab"), AxRole::Tab);
    assert_eq!(
        AxRole::from_platform_role("scroll pane"),
        AxRole::ScrollArea
    );
    assert_eq!(AxRole::from_platform_role("tool bar"), AxRole::Toolbar);
    assert_eq!(AxRole::from_platform_role("Edit"), AxRole::TextField);
    assert_eq!(AxRole::Button.as_canonical_str(), "button");
    assert_eq!(
        AxRole::from_platform_role("AXCustom").as_canonical_str(),
        "AXCustom"
    );
    assert_eq!(
        AxRole::from_platform_role("custom role").as_canonical_str(),
        "custom role"
    );
    let h = ElementHandle::from("e1:n2");
    assert_eq!(h.as_str(), "e1:n2");
    assert_eq!(h.to_string(), "e1:n2");
}

#[cfg(feature = "foreground-input")]
#[test]
fn hid_usage_roundtrip() {
    use skidact_os::input::KeyCode;

    for key in [
        KeyCode::A,
        KeyCode::Z,
        KeyCode::Num0,
        KeyCode::Return,
        KeyCode::Escape,
        KeyCode::F12,
        KeyCode::Left,
        KeyCode::Meta,
        KeyCode::RightAlt,
    ] {
        let usage = key.to_hid_usage().unwrap();
        assert_eq!(KeyCode::from_hid_usage(usage), key);
    }
    assert!(KeyCode::Raw(0xFE).to_hid_usage().is_none());
    assert_eq!(KeyCode::from_hid_usage(0x999), KeyCode::Raw(0x999));
}

#[cfg(all(feature = "serde", feature = "clipboard"))]
#[test]
fn serde_bytes_json_base64_seq_and_option_roundtrip() {
    use skidact_core::SharedBytes;
    use skidact_os::clipboard::{ClipboardEntry, ClipboardRead, ClipboardRevision};

    for raw in [&b""[..], b"a", b"ab", b"abc", b"hello world\x00\xff"] {
        let entry =
            ClipboardEntry::new("application/octet-stream", SharedBytes::from(raw.to_vec()));
        let json = serde_json::to_string(&entry).expect("serialize");
        assert!(json.contains('"'));
        let back: ClipboardEntry = serde_json::from_str(&json).expect("deserialize b64");
        assert_eq!(back, entry);
    }
    let from_seq: ClipboardEntry =
        serde_json::from_str(r#"{"mime":"text/plain","data":[1,2,3,255]}"#).expect("seq");
    assert_eq!(from_seq.data().as_slice(), &[1, 2, 3, 255]);
    assert!(
        serde_json::from_str::<ClipboardEntry>(r#"{"mime":"text/plain","data":"!!!"}"#).is_err()
    );

    let some = ClipboardRead::new(
        ClipboardRevision::from_raw(1),
        Some(SharedBytes::from_static(b"png\x89")),
    );
    let json_some = serde_json::to_string(&some).expect("serialize some");
    assert_eq!(
        serde_json::from_str::<ClipboardRead>(&json_some).expect("deser some"),
        some
    );
    let none = ClipboardRead::new(ClipboardRevision::from_raw(2), None);
    let json_none = serde_json::to_string(&none).expect("serialize none");
    assert!(json_none.contains(r#""data":null"#));
    assert_eq!(
        serde_json::from_str::<ClipboardRead>(&json_none).expect("deser none"),
        none
    );
}

#[cfg(all(target_os = "macos", feature = "clipboard"))]
#[test]
fn macos_mime_uti_roundtrip_is_lossless() {
    use skidact_os::platform::macos::mime::{mime_to_uti, uti_to_mime};

    for (uti, mime) in [
        ("public.utf8-plain-text", "text/plain"),
        ("public.html", "text/html"),
        ("public.rtf", "text/rtf"),
        ("public.png", "image/png"),
        ("public.jpeg", "image/jpeg"),
        ("public.tiff", "image/tiff"),
        ("public.file-url", "text/uri-list"),
        (
            "com.skidact.custom",
            "application/x-apple-uti.com.skidact.custom",
        ),
    ] {
        assert_eq!(uti_to_mime(uti), mime);
        assert_eq!(mime_to_uti(mime), uti);
    }
}

#[cfg(all(target_os = "macos", feature = "foreground-input"))]
#[test]
fn macos_input_backend_rejects_nan_coords() {
    use skidact_os::error::OsErrorKind;
    use skidact_os::input::{ForegroundFocusConsent, ForegroundInputBackend, InputEvent};
    use skidact_os::platform::macos::MacOsInputBackend;

    let consent = ForegroundFocusConsent::acknowledge_focus_steal();
    let backend = MacOsInputBackend::new(&consent);
    let _ = MacOsInputBackend::with_user_data(&consent, 42);
    let err = backend
        .send_event(InputEvent::MouseMove {
            x: f64::NAN,
            y: 0.0,
        })
        .unwrap_err();
    assert_eq!(err.kind(), OsErrorKind::InvalidInput);
}

#[cfg(all(feature = "ax", any(target_os = "macos", target_os = "linux")))]
#[test]
fn native_ax_shutdown_is_concurrently_idempotent() {
    use std::sync::{Arc, Barrier};

    let ax = Arc::new(skidact_os::ax::NativeAx::new().expect("spawn ax worker"));
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let ax = Arc::clone(&ax);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            ax.shutdown();
        }));
    }
    for h in handles {
        h.join().expect("shutdown caller thread");
    }
    ax.shutdown();
}

#[cfg(all(feature = "ax", feature = "test-util"))]
#[test]
fn secure_text_field_preserves_labels_while_redacting_value() {
    use skidact_os::WindowId;
    use skidact_os::ax::{
        AxBounds, AxNode, AxRole, AxValue, BackgroundAx, ElementHandle, WindowBounds, WindowInfo,
    };
    use skidact_os::mock::MockOs;

    let os = MockOs::new();
    let wid: WindowId = "mock:sec".parse().unwrap();
    let pass_node = AxNode::new(ElementHandle::new("pass"), AxRole::TextField)
        .with_raw_role(Some("AXSecureTextField".into()))
        .with_subrole(Some("AXSecureTextField".into()))
        .with_title(Some("登录密码".into()))
        .with_placeholder(Some("请输入密码".into()))
        .with_help(Some("leak sk-1234567890abcdef".into()))
        .with_value(Some("Compass#2026".into()))
        .with_typed_value(Some(AxValue::Text("Compass#2026".into())));
    let root =
        AxNode::new(ElementHandle::new("root"), AxRole::Window).with_children(vec![pass_node]);
    os.add_window(
        WindowInfo::new(
            wid.clone(),
            "Login",
            "App",
            WindowBounds::new(0, 0, 100, 100),
        ),
        root,
    );

    let snap = os.snapshot(&wid, AxBounds::default()).unwrap();
    let node = &snap.root().children()[0];
    assert_eq!(node.title(), Some("登录密码"));
    assert_eq!(node.placeholder(), Some("请输入密码"));
    assert_eq!(node.value(), Some("[REDACTED]"));
    assert_eq!(
        node.typed_value(),
        Some(&AxValue::Text("[REDACTED]".into()))
    );
    let help = node.help().unwrap();
    assert!(help.contains("[REDACTED"));
    assert!(!help.contains("sk-1234567890abcdef"));
}
