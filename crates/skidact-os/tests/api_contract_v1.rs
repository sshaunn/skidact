use skidact_core::SharedBytes;
use skidact_os::error::{OsError, PermissionKind};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

#[test]
fn os_api_contract_send_sync_and_cross_platform_types() {
    let _ = SharedBytes::from_static(b"");
    let _ = serde_json::Value::Null;

    assert_send_sync_static::<OsError>();
    assert_send_sync_static::<PermissionKind>();

    let err = OsError::UnsupportedPlatform;
    let _: &dyn std::error::Error = &err;
    match err {
        OsError::UnsupportedPlatform => {}
        _ => panic!("unexpected OsError"),
    }

    #[cfg(feature = "doctor")]
    {
        use skidact_os::doctor::{DoctorReport, PermissionStatus};
        assert_send_sync_static::<DoctorReport>();
        assert_send_sync_static::<PermissionStatus>();
    }

    #[cfg(feature = "ax")]
    {
        use skidact_os::ax::{AxAction, AxNode, AxRole, AxSnapshot, ElementHandle, WindowId};
        assert_send_sync_static::<WindowId>();
        assert_send_sync_static::<ElementHandle>();
        assert_send_sync_static::<AxRole>();
        assert_send_sync_static::<AxNode>();
        assert_send_sync_static::<AxSnapshot>();
        assert_send_sync_static::<AxAction>();

        let wid = WindowId::new(42, 7);
        assert_eq!(wid.pid(), 42);
        assert_eq!(wid.os_window_id(), 7);
        assert_eq!(AxRole::from_platform_role("AXButton"), AxRole::Button);
    }

    #[cfg(feature = "capture")]
    {
        use skidact_os::capture::{
            CaptureOptions, CaptureTarget, ColorSpace, DisplayBounds, DisplayId, DisplayInfo,
            PixelFormat, RawFrame,
        };
        assert_send_sync_static::<DisplayId>();
        assert_send_sync_static::<DisplayBounds>();
        assert_send_sync_static::<DisplayInfo>();
        assert_send_sync_static::<CaptureTarget>();
        assert_send_sync_static::<PixelFormat>();
        assert_send_sync_static::<ColorSpace>();
        assert_send_sync_static::<CaptureOptions>();
        assert_send_sync_static::<RawFrame>();

        let bounds = DisplayBounds {
            x: 0,
            y: 0,
            width: 100,
            height: 50,
        };
        assert_eq!(bounds.to_physical_px(1500), (150, 75));
        let did = DisplayId::from_raw(9);
        assert_eq!(did.as_raw(), 9);
    }

    #[cfg(feature = "clipboard")]
    {
        use skidact_os::clipboard::mime::{mime_to_uti, uti_to_mime};
        use skidact_os::clipboard::{
            ClipboardEntry, ClipboardRevision, ClipboardSensitivity, ClipboardSnapshot,
            ClipboardWriteOptions,
        };
        assert_send_sync_static::<ClipboardRevision>();
        assert_send_sync_static::<ClipboardSensitivity>();
        assert_send_sync_static::<ClipboardWriteOptions>();
        assert_send_sync_static::<ClipboardEntry>();
        assert_send_sync_static::<ClipboardSnapshot>();

        let rev = ClipboardRevision::from_raw(5);
        assert_eq!(rev.as_raw(), 5);
        assert_eq!(uti_to_mime("public.png"), "image/png");
        assert_eq!(mime_to_uti("image/png"), "public.png");
    }

    #[cfg(feature = "foreground-input")]
    {
        use skidact_os::input::{InputEvent, KeyCode, MouseButton, ScrollUnit};
        assert_send_sync_static::<KeyCode>();
        assert_send_sync_static::<MouseButton>();
        assert_send_sync_static::<ScrollUnit>();
        assert_send_sync_static::<InputEvent>();

        let usage = KeyCode::Return.to_hid_usage().unwrap();
        assert_eq!(KeyCode::from_hid_usage(usage), KeyCode::Return);
    }

    #[cfg(all(feature = "serde", feature = "capture", feature = "clipboard"))]
    {
        use skidact_os::capture::{ColorSpace, PixelFormat, RawFrame};
        use skidact_os::clipboard::{ClipboardEntry, ClipboardRevision, ClipboardSnapshot};

        let frame = RawFrame {
            width: 1,
            height: 1,
            bytes_per_row: 4,
            pixel_format: PixelFormat::Rgba8,
            color_space: ColorSpace::Srgb,
            content_rect_points: None,
            scale_factor_milli: 2000,
            data: SharedBytes::from_static(&[1, 2, 3, 4]),
        };
        let j = serde_json::to_string(&frame).unwrap();
        let dec: RawFrame = serde_json::from_str(&j).unwrap();
        assert_eq!(dec.data.as_slice(), &[1, 2, 3, 4]);
        assert!((dec.scale_factor() - 2.0).abs() < f64::EPSILON);

        let snap = ClipboardSnapshot {
            revision: ClipboardRevision::from_raw(3),
            entries: vec![ClipboardEntry {
                mime: "text/plain".into(),
                data: SharedBytes::from_static(b"hi"),
            }],
            complete: true,
        };
        let sj = serde_json::to_string(&snap).unwrap();
        let sdec: ClipboardSnapshot = serde_json::from_str(&sj).unwrap();
        assert_eq!(sdec, snap);
    }
}

#[cfg(not(target_os = "macos"))]
#[test]
fn non_macos_native_stubs_compile_and_return_unsupported_platform() {
    #[cfg(feature = "doctor")]
    {
        use skidact_os::doctor::{NativeOsDoctor, OsDoctor, PermissionStatus};
        let rep = NativeOsDoctor.check();
        assert_eq!(rep.accessibility, PermissionStatus::NotApplicable);
    }
    #[cfg(feature = "ax")]
    {
        use skidact_os::ax::{AxConfig, NativeAx};
        assert_eq!(NativeAx::new().unwrap_err(), OsError::UnsupportedPlatform);
        assert_eq!(
            NativeAx::with_config(AxConfig::default()).unwrap_err(),
            OsError::UnsupportedPlatform
        );
    }
    #[cfg(feature = "capture")]
    {
        use skidact_os::capture::{NativeScreenCapture, ScreenCapture};
        let cap = NativeScreenCapture::new();
        assert_eq!(
            cap.active_displays().unwrap_err(),
            OsError::UnsupportedPlatform
        );
    }
    #[cfg(feature = "clipboard")]
    {
        use skidact_os::clipboard::{Clipboard, NativeClipboard};
        let cb = NativeClipboard::general();
        assert_eq!(cb.revision().unwrap_err(), OsError::UnsupportedPlatform);
    }
    #[cfg(feature = "foreground-input")]
    {
        use skidact_os::input::{
            ForegroundFocusConsent, ForegroundInputBackend, NativeInputBackend,
        };
        let consent = ForegroundFocusConsent::acknowledge_focus_steal();
        let inp = NativeInputBackend::new(&consent);
        assert_eq!(
            inp.cursor_position().unwrap_err(),
            OsError::UnsupportedPlatform
        );
    }
}
