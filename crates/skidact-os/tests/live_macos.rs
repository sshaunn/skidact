#![cfg(target_os = "macos")]

#[cfg(feature = "ax")]
use skidact_os::ax::{AxBounds, BackgroundAx, NativeAx};
#[cfg(feature = "doctor")]
use skidact_os::doctor::{NativeOsDoctor, OsDoctor};
#[cfg(feature = "ax")]
use skidact_os::error::OsError;

#[cfg(feature = "doctor")]
#[test]
#[ignore = "requires live macOS desktop session"]
fn live_macos_doctor_report() {
    let report = NativeOsDoctor.check();
    // Verify the probe completes without panicking and returns valid statuses.
    let _ = (
        report.accessibility,
        report.screen_capture,
        report.input_post,
        report.input_listen,
    );
}

#[cfg(feature = "ax")]
#[test]
#[ignore = "requires live macOS Accessibility TCC permission"]
fn live_macos_background_ax_preserves_focus() {
    let ax = NativeAx::new().expect("spawn ax worker");
    if !ax.is_trusted() {
        assert_eq!(ax.list_windows(None), Err(OsError::NotTrusted));
        return;
    }

    let pid_before = ax.focused_app_pid().expect("focused_app_pid before");
    let windows = ax.list_windows(None).expect("list_windows");
    if let Some(first) = windows.first() {
        let _ = ax.snapshot(first.id, AxBounds::default());
    }
    let pid_after = ax.focused_app_pid().expect("focused_app_pid after");
    assert_eq!(
        pid_before, pid_after,
        "BackgroundAx must never change focused_app_pid"
    );
}
