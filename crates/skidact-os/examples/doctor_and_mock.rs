//! Runnable example: NativeOsDoctor + MockOs (AX) + MockClipboard without TCC or display.

use skidact_os::ax::{
    AxAction, AxBounds, AxNode, AxRole, BackgroundAx, ElementHandle, WindowBounds, WindowInfo,
};
use skidact_os::clipboard::{Clipboard, ClipboardWriteOptions};
use skidact_os::doctor::OsDoctor;
use skidact_os::mock::{self, MockClipboard, MockOs};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Check native OS permission diagnostics (non-intrusive, no TCC prompt).
    #[cfg(target_os = "macos")]
    {
        let native_report = skidact_os::doctor::NativeOsDoctor.check();
        let _ = (native_report.can_ax(), native_report.can_capture());
    }

    // 2. Exercise MockOs (OsDoctor + BackgroundAx) with a synthetic window & button tree.
    let mock_os = MockOs::new();
    let mock_report = OsDoctor::check(&mock_os);
    assert!(mock_report.can_ax());

    let win_id = mock::window_id(100);
    let win = WindowInfo::new(
        win_id.clone(),
        "Demo App",
        "MockWindow",
        WindowBounds::new(0, 0, 800, 600),
    )
    .with_pid(Some(4242));
    let button = AxNode::new(ElementHandle::from("btn-1"), AxRole::Button)
        .with_title(Some("Confirm".to_owned()));
    let root = AxNode::new(ElementHandle::from("root"), AxRole::Window).with_children(vec![button]);
    mock_os.add_window(win, root);

    let windows = mock_os.list_windows(None)?;
    assert_eq!(windows.len(), 1);
    let snap = mock_os.snapshot(&win_id, AxBounds::default())?;
    let handle = snap
        .root()
        .children()
        .first()
        .map(AxNode::handle)
        .ok_or("missing button handle")?;
    mock_os.perform(handle, AxAction::Press)?;
    assert_eq!(mock_os.action_log().len(), 1);

    // 3. Exercise MockClipboard (MIME + revision tracking).
    let clip = MockClipboard::new();
    let rev1 = clip.write_text("skidact-mock-clipboard", ClipboardWriteOptions::default())?;
    let rev2 = clip.revision()?;
    assert_eq!(rev1, rev2);
    assert_eq!(clip.read_text()?.as_deref(), Some("skidact-mock-clipboard"));

    Ok(())
}
