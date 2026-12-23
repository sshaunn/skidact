use cidre::{arc, ax, cf, cg};

use crate::ax::{WindowBounds, WindowId, WindowInfo};
use crate::error::OsError;

pub(crate) fn read_str_attr(elem: &ax::UiElement, attr: &ax::Attr) -> Option<String> {
    elem.attr_value(attr)
        .ok()
        .and_then(|v| v.try_as_string().map(|s| s.to_string()))
}

pub(crate) fn read_label(elem: &ax::UiElement) -> Option<String> {
    read_str_attr(elem, ax::attr::title())
        .filter(|s| !s.is_empty())
        .or_else(|| read_str_attr(elem, ax::attr::desc()).filter(|s| !s.is_empty()))
}

pub(crate) fn read_role(elem: &ax::UiElement) -> String {
    if read_str_attr(elem, ax::attr::subrole()).as_deref() == Some("AXSecureTextField") {
        return "AXSecureTextField".to_string();
    }
    elem.role().map(|r| r.to_string()).unwrap_or_default()
}

fn dict_i32(dict: &cf::DictionaryOf<cf::String, cf::Type>, key: &cf::String) -> Option<i32> {
    dict.get(key)
        .and_then(|v| v.try_as_number())
        .and_then(|n| n.to_i32())
}

fn dict_u64(dict: &cf::DictionaryOf<cf::String, cf::Type>, key: &cf::String) -> Option<u64> {
    dict.get(key)
        .and_then(|v| v.try_as_number())
        .and_then(|n| n.to_i64())
        .and_then(|v| u64::try_from(v).ok())
}

fn dict_string(dict: &cf::DictionaryOf<cf::String, cf::Type>, key: &cf::String) -> String {
    dict.get(key)
        .and_then(|v| v.try_as_string())
        .map(|s| s.to_string())
        .unwrap_or_default()
}

fn dict_bounds(dict: &cf::DictionaryOf<cf::String, cf::Type>) -> WindowBounds {
    let rect = dict
        .get(cg::window_keys::bounds())
        .and_then(|v| v.try_as_dictionary())
        .and_then(|d| cg::Rect::try_from(d).ok())
        .unwrap_or_else(cg::Rect::zero);
    WindowBounds {
        x: rect.origin.x as i32,
        y: rect.origin.y as i32,
        width: rect.size.width.max(0.0) as u32,
        height: rect.size.height.max(0.0) as u32,
    }
}

pub(crate) fn cg_list_windows(pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
    let opts = cg::WindowListOpt::ON_SCREEN_ONLY | cg::WindowListOpt::EXCLUDE_DESKTOP_ELEMENTS;
    let Some(list) = cg::WindowList::info(opts, 0) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in list.iter() {
        if dict_i32(entry, cg::window_keys::layer()) != Some(0) {
            continue;
        }
        let Some(pid) = dict_i32(entry, cg::window_keys::owner_pid()) else {
            continue;
        };
        if pid_filter.is_some_and(|want| want != pid) {
            continue;
        }
        let Some(os_window_id) = dict_u64(entry, cg::window_keys::number()) else {
            continue;
        };
        out.push(WindowInfo {
            id: WindowId { pid, os_window_id },
            title: dict_string(entry, cg::window_keys::name()),
            app_name: dict_string(entry, cg::window_keys::owner_name()),
            bounds: dict_bounds(entry),
        });
    }
    Ok(out)
}

pub(crate) fn resolve_ax_window(window: WindowId) -> Result<arc::R<ax::UiElement>, OsError> {
    let candidates = cg_list_windows(Some(window.pid))?;
    let target = candidates
        .into_iter()
        .find(|w| w.id.os_window_id == window.os_window_id)
        .ok_or(OsError::WindowNotFound)?;

    let mut app = ax::UiElement::with_app_pid(window.pid);
    let _ = app.set_messaging_timeout_secs(0.5);
    let manual_attr = ax::Attr::with_string(cf::str!(c"AXManualAccessibility"));
    let _ = app.set_attr(manual_attr, cf::Boolean::value_true());

    let children = app.children().map_err(|_| OsError::WindowNotFound)?;
    let mut ax_windows = Vec::new();
    for ch in children.iter() {
        if read_role(ch) == "AXWindow" {
            let title = read_str_attr(ch, ax::attr::title()).unwrap_or_default();
            ax_windows.push((ch.retained(), title));
        }
    }
    if !target.title.is_empty() {
        if let Some((win, _)) = ax_windows.iter().find(|(_, t)| t == &target.title) {
            return Ok(win.retained());
        }
    }
    ax_windows
        .into_iter()
        .next()
        .map(|(win, _)| win)
        .ok_or(OsError::WindowNotFound)
}

#[cfg(test)]
mod tests {
    use super::{cg_list_windows, dict_bounds, dict_i32, dict_string, dict_u64};
    use cidre::{cf, cg};

    #[test]
    fn cg_list_windows_runs_without_ax_tcc() {
        let all = cg_list_windows(None).expect("cg_list_windows(None)");
        let none = cg_list_windows(Some(-1)).expect("cg_list_windows(Some(-1))");
        assert!(none.is_empty());
        let _ = all.len();
    }

    #[test]
    fn dict_helpers_handle_missing_keys() {
        let empty = cf::DictionaryOf::<cf::String, cf::Type>::new();
        assert_eq!(dict_i32(&empty, cg::window_keys::layer()), None);
        assert_eq!(dict_u64(&empty, cg::window_keys::number()), None);
        assert_eq!(dict_string(&empty, cg::window_keys::name()), "");
        let b = dict_bounds(&empty);
        assert_eq!((b.x, b.y, b.width, b.height), (0, 0, 0, 0));
    }
}
