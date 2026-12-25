use cidre::{arc, ax, cf, cg};

use crate::ax::sanitize::sanitize_text;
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

pub(crate) fn read_role_and_subrole(elem: &ax::UiElement) -> (String, Option<String>) {
    let subrole = read_str_attr(elem, ax::attr::subrole());
    let role = if subrole.as_deref() == Some("AXSecureTextField") {
        "AXSecureTextField".to_string()
    } else {
        elem.role().map(|r| r.to_string()).unwrap_or_default()
    };
    (role, subrole)
}

pub(crate) fn read_role(elem: &ax::UiElement) -> String {
    read_role_and_subrole(elem).0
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

fn cg_list_windows_raw(pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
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
            id: WindowId::new(pid, os_window_id),
            title: dict_string(entry, cg::window_keys::name()),
            app_name: dict_string(entry, cg::window_keys::owner_name()),
            bounds: dict_bounds(entry),
        });
    }
    Ok(out)
}

pub(crate) fn read_bounds(elem: &ax::UiElement) -> Option<WindowBounds> {
    let pt = elem.pos().ok()?.cg_point()?;
    let sz = elem.size().ok()?.cg_size()?;
    if !pt.x.is_finite() || !pt.y.is_finite() || !sz.width.is_finite() || !sz.height.is_finite() {
        return None;
    }
    Some(WindowBounds {
        x: pt.x.round() as i32,
        y: pt.y.round() as i32,
        width: sz.width.max(0.0).round() as u32,
        height: sz.height.max(0.0).round() as u32,
    })
}

fn bounds_match(a: WindowBounds, b: WindowBounds) -> bool {
    const TOL: i64 = 2;
    (i64::from(a.x) - i64::from(b.x)).abs() <= TOL
        && (i64::from(a.y) - i64::from(b.y)).abs() <= TOL
        && (i64::from(a.width) - i64::from(b.width)).abs() <= TOL
        && (i64::from(a.height) - i64::from(b.height)).abs() <= TOL
}

pub(crate) fn select_matching_index(
    target_title: &str,
    target_bounds: WindowBounds,
    candidates: &[(String, Option<WindowBounds>)],
) -> Result<usize, OsError> {
    let mut exact = None;
    let mut by_bounds = None;
    let mut bounds_count = 0usize;
    for (idx, (title, bounds)) in candidates.iter().enumerate() {
        let Some(b) = bounds else {
            continue;
        };
        if !bounds_match(*b, target_bounds) {
            continue;
        }
        bounds_count += 1;
        by_bounds = Some(idx);
        if !target_title.is_empty() && title == target_title {
            if exact.is_some() {
                return Err(OsError::WindowNotFound);
            }
            exact = Some(idx);
        }
    }
    if let Some(idx) = exact {
        return Ok(idx);
    }
    if bounds_count == 1 {
        if let Some(idx) = by_bounds {
            return Ok(idx);
        }
    }
    Err(OsError::WindowNotFound)
}

pub(crate) fn cg_list_windows(pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
    let mut list = cg_list_windows_raw(pid_filter)?;
    for w in &mut list {
        w.title = sanitize_text("AXWindow", &w.title, 512);
        w.app_name = sanitize_text("AXApplication", &w.app_name, 512);
    }
    Ok(list)
}

pub(crate) fn resolve_ax_window(window: WindowId) -> Result<arc::R<ax::UiElement>, OsError> {
    let candidates = cg_list_windows_raw(Some(window.pid()))?;
    let target = candidates
        .into_iter()
        .find(|w| w.id.os_window_id() == window.os_window_id())
        .ok_or(OsError::WindowNotFound)?;

    let mut app = ax::UiElement::with_app_pid(window.pid());
    let _ = app.set_messaging_timeout_secs(0.5);
    let manual_attr = ax::Attr::with_string(cf::str!(c"AXManualAccessibility"));
    let _ = app.set_attr(manual_attr, cf::Boolean::value_true());

    let children = app.children().map_err(|_| OsError::WindowNotFound)?;
    let mut ax_windows = Vec::new();
    let mut meta = Vec::new();
    for ch in children.iter() {
        if read_role(ch) == "AXWindow" {
            let title = read_str_attr(ch, ax::attr::title()).unwrap_or_default();
            let bounds = read_bounds(ch);
            ax_windows.push(ch.retained());
            meta.push((title, bounds));
        }
    }
    let idx = select_matching_index(&target.title, target.bounds, &meta)?;
    ax_windows
        .into_iter()
        .nth(idx)
        .ok_or(OsError::WindowNotFound)
}

#[cfg(test)]
mod tests {
    use super::{
        bounds_match, cg_list_windows, dict_bounds, dict_i32, dict_string, dict_u64,
        select_matching_index,
    };
    use crate::ax::WindowBounds;
    use crate::error::OsError;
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

    #[test]
    fn select_matching_index_fails_closed_on_unmatched_or_ambiguous() {
        let target_bounds = WindowBounds {
            x: 100,
            y: 200,
            width: 800,
            height: 600,
        };
        assert!(bounds_match(
            target_bounds,
            WindowBounds {
                x: 102,
                y: 198,
                width: 799,
                height: 602,
            }
        ));
        assert!(!bounds_match(
            target_bounds,
            WindowBounds {
                x: 103,
                y: 200,
                width: 800,
                height: 600,
            }
        ));

        let candidates = vec![
            ("Other".to_string(), Some(target_bounds)),
            (
                "Target".to_string(),
                Some(WindowBounds {
                    x: 101,
                    y: 201,
                    width: 800,
                    height: 600,
                }),
            ),
        ];
        assert_eq!(
            select_matching_index("Target", target_bounds, &candidates),
            Ok(1)
        );
        assert_eq!(
            select_matching_index("Missing", target_bounds, &candidates),
            Err(OsError::WindowNotFound)
        );

        let ambiguous = vec![
            ("Same".to_string(), Some(target_bounds)),
            ("Same".to_string(), Some(target_bounds)),
        ];
        assert_eq!(
            select_matching_index("Same", target_bounds, &ambiguous),
            Err(OsError::WindowNotFound)
        );
        assert_eq!(
            select_matching_index("", target_bounds, &ambiguous),
            Err(OsError::WindowNotFound)
        );

        let no_bounds = vec![("Target".to_string(), None)];
        assert_eq!(
            select_matching_index("Target", target_bounds, &no_bounds),
            Err(OsError::WindowNotFound)
        );
    }
}
