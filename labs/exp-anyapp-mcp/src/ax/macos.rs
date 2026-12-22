use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cidre::{arc, ax, cf};
use tokio::sync::Semaphore;

use crate::ax::{
    sanitize_text, AxAction, AxBackend, AxBounds, AxError, AxNode, WindowInfo, MAX_HANDLES,
};

struct HandleEntry {
    elem: arc::R<ax::UiElement>,
    expected_role: String,
    expected_title: Option<String>,
}

// `cidre::ax::UiElement` is documented Send in cidre; wrap in a thin Send-only state behind Mutex.
struct HandleTable {
    epoch: u64,
    entries: HashMap<String, HandleEntry>,
}

pub struct CidreAxBackend {
    pid_hint: Option<i32>,
    blocking_sem: Arc<Semaphore>,
    handles: Arc<Mutex<HandleTable>>,
}

impl CidreAxBackend {
    pub fn new(pid_hint: Option<i32>) -> Self {
        Self {
            pid_hint,
            blocking_sem: Arc::new(Semaphore::new(2)),
            handles: Arc::new(Mutex::new(HandleTable {
                epoch: 0,
                entries: HashMap::new(),
            })),
        }
    }
}

fn read_str_attr(elem: &ax::UiElement, attr: &ax::Attr) -> Option<String> {
    elem.attr_value(attr)
        .ok()
        .and_then(|v| v.try_as_string().map(|s| s.to_string()))
}

fn read_label(elem: &ax::UiElement) -> Option<String> {
    read_str_attr(elem, ax::attr::title())
        .filter(|s| !s.is_empty())
        .or_else(|| read_str_attr(elem, ax::attr::desc()).filter(|s| !s.is_empty()))
}

fn read_role(elem: &ax::UiElement) -> String {
    elem.role().map(|r| r.to_string()).unwrap_or_default()
}

type WinElem = (arc::R<ax::UiElement>, Option<String>);

fn app_windows(pid: i32) -> Result<Vec<WinElem>, AxError> {
    let mut app = ax::UiElement::with_app_pid(pid);
    let _ = app.set_messaging_timeout(Duration::from_millis(500));
    let manual_attr = ax::Attr::with_string(cf::str!(c"AXManualAccessibility"));
    let _ = app.set_attr(manual_attr, cf::Boolean::value_true());
    let children = app.children().map_err(|_| AxError::WindowNotFound)?;
    let mut wins = Vec::new();
    for ch in children.iter() {
        if read_role(ch) == "AXWindow" {
            let title = read_str_attr(ch, ax::attr::title());
            wins.push((ch.retained(), title));
        }
    }
    Ok(wins)
}

#[allow(
    clippy::too_many_arguments,
    reason = "bounded recursive AX tree snapshot"
)]
fn walk_node(
    elem: &ax::UiElement,
    depth: usize,
    bounds: AxBounds,
    epoch: u64,
    next_id: &mut usize,
    table: &mut HashMap<String, HandleEntry>,
    truncated: &mut bool,
) -> AxNode {
    let _ = elem.set_messaging_timeout(Duration::from_millis(500));
    let role = read_role(elem);
    let title = read_label(elem).map(|s| sanitize_text(&role, &s, bounds.max_text_bytes));
    let value = read_str_attr(elem, ax::attr::value())
        .map(|s| sanitize_text(&role, &s, bounds.max_text_bytes));
    let actions = elem
        .actions()
        .map(|arr| arr.iter().map(|a| a.to_string()).collect())
        .unwrap_or_default();

    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    let handle = format!("e{epoch}:n{id}");
    if table.len() < MAX_HANDLES {
        table.insert(
            handle.clone(),
            HandleEntry {
                elem: elem.retained(),
                expected_role: role.clone(),
                expected_title: title.clone(),
            },
        );
    }

    let mut children = Vec::new();
    if depth < bounds.max_depth {
        if let Ok(arr) = elem.children() {
            for ch in arr.iter() {
                if *next_id >= bounds.max_nodes || table.len() >= MAX_HANDLES {
                    *truncated = true;
                    break;
                }
                children.push(walk_node(
                    ch,
                    depth + 1,
                    bounds,
                    epoch,
                    next_id,
                    table,
                    truncated,
                ));
            }
        }
    } else if elem.children().is_ok_and(|a| !a.is_empty()) {
        *truncated = true;
    }

    AxNode {
        handle,
        role,
        title,
        value,
        actions,
        children,
    }
}

impl AxBackend for CidreAxBackend {
    fn is_trusted(&self) -> bool {
        ax::is_process_trusted()
    }

    fn is_handle_valid(&self, handle: &str) -> bool {
        self.handles
            .lock()
            .is_ok_and(|g| g.entries.contains_key(handle))
    }

    fn list_windows(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WindowInfo>, AxError>> + Send + '_>> {
        let pid_hint = self.pid_hint;
        let sem = Arc::clone(&self.blocking_sem);
        Box::pin(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| AxError::StaleHandle)?;
            tokio::task::spawn_blocking(move || {
                let pid = pid_hint.ok_or(AxError::WindowNotFound)?;
                let wins = app_windows(pid)?;
                Ok(wins
                    .into_iter()
                    .enumerate()
                    .map(|(index, (_, title))| WindowInfo {
                        pid,
                        index,
                        title: title.unwrap_or_default(),
                        app_name: format!("pid:{pid}"),
                    })
                    .collect())
            })
            .await
            .map_err(|e| AxError::ActionFailed(e.to_string()))?
        })
    }

    fn snapshot(
        &self,
        pid: i32,
        window_index: usize,
        bounds: AxBounds,
    ) -> Pin<Box<dyn Future<Output = Result<(AxNode, bool), AxError>> + Send + '_>> {
        let sem = Arc::clone(&self.blocking_sem);
        let handles = Arc::clone(&self.handles);
        Box::pin(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| AxError::StaleHandle)?;
            tokio::task::spawn_blocking(move || {
                let bounds = bounds.clamp();
                let wins = app_windows(pid)?;
                let (win, _) = wins
                    .into_iter()
                    .nth(window_index)
                    .ok_or(AxError::WindowNotFound)?;
                let epoch = {
                    let mut tbl = handles.lock().map_err(|_| AxError::StaleHandle)?;
                    tbl.epoch = tbl.epoch.saturating_add(1);
                    tbl.entries.clear();
                    tbl.epoch
                };
                let mut next_id = 0usize;
                let mut truncated = false;
                let mut new_entries = HashMap::new();
                let tree = walk_node(
                    &win,
                    1,
                    bounds,
                    epoch,
                    &mut next_id,
                    &mut new_entries,
                    &mut truncated,
                );
                let mut tbl = handles.lock().map_err(|_| AxError::StaleHandle)?;
                if tbl.epoch == epoch {
                    tbl.entries = new_entries;
                }
                Ok((tree, truncated))
            })
            .await
            .map_err(|e| AxError::ActionFailed(e.to_string()))?
        })
    }

    fn perform(
        &self,
        handle: String,
        action: AxAction,
    ) -> Pin<Box<dyn Future<Output = Result<(), AxError>> + Send + '_>> {
        let sem = Arc::clone(&self.blocking_sem);
        let handles = Arc::clone(&self.handles);
        Box::pin(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| AxError::StaleHandle)?;
            tokio::task::spawn_blocking(move || {
                let (mut elem, expected_role, expected_title) = {
                    let tbl = handles.lock().map_err(|_| AxError::StaleHandle)?;
                    let ent = tbl.entries.get(&handle).ok_or(AxError::StaleHandle)?;
                    (
                        ent.elem.retained(),
                        ent.expected_role.clone(),
                        ent.expected_title.clone(),
                    )
                };
                if read_role(&elem) != expected_role {
                    return Err(AxError::StaleHandle);
                }
                if let Some(exp_t) = expected_title {
                    let cur_t = read_label(&elem).map(|s| sanitize_text(&expected_role, &s, 512));
                    if cur_t.as_deref() != Some(exp_t.as_str()) {
                        return Err(AxError::StaleHandle);
                    }
                }
                match action {
                    AxAction::Press => elem
                        .perform_action(ax::action::press())
                        .map_err(|e| AxError::ActionFailed(format!("{e:?}"))),
                    AxAction::SetValue(val) => {
                        let cf_val = cf::String::from_str(&val);
                        elem.set_attr(ax::attr::value(), &cf_val)
                            .map_err(|e| AxError::ActionFailed(format!("{e:?}")))
                    }
                }
            })
            .await
            .map_err(|e| AxError::ActionFailed(e.to_string()))?
        })
    }
}
