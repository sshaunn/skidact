use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use exp_anyapp_mcp::ax::{
    sanitize_text, AxAction, AxBackend, AxBounds, AxError, AxNode, WindowInfo, MAX_HANDLES,
};

struct MockState {
    epoch: u64,
    text_value: String,
    press_count: u32,
    handles: HashMap<String, String>,
    extra_nodes: usize,
}

pub struct MockAxBackend {
    trusted: bool,
    state: Mutex<MockState>,
}

impl Default for MockAxBackend {
    fn default() -> Self {
        Self::new(true, 0)
    }
}

impl MockAxBackend {
    pub fn new(trusted: bool, extra_nodes: usize) -> Self {
        Self {
            trusted,
            state: Mutex::new(MockState {
                epoch: 0,
                text_value: "initial".into(),
                press_count: 0,
                handles: HashMap::new(),
                extra_nodes,
            }),
        }
    }

    pub fn press_count(&self) -> u32 {
        self.state.lock().map_or(0, |s| s.press_count)
    }
}

impl AxBackend for MockAxBackend {
    fn is_trusted(&self) -> bool {
        self.trusted
    }

    fn is_handle_valid(&self, handle: &str) -> bool {
        self.state
            .lock()
            .is_ok_and(|s| s.handles.contains_key(handle))
    }

    fn list_windows(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WindowInfo>, AxError>> + Send + '_>> {
        Box::pin(async {
            Ok(vec![WindowInfo {
                pid: 4242,
                index: 0,
                title: "MockEditor.txt".into(),
                app_name: "TextEdit".into(),
            }])
        })
    }

    fn snapshot(
        &self,
        pid: i32,
        window_index: usize,
        bounds: AxBounds,
    ) -> Pin<Box<dyn Future<Output = Result<(AxNode, bool), AxError>> + Send + '_>> {
        Box::pin(async move {
            if pid != 4242 || window_index != 0 {
                return Err(AxError::WindowNotFound);
            }
            let bounds = bounds.clamp();
            let mut st = self.state.lock().map_err(|_| AxError::StaleHandle)?;
            st.epoch = st.epoch.saturating_add(1);
            st.handles.clear();
            let ep = st.epoch;
            let text_val = st.text_value.clone();

            let mut count = 1usize;
            let mut truncated = false;
            let mut children = Vec::new();
            let specs = [
                (
                    "n1",
                    "AXTextArea",
                    Some("Document"),
                    Some(text_val.as_str()),
                    vec![],
                ),
                (
                    "n2",
                    "AXSecureTextField",
                    Some("Password"),
                    Some("super-secret-pw\x07"),
                    vec![],
                ),
                ("n3", "AXButton", Some("Save\x00"), None, vec!["AXPress"]),
            ];
            if bounds.max_depth > 1 {
                for (nid, role, title, val, acts) in specs {
                    if count >= bounds.max_nodes || st.handles.len() >= MAX_HANDLES {
                        truncated = true;
                        break;
                    }
                    let h = format!("e{ep}:{nid}");
                    st.handles.insert(h.clone(), nid.to_string());
                    children.push(AxNode {
                        handle: h,
                        role: role.into(),
                        title: title.map(|t| sanitize_text(role, t, bounds.max_text_bytes)),
                        value: val.map(|v| sanitize_text(role, v, bounds.max_text_bytes)),
                        actions: acts.into_iter().map(str::to_string).collect(),
                        children: Vec::new(),
                    });
                    count += 1;
                }
                for i in 0..st.extra_nodes {
                    if count >= bounds.max_nodes || st.handles.len() >= MAX_HANDLES {
                        truncated = true;
                        break;
                    }
                    let nid = format!("x{i}");
                    let h = format!("e{ep}:{nid}");
                    st.handles.insert(h.clone(), nid);
                    children.push(AxNode {
                        handle: h,
                        role: "AXStaticText".into(),
                        title: Some(format!("item-{i}")),
                        value: None,
                        actions: Vec::new(),
                        children: Vec::new(),
                    });
                    count += 1;
                }
            } else if !specs.is_empty() {
                truncated = true;
            }
            let root_h = format!("e{ep}:root");
            st.handles.insert(root_h.clone(), "root".into());
            Ok((
                AxNode {
                    handle: root_h,
                    role: "AXWindow".into(),
                    title: Some("MockEditor.txt".into()),
                    value: None,
                    actions: Vec::new(),
                    children,
                },
                truncated,
            ))
        })
    }

    fn perform(
        &self,
        handle: String,
        action: AxAction,
    ) -> Pin<Box<dyn Future<Output = Result<(), AxError>> + Send + '_>> {
        Box::pin(async move {
            let mut st = self.state.lock().map_err(|_| AxError::StaleHandle)?;
            let target = st
                .handles
                .get(&handle)
                .cloned()
                .ok_or(AxError::StaleHandle)?;
            match (target.as_str(), action) {
                ("n1", AxAction::SetValue(v)) => st.text_value = v,
                ("n3", AxAction::Press) => st.press_count = st.press_count.saturating_add(1),
                _ => return Err(AxError::ActionFailed("unsupported on target".into())),
            }
            Ok(())
        })
    }
}
