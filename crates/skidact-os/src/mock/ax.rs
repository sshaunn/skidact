use crate::ax::{
    AxAction, AxActionKind, AxBounds, AxFilter, AxNode, AxRole, AxSnapshot, AxValue, AxWalkBackend,
    BackgroundAx, ElementHandle, WalkBudget, WindowId, WindowInfo, handle_identity_matches,
    sanitize_text, walk_and_snapshot,
};
use crate::error::OsError;
use crate::mock::{MockHandle, MockOs, MockOsState, RecordedAxAction};

mock_lock!(pub(crate) MockOs, MockOsState, "mock lock poisoned");

struct MockWalkBackend;

impl AxWalkBackend for MockWalkBackend {
    type Node<'a> = &'a AxNode;
    type Handle = MockHandle;

    fn default_role(&self) -> AxRole {
        AxRole::Window
    }

    fn role_and_subrole(&self, node: &&AxNode) -> (String, Option<String>) {
        let role = node
            .raw_role()
            .map(str::to_owned)
            .unwrap_or_else(|| node.role().as_canonical_str().to_string());
        (role, node.subrole().map(str::to_owned))
    }

    fn actions(&self, node: &&AxNode) -> Vec<AxActionKind> {
        node.actions().to_vec()
    }

    fn raw_title(&self, node: &&AxNode) -> Option<String> {
        node.title().map(str::to_owned)
    }

    fn raw_identifier(&self, node: &&AxNode) -> Option<String> {
        node.identifier().map(str::to_owned)
    }

    fn make_handle(
        &self,
        node: &&AxNode,
        window: &WindowId,
        role: &str,
        raw_title: &Option<String>,
        raw_id: &Option<String>,
        _max_text_bytes: usize,
    ) -> MockHandle {
        MockHandle {
            window: window.clone(),
            node: (*node).clone(),
            expected_role: role.to_string(),
            expected_raw_title: raw_title.clone(),
            expected_identifier: raw_id.clone(),
            live_role: role.to_string(),
            live_title: raw_title.clone(),
            live_identifier: raw_id.clone(),
        }
    }

    fn children<'a>(&self, node: &Self::Node<'a>) -> Vec<Self::Node<'a>> {
        node.children().iter().collect()
    }

    fn has_children(&self, node: &&AxNode) -> bool {
        !node.children().is_empty()
    }

    fn populate_node(
        &self,
        node: &&AxNode,
        base: AxNode,
        role: &str,
        raw_title: Option<&str>,
        raw_id: Option<&str>,
        max_text_bytes: usize,
    ) -> AxNode {
        let san_label = |s: &str| sanitize_text("AXLabel", s, max_text_bytes);
        let san_val = |s: &str| sanitize_text(role, s, max_text_bytes);
        let typed_value = node.typed_value().map(|tv| match tv {
            AxValue::Text(s) => AxValue::Text(san_val(s)),
            other => other.clone(),
        });
        base.with_title(raw_title.map(san_label))
            .with_value(node.value().map(san_val))
            .with_typed_value(typed_value)
            .with_bounds(node.bounds())
            .with_identifier(raw_id.map(san_label))
            .with_enabled(node.enabled())
            .with_selected(node.selected())
            .with_placeholder(node.placeholder().map(san_label))
            .with_help(node.help().map(san_label))
            .with_url(node.url().map(san_label))
            .with_focused(node.focused())
    }
}

impl MockOs {
    fn lock_trusted(&self) -> Result<std::sync::MutexGuard<'_, MockOsState>, OsError> {
        let g = self.lock()?;
        if !g.ax.trusted {
            return Err(OsError::not_trusted());
        }
        Ok(g)
    }

    fn snapshot_node(
        g: &mut MockOsState,
        window: WindowId,
        node: &AxNode,
        bounds: AxBounds,
        filter: Option<&AxFilter>,
        merge: bool,
    ) -> AxSnapshot {
        let budget = WalkBudget::new(window, bounds, filter, &mut g.ax.epoch, &g.ax.config);
        walk_and_snapshot(&MockWalkBackend, &node, budget, &mut g.ax.handles, merge)
    }

    fn snapshot_impl(
        &self,
        window: &WindowId,
        bounds: AxBounds,
        filter: Option<&AxFilter>,
    ) -> Result<AxSnapshot, OsError> {
        let mut g = self.lock_trusted()?;
        let node =
            g.ax.trees
                .get(window)
                .cloned()
                .ok_or_else(OsError::window_not_found)?;
        Ok(Self::snapshot_node(
            &mut g,
            window.clone(),
            &node,
            bounds,
            filter,
            false,
        ))
    }
}

impl BackgroundAx for MockOs {
    fn is_trusted(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.ax.trusted)
    }

    fn list_windows(&self, pid_filter: Option<u32>) -> Result<Vec<WindowInfo>, OsError> {
        let g = self.lock_trusted()?;
        if g.ax.fail_list_windows {
            return Err(OsError::action_failed("injected list_windows fault"));
        }
        Ok(g.ax
            .windows
            .iter()
            .filter(|w| pid_filter.is_none_or(|pid| w.pid() == Some(pid)))
            .cloned()
            .collect())
    }

    fn snapshot(&self, window: &WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError> {
        self.snapshot_impl(window, bounds, None)
    }

    fn snapshot_subtree(
        &self,
        handle: &ElementHandle,
        bounds: AxBounds,
    ) -> Result<AxSnapshot, OsError> {
        let mut g = self.lock_trusted()?;
        let (window, node) =
            g.ax.handles
                .get(handle.as_str())
                .filter(|ent| ent.live_role == ent.expected_role)
                .map(|ent| (ent.window.clone(), ent.node.clone()))
                .ok_or_else(OsError::stale_handle)?;
        Ok(Self::snapshot_node(
            &mut g, window, &node, bounds, None, true,
        ))
    }

    fn snapshot_filtered(
        &self,
        window: &WindowId,
        bounds: AxBounds,
        filter: &AxFilter,
    ) -> Result<AxSnapshot, OsError> {
        self.snapshot_impl(window, bounds, Some(filter))
    }

    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError> {
        let mut g = self.lock_trusted()?;
        if g.ax.fail_perform {
            return Err(OsError::action_failed("injected perform fault"));
        }
        let ent =
            g.ax.handles
                .get(handle.as_str())
                .ok_or_else(OsError::stale_handle)?;
        if ent.live_role != ent.expected_role
            || !handle_identity_matches(
                &ent.expected_raw_title,
                &ent.live_title,
                &ent.expected_identifier,
                &ent.live_identifier,
            )
        {
            return Err(OsError::stale_handle());
        }
        action.validate()?;
        let recorded = match action {
            AxAction::Press => RecordedAxAction::Press {
                handle: handle.as_str().to_string(),
            },
            AxAction::SetValue(value) => RecordedAxAction::SetValue {
                handle: handle.as_str().to_string(),
                value,
            },
            other => RecordedAxAction::Other {
                handle: handle.as_str().to_string(),
                action: format!("{other:?}"),
            },
        };
        g.ax.action_log.push(recorded);
        Ok(())
    }

    fn focused_app_pid(&self) -> Result<Option<u32>, OsError> {
        let g = self.lock_trusted()?;
        Ok(g.ax.focused_pid)
    }
}
