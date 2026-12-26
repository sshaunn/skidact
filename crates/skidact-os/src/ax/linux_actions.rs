use crate::ax::{AxAction, handle_identity_matches, sanitize_text};
use crate::error::OsError;

use super::linux_walk::{
    IFACE_ACCESSIBLE, IFACE_ACTION, IFACE_COMPONENT, IFACE_EDITABLE_TEXT, IFACE_VALUE,
    STATE_CHECKED, WorkerState, has_state, proxy,
};

pub(crate) fn handle_perform(
    state: &mut WorkerState,
    handle: &str,
    action: AxAction,
) -> Result<(), OsError> {
    action.validate()?;
    let target = state
        .handles
        .get(handle)
        .ok_or_else(OsError::stale_handle)?;
    let bus = target.bus_name.clone();
    let path = target.path.clone();
    let exp_title = target.expected_title.clone();
    let exp_id = target.expected_id.clone();

    let conn = state.conn()?;
    let acc = proxy(conn, &bus, &path, IFACE_ACCESSIBLE).ok_or_else(OsError::stale_handle)?;
    let cur_role: String = acc
        .call("GetRoleName", &())
        .map_err(|_| OsError::stale_handle())?;
    let cur_title = acc
        .get_property::<String>("Name")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_text(&cur_role, &s, 512));
    if !handle_identity_matches(&exp_title, &cur_title, &exp_id, &None) {
        return Err(OsError::stale_handle());
    }

    match action {
        AxAction::Press | AxAction::Confirm | AxAction::Pick | AxAction::ShowMenu => {
            do_named_action(
                conn,
                &bus,
                &path,
                &["click", "press", "activate", "jump", "open"],
            )
        }
        AxAction::Cancel => do_named_action(conn, &bus, &path, &["cancel", "close"]),
        AxAction::Custom(name) => do_named_action(conn, &bus, &path, &[name.trim()]),
        AxAction::SetValue(text) => {
            let p = proxy(conn, &bus, &path, IFACE_EDITABLE_TEXT)
                .ok_or_else(|| OsError::action_failed("EditableText unavailable"))?;
            let ok: bool = p
                .call("SetTextContents", &(text.as_str(),))
                .map_err(|e| OsError::action_failed(format!("SetTextContents: {e}")))?;
            if ok {
                Ok(())
            } else {
                Err(OsError::action_failed("SetTextContents returned false"))
            }
        }
        AxAction::SetFloat(val) => set_value_prop(conn, &bus, &path, val),
        AxAction::SetInt(val) => set_value_prop(conn, &bus, &path, val as f64),
        AxAction::Increment | AxAction::Decrement => {
            let p = proxy(conn, &bus, &path, IFACE_VALUE)
                .ok_or_else(|| OsError::action_failed("Value interface unavailable"))?;
            let cur: f64 = p.get_property("CurrentValue").unwrap_or(0.0);
            let inc: f64 = p.get_property("MinimumIncrement").unwrap_or(1.0);
            let next = if matches!(action, AxAction::Increment) {
                cur + inc.max(1.0)
            } else {
                cur - inc.max(1.0)
            };
            p.set_property("CurrentValue", next)
                .map_err(|e| OsError::action_failed(format!("set CurrentValue: {e}")))
        }
        AxAction::SetBool(desired) => {
            let states: Vec<u32> = acc.call("GetState", &()).unwrap_or_default();
            if has_state(&states, STATE_CHECKED) != desired {
                do_named_action(conn, &bus, &path, &["click", "toggle", "press"])
            } else {
                Ok(())
            }
        }
        AxAction::ScrollToVisible => {
            let p = proxy(conn, &bus, &path, IFACE_COMPONENT)
                .ok_or_else(|| OsError::action_failed("Component interface unavailable"))?;
            let _: bool = p
                .call("ScrollTo", &(0u32,))
                .map_err(|e| OsError::action_failed(format!("ScrollTo: {e}")))?;
            Ok(())
        }
        AxAction::SetPosition { .. } | AxAction::SetSize { .. } => Err(OsError::action_failed(
            "SetPosition/SetSize unsupported on AT-SPI2",
        )),
    }
}

fn set_value_prop(
    conn: &zbus::blocking::Connection,
    bus: &str,
    path: &str,
    val: f64,
) -> Result<(), OsError> {
    let p = proxy(conn, bus, path, IFACE_VALUE)
        .ok_or_else(|| OsError::action_failed("Value interface unavailable"))?;
    p.set_property("CurrentValue", val)
        .map_err(|e| OsError::action_failed(format!("set CurrentValue: {e}")))
}

fn do_named_action(
    conn: &zbus::blocking::Connection,
    bus: &str,
    path: &str,
    candidates: &[&str],
) -> Result<(), OsError> {
    let p = proxy(conn, bus, path, IFACE_ACTION)
        .ok_or_else(|| OsError::action_failed("Action interface unavailable"))?;
    let count: i32 = p.get_property("NActions").unwrap_or(0);
    if count <= 0 {
        return Err(OsError::action_failed("no actions exposed"));
    }
    for idx in 0..count.clamp(0, 32) {
        if let Ok(name) = p.call::<_, _, String>("GetName", &(idx,))
            && candidates.iter().any(|c| name.eq_ignore_ascii_case(c))
        {
            let ok: bool = p
                .call("DoAction", &(idx,))
                .map_err(|e| OsError::action_failed(format!("DoAction: {e}")))?;
            return if ok {
                Ok(())
            } else {
                Err(OsError::action_failed("DoAction returned false"))
            };
        }
    }
    let ok: bool = p
        .call("DoAction", &(0i32,))
        .map_err(|e| OsError::action_failed(format!("DoAction(0): {e}")))?;
    if ok {
        Ok(())
    } else {
        Err(OsError::action_failed("DoAction(0) returned false"))
    }
}
