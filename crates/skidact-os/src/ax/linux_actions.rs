use zbus::{Connection, block_on};

use crate::ax::AxAction;
use crate::error::OsError;

use super::linux_atspi::{
    IFACE_ACCESSIBLE, IFACE_ACTION, IFACE_COMPONENT, IFACE_EDITABLE_TEXT, IFACE_VALUE,
    STATE_CHECKED, has_state, proxy,
};
use super::linux_walk::{LinuxWorkerState, resolve_and_verify_handle};

fn act_err(label: &str, e: impl std::fmt::Display) -> OsError {
    OsError::action_failed(format!("{label}: {e}"))
}

pub(crate) fn handle_perform(
    state: &mut LinuxWorkerState,
    handle: &str,
    action: AxAction,
) -> Result<(), OsError> {
    action.validate()?;
    let (conn, bus, path, _window) = resolve_and_verify_handle(state, handle)?;

    match action {
        AxAction::Press | AxAction::Confirm | AxAction::Pick => do_named_action(
            &conn,
            &bus,
            &path,
            &["click", "press", "activate", "jump", "open"],
        ),
        AxAction::ShowMenu => do_named_action(
            &conn,
            &bus,
            &path,
            &["show-menu", "show menu", "menu", "popup", "context-menu"],
        ),
        AxAction::Cancel => do_named_action(&conn, &bus, &path, &["cancel", "close"]),
        AxAction::Custom(name) => do_named_action(&conn, &bus, &path, &[name.trim()]),
        AxAction::SetValue(text) => {
            let p = proxy(&conn, &bus, &path, IFACE_EDITABLE_TEXT)
                .ok_or_else(|| OsError::action_failed("EditableText unavailable"))?;
            let ok: bool = block_on(p.call("SetTextContents", &(text.as_str(),)))
                .map_err(|e| act_err("SetTextContents", e))?;
            if ok {
                Ok(())
            } else {
                Err(OsError::action_failed("SetTextContents returned false"))
            }
        }
        AxAction::SetFloat(val) => set_value_prop(&conn, &bus, &path, val),
        AxAction::SetInt(val) => set_value_prop(&conn, &bus, &path, val as f64),
        AxAction::Increment | AxAction::Decrement => {
            let p = proxy(&conn, &bus, &path, IFACE_VALUE)
                .ok_or_else(|| OsError::action_failed("Value interface unavailable"))?;
            let cur: f64 = block_on(p.get_property("CurrentValue")).unwrap_or(0.0);
            let inc: f64 = block_on(p.get_property("MinimumIncrement")).unwrap_or(1.0);
            let step = if inc.is_finite() && inc > 0.0 {
                inc
            } else {
                1.0
            };
            let next = if matches!(action, AxAction::Increment) {
                cur + step
            } else {
                cur - step
            };
            block_on(p.set_property("CurrentValue", next))
                .map_err(|e| act_err("set CurrentValue", e))
        }
        AxAction::SetBool(desired) => {
            let acc =
                proxy(&conn, &bus, &path, IFACE_ACCESSIBLE).ok_or_else(OsError::stale_handle)?;
            let states: Vec<u32> = block_on(acc.call("GetState", &())).unwrap_or_default();
            if has_state(&states, STATE_CHECKED) != desired {
                do_named_action(&conn, &bus, &path, &["click", "toggle", "press"])
            } else {
                Ok(())
            }
        }
        AxAction::ScrollToVisible => {
            let p = proxy(&conn, &bus, &path, IFACE_COMPONENT)
                .ok_or_else(|| OsError::action_failed("Component interface unavailable"))?;
            let _: bool =
                block_on(p.call("ScrollTo", &(0u32,))).map_err(|e| act_err("ScrollTo", e))?;
            Ok(())
        }
        AxAction::SetPosition { .. } | AxAction::SetSize { .. } => Err(OsError::action_failed(
            "SetPosition/SetSize unsupported on AT-SPI2",
        )),
    }
}

fn set_value_prop(conn: &Connection, bus: &str, path: &str, val: f64) -> Result<(), OsError> {
    let p = proxy(conn, bus, path, IFACE_VALUE)
        .ok_or_else(|| OsError::action_failed("Value interface unavailable"))?;
    block_on(p.set_property("CurrentValue", val)).map_err(|e| act_err("set CurrentValue", e))
}

fn do_named_action(
    conn: &Connection,
    bus: &str,
    path: &str,
    candidates: &[&str],
) -> Result<(), OsError> {
    let p = proxy(conn, bus, path, IFACE_ACTION)
        .ok_or_else(|| OsError::action_failed("Action interface unavailable"))?;
    let count: i32 = block_on(p.get_property("NActions")).unwrap_or(0);
    if count <= 0 {
        return Err(OsError::action_failed("no actions exposed"));
    }
    for idx in 0..count.clamp(0, 32) {
        if let Ok(name) = block_on(p.call::<_, _, String>("GetName", &(idx,)))
            && candidates.iter().any(|c| name.eq_ignore_ascii_case(c))
        {
            let ok: bool =
                block_on(p.call("DoAction", &(idx,))).map_err(|e| act_err("DoAction", e))?;
            return if ok {
                Ok(())
            } else {
                Err(OsError::action_failed("DoAction returned false"))
            };
        }
    }
    Err(OsError::action_failed(format!(
        "no matching AT-SPI2 action for {candidates:?}"
    )))
}
