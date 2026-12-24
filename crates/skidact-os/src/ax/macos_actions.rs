use cidre::{ax, cf, cg};

use crate::ax::macos_walk::WorkerState;
use crate::ax::macos_win::{read_label, read_role, read_str_attr};
use crate::ax::AxAction;
use crate::error::OsError;

pub(crate) fn handle_perform(
    state: &WorkerState,
    handle: &str,
    action: AxAction,
) -> Result<(), OsError> {
    let mut elem = validate_handle(state, handle)?;
    dispatch_action(&mut elem, action)
}

fn validate_handle(
    state: &WorkerState,
    handle: &str,
) -> Result<cidre::arc::R<ax::UiElement>, OsError> {
    if !ax::is_process_trusted() {
        return Err(OsError::NotTrusted);
    }
    let ent = state.get_handle(handle).ok_or(OsError::StaleHandle)?;
    let elem = ent.elem.retained();
    let _ = elem.set_messaging_timeout_secs(0.5);
    if read_role(&elem) != ent.expected_role {
        return Err(OsError::StaleHandle);
    }
    if read_label(&elem) != ent.expected_raw_title {
        let id_attr = ax::Attr::with_string(cf::str!(c"AXIdentifier"));
        let cur_id = read_str_attr(&elem, id_attr).filter(|s| !s.is_empty());
        match (&ent.expected_identifier, &cur_id) {
            (Some(exp), Some(cur)) if !exp.is_empty() && exp == cur => {}
            _ => return Err(OsError::StaleHandle),
        }
    }
    Ok(elem)
}

fn dispatch_action(elem: &mut ax::UiElement, action: AxAction) -> Result<(), OsError> {
    match action {
        AxAction::Press => elem
            .perform_action(ax::action::press())
            .map_err(|e| OsError::ActionFailed(format!("{e:?}"))),
        AxAction::Increment => elem
            .perform_action(ax::action::increment())
            .map_err(|e| OsError::ActionFailed(format!("{e:?}"))),
        AxAction::Decrement => elem
            .perform_action(ax::action::decrement())
            .map_err(|e| OsError::ActionFailed(format!("{e:?}"))),
        AxAction::Confirm => elem
            .perform_action(ax::action::confirm())
            .map_err(|e| OsError::ActionFailed(format!("{e:?}"))),
        AxAction::Cancel => elem
            .perform_action(ax::action::cancel())
            .map_err(|e| OsError::ActionFailed(format!("{e:?}"))),
        AxAction::ShowMenu => elem
            .perform_action(ax::action::show_menu())
            .map_err(|e| OsError::ActionFailed(format!("{e:?}"))),
        AxAction::Pick => elem
            .perform_action(ax::action::pick())
            .map_err(|e| OsError::ActionFailed(format!("{e:?}"))),
        AxAction::ScrollToVisible => {
            let act = ax::Action::with_string(cf::str!(c"AXScrollToVisible"));
            elem.perform_action(act)
                .map_err(|e| OsError::ActionFailed(format!("{e:?}")))
        }
        AxAction::SetValue(val) => {
            let cf_val = cf::String::from_str(&val);
            elem.set_attr(ax::attr::value(), &cf_val)
                .map_err(|e| OsError::ActionFailed(format!("{e:?}")))
        }
        AxAction::SetBool(flag) => {
            let cf_bool = if flag {
                cf::Boolean::value_true()
            } else {
                cf::Boolean::value_false()
            };
            elem.set_attr(ax::attr::value(), cf_bool)
                .map_err(|e| OsError::ActionFailed(format!("{e:?}")))
        }
        AxAction::SetInt(n) => {
            let cf_num = cf::Number::from_i64(n);
            elem.set_attr(ax::attr::value(), &cf_num)
                .map_err(|e| OsError::ActionFailed(format!("{e:?}")))
        }
        AxAction::SetFloat(f) => {
            if !f.is_finite() {
                return Err(OsError::InvalidInput(
                    "SetFloat requires a finite number".into(),
                ));
            }
            let cf_num = cf::Number::from_f64(f);
            elem.set_attr(ax::attr::value(), &cf_num)
                .map_err(|e| OsError::ActionFailed(format!("{e:?}")))
        }
        AxAction::Custom(name) => {
            let trimmed = name.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(concat!("ax", "raise")) {
                return Err(OsError::InvalidInput(
                    "invalid or disallowed custom AX action".into(),
                ));
            }
            let cf_name = cf::String::from_str(trimmed);
            let act = ax::Action::with_string(&cf_name);
            elem.perform_action(act)
                .map_err(|e| OsError::ActionFailed(format!("{e:?}")))
        }
        AxAction::SetPosition { x, y } => {
            if !x.is_finite() || !y.is_finite() {
                return Err(OsError::InvalidInput(
                    "SetPosition requires finite coordinates".into(),
                ));
            }
            let val = ax::Value::with_cg_point(&cg::Point::new(x, y));
            elem.set_attr(ax::attr::pos(), &val)
                .map_err(|e| OsError::ActionFailed(format!("{e:?}")))
        }
        AxAction::SetSize { width, height } => {
            if !width.is_finite() || !height.is_finite() || width < 0.0 || height < 0.0 {
                return Err(OsError::InvalidInput(
                    "SetSize requires finite non-negative dimensions".into(),
                ));
            }
            let val = ax::Value::with_cg_size(&cg::Size::new(width, height));
            elem.set_attr(ax::attr::size(), &val)
                .map_err(|e| OsError::ActionFailed(format!("{e:?}")))
        }
    }
}
