use cidre::{ax, cf, cg};

use crate::ax::macos_walk::HandleEntry;
use crate::ax::macos_win::{read_label, read_role, read_str_attr};
use crate::ax::{AxAction, AxWorkerState, WindowId, handle_identity_matches};
use crate::error::OsError;

pub(crate) fn handle_perform(
    state: &AxWorkerState<HandleEntry>,
    handle: &str,
    action: AxAction,
) -> Result<(), OsError> {
    let (_, mut elem) = validate_handle(state, handle)?;
    action.validate()?;
    dispatch_action(&mut elem, action)
}

pub(crate) fn validate_handle(
    state: &AxWorkerState<HandleEntry>,
    handle: &str,
) -> Result<(WindowId, cidre::arc::R<ax::UiElement>), OsError> {
    let ent = state
        .handles
        .get(handle)
        .ok_or_else(OsError::stale_handle)?;
    let elem = ent.elem.retained();
    let _ = elem.set_messaging_timeout_secs(0.5);
    if read_role(&elem) != ent.expected_role {
        return Err(OsError::stale_handle());
    }
    let cur_title = read_label(&elem);
    if cur_title != ent.expected_raw_title {
        let cur_id = read_str_attr(&elem, ax::Attr::with_string(cf::str!(c"AXIdentifier")))
            .filter(|s| !s.is_empty());
        if !handle_identity_matches(
            &ent.expected_raw_title,
            &cur_title,
            &ent.expected_identifier,
            &cur_id,
        ) {
            return Err(OsError::stale_handle());
        }
    }
    Ok((ent.window.clone(), elem))
}

fn dispatch_action(elem: &mut ax::UiElement, action: AxAction) -> Result<(), OsError> {
    let res = match action {
        AxAction::Press => elem.perform_action(ax::action::press()),
        AxAction::Increment => elem.perform_action(ax::action::increment()),
        AxAction::Decrement => elem.perform_action(ax::action::decrement()),
        AxAction::Confirm => elem.perform_action(ax::action::confirm()),
        AxAction::Cancel => elem.perform_action(ax::action::cancel()),
        AxAction::ShowMenu => elem.perform_action(ax::action::show_menu()),
        AxAction::Pick => elem.perform_action(ax::action::pick()),
        AxAction::ScrollToVisible => {
            elem.perform_action(ax::Action::with_string(cf::str!(c"AXScrollToVisible")))
        }
        AxAction::Custom(name) => {
            let cf_name = cf::String::from_str(name.trim());
            elem.perform_action(ax::Action::with_string(&cf_name))
        }
        AxAction::SetValue(val) => elem.set_attr(ax::attr::value(), &cf::String::from_str(&val)),
        AxAction::SetBool(flag) => {
            let b = if flag {
                cf::Boolean::value_true()
            } else {
                cf::Boolean::value_false()
            };
            elem.set_attr(ax::attr::value(), b)
        }
        AxAction::SetInt(n) => elem.set_attr(ax::attr::value(), &cf::Number::from_i64(n)),
        AxAction::SetFloat(f) => elem.set_attr(ax::attr::value(), &cf::Number::from_f64(f)),
        AxAction::SetPosition { x, y } => elem.set_attr(
            ax::attr::pos(),
            &ax::Value::with_cg_point(&cg::Point::new(x, y)),
        ),
        AxAction::SetSize { width, height } => elem.set_attr(
            ax::attr::size(),
            &ax::Value::with_cg_size(&cg::Size::new(width, height)),
        ),
    };
    res.map_err(|e| OsError::action_failed(format!("{e:?}")))
}
