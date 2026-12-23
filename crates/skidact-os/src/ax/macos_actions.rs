use cidre::{ax, cf};

use crate::ax::macos_walk::WorkerState;
use crate::ax::macos_win::{read_label, read_role};
use crate::ax::AxAction;
use crate::error::OsError;

pub(crate) fn handle_perform(
    state: &WorkerState,
    handle: &str,
    action: AxAction,
) -> Result<(), OsError> {
    if !ax::is_process_trusted() {
        return Err(OsError::NotTrusted);
    }
    let ent = state.get_handle(handle).ok_or(OsError::StaleHandle)?;
    let mut elem = ent.elem.retained();
    let _ = elem.set_messaging_timeout_secs(0.5);
    if read_role(&elem) != ent.expected_role {
        return Err(OsError::StaleHandle);
    }
    if read_label(&elem) != ent.expected_raw_title {
        return Err(OsError::StaleHandle);
    }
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
    }
}
