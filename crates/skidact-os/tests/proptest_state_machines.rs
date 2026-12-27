#![cfg(all(feature = "foreground-input", feature = "test-util"))]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use proptest::collection::vec;
use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof};
use proptest::test_runner::{Config as ProptestConfig, TestCaseError, TestRunner};
use skidact_core::clock::{FakeClock, MonoClock};
#[cfg(feature = "ax")]
use skidact_os::ax::BackgroundAx;
use skidact_os::error::OsErrorKind;
use skidact_os::input::{
    DEFAULT_STUCK_KEY_TIMEOUT_MS, ForegroundFocusConsent, ForegroundInputBackend, InputEvent,
    InputSession, KeyCode, MouseButton, ScrollUnit,
};
#[cfg(feature = "ax")]
use skidact_os::mock::MockOs;
use skidact_os::mock::{MockInputBackend, RecordedInputEvent};

#[derive(Debug, Clone)]
enum Action {
    KeyDown(KeyCode),
    KeyUp(KeyCode),
    MouseMove {
        x: f64,
        y: f64,
    },
    MouseMoveRelative {
        dx: i32,
        dy: i32,
    },
    MouseDown {
        button: MouseButton,
        x: f64,
        y: f64,
        click_count: u32,
    },
    MouseUp {
        button: MouseButton,
        x: f64,
        y: f64,
    },
    Scroll {
        dx: i32,
        dy: i32,
        unit: ScrollUnit,
    },
    TypeText(String),
    InvalidMove {
        x: f64,
        y: f64,
    },
    InvalidMouseDown {
        button: MouseButton,
        x: f64,
        y: f64,
    },
    InvalidMouseUp {
        button: MouseButton,
        x: f64,
        y: f64,
    },
    AdvanceMs(u64),
    SweepStuck,
    ReleaseAll,
    ToggleFault(bool),
}

fn canonicalize_key_model(key: KeyCode) -> KeyCode {
    match key {
        KeyCode::Raw(usage) => KeyCode::from_hid_usage(usage),
        other => other,
    }
}

fn key_strategy() -> impl Strategy<Value = KeyCode> {
    prop_oneof![
        Just(KeyCode::A),
        Just(KeyCode::S),
        Just(KeyCode::D),
        Just(KeyCode::W),
        Just(KeyCode::Shift),
        Just(KeyCode::Control),
        Just(KeyCode::Alt),
        Just(KeyCode::Meta),
        Just(KeyCode::Return),
        Just(KeyCode::Space),
        Just(KeyCode::Escape),
        Just(KeyCode::Raw(0x04)), // canonicalizes to KeyCode::A
        Just(KeyCode::Raw(0xE1)), // canonicalizes to KeyCode::Shift
        Just(KeyCode::Raw(0x99)), // remains KeyCode::Raw(0x99)
    ]
}

fn button_strategy() -> impl Strategy<Value = MouseButton> {
    prop_oneof![
        Just(MouseButton::Left),
        Just(MouseButton::Right),
        Just(MouseButton::Middle),
        Just(MouseButton::Back),
        Just(MouseButton::Forward),
    ]
}

fn finite_coord_strategy() -> impl Strategy<Value = f64> {
    (-2000i32..=4000i32).prop_map(|v| f64::from(v) * 0.5)
}

fn non_finite_coord_strategy() -> impl Strategy<Value = (f64, f64)> {
    prop_oneof![
        Just((f64::NAN, 100.0)),
        Just((100.0, f64::NAN)),
        Just((f64::INFINITY, 0.0)),
        Just((0.0, f64::NEG_INFINITY)),
        Just((f64::NAN, f64::INFINITY)),
    ]
}

fn action_strategy() -> impl Strategy<Value = Action> {
    prop_oneof![
        4 => key_strategy().prop_map(Action::KeyDown),
        3 => key_strategy().prop_map(Action::KeyUp),
        2 => (finite_coord_strategy(), finite_coord_strategy())
            .prop_map(|(x, y)| Action::MouseMove { x, y }),
        1 => (-100i32..=100i32, -100i32..=100i32)
            .prop_map(|(dx, dy)| Action::MouseMoveRelative { dx, dy }),
        2 => (
            button_strategy(),
            finite_coord_strategy(),
            finite_coord_strategy(),
            0u32..=3u32,
        )
            .prop_map(|(button, x, y, click_count)| Action::MouseDown {
                button,
                x,
                y,
                click_count,
            }),
        2 => (
            button_strategy(),
            finite_coord_strategy(),
            finite_coord_strategy(),
        )
            .prop_map(|(button, x, y)| Action::MouseUp { button, x, y }),
        1 => (-50i32..=50i32, -50i32..=50i32, proptest::bool::ANY).prop_map(|(dx, dy, px)| {
            Action::Scroll {
                dx,
                dy,
                unit: if px {
                    ScrollUnit::Pixel
                } else {
                    ScrollUnit::Line
                },
            }
        }),
        1 => "[a-zA-Z0-9 _-]{0,16}".prop_map(Action::TypeText),
        1 => non_finite_coord_strategy().prop_map(|(x, y)| Action::InvalidMove { x, y }),
        1 => (button_strategy(), non_finite_coord_strategy())
            .prop_map(|(button, (x, y))| Action::InvalidMouseDown { button, x, y }),
        1 => (button_strategy(), non_finite_coord_strategy())
            .prop_map(|(button, (x, y))| Action::InvalidMouseUp { button, x, y }),
        3 => (0u64..=4_500u64).prop_map(Action::AdvanceMs),
        3 => Just(Action::SweepStuck),
        1 => Just(Action::ReleaseAll),
        1 => proptest::bool::ANY.prop_map(Action::ToggleFault),
    ]
}

struct SessionModel {
    stuck_timeout_ms: u64,
    held_keys: HashMap<KeyCode, u64>,
    held_buttons: HashMap<MouseButton, u64>,
    last_pos: (f64, f64),
    fail_events: bool,
    expected_events: Vec<RecordedInputEvent>,
    focus_steals: usize,
}

impl SessionModel {
    fn new(stuck_timeout_ms: u64) -> Self {
        Self {
            stuck_timeout_ms,
            held_keys: HashMap::new(),
            held_buttons: HashMap::new(),
            last_pos: (0.0, 0.0),
            fail_events: false,
            expected_events: Vec::new(),
            focus_steals: 0,
        }
    }
}

fn assert_events_multiset_eq(
    actual: &[RecordedInputEvent],
    expected: &[RecordedInputEvent],
) -> Result<(), TestCaseError> {
    let mut actual_sorted: Vec<String> = actual.iter().map(|ev| format!("{ev:?}")).collect();
    let mut expected_sorted: Vec<String> = expected.iter().map(|ev| format!("{ev:?}")).collect();
    actual_sorted.sort();
    expected_sorted.sort();
    prop_assert_eq!(actual_sorted, expected_sorted);
    Ok(())
}

fn verify_sequence(actions: Vec<Action>, drop_with_sweep: bool) -> Result<(), TestCaseError> {
    #[cfg(feature = "ax")]
    let mock_os = {
        let m = MockOs::new();
        m.set_focused_pid(Some(4242));
        m
    };

    let backend = MockInputBackend::new();
    let clock = Arc::new(FakeClock::new(10_000, 1_000));
    let timeout_ms = DEFAULT_STUCK_KEY_TIMEOUT_MS;

    let mut session = InputSession::open(
        backend.clone(),
        Arc::clone(&clock),
        ForegroundFocusConsent::acknowledge_focus_steal(),
        timeout_ms,
    )
    .map_err(|e| TestCaseError::fail(format!("open failed: {e}")))?;

    let mut model = SessionModel::new(timeout_ms);

    for action in actions {
        let prev_len = model.expected_events.len();
        let is_burst = matches!(action, Action::SweepStuck | Action::ReleaseAll);
        match action {
            Action::KeyDown(raw_key) => {
                let key = canonicalize_key_model(raw_key);
                let res = session.send_event(InputEvent::KeyDown(raw_key));
                if model.fail_events {
                    prop_assert!(res.is_err());
                } else {
                    prop_assert!(res.is_ok());
                    model.held_keys.entry(key).or_insert(clock.now_ms());
                    model.expected_events.push(RecordedInputEvent::KeyDown(key));
                }
            }
            Action::KeyUp(raw_key) => {
                let key = canonicalize_key_model(raw_key);
                let res = session.send_event(InputEvent::KeyUp(raw_key));
                if model.fail_events {
                    prop_assert!(res.is_err());
                } else {
                    prop_assert!(res.is_ok());
                    model.held_keys.remove(&key);
                    model.expected_events.push(RecordedInputEvent::KeyUp(key));
                }
            }
            Action::MouseMove { x, y } => {
                let res = session.send_event(InputEvent::MouseMove { x, y });
                if model.fail_events {
                    prop_assert!(res.is_err());
                } else {
                    prop_assert!(res.is_ok());
                    model.last_pos = (x, y);
                    if !model.held_buttons.is_empty() {
                        let now = clock.now_ms();
                        for ts in model.held_buttons.values_mut() {
                            *ts = now;
                        }
                    }
                    model
                        .expected_events
                        .push(RecordedInputEvent::MouseMove { x, y });
                }
            }
            Action::MouseMoveRelative { dx, dy } => {
                let res = session.send_event(InputEvent::MouseMoveRelative { dx, dy });
                if model.fail_events {
                    prop_assert!(res.is_err());
                } else {
                    prop_assert!(res.is_ok());
                    let cur = backend
                        .cursor_position()
                        .map_err(|e| TestCaseError::fail(format!("cursor_position: {e}")))?;
                    model.last_pos = (cur.x(), cur.y());
                    if !model.held_buttons.is_empty() {
                        let now = clock.now_ms();
                        for ts in model.held_buttons.values_mut() {
                            *ts = now;
                        }
                    }
                    model
                        .expected_events
                        .push(RecordedInputEvent::MouseMoveRelative { dx, dy });
                }
            }
            Action::MouseDown {
                button,
                x,
                y,
                click_count,
            } => {
                let res = session.send_event(InputEvent::MouseDown {
                    button,
                    x,
                    y,
                    click_count,
                });
                if model.fail_events {
                    prop_assert!(res.is_err());
                } else {
                    prop_assert!(res.is_ok());
                    model.last_pos = (x, y);
                    model.held_buttons.entry(button).or_insert(clock.now_ms());
                    model.expected_events.push(RecordedInputEvent::MouseDown {
                        button,
                        x,
                        y,
                        click_count: click_count.max(1),
                    });
                }
            }
            Action::MouseUp { button, x, y } => {
                let res = session.send_event(InputEvent::MouseUp { button, x, y });
                if model.fail_events {
                    prop_assert!(res.is_err());
                } else {
                    prop_assert!(res.is_ok());
                    model.last_pos = (x, y);
                    model.held_buttons.remove(&button);
                    model
                        .expected_events
                        .push(RecordedInputEvent::MouseUp { button, x, y });
                }
            }
            Action::Scroll { dx, dy, unit } => {
                let res = session.send_event(InputEvent::Scroll { dx, dy, unit });
                if model.fail_events {
                    prop_assert!(res.is_err());
                } else {
                    prop_assert!(res.is_ok());
                    model
                        .expected_events
                        .push(RecordedInputEvent::Scroll { dx, dy, unit });
                }
            }
            Action::TypeText(text) => {
                let res = session.send_event(InputEvent::TypeText(text.clone()));
                if model.fail_events {
                    prop_assert!(res.is_err());
                } else {
                    prop_assert!(res.is_ok());
                    model
                        .expected_events
                        .push(RecordedInputEvent::TypeText(text));
                }
            }
            Action::InvalidMove { x, y } => {
                let res = session.mouse_move(x, y);
                prop_assert!(matches!(res, Err(ref e) if e.kind() == OsErrorKind::InvalidInput));
            }
            Action::InvalidMouseDown { button, x, y } => {
                let res = session.mouse_down(button, x, y);
                prop_assert!(matches!(res, Err(ref e) if e.kind() == OsErrorKind::InvalidInput));
            }
            Action::InvalidMouseUp { button, x, y } => {
                let res = session.mouse_up(button, x, y);
                prop_assert!(matches!(res, Err(ref e) if e.kind() == OsErrorKind::InvalidInput));
            }
            Action::AdvanceMs(dt) => {
                clock.advance_ms(dt);
            }
            Action::SweepStuck => {
                let now = clock.now_ms();
                let swept = session.sweep_stuck();
                let released_keys = swept.keys();
                let released_buttons = swept.buttons();
                if model.fail_events {
                    prop_assert!(released_keys.is_empty());
                    prop_assert!(released_buttons.is_empty());
                } else {
                    let expected_expired_keys: Vec<KeyCode> = model
                        .held_keys
                        .iter()
                        .filter_map(|(k, &ts)| {
                            (now.saturating_sub(ts) >= model.stuck_timeout_ms).then_some(*k)
                        })
                        .collect();
                    prop_assert_eq!(released_keys.len(), expected_expired_keys.len());
                    for k in released_keys {
                        prop_assert!(expected_expired_keys.contains(k));
                        model.held_keys.remove(k);
                        model.expected_events.push(RecordedInputEvent::KeyUp(*k));
                    }

                    let expected_expired_buttons: Vec<MouseButton> = model
                        .held_buttons
                        .iter()
                        .filter_map(|(b, &ts)| {
                            (now.saturating_sub(ts) >= model.stuck_timeout_ms).then_some(*b)
                        })
                        .collect();
                    prop_assert_eq!(released_buttons.len(), expected_expired_buttons.len());
                    let (lx, ly) = model.last_pos;
                    for b in released_buttons {
                        prop_assert!(expected_expired_buttons.contains(b));
                        model.held_buttons.remove(b);
                        model.expected_events.push(RecordedInputEvent::MouseUp {
                            button: *b,
                            x: lx,
                            y: ly,
                        });
                    }
                }
            }
            Action::ReleaseAll => {
                session.release_all();
                if !model.fail_events {
                    for k in model.held_keys.keys().copied() {
                        model.expected_events.push(RecordedInputEvent::KeyUp(k));
                    }
                    let (lx, ly) = model.last_pos;
                    for b in model.held_buttons.keys().copied() {
                        model.expected_events.push(RecordedInputEvent::MouseUp {
                            button: b,
                            x: lx,
                            y: ly,
                        });
                    }
                }
                model.held_keys.clear();
                model.held_buttons.clear();
            }
            Action::ToggleFault(fail) => {
                backend.set_fail_events(fail);
                model.fail_events = fail;
            }
        }

        prop_assert_eq!(session.held_key_count(), model.held_keys.len());
        prop_assert_eq!(session.held_button_count(), model.held_buttons.len());

        let all_so_far = backend.events();
        let actual_step = all_so_far
            .get(prev_len..)
            .ok_or_else(|| TestCaseError::fail("backend events shorter than prev_len"))?;
        let expected_step = model
            .expected_events
            .get(prev_len..)
            .ok_or_else(|| TestCaseError::fail("expected events shorter than prev_len"))?;
        if is_burst {
            assert_events_multiset_eq(actual_step, expected_step)?;
        } else {
            prop_assert_eq!(actual_step, expected_step);
        }

        // MockInputBackend never touches OS window focus; MockOs stays undisturbed.
        #[cfg(feature = "ax")]
        if mock_os.focused_app_pid().ok() != Some(Some(4242)) || !mock_os.action_log().is_empty() {
            model.focus_steals += 1;
        }
        prop_assert_eq!(model.focus_steals, 0);
    }

    if drop_with_sweep {
        clock.advance_ms(DEFAULT_STUCK_KEY_TIMEOUT_MS);
        backend.set_fail_events(false);
        model.fail_events = false;
        let swept = session.sweep_stuck();
        let rk = swept.keys();
        let rb = swept.buttons();
        prop_assert_eq!(rk.len(), model.held_keys.len());
        prop_assert_eq!(rb.len(), model.held_buttons.len());
        for k in rk {
            model.held_keys.remove(k);
            model.expected_events.push(RecordedInputEvent::KeyUp(*k));
        }
        let (lx, ly) = model.last_pos;
        for b in rb {
            model.held_buttons.remove(b);
            model.expected_events.push(RecordedInputEvent::MouseUp {
                button: *b,
                x: lx,
                y: ly,
            });
        }
    }

    // Clear fault before Drop so RAII release_all() succeeds deterministically.
    backend.set_fail_events(false);
    let expected_drop_keys = model.held_keys.clone();
    let expected_drop_buttons = model.held_buttons.clone();
    let drop_pos = model.last_pos;
    let pre_drop_len = backend.events().len();

    drop(session);

    let all_events = backend.events();
    let post_drop_events = all_events
        .get(pre_drop_len..)
        .ok_or_else(|| TestCaseError::fail("events shrank across drop"))?;

    // Every key held at drop time must have been released by RAII Drop.
    let mut released_key_counts: BTreeMap<String, usize> = BTreeMap::new();
    for ev in post_drop_events {
        if let RecordedInputEvent::KeyUp(k) = ev {
            *released_key_counts.entry(format!("{k:?}")).or_insert(0) += 1;
        }
    }
    prop_assert_eq!(released_key_counts.len(), expected_drop_keys.len());
    for k in expected_drop_keys.keys() {
        let count = released_key_counts
            .get(&format!("{k:?}"))
            .copied()
            .unwrap_or(0);
        prop_assert_eq!(count, 1);
    }

    // Every button held at drop time must have been released at last_pos by RAII Drop.
    let mut released_btn_counts: BTreeMap<String, usize> = BTreeMap::new();
    for ev in post_drop_events {
        if let RecordedInputEvent::MouseUp { button, x, y } = ev {
            prop_assert_eq!((*x, *y), drop_pos);
            *released_btn_counts
                .entry(format!("{button:?}"))
                .or_insert(0) += 1;
        }
    }
    prop_assert_eq!(released_btn_counts.len(), expected_drop_buttons.len());
    for b in expected_drop_buttons.keys() {
        let count = released_btn_counts
            .get(&format!("{b:?}"))
            .copied()
            .unwrap_or(0);
        prop_assert_eq!(count, 1);
    }

    // Every pre-drop event count must match (each step and burst was verified above).
    let pre_drop_events = all_events
        .get(..pre_drop_len)
        .ok_or_else(|| TestCaseError::fail("pre_drop_len out of bounds"))?;
    prop_assert_eq!(pre_drop_events.len(), model.expected_events.len());

    #[cfg(feature = "ax")]
    {
        prop_assert_eq!(mock_os.focused_app_pid().ok(), Some(Some(4242)));
        prop_assert!(mock_os.action_log().is_empty());
    }

    Ok(())
}

#[test]
fn proptest_input_session_state_machine() {
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 256,
        ..ProptestConfig::default()
    });
    let strategy = (vec(action_strategy(), 1..=64), proptest::bool::ANY);
    let res = runner.run(&strategy, |(actions, drop_with_sweep)| {
        verify_sequence(actions, drop_with_sweep)
    });
    assert!(res.is_ok(), "proptest failed: {res:?}");
}

#[test]
fn proptest_input_session_stuck_key_3s_exact_boundary() {
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 128,
        ..ProptestConfig::default()
    });
    let strategy = (key_strategy(), button_strategy(), 0u64..=6_000u64);
    let res = runner.run(&strategy, |(raw_key, button, advance_ms)| {
        let key = canonicalize_key_model(raw_key);
        let backend = MockInputBackend::new();
        let clock = Arc::new(FakeClock::new(500, 100));
        let mut session = InputSession::open(
            backend.clone(),
            Arc::clone(&clock),
            ForegroundFocusConsent::acknowledge_focus_steal(),
            DEFAULT_STUCK_KEY_TIMEOUT_MS,
        )
        .map_err(|e| TestCaseError::fail(format!("open failed: {e}")))?;

        prop_assert_eq!(session.stuck_timeout_ms(), 3_000);
        session
            .key_down(raw_key)
            .map_err(|e| TestCaseError::fail(format!("key_down: {e}")))?;
        session
            .mouse_down(button, 12.5, 34.5)
            .map_err(|e| TestCaseError::fail(format!("mouse_down: {e}")))?;

        clock.advance_ms(advance_ms);
        let swept = session.sweep_stuck();
        let rk = swept.keys();
        let rb = swept.buttons();
        if advance_ms >= DEFAULT_STUCK_KEY_TIMEOUT_MS {
            prop_assert_eq!(rk, &[key]);
            prop_assert_eq!(rb, &[button]);
            prop_assert_eq!(session.held_key_count(), 0);
            prop_assert_eq!(session.held_button_count(), 0);
        } else {
            prop_assert!(rk.is_empty());
            prop_assert!(rb.is_empty());
            prop_assert_eq!(session.held_key_count(), 1);
            prop_assert_eq!(session.held_button_count(), 1);
        }

        drop(session);
        let events = backend.events();
        let key_ups = events
            .iter()
            .filter(|e| **e == RecordedInputEvent::KeyUp(key))
            .count();
        let mouse_ups = events
            .iter()
            .filter(|e| {
                **e == RecordedInputEvent::MouseUp {
                    button,
                    x: 12.5,
                    y: 34.5,
                }
            })
            .count();
        prop_assert_eq!(key_ups, 1);
        prop_assert_eq!(mouse_ups, 1);
        Ok(())
    });
    assert!(res.is_ok(), "proptest boundary failed: {res:?}");
}
