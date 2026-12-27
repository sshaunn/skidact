use super::*;

#[test]
fn scroll_and_implicit_uppercase() {
    assert_eq!(i32::MIN.unsigned_abs().min(32), 32);
    assert_eq!(
        lookup_keycode_in_map(38, 2, &[0x0061, 0], 0x0041).unwrap(),
        (38, true)
    );
}
