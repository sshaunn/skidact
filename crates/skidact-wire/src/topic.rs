/// Maximum UTF-8 byte length of a topic name or pattern.
pub const MAX_TOPIC_LEN: usize = 64;

/// Returns true if `topic` is `1..=64` ASCII bytes of `[a-z0-9._-]` with non-empty `.` segments.
pub fn validate_topic_name(topic: &str) -> bool {
    let b = topic.as_bytes();
    if b.is_empty() || b.len() > MAX_TOPIC_LEN {
        return false;
    }
    let mut seg_len = 0usize;
    for &ch in b {
        if ch == b'.' {
            if seg_len == 0 {
                return false;
            }
            seg_len = 0;
        } else if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == b'_' || ch == b'-' {
            seg_len += 1;
        } else {
            return false;
        }
    }
    seg_len > 0
}

/// Validates a ticket authorization pattern: `"*"`, exact topic, or `<valid_topic>.*`.
pub fn validate_pattern(pat: &str) -> bool {
    if pat == "*" {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix(".*") {
        return pat.len() <= MAX_TOPIC_LEN && validate_topic_name(prefix);
    }
    validate_topic_name(pat)
}

/// Segment-aware pattern matching. Assumes `pat` is validated; verifies `topic` is valid.
/// `"act.*"` matches `"act.click"` and `"act.mouse.click"`, NEVER `"act"` or `"action"`.
pub fn topic_matches(pat: &str, topic: &str) -> bool {
    if !validate_topic_name(topic) || !validate_pattern(pat) {
        return false;
    }
    if pat == "*" {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix(".*") {
        return topic.len() > prefix.len() + 1
            && topic.as_bytes().get(prefix.len()) == Some(&b'.')
            && topic.starts_with(prefix);
    }
    pat == topic
}
