const REDACTED: &str = "[REDACTED]";

fn is_sensitive_role(role: &str) -> bool {
    role == "AXSecureTextField" || role.to_ascii_lowercase().contains("password")
}

fn contains_pem_private_key(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("begin private key")
        || lower.contains("begin rsa private key")
        || lower.contains("begin ec private key")
        || lower.contains("begin openssh private key")
        || lower.contains("begin dsa private key")
        || lower.contains("begin encrypted private key")
}

fn is_disallowed_control_or_bidi(ch: char) -> bool {
    let code = ch as u32;
    (code < 0x20 && ch != '\n' && ch != '\t')
        || code == 0x7F
        || (0x0080..=0x009F).contains(&code)
        || (0x202A..=0x202E).contains(&code)
        || (0x2066..=0x2069).contains(&code)
        || matches!(code, 0x200E | 0x200F | 0x061C)
}

fn strip_control_chars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_disallowed_control_or_bidi(ch) {
            continue;
        }
        out.push(ch);
    }
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

fn match_secret_prefix(rest: &str, prev_is_alnum: bool) -> Option<usize> {
    if prev_is_alnum {
        return None;
    }
    if rest.len() >= 7 {
        let head = rest.get(..6);
        let sep = rest.as_bytes().get(6).copied();
        if head.is_some_and(|h| h.eq_ignore_ascii_case("bearer"))
            && matches!(sep, Some(b' ' | b'\t'))
        {
            let after_prefix = rest.get(7..)?;
            let ws_len = after_prefix
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count();
            let token_len = after_prefix
                .get(ws_len..)?
                .bytes()
                .take_while(|b| is_token_char(*b))
                .count();
            if token_len > 0 {
                return Some(7 + ws_len + token_len);
            }
            return None;
        }
    }

    for prefix in ["sk-", "ghp_", "AKIA", "xoxb-", "xoxp-", "glpat-"] {
        if rest.starts_with(prefix) {
            let after = rest.get(prefix.len()..)?;
            let tail_len = after.bytes().take_while(|b| is_token_char(*b)).count();
            if tail_len >= 12 {
                return Some(prefix.len() + tail_len);
            }
        }
    }
    if rest.starts_with("skinv") {
        let after_ver = rest.get(5..)?;
        let digits_len = after_ver.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len > 0 && after_ver.as_bytes().get(digits_len) == Some(&b'_') {
            let token_start = 5 + digits_len + 1;
            let tail_len = rest
                .get(token_start..)?
                .bytes()
                .take_while(|b| is_token_char(*b))
                .count();
            if tail_len >= 12 {
                return Some(token_start + tail_len);
            }
        }
    }
    None
}

fn redact_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    let mut prev_char: Option<char> = None;
    while idx < input.len() {
        let rest = match input.get(idx..) {
            Some(s) => s,
            None => break,
        };
        let prev_is_alnum = prev_char.is_some_and(char::is_alphanumeric);
        if let Some(span) = match_secret_prefix(rest, prev_is_alnum) {
            out.push_str(REDACTED);
            idx = idx.saturating_add(span);
            prev_char = Some(']');
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            idx = idx.saturating_add(ch.len_utf8());
            prev_char = Some(ch);
        } else {
            break;
        }
    }
    out
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = 0;
    for (idx, ch) in s.char_indices() {
        let next = idx.saturating_add(ch.len_utf8());
        if next > max_bytes {
            break;
        }
        end = next;
    }
    s.get(..end).unwrap_or("").to_string()
}

/// Redacts sensitive roles (`AXSecureTextField` / Password), PEM private keys,
/// and `sk-`/`ghp_`/`AKIA`/`Bearer ` tokens, strips ASCII/C1 control characters
/// and BiDi overrides/isolates first, and truncates safely on a UTF-8 boundary.
pub fn sanitize_text(role: &str, raw: &str, max_bytes: usize) -> String {
    if is_sensitive_role(role) {
        return truncate_utf8(REDACTED, max_bytes);
    }
    let stripped = strip_control_chars(raw);
    if contains_pem_private_key(&stripped) {
        return truncate_utf8(REDACTED, max_bytes);
    }
    let redacted = redact_tokens(&stripped);
    truncate_utf8(&redacted, max_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_skinv_invites_without_false_positives() {
        let s2 = sanitize_text("AXTextField", "invite skinv2_abcdefghijkl123456 ok", 256);
        assert_eq!(s2, "invite [REDACTED] ok");

        let s10 = sanitize_text("AXTextField", "skinv10_ABCDEFGHIJKL", 256);
        assert_eq!(s10, "[REDACTED]");

        let safe = sanitize_text("AXTextField", "skinvalue_abcdefghijkl skinv2_short", 256);
        assert_eq!(safe, "skinvalue_abcdefghijkl skinv2_short");
    }
}
