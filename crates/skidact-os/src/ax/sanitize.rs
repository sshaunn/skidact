const REDACTED: &str = "[REDACTED]";

fn is_sensitive_role(role: &str) -> bool {
    role == "AXSecureTextField" || role.to_ascii_lowercase().contains("password")
}

fn contains_pem_private_key(raw: &str) -> bool {
    raw.contains("BEGIN PRIVATE KEY")
        || raw.contains("BEGIN RSA PRIVATE KEY")
        || raw.contains("BEGIN EC PRIVATE KEY")
        || raw.contains("BEGIN OPENSSH PRIVATE KEY")
        || raw.contains("BEGIN DSA PRIVATE KEY")
        || raw.contains("BEGIN ENCRYPTED PRIVATE KEY")
}

fn strip_control_chars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if (ch as u32) < 0x20 && ch != '\n' && ch != '\t' {
            continue;
        }
        out.push(ch);
    }
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

fn match_secret_prefix(rest: &str) -> Option<usize> {
    if rest.starts_with("Bearer ") || rest.starts_with("bearer ") {
        let after_prefix = rest.get("Bearer ".len()..)?;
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
            return Some("Bearer ".len() + ws_len + token_len);
        }
        return None;
    }

    for prefix in ["sk-", "ghp_", "AKIA"] {
        if rest.starts_with(prefix) {
            let after = rest.get(prefix.len()..)?;
            let tail_len = after.bytes().take_while(|b| is_token_char(*b)).count();
            if tail_len > 0 {
                return Some(prefix.len() + tail_len);
            }
        }
    }
    None
}

fn redact_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    while idx < input.len() {
        let rest = match input.get(idx..) {
            Some(s) => s,
            None => break,
        };
        if let Some(span) = match_secret_prefix(rest) {
            out.push_str(REDACTED);
            idx = idx.saturating_add(span);
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            idx = idx.saturating_add(ch.len_utf8());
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
/// and `sk-`/`ghp_`/`AKIA`/`Bearer ` tokens, strips ASCII control characters
/// (`< 0x20` except `\n` and `\t`), and truncates safely on a UTF-8 boundary.
pub fn sanitize_text(role: &str, raw: &str, max_bytes: usize) -> String {
    if is_sensitive_role(role) || contains_pem_private_key(raw) {
        return truncate_utf8(REDACTED, max_bytes);
    }
    let stripped = strip_control_chars(raw);
    let redacted = redact_tokens(&stripped);
    truncate_utf8(&redacted, max_bytes)
}
