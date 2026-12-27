use std::fmt::Write as _;

use super::JsonVal;

pub(super) fn write_canonical(val: &JsonVal<'_>, out: &mut String) {
    match val {
        JsonVal::Null => out.push_str("null"),
        JsonVal::Bool(true) => out.push_str("true"),
        JsonVal::Bool(false) => out.push_str("false"),
        JsonVal::Int(i) => {
            let _ = write!(out, "{i}");
        }
        JsonVal::Float(f) => format_es_number(*f, out),
        JsonVal::Str(s) => write_escaped_str(s, out),
        JsonVal::Arr(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        JsonVal::Obj(entries) => {
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_escaped_str(k, out);
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
    }
}

fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    if s.bytes().all(|b| b >= 0x20 && b != b'"' && b != b'\\') {
        out.push_str(s);
        out.push('"');
        return;
    }
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Formats a finite `f64` per ECMAScript `Number.prototype.toString` (RFC 8785 §3.2.2.3).
pub(super) fn format_es_number(mut n: f64, out: &mut String) {
    if n == 0.0 {
        out.push('0');
        return;
    }
    if n < 0.0 {
        out.push('-');
        n = -n;
    }
    let (mut digits, exp) = super::float_es::schubfach_f64(n);
    let mut buf = [b'0'; 20];
    let mut pos = buf.len();
    while digits > 0 && pos > 0 {
        pos -= 1;
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0' + (digits % 10) as u8;
        }
        digits /= 10;
    }
    let sig = core::str::from_utf8(buf.get(pos..).unwrap_or(b"0")).unwrap_or("0");
    let k = sig.len() as i32;
    if k <= exp && exp <= 21 {
        out.push_str(sig);
        for _ in 0..(exp - k) {
            out.push('0');
        }
    } else if 0 < exp && exp <= 21 {
        let split = exp as usize;
        if let (Some(int_part), Some(frac_part)) = (sig.get(..split), sig.get(split..)) {
            out.push_str(int_part);
            out.push('.');
            out.push_str(frac_part);
        }
    } else if -6 < exp && exp <= 0 {
        out.push_str("0.");
        for _ in 0..(-exp) {
            out.push('0');
        }
        out.push_str(sig);
    } else {
        if k == 1 {
            out.push_str(sig);
        } else if let (Some(head), Some(tail)) = (sig.get(..1), sig.get(1..)) {
            out.push_str(head);
            out.push('.');
            out.push_str(tail);
        }
        let e = exp - 1;
        let sign = if e >= 0 { '+' } else { '-' };
        let _ = write!(out, "e{sign}{}", e.unsigned_abs());
    }
}
