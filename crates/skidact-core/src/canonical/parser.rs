use std::borrow::Cow;

use super::{JsonVal, MAX_JSON_DEPTH, MAX_SAFE_INT, StrictJsonError, StrictJsonErrorKind};

fn err(msg: &str) -> StrictJsonError {
    StrictJsonError::with_detail(StrictJsonErrorKind::InvalidJson, msg.into())
}

fn has_nonzero_significand(text: &str) -> bool {
    text.bytes()
        .take_while(|&b| b != b'e' && b != b'E')
        .any(|b| matches!(b, b'1'..=b'9'))
}

pub(super) struct Parser<'a> {
    raw: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    pub(super) fn new(raw: &'a str) -> Self {
        Self {
            raw,
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    pub(super) fn is_eof(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    pub(super) fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), StrictJsonError> {
        let end = self.pos.saturating_add(expected.len());
        if self.bytes.get(self.pos..end) == Some(expected) {
            self.pos = end;
            Ok(())
        } else {
            Err(err("unexpected token"))
        }
    }

    pub(super) fn parse_value(&mut self, depth: usize) -> Result<JsonVal<'a>, StrictJsonError> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonVal::Null)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b'[') => self.parse_array(depth),
            Some(b'{') => self.parse_object(depth),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(err("unexpected character")),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, StrictJsonError> {
        let mut val = 0u16;
        for _ in 0..4 {
            let b = self
                .next_byte()
                .ok_or_else(|| err("truncated unicode escape"))?;
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(err("invalid hex escape")),
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<Cow<'a, str>, StrictJsonError> {
        if self.next_byte() != Some(b'"') {
            return Err(err("expected '\"'"));
        }
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                let s = self
                    .raw
                    .get(start..self.pos)
                    .ok_or_else(|| err("invalid utf8"))?;
                self.pos += 1;
                return Ok(Cow::Borrowed(s));
            }
            if b == b'\\' || !(0x20..0x80).contains(&b) {
                break;
            }
            self.pos += 1;
        }
        let mut out = self
            .raw
            .get(start..self.pos)
            .ok_or_else(|| err("invalid utf8"))?
            .to_owned();
        loop {
            let b = self.next_byte().ok_or_else(|| err("unterminated string"))?;
            match b {
                b'"' => return Ok(Cow::Owned(out)),
                b'\\' => {
                    let esc = self.next_byte().ok_or_else(|| err("unterminated escape"))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let cp = if (0xD800..=0xDBFF).contains(&code) {
                                self.expect_bytes(b"\\u")?;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(err("invalid surrogate pair"));
                                }
                                0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00)
                            } else {
                                u32::from(code)
                            };
                            let ch = char::from_u32(cp).ok_or_else(|| err("invalid codepoint"))?;
                            out.push(ch);
                        }
                        _ => return Err(err("invalid escape")),
                    }
                }
                0x00..=0x1F => return Err(err("unescaped control character")),
                _ if b < 0x80 => out.push(char::from(b)),
                _ => {
                    let start = self.pos - 1;
                    let ch = self
                        .raw
                        .get(start..)
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| err("invalid utf8"))?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
    }

    fn eat_digits(&mut self) -> bool {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos > start
    }

    fn parse_number(&mut self) -> Result<JsonVal<'a>, StrictJsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(err("leading zero"));
                }
            }
            Some(b'1'..=b'9') => {
                self.eat_digits();
            }
            _ => return Err(err("invalid number")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !self.eat_digits() {
                return Err(err("invalid fraction"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.eat_digits() {
                return Err(err("invalid exponent"));
            }
        }
        let text = self
            .raw
            .get(start..self.pos)
            .ok_or_else(|| err("number slice"))?;
        if is_float {
            let f: f64 = text
                .parse()
                .map_err(|_| StrictJsonError::new(StrictJsonErrorKind::UnsafeNumber))?;
            if !f.is_finite() || f.abs() > MAX_SAFE_INT as f64 {
                return Err(StrictJsonError::new(StrictJsonErrorKind::UnsafeNumber));
            }
            if f == 0.0 {
                if has_nonzero_significand(text) {
                    return Err(StrictJsonError::new(StrictJsonErrorKind::UnsafeNumber));
                }
                return Ok(JsonVal::Int(0));
            }
            if f.fract() == 0.0 {
                return Ok(JsonVal::Int(f as i64));
            }
            Ok(JsonVal::Float(f))
        } else {
            let i: i64 = text
                .parse()
                .map_err(|_| StrictJsonError::new(StrictJsonErrorKind::UnsafeNumber))?;
            if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
                return Err(StrictJsonError::new(StrictJsonErrorKind::UnsafeNumber));
            }
            Ok(JsonVal::Int(i))
        }
    }

    fn enter_container(&mut self, depth: usize) -> Result<(), StrictJsonError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(StrictJsonError::new(StrictJsonErrorKind::DepthExceeded));
        }
        self.pos += 1;
        self.skip_ws();
        Ok(())
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal<'a>, StrictJsonError> {
        self.enter_container(depth)?;
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(out));
        }
        loop {
            out.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonVal::Arr(out)),
                _ => return Err(err("expected ',' or ']'")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal<'a>, StrictJsonError> {
        self.enter_container(depth)?;
        let mut out = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(out));
        }
        loop {
            self.skip_ws();
            let k = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(err("expected ':'"));
            }
            let v = self.parse_value(depth + 1)?;
            out.push((k, v));
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => {
                    out.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
                    for pair in out.windows(2) {
                        if let [a, b] = pair
                            && a.0 == b.0
                        {
                            return Err(StrictJsonError::with_detail(
                                StrictJsonErrorKind::DuplicateKey,
                                a.0.to_string(),
                            ));
                        }
                    }
                    return Ok(JsonVal::Obj(out));
                }
                _ => return Err(err("expected ',' or '}'")),
            }
        }
    }
}
