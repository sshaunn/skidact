use crate::auth::{AuthError, NodeId, NodeKeypair, RevocationSet};

pub const TICKET_MAGIC: [u8; 4] = *b"SKTK";
pub const TICKET_VERSION: u8 = 2;
pub const MAX_TICKET_BYTES: usize = 4096;
const MAX_PATTERNS: usize = 32;
pub const MAX_TOPIC_LEN: usize = 68;
pub const FLAG_ONE_TIME: u8 = 0x01;
const MAX_TTL_S: u64 = 86_400;
pub(crate) const MAX_CLOCK_SKEW_S: u64 = 30;
const DOMAIN_PREFIX: &[u8] = b"skidact.ticket.v2\0";

/// Validates an exact topic/service string (ASCII alphanumeric or `.` / `-` / `_`, `1..=68`).
pub fn validate_topic_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TOPIC_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Decoded but unauthenticated binary ticket. Cannot authorize actions:
/// ```compile_fail
/// use skidact_core::auth::UnverifiedTicket;
/// fn misuse(t: UnverifiedTicket) -> bool { t.can_pub("a") }
/// ```
#[derive(Debug, Clone)]
pub struct UnverifiedTicket {
    body: Vec<u8>,
    flags: u8,
    issuer_pk: [u8; 32],
    subject_pk: [u8; 32],
    ticket_id: [u8; 16],
    iat_unix_s: u64,
    exp_unix_s: u64,
    allow_pub: Vec<String>,
    sig: [u8; 64],
}

#[derive(Debug, Clone)]
pub struct VerifiedTicket {
    ticket_id: [u8; 16],
    exp_unix_s: u64,
    allow_pub: Vec<String>,
}

impl VerifiedTicket {
    pub fn can_pub(&self, topic: &str) -> bool {
        self.allow_pub.iter().any(|p| p == topic)
    }
    pub fn expires_at_unix_s(&self) -> u64 {
        self.exp_unix_s
    }
    pub fn ticket_id(&self) -> [u8; 16] {
        self.ticket_id
    }
}

macro_rules! req {
    ($cond:expr, $err:expr) => {
        if !$cond {
            return Err($err);
        }
    };
}

impl UnverifiedTicket {
    pub fn issuer_pk(&self) -> [u8; 32] {
        self.issuer_pk
    }

    pub fn issue(
        issuer: &NodeKeypair,
        subject_pk: [u8; 32],
        ticket_id: [u8; 16],
        iat_unix_s: u64,
        exp_unix_s: u64,
        flags: u8,
        mut allow_pub: Vec<String>,
    ) -> Result<Vec<u8>, AuthError> {
        req!(
            (flags & !FLAG_ONE_TIME) == 0 && exp_unix_s > iat_unix_s,
            AuthError::BadFormat
        );
        req!(exp_unix_s - iat_unix_s <= MAX_TTL_S, AuthError::TtlExceeded);
        allow_pub.sort();
        allow_pub.dedup();
        req!(allow_pub.len() <= MAX_PATTERNS, AuthError::TooManyPatterns);
        req!(
            allow_pub.iter().all(|p| validate_topic_name(p)),
            AuthError::InvalidPattern
        );
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&TICKET_MAGIC);
        out.extend_from_slice(&[TICKET_VERSION, flags, 0, 0]);
        out.extend_from_slice(&issuer.id().0);
        out.extend_from_slice(&subject_pk);
        out.extend_from_slice(&ticket_id);
        out.extend_from_slice(&iat_unix_s.to_le_bytes());
        out.extend_from_slice(&exp_unix_s.to_le_bytes());
        out.push(allow_pub.len() as u8);
        for p in &allow_pub {
            out.push(p.len() as u8);
            out.extend_from_slice(p.as_bytes());
        }
        let sig = issuer.sign(&[DOMAIN_PREFIX, &out].concat());
        out.extend_from_slice(&sig);
        req!(out.len() <= MAX_TICKET_BYTES, AuthError::BadFormat);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, AuthError> {
        req!(
            (169..=MAX_TICKET_BYTES).contains(&raw.len()),
            AuthError::BadFormat
        );
        let body = raw.get(..raw.len() - 64).ok_or(AuthError::BadFormat)?;
        let sig: [u8; 64] = take_arr(raw, raw.len() - 64)?;
        req!(
            body.get(0..4) == Some(&TICKET_MAGIC[..]),
            AuthError::BadFormat
        );
        let ver = *body.get(4).ok_or(AuthError::BadFormat)?;
        req!(ver == TICKET_VERSION, AuthError::UnsupportedVersion(ver));
        let flags = *body.get(5).ok_or(AuthError::BadFormat)?;
        req!(
            (flags & !FLAG_ONE_TIME) == 0 && body.get(6..8) == Some(&[0, 0][..]),
            AuthError::BadFormat
        );
        let pub_n = usize::from(*body.get(104).ok_or(AuthError::BadFormat)?);
        req!(pub_n <= MAX_PATTERNS, AuthError::TooManyPatterns);
        let mut off = 105usize;
        let allow_pub = parse_topics(body, &mut off, pub_n)?;
        req!(off == body.len(), AuthError::BadFormat);
        Ok(Self {
            body: body.to_vec(),
            flags,
            sig,
            allow_pub,
            issuer_pk: take_arr(body, 8)?,
            subject_pk: take_arr(body, 40)?,
            ticket_id: take_arr(body, 72)?,
            iat_unix_s: u64::from_le_bytes(take_arr(body, 88)?),
            exp_unix_s: u64::from_le_bytes(take_arr(body, 96)?),
        })
    }

    /// Returns the raw ticket flags bitmask (e.g., `FLAG_ONE_TIME`).
    pub fn flags(&self) -> u8 {
        self.flags
    }

    /// Verifies signature, binding, clock bounds, and replay cache.
    /// When `burn == true` and `FLAG_ONE_TIME` is set, records the burn in `revocations` (fsync-before-return).
    pub fn verify(
        &self,
        expected_issuer: &[u8; 32],
        expected_subject: &[u8; 32],
        now_unix_s: u64,
        require_one_time: bool,
        revocations: &RevocationSet,
        burn: bool,
    ) -> Result<VerifiedTicket, AuthError> {
        req!(&self.issuer_pk == expected_issuer, AuthError::WrongIssuer);
        req!(
            &self.subject_pk == expected_subject,
            AuthError::WrongSubject
        );
        req!(
            self.exp_unix_s > self.iat_unix_s && self.exp_unix_s - self.iat_unix_s <= MAX_TTL_S,
            AuthError::TtlExceeded
        );
        if require_one_time {
            req!((self.flags & FLAG_ONE_TIME) != 0, AuthError::PolicyDenied);
        }
        req!(
            !revocations.is_revoked(&self.ticket_id),
            AuthError::RevokedOrReplayed
        );
        let eff_now = now_unix_s.max(revocations.high_water_unix_s());
        req!(
            self.iat_unix_s <= eff_now.saturating_add(MAX_CLOCK_SKEW_S),
            AuthError::NotYetValid
        );
        req!(eff_now < self.exp_unix_s, AuthError::Expired);
        NodeId(self.issuer_pk).verify(&[DOMAIN_PREFIX, &self.body].concat(), &self.sig)?;
        if burn && (self.flags & FLAG_ONE_TIME) != 0 {
            revocations.record_burn(self.ticket_id, self.exp_unix_s, eff_now, MAX_CLOCK_SKEW_S)?;
        }
        Ok(VerifiedTicket {
            ticket_id: self.ticket_id,
            exp_unix_s: self.exp_unix_s,
            allow_pub: self.allow_pub.clone(),
        })
    }
}

fn take_arr<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N], AuthError> {
    buf.get(off..off + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(AuthError::BadFormat)
}

fn parse_topics(body: &[u8], off: &mut usize, count: usize) -> Result<Vec<String>, AuthError> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = usize::from(*body.get(*off).ok_or(AuthError::BadFormat)?);
        *off += 1;
        let raw = body.get(*off..*off + len).ok_or(AuthError::BadFormat)?;
        *off += len;
        let topic = core::str::from_utf8(raw)
            .map_err(|_| AuthError::InvalidPattern)?
            .to_string();
        req!(validate_topic_name(&topic), AuthError::InvalidPattern);
        req!(
            !out.last().is_some_and(|prev| prev >= &topic),
            AuthError::NonCanonicalOrder
        );
        out.push(topic);
    }
    Ok(out)
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    out
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>, AuthError> {
    let b = s.as_bytes();
    req!(b.len().is_multiple_of(2), AuthError::BadFormat);
    let mut out = Vec::with_capacity(b.len() / 2);
    for &[a, c] in b.as_chunks::<2>().0 {
        let hi = (a as char).to_digit(16).ok_or(AuthError::BadFormat)? as u8;
        let lo = (c as char).to_digit(16).ok_or(AuthError::BadFormat)? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}
