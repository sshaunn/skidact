use core::fmt;

use crate::auth::{AuthError, AuthErrorKind, NodeId, NodeKeypair, RevocationSet, TicketId};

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
#[must_use]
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
#[derive(Clone)]
pub struct UnverifiedTicket {
    body: Vec<u8>,
    flags: u8,
    issuer_id: NodeId,
    subject_id: NodeId,
    ticket_id: TicketId,
    iat_unix_s: u64,
    exp_unix_s: u64,
    allow_pub: Vec<String>,
    sig: [u8; 64],
}

impl fmt::Debug for UnverifiedTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnverifiedTicket")
            .field("issuer_id", &self.issuer_id)
            .field("subject_id", &self.subject_id)
            .field("ticket_id", &self.ticket_id)
            .field("flags", &self.flags)
            .field("iat_unix_s", &self.iat_unix_s)
            .field("exp_unix_s", &self.exp_unix_s)
            .field("allow_pub_len", &self.allow_pub.len())
            .finish_non_exhaustive()
    }
}

/// Cryptographically verified capability ticket.
#[derive(Debug, Clone)]
pub struct VerifiedTicket {
    ticket_id: TicketId,
    exp_unix_s: u64,
    allow_pub: Vec<String>,
}

impl VerifiedTicket {
    /// Returns `true` if `topic` is explicitly authorized by this ticket.
    #[must_use]
    pub fn can_pub(&self, topic: &str) -> bool {
        self.allow_pub.iter().any(|p| p == topic)
    }

    /// Returns the ticket expiration timestamp (Unix seconds).
    #[must_use]
    pub fn expires_at_unix_s(&self) -> u64 {
        self.exp_unix_s
    }

    /// Returns the opaque `TicketId`.
    #[must_use]
    pub fn ticket_id(&self) -> TicketId {
        self.ticket_id
    }
}

macro_rules! req {
    ($cond:expr, $kind:expr) => {
        if !$cond {
            return Err(AuthError::new($kind));
        }
    };
}

impl UnverifiedTicket {
    /// Returns the claimed issuer `NodeId` (unauthenticated until `verify` succeeds).
    #[must_use]
    pub fn issuer_id(&self) -> NodeId {
        self.issuer_id
    }

    /// Issues and signs a binary `SKTK v2` capability ticket.
    pub fn issue(
        issuer: &NodeKeypair,
        subject: NodeId,
        ticket_id: TicketId,
        iat_unix_s: u64,
        exp_unix_s: u64,
        flags: u8,
        mut allow_pub: Vec<String>,
    ) -> Result<Vec<u8>, AuthError> {
        req!(
            (flags & !FLAG_ONE_TIME) == 0 && exp_unix_s > iat_unix_s,
            AuthErrorKind::BadFormat
        );
        req!(
            exp_unix_s - iat_unix_s <= MAX_TTL_S,
            AuthErrorKind::TtlExceeded
        );
        allow_pub.sort();
        allow_pub.dedup();
        req!(
            allow_pub.len() <= MAX_PATTERNS,
            AuthErrorKind::TooManyPatterns
        );
        req!(
            allow_pub.iter().all(|p| validate_topic_name(p)),
            AuthErrorKind::InvalidPattern
        );
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&TICKET_MAGIC);
        out.extend_from_slice(&[TICKET_VERSION, flags, 0, 0]);
        out.extend_from_slice(issuer.id().as_bytes());
        out.extend_from_slice(subject.as_bytes());
        out.extend_from_slice(ticket_id.as_bytes());
        out.extend_from_slice(&iat_unix_s.to_le_bytes());
        out.extend_from_slice(&exp_unix_s.to_le_bytes());
        out.push(allow_pub.len() as u8);
        for p in &allow_pub {
            out.push(p.len() as u8);
            out.extend_from_slice(p.as_bytes());
        }
        let sig = issuer.sign(&[DOMAIN_PREFIX, &out].concat());
        out.extend_from_slice(&sig);
        req!(out.len() <= MAX_TICKET_BYTES, AuthErrorKind::BadFormat);
        Ok(out)
    }

    /// Decodes an unverified `SKTK v2` binary ticket without checking its signature.
    pub fn decode(raw: &[u8]) -> Result<Self, AuthError> {
        req!(
            (169..=MAX_TICKET_BYTES).contains(&raw.len()),
            AuthErrorKind::BadFormat
        );
        let body = raw
            .get(..raw.len() - 64)
            .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))?;
        let sig: [u8; 64] = take_arr(raw, raw.len() - 64)?;
        req!(
            body.get(0..4) == Some(&TICKET_MAGIC[..]),
            AuthErrorKind::BadFormat
        );
        let ver = *body
            .get(4)
            .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))?;
        if ver != TICKET_VERSION {
            return Err(AuthError::unsupported_version_err(ver));
        }
        let flags = *body
            .get(5)
            .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))?;
        req!(
            (flags & !FLAG_ONE_TIME) == 0 && body.get(6..8) == Some(&[0, 0][..]),
            AuthErrorKind::BadFormat
        );
        let pub_n = usize::from(
            *body
                .get(104)
                .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))?,
        );
        req!(pub_n <= MAX_PATTERNS, AuthErrorKind::TooManyPatterns);
        let mut off = 105usize;
        let allow_pub = parse_topics(body, &mut off, pub_n)?;
        req!(off == body.len(), AuthErrorKind::BadFormat);
        Ok(Self {
            body: body.to_vec(),
            flags,
            sig,
            allow_pub,
            issuer_id: NodeId::from_bytes(take_arr(body, 8)?),
            subject_id: NodeId::from_bytes(take_arr(body, 40)?),
            ticket_id: TicketId::from_bytes(take_arr(body, 72)?),
            iat_unix_s: u64::from_le_bytes(take_arr(body, 88)?),
            exp_unix_s: u64::from_le_bytes(take_arr(body, 96)?),
        })
    }

    /// Returns the raw ticket flags bitmask (e.g., `FLAG_ONE_TIME`).
    #[must_use]
    pub fn flags(&self) -> u8 {
        self.flags
    }

    /// Verifies signature, binding, clock bounds, and replay cache.
    /// When `burn == true` and `FLAG_ONE_TIME` is set, records the burn in `revocations` (fsync-before-return).
    pub fn verify(
        &self,
        expected_issuer: &NodeId,
        expected_subject: &NodeId,
        now_unix_s: u64,
        require_one_time: bool,
        revocations: &RevocationSet,
        burn: bool,
    ) -> Result<VerifiedTicket, AuthError> {
        req!(
            &self.issuer_id == expected_issuer,
            AuthErrorKind::WrongIssuer
        );
        req!(
            &self.subject_id == expected_subject,
            AuthErrorKind::WrongSubject
        );
        req!(
            self.exp_unix_s > self.iat_unix_s && self.exp_unix_s - self.iat_unix_s <= MAX_TTL_S,
            AuthErrorKind::TtlExceeded
        );
        if require_one_time {
            req!(
                (self.flags & FLAG_ONE_TIME) != 0,
                AuthErrorKind::PolicyDenied
            );
        }
        req!(
            !revocations.is_revoked(&self.ticket_id),
            AuthErrorKind::RevokedOrReplayed
        );
        let eff_now = now_unix_s.max(revocations.high_water_unix_s());
        req!(
            self.iat_unix_s <= eff_now.saturating_add(MAX_CLOCK_SKEW_S),
            AuthErrorKind::NotYetValid
        );
        req!(eff_now < self.exp_unix_s, AuthErrorKind::Expired);
        self.issuer_id
            .verify(&[DOMAIN_PREFIX, &self.body].concat(), &self.sig)?;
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
        .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))
}

fn parse_topics(body: &[u8], off: &mut usize, count: usize) -> Result<Vec<String>, AuthError> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = usize::from(
            *body
                .get(*off)
                .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))?,
        );
        *off += 1;
        let raw = body
            .get(*off..*off + len)
            .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))?;
        *off += len;
        let topic = core::str::from_utf8(raw)
            .map_err(|_| AuthError::new(AuthErrorKind::InvalidPattern))?
            .to_string();
        req!(validate_topic_name(&topic), AuthErrorKind::InvalidPattern);
        req!(
            !out.last().is_some_and(|prev| prev >= &topic),
            AuthErrorKind::NonCanonicalOrder
        );
        out.push(topic);
    }
    Ok(out)
}

/// Encodes `bytes` as lowercase hexadecimal.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// Decodes a lowercase or uppercase hexadecimal string into bytes.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, AuthError> {
    let b = s.as_bytes();
    req!(b.len().is_multiple_of(2), AuthErrorKind::BadFormat);
    let mut out = Vec::with_capacity(b.len() / 2);
    for &[a, c] in b.as_chunks::<2>().0 {
        let hi = (a as char)
            .to_digit(16)
            .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))? as u8;
        let lo = (c as char)
            .to_digit(16)
            .ok_or_else(|| AuthError::new(AuthErrorKind::BadFormat))? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}
