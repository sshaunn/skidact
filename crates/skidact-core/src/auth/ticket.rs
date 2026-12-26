use core::fmt;

use crate::SecretBytes;
use crate::auth::{
    AuthError, AuthErrorKind, NodeId, NodeKeypair, RevocationSet, TicketId, take_arr, take_u8,
};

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

/// Policy and replay-burn options for [`UnverifiedTicket::verify`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyOptions {
    require_one_time: bool,
    burn: bool,
}

impl VerifyOptions {
    /// Creates default verification options (`require_one_time: false`, `burn: false`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            require_one_time: false,
            burn: false,
        }
    }

    /// Requires `FLAG_ONE_TIME` to be set on the ticket (`AuthErrorKind::PolicyDenied` otherwise).
    #[must_use]
    pub const fn require_one_time(mut self, require: bool) -> Self {
        self.require_one_time = require;
        self
    }

    /// Records a one-time burn in `RevocationSet` (with WAL fsync) when `FLAG_ONE_TIME` is set.
    #[must_use]
    pub const fn burn(mut self, burn: bool) -> Self {
        self.burn = burn;
        self
    }

    /// Returns whether `FLAG_ONE_TIME` is required.
    #[must_use]
    pub const fn is_require_one_time(&self) -> bool {
        self.require_one_time
    }

    /// Returns whether one-time tickets should be burned on verification.
    #[must_use]
    pub const fn is_burn(&self) -> bool {
        self.burn
    }
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// Cryptographically verified capability ticket.
#[derive(Debug, Clone)]
pub struct VerifiedTicket {
    issuer_id: NodeId,
    subject_id: NodeId,
    ticket_id: TicketId,
    iat_unix_s: u64,
    exp_unix_s: u64,
    flags: u8,
    allow_pub: Vec<String>,
}

impl VerifiedTicket {
    /// Returns `true` if `topic` is explicitly authorized by this ticket.
    #[must_use]
    pub fn can_pub(&self, topic: &str) -> bool {
        self.allow_pub.iter().any(|p| p == topic)
    }

    /// Returns the verified issuer `NodeId`.
    #[must_use]
    pub fn issuer_id(&self) -> NodeId {
        self.issuer_id
    }

    /// Returns the verified subject `NodeId`.
    #[must_use]
    pub fn subject_id(&self) -> NodeId {
        self.subject_id
    }

    /// Returns the ticket issued-at timestamp (Unix seconds).
    #[must_use]
    pub fn iat_unix_s(&self) -> u64 {
        self.iat_unix_s
    }

    /// Returns the ticket expiration timestamp (Unix seconds).
    #[must_use]
    pub fn expires_at_unix_s(&self) -> u64 {
        self.exp_unix_s
    }

    /// Returns the raw ticket flags bitmask.
    #[must_use]
    pub fn flags(&self) -> u8 {
        self.flags
    }

    /// Returns the canonical list of authorized publish topics.
    #[must_use]
    pub fn allow_pub(&self) -> &[String] {
        &self.allow_pub
    }

    /// Returns the opaque `TicketId`.
    #[must_use]
    pub fn ticket_id(&self) -> TicketId {
        self.ticket_id
    }
}

fn domain_msg(body: &[u8]) -> Vec<u8> {
    [DOMAIN_PREFIX, body].concat()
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

    /// Issues and signs a binary `SKTK v2` capability ticket wrapped in [`SecretBytes`].
    pub fn issue(
        issuer: &NodeKeypair,
        subject: NodeId,
        ticket_id: TicketId,
        iat_unix_s: u64,
        exp_unix_s: u64,
        flags: u8,
        mut allow_pub: Vec<String>,
    ) -> Result<SecretBytes, AuthError> {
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
        let sig = issuer.sign(&domain_msg(&out));
        out.extend_from_slice(&sig);
        req!(out.len() <= MAX_TICKET_BYTES, AuthErrorKind::BadFormat);
        Ok(SecretBytes::new(out))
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
        let ver = take_u8(body, 4)?;
        if ver != TICKET_VERSION {
            return Err(AuthError::unsupported_version_err(ver));
        }
        let flags = take_u8(body, 5)?;
        req!(
            (flags & !FLAG_ONE_TIME) == 0 && body.get(6..8) == Some(&[0, 0][..]),
            AuthErrorKind::BadFormat
        );
        let pub_n = usize::from(take_u8(body, 104)?);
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
    /// When `options.is_burn()` and `FLAG_ONE_TIME` is set, records the burn in `revocations` (fsync-before-return).
    pub fn verify(
        &self,
        expected_issuer: &NodeId,
        expected_subject: &NodeId,
        now_unix_s: u64,
        revocations: &RevocationSet,
        options: VerifyOptions,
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
        if options.require_one_time {
            req!(
                (self.flags & FLAG_ONE_TIME) != 0,
                AuthErrorKind::PolicyDenied
            );
        }
        self.issuer_id.verify(&domain_msg(&self.body), &self.sig)?;
        let eff_now = now_unix_s.max(revocations.high_water_unix_s());
        req!(
            self.iat_unix_s <= eff_now.saturating_add(MAX_CLOCK_SKEW_S),
            AuthErrorKind::NotYetValid
        );
        req!(eff_now < self.exp_unix_s, AuthErrorKind::Expired);
        if options.burn && (self.flags & FLAG_ONE_TIME) != 0 {
            revocations.record_burn(self.ticket_id, self.exp_unix_s, eff_now, MAX_CLOCK_SKEW_S)?;
        } else {
            req!(
                !revocations.is_revoked(&self.ticket_id),
                AuthErrorKind::RevokedOrReplayed
            );
        }
        Ok(VerifiedTicket {
            issuer_id: self.issuer_id,
            subject_id: self.subject_id,
            ticket_id: self.ticket_id,
            iat_unix_s: self.iat_unix_s,
            exp_unix_s: self.exp_unix_s,
            flags: self.flags,
            allow_pub: self.allow_pub.clone(),
        })
    }
}

fn parse_topics(body: &[u8], off: &mut usize, count: usize) -> Result<Vec<String>, AuthError> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = usize::from(take_u8(body, *off)?);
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
