use ed25519_dalek::{Signature, VerifyingKey};
use skidact_wire::{topic_matches, validate_pattern};

use crate::{AuthError, NodeKeypair, RevocationSet};

pub const TICKET_MAGIC: [u8; 4] = *b"SKTK";
pub const TICKET_VERSION: u8 = 1;
pub const MAX_TICKET_BYTES: usize = 4096;
pub const MAX_PATTERNS: usize = 32;
pub const FLAG_ONE_TIME: u8 = 0x01;
const DOMAIN_PREFIX: &[u8] = b"skidact.ticket.v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyPolicy {
    pub max_ttl_s: u64,
    pub max_clock_skew_s: u64,
    pub min_iat_unix_s: u64,
    pub require_one_time_only: bool,
    pub forbid_wildcards: bool,
    pub forbid_sub: bool,
}

impl Default for VerifyPolicy {
    fn default() -> Self {
        Self {
            max_ttl_s: 86_400,
            max_clock_skew_s: 30,
            min_iat_unix_s: 0,
            require_one_time_only: false,
            forbid_wildcards: false,
            forbid_sub: false,
        }
    }
}

impl VerifyPolicy {
    /// Strict attenuation policy for non-root approver keys (one-time, <=120s TTL, no wildcards/sub).
    pub fn approver_default() -> Self {
        Self {
            max_ttl_s: 120,
            max_clock_skew_s: 30,
            min_iat_unix_s: 0,
            require_one_time_only: true,
            forbid_wildcards: true,
            forbid_sub: true,
        }
    }
}

/// Decoded but unauthenticated binary ticket. Cannot authorize pub/sub actions:
/// ```compile_fail
/// use skidact_auth::UnverifiedTicket;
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
    allow_sub: Vec<String>,
    sig: [u8; 64],
}

#[derive(Debug, Clone)]
pub struct VerifiedTicket {
    flags: u8,
    ticket_id: [u8; 16],
    exp_unix_s: u64,
    allow_pub: Vec<String>,
    allow_sub: Vec<String>,
}

impl VerifiedTicket {
    pub fn can_pub(&self, topic: &str) -> bool {
        self.allow_pub.iter().any(|p| topic_matches(p, topic))
    }
    pub fn has_exact_pub(&self, topic: &str) -> bool {
        self.allow_pub.iter().any(|p| p == topic)
    }
    pub fn can_sub(&self, topic: &str) -> bool {
        self.allow_sub.iter().any(|p| topic_matches(p, topic))
    }
    pub fn expires_at_unix_s(&self) -> u64 {
        self.exp_unix_s
    }
    pub fn ticket_id(&self) -> [u8; 16] {
        self.ticket_id
    }
    pub fn is_one_time(&self) -> bool {
        (self.flags & FLAG_ONE_TIME) != 0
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
    #[allow(clippy::too_many_arguments, reason = "explicit ticket issuance fields")]
    pub fn issue(
        issuer: &NodeKeypair,
        subject_pk: [u8; 32],
        ticket_id: [u8; 16],
        iat_unix_s: u64,
        exp_unix_s: u64,
        flags: u8,
        mut allow_pub: Vec<String>,
        mut allow_sub: Vec<String>,
    ) -> Result<Vec<u8>, AuthError> {
        req!(
            (flags & !FLAG_ONE_TIME) == 0 && exp_unix_s > iat_unix_s,
            AuthError::BadFormat
        );
        allow_pub.sort();
        allow_pub.dedup();
        allow_sub.sort();
        allow_sub.dedup();
        req!(
            allow_pub.len() <= MAX_PATTERNS && allow_sub.len() <= MAX_PATTERNS,
            AuthError::TooManyPatterns
        );
        req!(
            allow_pub
                .iter()
                .chain(&allow_sub)
                .all(|p| validate_pattern(p)),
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
        out.extend_from_slice(&[allow_pub.len() as u8, allow_sub.len() as u8]);
        for p in allow_pub.iter().chain(&allow_sub) {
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
            (170..=MAX_TICKET_BYTES).contains(&raw.len()),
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
        let sub_n = usize::from(*body.get(105).ok_or(AuthError::BadFormat)?);
        req!(
            pub_n <= MAX_PATTERNS && sub_n <= MAX_PATTERNS,
            AuthError::TooManyPatterns
        );
        let mut off = 106usize;
        let allow_pub = parse_patterns(body, &mut off, pub_n)?;
        let allow_sub = parse_patterns(body, &mut off, sub_n)?;
        req!(off == body.len(), AuthError::BadFormat);
        Ok(Self {
            body: body.to_vec(),
            flags,
            sig,
            allow_pub,
            allow_sub,
            issuer_pk: take_arr(body, 8)?,
            subject_pk: take_arr(body, 40)?,
            ticket_id: take_arr(body, 72)?,
            iat_unix_s: u64::from_le_bytes(take_arr(body, 88)?),
            exp_unix_s: u64::from_le_bytes(take_arr(body, 96)?),
        })
    }

    pub fn verify(
        &self,
        expected_issuer: &[u8; 32],
        expected_subject: &[u8; 32],
        now_unix_s: u64,
        policy: &VerifyPolicy,
        revocations: &RevocationSet,
    ) -> Result<VerifiedTicket, AuthError> {
        req!(&self.issuer_pk == expected_issuer, AuthError::WrongIssuer);
        req!(
            &self.subject_pk == expected_subject,
            AuthError::WrongSubject
        );
        req!(
            self.exp_unix_s > self.iat_unix_s
                && self.exp_unix_s - self.iat_unix_s <= policy.max_ttl_s,
            AuthError::TtlExceeded
        );
        if policy.require_one_time_only {
            req!((self.flags & FLAG_ONE_TIME) != 0, AuthError::PolicyDenied);
        }
        if policy.forbid_sub {
            req!(self.allow_sub.is_empty(), AuthError::PolicyDenied);
        }
        if policy.forbid_wildcards {
            req!(
                !self
                    .allow_pub
                    .iter()
                    .chain(&self.allow_sub)
                    .any(|p| p.contains('*')),
                AuthError::PolicyDenied
            );
        }
        let min_iat = policy.min_iat_unix_s.max(revocations.min_iat_unix_s());
        req!(
            self.iat_unix_s >= min_iat && !revocations.is_revoked(&self.ticket_id),
            AuthError::RevokedOrReplayed
        );
        req!(
            self.iat_unix_s <= now_unix_s.saturating_add(policy.max_clock_skew_s),
            AuthError::NotYetValid
        );
        req!(now_unix_s < self.exp_unix_s, AuthError::Expired);
        let vk = VerifyingKey::from_bytes(&self.issuer_pk).map_err(|_| AuthError::BadSignature)?;
        vk.verify_strict(
            &[DOMAIN_PREFIX, &self.body].concat(),
            &Signature::from_bytes(&self.sig),
        )
        .map_err(|_| AuthError::BadSignature)?;
        if (self.flags & FLAG_ONE_TIME) != 0 {
            revocations.record_or_revoke_with_skew(
                self.ticket_id,
                self.exp_unix_s,
                now_unix_s,
                policy.max_clock_skew_s,
            )?;
        }
        Ok(VerifiedTicket {
            flags: self.flags,
            ticket_id: self.ticket_id,
            exp_unix_s: self.exp_unix_s,
            allow_pub: self.allow_pub.clone(),
            allow_sub: self.allow_sub.clone(),
        })
    }
}

fn take_arr<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N], AuthError> {
    buf.get(off..off + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(AuthError::BadFormat)
}

fn parse_patterns(body: &[u8], off: &mut usize, count: usize) -> Result<Vec<String>, AuthError> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = usize::from(*body.get(*off).ok_or(AuthError::BadFormat)?);
        *off += 1;
        let raw = body.get(*off..*off + len).ok_or(AuthError::BadFormat)?;
        *off += len;
        let pat = core::str::from_utf8(raw)
            .map_err(|_| AuthError::InvalidPattern)?
            .to_string();
        req!(validate_pattern(&pat), AuthError::InvalidPattern);
        req!(
            !out.last().is_some_and(|prev| prev >= &pat),
            AuthError::NonCanonicalOrder
        );
        out.push(pat);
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
