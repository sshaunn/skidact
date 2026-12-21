use ed25519_dalek::{Signature, VerifyingKey};
use skidact_wire::{topic_matches, validate_pattern};

use crate::{AuthError, NodeKeypair, RevocationSet};

/// Canonical binary ticket magic (`"SKTK"`).
pub const TICKET_MAGIC: [u8; 4] = *b"SKTK";
/// Canonical ticket format version.
pub const TICKET_VERSION: u8 = 1;
/// Hard ticket size cap (4 KiB).
pub const MAX_TICKET_BYTES: usize = 4096;
/// Maximum pub or sub patterns per ticket.
pub const MAX_PATTERNS: usize = 32;
/// Ticket flag: burn `ticket_id` after first successful handshake.
pub const FLAG_ONE_TIME: u8 = 0x01;
const DOMAIN_PREFIX: &[u8] = b"skidact.ticket.v1\0";

/// Policy bounds enforced during `UnverifiedTicket::verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyPolicy {
    pub max_ttl_s: u64,
    pub max_clock_skew_s: u64,
    pub min_iat_unix_s: u64,
}

impl Default for VerifyPolicy {
    fn default() -> Self {
        Self {
            max_ttl_s: 86_400,
            max_clock_skew_s: 30,
            min_iat_unix_s: 0,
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

/// Cryptographically verified capability ticket produced only by `UnverifiedTicket::verify`.
#[derive(Debug, Clone)]
pub struct VerifiedTicket {
    flags: u8,
    ticket_id: [u8; 16],
    exp_unix_s: u64,
    allow_pub: Vec<String>,
    allow_sub: Vec<String>,
}

impl VerifiedTicket {
    /// Returns true if `topic` is authorized for publishing.
    pub fn can_pub(&self, topic: &str) -> bool {
        self.allow_pub.iter().any(|p| topic_matches(p, topic))
    }

    /// Returns true if `topic` is authorized for subscribing.
    pub fn can_sub(&self, topic: &str) -> bool {
        self.allow_sub.iter().any(|p| topic_matches(p, topic))
    }

    /// Ticket expiration timestamp in Unix seconds.
    pub fn expires_at_unix_s(&self) -> u64 {
        self.exp_unix_s
    }

    /// Unique 16-byte ticket identifier.
    pub fn ticket_id(&self) -> [u8; 16] {
        self.ticket_id
    }

    /// True if `FLAG_ONE_TIME` is set.
    pub fn is_one_time(&self) -> bool {
        (self.flags & FLAG_ONE_TIME) != 0
    }
}

impl UnverifiedTicket {
    /// Issues and signs a canonical Little-Endian binary `SKTK` v1 ticket.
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
        if (flags & !FLAG_ONE_TIME) != 0 || exp_unix_s <= iat_unix_s {
            return Err(AuthError::BadFormat);
        }
        allow_pub.sort();
        allow_pub.dedup();
        allow_sub.sort();
        allow_sub.dedup();
        if allow_pub.len() > MAX_PATTERNS || allow_sub.len() > MAX_PATTERNS {
            return Err(AuthError::TooManyPatterns);
        }
        for p in allow_pub.iter().chain(allow_sub.iter()) {
            if !validate_pattern(p) {
                return Err(AuthError::InvalidPattern);
            }
        }
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&TICKET_MAGIC);
        out.push(TICKET_VERSION);
        out.push(flags);
        out.extend_from_slice(&[0u8; 2]);
        out.extend_from_slice(&issuer.id().0);
        out.extend_from_slice(&subject_pk);
        out.extend_from_slice(&ticket_id);
        out.extend_from_slice(&iat_unix_s.to_le_bytes());
        out.extend_from_slice(&exp_unix_s.to_le_bytes());
        out.push(allow_pub.len() as u8);
        out.push(allow_sub.len() as u8);
        for p in allow_pub.iter().chain(allow_sub.iter()) {
            out.push(p.len() as u8);
            out.extend_from_slice(p.as_bytes());
        }
        let mut signed = Vec::with_capacity(DOMAIN_PREFIX.len() + out.len());
        signed.extend_from_slice(DOMAIN_PREFIX);
        signed.extend_from_slice(&out);
        let sig = issuer.sign(&signed);
        out.extend_from_slice(&sig);
        if out.len() > MAX_TICKET_BYTES {
            return Err(AuthError::BadFormat);
        }
        Ok(out)
    }

    /// Parses and validates canonical binary layout without verifying signature.
    pub fn decode(raw: &[u8]) -> Result<Self, AuthError> {
        if raw.len() > MAX_TICKET_BYTES || raw.len() < 4 + 1 + 1 + 2 + 32 + 32 + 16 + 8 + 8 + 2 + 64
        {
            return Err(AuthError::BadFormat);
        }
        let body_end = raw.len() - 64;
        let body = raw.get(..body_end).ok_or(AuthError::BadFormat)?;
        let sig: [u8; 64] = raw
            .get(body_end..)
            .and_then(|s| s.try_into().ok())
            .ok_or(AuthError::BadFormat)?;
        if body.get(0..4) != Some(&TICKET_MAGIC[..]) {
            return Err(AuthError::BadFormat);
        }
        let ver = *body.get(4).ok_or(AuthError::BadFormat)?;
        if ver != TICKET_VERSION {
            return Err(AuthError::UnsupportedVersion(ver));
        }
        let flags = *body.get(5).ok_or(AuthError::BadFormat)?;
        if (flags & !FLAG_ONE_TIME) != 0 || body.get(6..8) != Some(&[0u8, 0u8][..]) {
            return Err(AuthError::BadFormat);
        }
        let issuer_pk: [u8; 32] = take_arr(body, 8)?;
        let subject_pk: [u8; 32] = take_arr(body, 40)?;
        let ticket_id: [u8; 16] = take_arr(body, 72)?;
        let iat_unix_s = u64::from_le_bytes(take_arr(body, 88)?);
        let exp_unix_s = u64::from_le_bytes(take_arr(body, 96)?);
        let pub_n = usize::from(*body.get(104).ok_or(AuthError::BadFormat)?);
        let sub_n = usize::from(*body.get(105).ok_or(AuthError::BadFormat)?);
        if pub_n > MAX_PATTERNS || sub_n > MAX_PATTERNS {
            return Err(AuthError::TooManyPatterns);
        }
        let mut off = 106usize;
        let allow_pub = parse_patterns(body, &mut off, pub_n)?;
        let allow_sub = parse_patterns(body, &mut off, sub_n)?;
        if off != body.len() {
            return Err(AuthError::BadFormat);
        }
        Ok(Self {
            body: body.to_vec(),
            flags,
            issuer_pk,
            subject_pk,
            ticket_id,
            iat_unix_s,
            exp_unix_s,
            allow_pub,
            allow_sub,
            sig,
        })
    }

    /// Performs strict Ed25519 signature, policy, and revocation verification.
    pub fn verify(
        &self,
        expected_issuer: &[u8; 32],
        expected_subject: &[u8; 32],
        now_unix_s: u64,
        policy: &VerifyPolicy,
        revocations: &RevocationSet,
    ) -> Result<VerifiedTicket, AuthError> {
        if &self.issuer_pk != expected_issuer {
            return Err(AuthError::WrongIssuer);
        }
        if &self.subject_pk != expected_subject {
            return Err(AuthError::WrongSubject);
        }
        if self.exp_unix_s <= self.iat_unix_s
            || self.exp_unix_s - self.iat_unix_s > policy.max_ttl_s
        {
            return Err(AuthError::TtlExceeded);
        }
        if self.iat_unix_s < policy.min_iat_unix_s {
            return Err(AuthError::RevokedOrReplayed);
        }
        if self.iat_unix_s > now_unix_s.saturating_add(policy.max_clock_skew_s) {
            return Err(AuthError::NotYetValid);
        }
        if now_unix_s >= self.exp_unix_s {
            return Err(AuthError::Expired);
        }
        if revocations.is_revoked(&self.ticket_id) {
            return Err(AuthError::RevokedOrReplayed);
        }
        let vk = VerifyingKey::from_bytes(&self.issuer_pk).map_err(|_| AuthError::BadSignature)?;
        let sig = Signature::from_bytes(&self.sig);
        let mut signed = Vec::with_capacity(DOMAIN_PREFIX.len() + self.body.len());
        signed.extend_from_slice(DOMAIN_PREFIX);
        signed.extend_from_slice(&self.body);
        vk.verify_strict(&signed, &sig)
            .map_err(|_| AuthError::BadSignature)?;
        if (self.flags & FLAG_ONE_TIME) != 0 {
            revocations.record_or_revoke(self.ticket_id, self.exp_unix_s, now_unix_s)?;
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
        if !validate_pattern(&pat) {
            return Err(AuthError::InvalidPattern);
        }
        if let Some(prev) = out.last() {
            if prev >= &pat {
                return Err(AuthError::NonCanonicalOrder);
            }
        }
        out.push(pat);
    }
    Ok(out)
}

/// Encodes bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(hex_char(b >> 4));
        out.push(hex_char(b & 0x0f));
    }
    out
}

fn hex_char(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0',
    }
}

/// Decodes a hexadecimal string into bytes.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, AuthError> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(AuthError::BadFormat);
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for &[a, c] in b.as_chunks::<2>().0 {
        let hi = hex_nibble(a)?;
        let lo = hex_nibble(c)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Result<u8, AuthError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(AuthError::BadFormat),
    }
}
