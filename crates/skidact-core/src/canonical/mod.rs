//! Pure `Skidact Canonical JSON v1` (`&str`-only, zero `serde_json`) and BLAKE3 action digests.
//!
//! Specification (`Skidact Canonical JSON v1`):
//! - Input size capped at `MAX_JSON_BYTES` (1 MiB) and nesting depth capped at `MAX_JSON_DEPTH` (32).
//! - Duplicate object keys, trailing bytes, leading zeros, unescaped control chars (`0x00..=0x1F`),
//!   invalid surrogate pairs, and non-finite or unsafe numbers (`|n| > 2^53 - 1`) are rejected.
//! - Integer-valued finite floats (including `-0.0`, `0.0`, `1.0`, `1e2`, `1e15`) normalize to
//!   canonical integer representation (`"0"`, `"1"`, `"100"`, `"1000000000000000"`).
//! - Non-integer finite floats serialize via Rust's deterministic shortest-roundtrip representation.
//! - Object keys are sorted in UTF-8 / Unicode scalar byte order.

mod format;
mod parser;

use core::fmt;
use std::borrow::Cow;

use crate::auth::{NodeId, encode_hex};
use parser::Parser;

pub const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;
pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_JSON_BYTES: usize = 1024 * 1024;

/// Coarse classification of strict canonical JSON errors.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrictJsonErrorKind {
    InputTooLarge,
    InvalidJson,
    DuplicateKey,
    UnsafeNumber,
    DepthExceeded,
}

/// Opaque strict canonical JSON error (`!Clone`, `!PartialEq`).
pub struct StrictJsonError {
    kind: StrictJsonErrorKind,
    detail: Option<String>,
}

impl StrictJsonError {
    pub(super) fn new(kind: StrictJsonErrorKind) -> Self {
        Self { kind, detail: None }
    }

    pub(super) fn with_detail(kind: StrictJsonErrorKind, detail: String) -> Self {
        Self {
            kind,
            detail: Some(detail),
        }
    }

    /// Returns the coarse error category.
    #[must_use]
    pub fn kind(&self) -> StrictJsonErrorKind {
        self.kind
    }

    /// Returns the duplicate key name if `kind() == StrictJsonErrorKind::DuplicateKey`.
    #[must_use]
    pub fn duplicate_key(&self) -> Option<&str> {
        (self.kind == StrictJsonErrorKind::DuplicateKey)
            .then_some(self.detail.as_deref())
            .flatten()
    }
}

impl fmt::Debug for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::error_fmt::fmt_debug_error(f, "StrictJsonError", &self.kind, self.detail.as_deref())
    }
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::error_fmt::fmt_kind_detail(f, &self.kind, self.detail.as_deref())
    }
}

impl std::error::Error for StrictJsonError {}

pub(super) enum JsonVal<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(Cow<'a, str>),
    Arr(Vec<JsonVal<'a>>),
    Obj(Vec<(Cow<'a, str>, JsonVal<'a>)>),
}

/// Validates and canonicalizes `raw` according to `Skidact Canonical JSON v1`.
pub fn canonicalize_json_str(raw: &str) -> Result<String, StrictJsonError> {
    if raw.len() > MAX_JSON_BYTES {
        return Err(StrictJsonError::new(StrictJsonErrorKind::InputTooLarge));
    }
    let mut parser = Parser::new(raw);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(StrictJsonError::with_detail(
            StrictJsonErrorKind::InvalidJson,
            "trailing bytes".into(),
        ));
    }
    let mut out = String::with_capacity(raw.len());
    format::write_canonical(&val, &mut out);
    Ok(out)
}

/// Computes the domain-separated BLAKE3 schema hash (`"skidact.schema.v1\0"`) of a JSON schema.
pub fn schema_hash(input_schema_json: &str) -> Result<[u8; 32], StrictJsonError> {
    let canon = canonicalize_json_str(input_schema_json)?;
    let mut h = blake3::Hasher::new();
    h.update(b"skidact.schema.v1\0");
    h.update(canon.as_bytes());
    Ok(*h.finalize().as_bytes())
}

fn update_len_prefixed(h: &mut blake3::Hasher, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    h.update(&len.to_le_bytes());
    h.update(s.as_bytes());
}

/// Computes the domain-separated BLAKE3 action digest (`"skidact.action.v1\0"`),
/// enforcing `MAX_JSON_BYTES` on `canon_args`, `tool`, and `approval_id`.
pub fn action_digest(
    peer: &NodeId,
    tool: &str,
    schema_hash: &[u8; 32],
    canon_args: &str,
    approval_id: &str,
) -> Result<[u8; 32], StrictJsonError> {
    if canon_args.len() > MAX_JSON_BYTES
        || tool.len() > MAX_JSON_BYTES
        || approval_id.len() > MAX_JSON_BYTES
    {
        return Err(StrictJsonError::new(StrictJsonErrorKind::InputTooLarge));
    }
    let mut h = blake3::Hasher::new();
    h.update(b"skidact.action.v1\0");
    h.update(peer.as_bytes());
    update_len_prefixed(&mut h, tool);
    h.update(schema_hash);
    update_len_prefixed(&mut h, canon_args);
    update_len_prefixed(&mut h, approval_id);
    Ok(*h.finalize().as_bytes())
}

/// Formats an `action_digest` into its `a.<hex>` capability topic string.
#[must_use]
pub fn action_topic(digest: &[u8; 32]) -> String {
    format!("a.{}", encode_hex(digest))
}
