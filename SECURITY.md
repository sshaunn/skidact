# Security Policy

## Supported Versions

| Crate | Version | Supported |
| --- | --- | --- |
| `skidact-core` | `1.0.0-rc.3` | Yes |
| `skidact-net` | `1.0.0-rc.3` | Yes |
| `skidact-os` | `0.14.0` | Yes |

## Security Architecture Highlights

- **Zero `unsafe` Code**: All workspace crates enforce `#![forbid(unsafe_code)]`.
- **Capability-Gated Execution**: Every action requires a signed `SKTK v2` capability ticket bound to `(issuer_id, subject_id, ticket_id, iat, exp)` and exact `a.<action_digest>` topic, with crash-safe `WAL` v1 (`fsync`-before-execute) one-time burn enforcement.
- **Zero-Trust Secret Handling**: `SecretBytes` and `SecretString` scrub memory on drop, use constant-time equality, and redact `Debug`/`Display` output.
- **Strict Canonical JSON**: `Skidact Canonical JSON v1` enforces `1 MiB` size cap, depth `32`, `|n| <= 2^53 - 1`, duplicate-key rejection, and RFC 8785 deterministic serialization.
- **SSRF Defense**: `skaddr2_` and `skinv2_` pairing bundles enforce `https://` relay URLs and reject loopback, private, link-local, CGNAT, ULA, and reserved IP literals as well as `localhost` / `.local` / `.localhost` hostnames (unless explicitly opted in via `allow_private_relays`).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report security issues privately via GitHub Security Advisories at:
<https://github.com/sshaunn/skidact/security/advisories/new>

Include:
1. Affected crate(s), version(s), and target platform.
2. A minimal reproduction or proof-of-concept.
3. Impact assessment (e.g., replay bypass, signature forgery, SSRF, focus stealing).

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
