# `skidact` (`v0.6.0` — Linux Kernel Mode)

Minimal, zero-trust Rust microkernel for capability-authenticated P2P QUIC RPC and 2-phase execution gating.

## Architecture & Hard Boundaries

`skidact` contains **only** 3 pure library crates (`0 [[bin]]`, `0 labs/`, `0 MCP`, `0 domain logic`):

| Layer | Crate | Role | Hard Invariants |
|---|---|---|---|
| **Layer 0: Auth Kernel** | `crates/skidact-auth` | Ed25519 identity, `SKTK` binary tickets, topic matching, atomic revocation WAL, `0600`/`O_NOFOLLOW` POSIX fs | Zero `mods/*` deps; monotonic clock high-water; `write_secret_file` atomic compaction |
| **Layer 1: Transport** | `mods/mod-net` | Native QUIC bidirectional stream RPC (`iroh`), asymmetric mTLS + stream-#0 `SKTK` handshake, `Invite`, `PeerLink` (`NotSent` vs `OutcomeUnknown`) | Zero `mod-gate` / MCP deps; `PeerSession::conn()` escape hatch; `JoinSet` live revocation cancel |
| **Layer 1: Gate Kernel** | `mods/mod-gate` | Protocol-agnostic 2-phase approval state machine, unified `CapabilityGrant`, atomic JSONL Lease WAL, streaming hash-chained `ExecutionReceiptLog` | Zero `mod-net`, `tokio`, `iroh`, or MCP deps; JSONL WALs only |

Ecosystem layers live in separate repositories:
- **Layer 2 (MCP Ecosystem)**: `skidact-mcp` (`skidact-mcp` crate + `skidact-gate` CLI)
- **Layer 3 (Domain Apps)**: `skidact-anyapp`, `skidact-memory`, etc.

## Verification Gates

```sh
make dev          # fmt + clippy (-D warnings) + workspace tests (incl. arch_invariants)
make verify       # verify-fast + cargo llvm-cov --workspace --fail-under-lines 80
make perf         # native QUIC RPC loopback P50/P95/P99/P99.95 tail-latency gate
```
