# `skidact`

Ultra-minimal, zero-copy, zero-trust Rust Layer-0 microkernel and modular capability bus.

## 4-Layer Architecture & Boundaries

Dependency direction MUST flow strictly downward (`L3 -> L2 -> L1 -> L0`):

| Layer / Zone | Location | Role | Hard Invariants |
|---|---|---|---|
| **Layer 0: Microkernel** | `crates/*` (`wire`, `auth`, `bus`) | Opaque-byte framing, Ed25519/SKTK auth, zero-copy SPMC bus | `skidact-wire` `#![no_std]` + 0 deps; `crates/*` `<= 8` runtime deps; `crates/* -x-> mods/*,bins/*` |
| **Layer 1: Capability Modules** | `mods/mod-*` (`mod-net`, `mod-rpc`, `mod-mcp`) | P2P QUIC/Relay, RPC framing, MCP 2-phase approval/lease/receipts | Mechanism/knobs only (no UI/Prompt/policy); `mods/A -x-> mods/B,bins/*`; Rule of Two |
| **Layer 2: Reference CLIs & Bindings** | `bins/*` (`skidact-gate`), `bindings/*` | Reference host/approver/client CLIs & FFI wrappers | Strictly downward deps (`bins -> mods -> crates`); zero reverse imports |
| **Layer 3: Applications** | External repos (`skidact-memory`, `fuckUU`) | UI/UX, domain vault/apps, Prompts, Agent planning | Owns all product policy, domain semantics, and approvals |
| **Sandbox** | `labs/exp-*` | Standalone `[workspace]` prototypes | Isolated from root `Cargo.lock`; promote via Rule of Two or `rm -rf` |

## 5-Question Acid Test (Where Does Code Go?)

1. Needed *unchanged* even in an unrelated domain (e.g. IoT/quant)? -> **Layer 0 (`crates/`)**
2. Wraps OS/network/protocol primitives with zero UI/Prompt, needed by `>= 2` apps? -> **Layer 1 (`mods/mod-*`)**
3. Pure FFI translation? -> **Layer 2 (`bindings/`)**
4. Governs UX, presets, specific app semantics, or AI Prompts/planning? -> **Layer 3 (External App)**
5. Unvalidated experiment? -> **Start in `labs/exp-*`**

## Anti-Patterns

- **Upward Leak**: Never add domain nouns/fields (`video`/`ai`) into `crates/*`; use `flags`/`ext_len` TLV or `TopicId`.
- **Policy in Mechanism**: `mods/*` expose knobs and emit events; Layer-3 apps turn the knobs.
- **Lateral Module Coupling**: Never import `mod-A` from `mod-B`; compose via Layer-0 `Bus` topics.

## Golden Commands & Specs

```sh
make dev          # fmt + single-pass clippy + workspace tests (incl. arch_invariants)
make verify       # verify-fast + cargo llvm-cov --fail-under-lines 80
make perf         # Clean-CPU open-loop P50/P95/P99/P99.95 tail-latency gate
make lab NAME=exp # run standalone experiment in labs/exp
```

- Wire & Ticket Binary Spec: [docs/WIRE_SPEC.md](docs/WIRE_SPEC.md)
