# `skidact`

Ultra-minimal, zero-copy, zero-trust Rust Layer-0 microkernel.

- **Zone 1 (`crates/`)**: Frozen Layer-0 primitives (`wire`, `auth`, `bus`, `ipc`, `cli`), `<= 1,000 + 200` AST prod LoC, `5` runtime deps (`0` proc-macros).
- **Zone 2 (`mods/`)**: Independent pluggable modules (`0.2.0+`), zero lateral deps.
- **Zone 3 (`labs/`)**: Disposable standalone experiments (`make lab NAME=exp-foo`).

## Golden Commands

```sh
make dev     # fmt + 2-pass clippy + unit tests (< 3s)
make verify  # full 5-gate check + guard + MAP.md + Python E2E + llvm-cov >= 80%
make perf    # Clean-CPU open-loop P50/P95/P99/P99.95 tail-latency gate
make map     # regenerate docs/MAP.md global observer
```
