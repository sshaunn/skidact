# `skidact` Agent & Developer Rules

1. **Global Observe First**: Read [docs/MAP.md](docs/MAP.md) BEFORE editing any file. Check Zone-1 LoC (`<= 1,700` `rustfmt` prod LoC (~487 logical statements) + `<= 200` CLI) and dep (`<= 8` runtime) headroom.
2. **Route by Zone**:
   - Experiments / new ideas -> `labs/exp-<name>/` (standalone `[workspace]`, `# expires: YYYY-MM-DD`).
   - Domain / network / AI / OS modules -> `mods/mod-<name>/` (never `mods/A -> mods/B`).
   - `crates/` -> Layer-0 generic primitives ONLY, zero domain nouns, **One-In, One-Out** if adding core code. Never add `Option<domain_field>` to core structs.
3. **Commands**: `make dev` (fast inner loop), `make verify` (all 5 gates + `MAP.md`), `make perf` (Clean-CPU `P50/P95/P99/P99.95`), `make map`.
4. **Hard Invariants**: Zero `unsafe`, zero `unwrap`/`expect`/`panic` in prod, zero `sleep` in tests (use virtual time or observable state polling), run Prune Pass every 2-3 slices.
