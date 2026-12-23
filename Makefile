.PHONY: dev verify-fast verify verify-live

ifeq ($(shell uname -s),Darwin)
  ifeq ($(wildcard /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk),/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk)
    export SDKROOT ?= /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk
  endif
endif

CARGO := PATH="$(HOME)/.cargo/bin:$(PATH)" cargo

dev:
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) check --manifest-path adapters/skidact-mcp/Cargo.toml --all-targets
	$(CARGO) test --workspace --all-features

verify-fast: dev
	$(CARGO) test --workspace --doc
	$(CARGO) test --manifest-path adapters/skidact-mcp/Cargo.toml

verify: verify-fast
	$(CARGO) llvm-cov --workspace --all-features --fail-under-lines 80

verify-live:
	$(CARGO) test -p skidact-os --all-features --test live_macos -- --ignored --nocapture
