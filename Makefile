.PHONY: dev verify-fast verify perf lab

ifeq ($(shell uname -s),Darwin)
  ifeq ($(wildcard /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk),/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk)
    export SDKROOT ?= /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk
  endif
endif

CARGO := PATH="$(HOME)/.cargo/bin:$(PATH)" cargo

dev:
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) test --workspace

verify-fast: dev
	$(CARGO) test --workspace --doc
	$(CARGO) bench --workspace --no-run

verify: verify-fast
	$(CARGO) llvm-cov --workspace --fail-under-lines 80

perf:
	$(CARGO) bench --workspace

lab:
	@test -n "$(NAME)" || (echo "usage: make lab NAME=exp-foo" && exit 1)
	$(CARGO) test --manifest-path "labs/$(NAME)/Cargo.toml"
