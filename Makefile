.PHONY: dev verify-fast verify

ifeq ($(shell uname -s),Darwin)
  ifeq ($(wildcard /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk),/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk)
    export SDKROOT ?= /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk
  endif
endif

CARGO := PATH="$(HOME)/.cargo/bin:$(PATH)" cargo

dev:
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --all-targets -- -D warnings
	$(CARGO) test

verify-fast: dev
	$(CARGO) test --doc

verify: verify-fast
	$(CARGO) llvm-cov --fail-under-lines 80
