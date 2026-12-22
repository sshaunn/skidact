#!/usr/bin/env bash
set -euo pipefail
# Reference FIDO2 / hardware security key presence hook for `skidact-gate approve --auth-hook`.
# Requires a configured FIDO2 SSH key (`ssh-keygen -t ed25519-sk`).
KEY_PATH="${SKIDACT_FIDO2_KEY:-$HOME/.ssh/id_ed25519_sk}"
if [[ ! -f "$KEY_PATH" ]]; then
  echo "missing FIDO2 key at $KEY_PATH" >&2
  exit 1
fi
cat | ssh-keygen -Y sign -f "$KEY_PATH" -n skidact-approve >/dev/null
