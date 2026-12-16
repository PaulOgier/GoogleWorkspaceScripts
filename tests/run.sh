#!/usr/bin/env bash
# Runs every offline test suite in the repo; exits non-zero if any fails.
# git ship runs this before it pushes, so it must never reach a tenant: each
# suite stubs gam/gyb itself, and the PATH guard below makes any test that
# still finds a real gam, gyb or pwsh fail instead of running it.
set -u
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"

guard=$(mktemp -d) || exit 1
trap 'rm -rf "$guard"' EXIT
# A throwaway HOME too, so ~/bin/gam7/gam and the user's GAM config are out of reach.
export HOME="$guard"
for bin in gam gam7 gyb pwsh; do
  printf '#!/bin/sh\necho "tests/run.sh: a test tried to run %s" >&2\nexit 99\n' "$bin" > "$guard/$bin"
  chmod +x "$guard/$bin"
done
export PATH="$guard:$PATH"

failed=()
run() { # run "label" dir command...
  local label="$1" dir="$2"; shift 2
  echo "=== $label"
  if (cd "$dir" && "$@" > "$guard/out.txt" 2>&1); then
    tail -n 3 "$guard/out.txt"
  else
    cat "$guard/out.txt"
    failed+=("$label")
  fi
}

run "security audit"    google-workspace-security-audit "$PY" -m unittest test_tenant_scope
run "offboarding unit"  google-workspace-offboarding    "$PY" test_offboard_user.py
run "offboarding main"  google-workspace-offboarding    "$PY" test_offboard_main.py
run "script checker"    gam-script-checker              "$PY" developers/test_gamcheck.py
run "gyb tools"         gyb-gmail-backup-tools          "$PY" test_gyb_tools.py
run "mbox to eml"       mbox-to-eml                     "$PY" test_vault_export_tools.py
run "gam update"        gam7-update                     bash test-gam-update.sh

if [ ${#failed[@]} -gt 0 ]; then
  echo "FAILED: ${failed[*]}"
  exit 1
fi
echo "All suites passed."
