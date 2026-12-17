#!/usr/bin/env bash
# InkVault regression in one command (laptop or uConsole, no board, no network, no downloads).
#
#   host/e2e/regress.sh            firmware host tests, link library, agent, desktop app, demo sites,
#                                  security checker self-test, app API attack test, card-number scan,
#                                  harness tests, E2E on MockDevice
#   host/e2e/regress.sh --fuzz     + firmware/tests/fuzz/run.sh with a short run (20000 inputs)
#
# Exit status: number of failed suites (0 = all green).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
FAILED=()
run() {
    local name="$1"; shift
    printf '\n=== %s\n' "$name"
    if "$@"; then
        echo "--- $name: ok"
    else
        echo "--- $name: FAILED"
        FAILED+=("$name")
    fi
}

command -v gcc >/dev/null && run "firmware host tests" firmware/tests/host/run.sh \
    || echo "(gcc not found: firmware host tests skipped)"
run "link library" python3 host/inkvault_agent/link/tests/test_link.py
run "QR codes (= the C library)" python3 host/inkvault_agent/link/tests/test_qr.py
run "host agent" bash -c "cd host && python3 -m unittest discover -s inkvault_agent/tests -t ."
run "desktop app" bash -c "cd host && python3 -m unittest discover -s inkvault_app/tests -t ."
run "demo sites" python3 -m unittest discover -s demo/tests
[ -f host/eval/security/check_plan.py ] && run "security checker" python3 host/eval/security/check_plan.py --self-test
[ -f host/tests/security/attack_app_api.py ] && run "app API attack" bash -c \
    "python3 host/tests/security/attack_app_api.py > \"\${TMPDIR:-/tmp}/inkvault_app_api.log\" 2>&1 \
     || { grep -v '^PASS' \"\${TMPDIR:-/tmp}/inkvault_app_api.log\"; false; }"
[ -f host/tests/security/check_no_pan.py ] && run "card-number scan" python3 host/tests/security/check_no_pan.py
run "e2e harness" python3 -m unittest discover -s host/e2e/tests
run "e2e mock" python3 host/e2e/run.py
if [ "${1:-}" = "--fuzz" ] && [ -x firmware/tests/fuzz/run.sh ]; then
    run "fuzz (short)" firmware/tests/fuzz/run.sh 20000
fi

echo
if [ ${#FAILED[@]} -eq 0 ]; then
    echo "REGRESSION: all suites passed"
else
    echo "REGRESSION: ${#FAILED[@]} suite(s) failed: ${FAILED[*]}"
fi
exit ${#FAILED[@]}
