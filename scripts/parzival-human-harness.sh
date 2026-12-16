#!/usr/bin/env bash
#
# parzival-human-harness.sh — run every check of parzival-human and keep the
# evidence.
#
# Everything is synthetic: a fake op, a fake command, fake trusted files under a
# temporary directory, and (when a bao binary is found) a disposable in-memory
# OpenBao dev server on a random loopback port. It needs no root, contacts no
# real 1Password account or OpenBao, and installs nothing.
#
# usage: scripts/parzival-human-harness.sh [evidence-dir]
#   evidence-dir  default: ~/evidence/PARZIVAL-93/<UTC time>
#   BAO_BIN       default: the bao on PATH; "none" skips the dev-server tests
#
# Exit 0 if every check passed. A skipped check is reported, never counted as
# passed.

set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

OUT="${1:-$HOME/evidence/PARZIVAL-93/$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$OUT" || exit 1
BAO_BIN="${BAO_BIN:-$(command -v bao || true)}"
# The broker's tests make Unix sockets, whose paths are too long under the
# default macOS TMPDIR.
export TMPDIR=/tmp
PASS=0 FAILED=0 SKIPPED=0

check() { # check <name> <command...>
    local name="$1" log
    shift
    log="$OUT/${name// /-}.log"
    if "$@" >"$log" 2>&1; then
        echo "PASS  $name"; PASS=$((PASS + 1))
    else
        echo "FAIL  $name ($log)"; FAILED=$((FAILED + 1))
    fi
}
skip() { echo "SKIP  $1: $2"; SKIPPED=$((SKIPPED + 1)); }

# refuses <status> <text> <command...>: the command must end with exactly that
# status and print the text.
refuses() {
    local want="$1" text="$2" got=0 out
    shift 2
    out="$("$@" 2>&1 </dev/null)" || got=$?
    printf '%s\nexit %s, want %s\n' "$out" "$got" "$want"
    [[ "$got" -eq "$want" && "$out" == *"$text"* ]]
}

{
    echo "commit:  $(git rev-parse HEAD)"
    echo "changes: $(git status --porcelain | wc -l | tr -d ' ') uncommitted"
    echo "go:      $(go version)"
    echo "host:    $(uname -sr)"
    [[ -z "$BAO_BIN" || "$BAO_BIN" == none ]] || echo "bao:     $("$BAO_BIN" version)"
} >"$OUT/provenance.txt"

check "vet" go vet ./...
check "vet linux" env GOOS=linux go vet ./...
check "vet macos" env GOOS=darwin GOARCH=arm64 go vet ./...
check "all tests" go test -count=1 ./...
check "race" go test -count=1 -race -v ./internal/human
if [[ -n "$BAO_BIN" && "$BAO_BIN" != none ]]; then
    check "dev server" env BAO_BIN="$BAO_BIN" go test -count=1 -tags devserver -run TestDevServer -v ./internal/human
else
    skip "dev server" "no bao binary"
fi
check "mutations" python3 -I scripts/parzival-human-mutations.py

if [[ "$(uname -s)" == Darwin ]]; then
    BIN="$OUT/parzival-human"
    check "build" go build -trimpath -o "$BIN" ./cmd/parzival-human
    # The real binary, up to the first gate that needs an installed config.
    CLEAN=(env -i PATH=/usr/bin:/bin)
    check "binary usage" refuses 2 "usage:" "${CLEAN[@]}" "$BIN" exec demo true
    check "binary has no as option" refuses 2 "usage:" "${CLEAN[@]}" "$BIN" exec --as ai demo -- true
    check "binary refuses variables" refuses 101 BAO_ADDR "${CLEAN[@]}" BAO_ADDR=x "$BIN" exec demo -- true
    check "binary needs trusted config" refuses 104 "not trusted" "${CLEAN[@]}" "$BIN" exec harness-no-such-profile -- true
    rm -f "$BIN"
else
    skip "binary" "not macOS"
fi

echo "$PASS passed, $FAILED failed, $SKIPPED skipped; evidence in $OUT" | tee "$OUT/summary.txt"
[[ "$FAILED" -eq 0 ]]
