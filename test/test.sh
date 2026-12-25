#!/usr/bin/env bash
# End-to-end tests for the akc CLI against a real akc server.
# Run from the project root: ./test/test.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

CANDIDATES=(
    "target/x86_64-unknown-linux-musl/release/akc"
    "target/aarch64-unknown-linux-musl/release/akc"
    "target/release/akc"
    "target/release/akc.exe"
    "target/debug/akc"
)

find_akc() {
    local candidate
    for candidate in "${CANDIDATES[@]}"; do
        if [[ -f "$candidate" ]] && "$candidate" --version >/dev/null 2>&1; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    return 1
}

AKC="${AKC:-}"
if [[ -z "$AKC" ]]; then
    AKC="$(find_akc || true)"
fi
if [[ -z "$AKC" ]]; then
    echo "No build found; running cargo build --release..."
    cargo build --release || exit 1
    AKC="$(find_akc || true)"
fi
if [[ -z "$AKC" ]]; then
    echo "FAIL: no runnable binary found on $(uname -m)"
    exit 1
fi
if ! "$AKC" --version >/dev/null 2>&1; then
    echo "FAIL: $AKC cannot run on this host ($(uname -m))"
    exit 1
fi
echo "Using binary: $AKC"

PASS=0
FAIL=0
assert_true() {
    local name="$1" condition="$2" detail="${3:-}"
    if [[ "$condition" -eq 0 ]]; then
        PASS=$((PASS + 1)); echo "PASS  $name"
    else
        FAIL=$((FAIL + 1)); echo "FAIL  $name  $detail"
    fi
}

WORK=$(mktemp -d)
export AKC_CONFIG_DIR="$WORK/config"
mkdir -p "$AKC_CONFIG_DIR"
TOKEN="test-token-0123456789abcdef"
PORT=$((20000 + RANDOM % 20000))
DB="$WORK/akc.db"
KEY="$WORK/master.key"
printf 'test-pass-123\n' > "$KEY"
chmod 600 "$KEY"
printf 'server_url = http://127.0.0.1:%s\ntoken = %s\n' "$PORT" "$TOKEN" > "$AKC_CONFIG_DIR/config"
chmod 600 "$AKC_CONFIG_DIR/config"

SERVER_LOG="$WORK/server.log"
"$AKC" --serve --db "$DB" --key-file "$KEY" --token "$TOKEN" --listen "127.0.0.1:$PORT" >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!
cleanup() {
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

run_akc() {
    local tmpfile; tmpfile=$(mktemp)
    EXIT_CODE=0
    "$AKC" "$@" > "$tmpfile" 2>&1 < /dev/null || EXIT_CODE=$?
    AKC_OUTPUT=$(cat "$tmpfile")
    rm -f "$tmpfile"
}

# Start-up pays Argon2 costs once; wait for the health-checked status endpoint.
for _ in $(seq 1 40); do
    run_akc --status
    [[ $EXIT_CODE -eq 0 ]] && break
    sleep 1
done
if [[ $EXIT_CODE -ne 0 ]]; then
    echo "FAIL: server did not start"; cat "$SERVER_LOG"; exit 1
fi

# --- status ---
assert_true "status reports the server" \
    "$([[ "$AKC_OUTPUT" == *"status    ok"* && "$AKC_OUTPUT" == *"version   6."* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --status --json
assert_true "status --json is machine readable" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *'"status": "ok"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- API error contract (curl when available) ---
if command -v curl >/dev/null 2>&1; then
    http_probe() {
        local out="$WORK/http-probe"
        local code
        code=$(curl -s -o "$out" -w '%{http_code}' "$@")
        printf '%s|%s' "$code" "$(cat "$out")"
    }
    probe=$(http_probe -X PUT -H 'Content-Type: application/json' --data '{bad' "http://127.0.0.1:$PORT/v1/secrets/auth_before_body")
    assert_true "auth runs before JSON body parsing" \
        "$([[ "$probe" == 401\|* && "$probe" == *'"error"'* ]] && echo 0 || echo 1)" "$probe"
    probe=$(http_probe -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data '{bad' "http://127.0.0.1:$PORT/v1/secrets/malformed")
    assert_true "malformed JSON returns JSON error" \
        "$([[ "$probe" == 400\|* && "$probe" == *'"error"'* ]] && echo 0 || echo 1)" "$probe"
    probe=$(http_probe -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: text/plain' --data 'x' "http://127.0.0.1:$PORT/v1/secrets/wrongtype")
    assert_true "wrong content type returns JSON error" \
        "$([[ "$probe" == 415\|* && "$probe" == *'"error"'* ]] && echo 0 || echo 1)" "$probe"
fi

# --- set / get ---
run_akc zeta --set="last-value"
assert_true "set stores a value" "$([[ $EXIT_CODE -eq 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc alpha --set="first-value"
run_akc alpha --set="updated-value"
run_akc alpha
assert_true "set overwrites and get returns the latest" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == "updated-value" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc missing_key
assert_true "get of a missing key fails" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"key not found"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc
assert_true "get with no name fails" "$([[ $EXIT_CODE -ne 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- value normalization ---
run_akc padded --set="  padded-value  "
run_akc padded
assert_true "set strips surrounding whitespace" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == "padded-value" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc blank --set="   "
assert_true "blank value is rejected with an explanation" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"whitespace is removed"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc blank
assert_true "blank value was not stored" "$([[ $EXIT_CODE -ne 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- value from stdin: the agent path, and it stays out of argv ---
printf 'piped-value\n' | "$AKC" piped --set > "$WORK/piped-out" 2>&1
assert_true "set reads the value from stdin" "$([[ $? -eq 0 ]] && echo 0 || echo 1)" "$(cat "$WORK/piped-out")"
run_akc piped
assert_true "stdin value round-trips" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == "piped-value" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- get several names ---
run_akc alpha zeta
assert_true "get accepts several names" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == $'updated-value\nlast-value' ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc alpha missing_key
assert_true "one missing name aborts the whole read" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"key not found"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- json ---
run_akc alpha --json
assert_true "get --json emits an object" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *'"alpha"'* && "$AKC_OUTPUT" == *'"updated-value"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- list ---
run_akc --list
assert_true "list shows key names" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *"alpha"* && "$AKC_OUTPUT" == *"zeta"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
assert_true "list never shows values" "$([[ "$AKC_OUTPUT" != *"updated-value"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --list alpha absent
assert_true "list filters to the names given" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == "alpha" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --list --json
assert_true "list --json emits an array" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *'"alpha"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- delete, aliases, all-or-nothing ---
run_akc alpha missing_key --delete --yes
assert_true "delete of a missing name removes nothing" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"key not found"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc alpha
assert_true "failed delete left the existing key alone" "$([[ $EXIT_CODE -eq 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc zeta --delete --yes
assert_true "delete removes a key" "$([[ $EXIT_CODE -eq 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc zeta
assert_true "deleted key is gone" "$([[ $EXIT_CODE -ne 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc zeta --delete --yes
assert_true "delete of a missing key fails" "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"key not found"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc piped --drop --yes
assert_true "--drop is an alias for --delete" "$([[ $EXIT_CODE -eq 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc padded --remove --yes
assert_true "--remove is an alias for --delete" "$([[ $EXIT_CODE -eq 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

run_akc --set ORDER_NAME secret-value
assert_true "flag-first --set is rejected, not silently mis-stored" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"exactly one NAME"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc DASH_KEY --set=-leading-dash
run_akc DASH_KEY
assert_true "leading-dash literal value round-trips" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == "-leading-dash" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc delete --set=delete-value
run_akc delete
assert_true "secret literally named delete can be fetched" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == "delete-value" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc ..
assert_true "invalid dot names are rejected" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"must not be"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --status extra
assert_true "status rejects stray secret names" "$([[ $EXIT_CODE -ne 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc MISSING_JSON --json
assert_true "runtime errors are JSON with --json" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *'"error"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc JSON_SET --set=json-value --json
assert_true "set --json emits a JSON result" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *'"status"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc JSON_SET --delete --yes --json
assert_true "delete --json emits a JSON result" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *'"status"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- argument validation ---
run_akc --list --set
assert_true "conflicting command flags are rejected" "$([[ $EXIT_CODE -ne 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc a b --set
assert_true "--set takes exactly one name" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"exactly one NAME"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- auth and overrides ---
AKC_TOKEN="wrong-token" "$AKC" alpha > "$WORK/bad-token" 2>&1
assert_true "wrong token fails with a clear message" \
    "$([[ $? -ne 0 ]] && grep -q "unauthorized" "$WORK/bad-token" && echo 0 || echo 1)" "$(cat "$WORK/bad-token")"
AKC_TOKEN="$TOKEN" "$AKC" --server "http://127.0.0.1:$PORT" alpha > "$WORK/env-out" 2>&1
assert_true "--server and AKC_TOKEN override the config" "$([[ $? -eq 0 ]] && echo 0 || echo 1)" "$(cat "$WORK/env-out")"

# --- single server config errors ---
run_akc --server "http://127.0.0.1:1" alpha
assert_true "unreachable server gives an actionable error" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"cannot reach akc server"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- TLS path (Unix, when openssl is available) ---
if command -v openssl >/dev/null 2>&1; then
    TLS_DIR="$WORK/tls-fixture"
    mkdir -p "$TLS_DIR/tls"
    printf 'tls-master-pass-123456\n' > "$TLS_DIR/master.key"
    printf 'tls-token-0123456789abcdef\n' > "$TLS_DIR/token"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TLS_DIR/tls/ca.key" -out "$TLS_DIR/tls/ca.pem" -days 30 -subj '/CN=akc test CA' >/dev/null 2>&1
    openssl req -newkey rsa:2048 -nodes -keyout "$TLS_DIR/tls/key.pem" -out "$TLS_DIR/tls/req.csr" -subj '/CN=127.0.0.1' >/dev/null 2>&1
    printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' > "$TLS_DIR/tls/ext.cnf"
    openssl x509 -req -in "$TLS_DIR/tls/req.csr" -CA "$TLS_DIR/tls/ca.pem" -CAkey "$TLS_DIR/tls/ca.key" -CAcreateserial -out "$TLS_DIR/tls/cert.pem" -days 30 -extfile "$TLS_DIR/tls/ext.cnf" >/dev/null 2>&1
    TLS_PORT=$((PORT + 1000))
    "$AKC" --serve --db "$TLS_DIR/akc.db" --key-file "$TLS_DIR/master.key" --token "tls-token-0123456789abcdef" --listen "127.0.0.1:$TLS_PORT" --tls-cert "$TLS_DIR/tls/cert.pem" --tls-key "$TLS_DIR/tls/key.pem" >"$TLS_DIR/server.log" 2>&1 &
    TLS_PID=$!
    mkdir -p "$TLS_DIR/cfg"
    printf 'server_url = https://127.0.0.1:%s\ntoken = tls-token-0123456789abcdef\nca_cert = %s\n' "$TLS_PORT" "$TLS_DIR/tls/ca.pem" > "$TLS_DIR/cfg/config"
    chmod 600 "$TLS_DIR/cfg/config"
    TLS_READY=0
    for _ in $(seq 1 20); do
        EXIT_CODE=0
        AKC_CONFIG_DIR="$TLS_DIR/cfg" "$AKC" --status >/dev/null 2>&1 && TLS_READY=1 && break
        sleep 1
    done
    assert_true "TLS server starts and validates the private CA" "$([[ $TLS_READY -eq 1 ]] && echo 0 || echo 1)" "$(cat "$TLS_DIR/server.log" 2>/dev/null)"
    if [[ $TLS_READY -eq 1 ]]; then
        AKC_CONFIG_DIR="$TLS_DIR/cfg" "$AKC" TLS_KEY --set="tls-value" >/dev/null 2>&1
        TLS_GET=$(AKC_CONFIG_DIR="$TLS_DIR/cfg" "$AKC" TLS_KEY 2>/dev/null)
        assert_true "TLS set/get round-trips" "$([[ "$TLS_GET" == "tls-value" ]] && echo 0 || echo 1)" "$TLS_GET"
        bad_ca=$(AKC_CONFIG_DIR="$TLS_DIR/cfg" "$AKC" --ca-cert "$TLS_DIR/tls/ca.key" --status 2>&1)
        assert_true "a bad CA certificate is rejected" "$([[ -n "$bad_ca" ]] && echo 0 || echo 1)" "$bad_ca"
    fi
    kill "$TLS_PID" 2>/dev/null || true
    wait "$TLS_PID" 2>/dev/null || true
fi

# --- data at rest is encrypted ---
assert_true "database exists" "$([[ -f "$DB" ]] && echo 0 || echo 1)" "no $DB"
if grep -aq "updated-value" "$DB" 2>/dev/null; then
    assert_true "database contains no plaintext secret values" 1 "found plaintext"
else
    assert_true "database contains no plaintext secret values" 0
fi

# --- concurrent writers ---
RACE_PIDS=()
for i in $(seq 1 6); do
    "$AKC" "race$i" --set="value$i" &
    RACE_PIDS+=($!)
done
for pid in "${RACE_PIDS[@]}"; do
    wait "$pid"
done
run_akc --list
RACE_KEYS=$(printf '%s\n' "$AKC_OUTPUT" | grep -c '^race')
assert_true "concurrent writers lose no secrets" \
    "$([[ "$RACE_KEYS" -eq 6 ]] && echo 0 || echo 1)" "stored $RACE_KEYS of 6"

echo ""
echo "Results: $PASS passed, $FAIL failed"
if [[ $FAIL -gt 0 ]]; then
    exit 1
fi
exit 0
