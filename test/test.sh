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
            printf '%s' "$candidate"; return 0
        fi
    done
    return 1
}
AKC="${AKC:-}"
if [[ -z "$AKC" ]]; then AKC="$(find_akc || true)"; fi
if [[ -z "$AKC" ]]; then
    echo "No build found; running cargo build --release..."
    cargo build --release || exit 1
    AKC="$(find_akc || true)"
fi
if [[ -z "$AKC" ]] || ! "$AKC" --version >/dev/null 2>&1; then
    echo "FAIL: no runnable binary found on $(uname -m)"
    exit 1
fi
echo "Using binary: $AKC"

PASS=0
FAIL=0
assert_true() {
    local name="$1" condition="$2" detail="${3:-}"
    if [[ "$condition" -eq 0 ]]; then PASS=$((PASS + 1)); echo "PASS  $name"
    else FAIL=$((FAIL + 1)); echo "FAIL  $name  $detail"; fi
}

WORK=$(mktemp -d)
export AKC_CONFIG_DIR="$WORK/config"
export AKC_STATE_DIR="$WORK/state"
mkdir -p "$AKC_CONFIG_DIR" "$AKC_STATE_DIR"
TOKEN="test-token-0123456789abcdef"
PORT=$((20000 + RANDOM % 20000))
DB="$WORK/akc.db"
KEY="$WORK/master.key"
printf 'test-pass-123-456789\n' > "$KEY"
chmod 600 "$KEY"
printf 'server_url = http://127.0.0.1:%s\ntoken = %s\n' "$PORT" "$TOKEN" > "$AKC_CONFIG_DIR/config"
chmod 600 "$AKC_CONFIG_DIR/config"
printf 'recovery-pass-123-456789\n' > "$WORK/recovery.key"
printf 'new-master-pass-1234567\n' > "$WORK/new.key"
chmod 600 "$WORK/recovery.key" "$WORK/new.key"
if ! "$AKC" --init-db --db "$DB" --key-file "$KEY" >"$WORK/init.log" 2>&1; then
    echo "FAIL: --init-db failed"; cat "$WORK/init.log"; exit 1
fi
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
run_akc_set() {
    local name="$1" value="$2"; shift 2
    local tmpfile; tmpfile=$(mktemp)
    EXIT_CODE=0
    printf '%s' "$value" | "$AKC" "$name" --set "$@" > "$tmpfile" 2>&1 || EXIT_CODE=$?
    AKC_OUTPUT=$(cat "$tmpfile")
    rm -f "$tmpfile"
}
run_stdout_stderr() {
    local tmpout tmperr
    tmpout=$(mktemp); tmperr=$(mktemp)
    EXIT_CODE=0
    "$AKC" "$@" > "$tmpout" 2> "$tmperr" < /dev/null || EXIT_CODE=$?
    AKC_OUTPUT=$(cat "$tmpout")
    AKC_STDERR=$(cat "$tmperr")
    rm -f "$tmpout" "$tmperr"
}

for _ in $(seq 1 40); do
    run_akc --status
    [[ $EXIT_CODE -eq 0 ]] && break
    sleep 1
done
if [[ $EXIT_CODE -ne 0 ]]; then echo "FAIL: server did not start"; cat "$SERVER_LOG"; exit 1; fi

# --- fail-closed database open / explicit init ---
run_akc --init-db --db "$DB" --key-file "$KEY" --json
assert_true "init-db refuses an existing database path" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"already exists"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
MISSING_DIR="$WORK/missing-db"
mkdir -p "$MISSING_DIR"
run_akc --serve --db "$MISSING_DIR/serve.db" --key-file "$KEY" --token "$TOKEN" --listen "127.0.0.1:$PORT"
assert_true "serve refuses a missing database and does not create it" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"--init-db"* && ! -e "$MISSING_DIR/serve.db" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
: > "$MISSING_DIR/zero.db"
run_akc --serve --db "$MISSING_DIR/zero.db" --key-file "$KEY" --token "$TOKEN" --listen "127.0.0.1:$PORT"
assert_true "serve refuses a zero-byte database" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"empty (0 bytes)"* && "$(stat -c %s "$MISSING_DIR/zero.db" 2>/dev/null || stat -f %z "$MISSING_DIR/zero.db")" == "0" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --export-vault "$MISSING_DIR/typo.akc" --db "$MISSING_DIR/typo.db" --key-file "$KEY" --vault-key-file "$WORK/recovery.key" --json
assert_true "export refuses a mistyped database path and does not create it" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"does not exist"* && ! -e "$MISSING_DIR/typo.db" && ! -e "$MISSING_DIR/typo.akc" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --rekey --db "$MISSING_DIR/typo2.db" --key-file "$KEY" --new-key-file "$WORK/new.key" --json
assert_true "rekey refuses a missing database and does not create it" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"does not exist"* && ! -e "$MISSING_DIR/typo2.db" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --export-vault "$MISSING_DIR/no-recovery.akc" --db "$DB" --key-file "$KEY" --json
assert_true "export requires an explicit recovery key" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"--vault-key-file"* && ! -e "$MISSING_DIR/no-recovery.akc" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --rekey --db "$DB" --key-file "$KEY" --new-key-file "$WORK/new.key" --json
assert_true "rekey refuses to run against a live server" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"locked"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --export-vault "$DB" --db "$DB" --key-file "$KEY" --vault-key-file "$WORK/recovery.key" --json
assert_true "export refuses to overwrite the database" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"refusing to write export"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --export-vault "$KEY" --db "$DB" --key-file "$KEY" --vault-key-file "$WORK/recovery.key" --json
assert_true "export refuses to overwrite the master key" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"refusing to write export"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --export-vault "$WORK/recovery.key" --db "$DB" --key-file "$KEY" --vault-key-file "$WORK/recovery.key" --json
assert_true "export refuses to overwrite the recovery key" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"refusing to write export"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --status --json
assert_true "refused exports left the live vault intact" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *'"status": "ok"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
printf 'perm-key-1234567890123456\n' > "$MISSING_DIR/perm.key"
chmod 644 "$MISSING_DIR/perm.key"
run_akc --init-db --db "$MISSING_DIR/perm.db" --key-file "$MISSING_DIR/perm.key" --json
assert_true "admin --json suppresses permission warnings" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *'"status": "ok"'* && "$AKC_OUTPUT" != *"warning:"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --bogus --json
assert_true "JSON usage errors are clean single-message JSON" \
    "$([[ $EXIT_CODE -eq 2 && "$AKC_OUTPUT" == *'"error":"unexpected argument'* && "$AKC_OUTPUT" != *"Usage:"* && "$AKC_OUTPUT" != *"error: error:"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- status / json shapes ---
run_akc --status
assert_true "status reports the server and client version" \
    "$([[ "$AKC_OUTPUT" == *"status    ok"* && "$AKC_OUTPUT" == *"version   7."* && "$AKC_OUTPUT" == *"client    7."* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --status --json
assert_true "status --json is machine readable with client_version" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *'"status": "ok"'* && "$AKC_OUTPUT" == *'"client_version"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- API error contract ---
if command -v curl >/dev/null 2>&1; then
    http_probe() {
        local out="$WORK/http-probe" code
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
    probe=$(http_probe "http://127.0.0.1:$PORT/v1/nope")
    assert_true "unknown route returns a JSON 404" \
        "$([[ "$probe" == 404\|* && "$probe" == *'"error"'* ]] && echo 0 || echo 1)" "$probe"
    probe=$(http_probe -X DELETE "http://127.0.0.1:$PORT/v1/status")
    assert_true "wrong method returns a JSON 405" \
        "$([[ "$probe" == 405\|* && "$probe" == *'"error"'* ]] && echo 0 || echo 1)" "$probe"
    head -c 1100000 /dev/zero > "$WORK/large.bin"
    probe=$(http_probe -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary "@$WORK/large.bin" "http://127.0.0.1:$PORT/v1/secrets/oversized")
    assert_true "oversized body names the 1 MiB limit" \
        "$([[ "$probe" == 413\|* && "$probe" == *'1 MiB limit'* ]] && echo 0 || echo 1)" "$probe"
fi

# --- set / get ---
run_akc_set zeta "last-value"
assert_true "set stores a value from stdin" "$([[ $EXIT_CODE -eq 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc_set alpha "first-value"
run_akc_set alpha "updated-value"
run_akc alpha
assert_true "set overwrites and get returns the latest" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == "updated-value" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc missing_key
assert_true "get of a missing key fails" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"secret not found"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc
if [[ "$(uname -s)" != "Darwin" ]]; then
    assert_true "no arguments shows the new start screen and names init" \
        "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *"No vault yet"* && "$AKC_OUTPUT" == *"akc init"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
fi

# --- no inline --set values; no reversal trap ---
run_akc ORDER_NAME --set="secret-value"
assert_true "--set=VALUE is rejected" "$([[ $EXIT_CODE -ne 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --set=ORDER_NAME secret-value
assert_true "flag-first --set=VALUE is rejected" "$([[ $EXIT_CODE -ne 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --set ORDER_NAME secret-value
assert_true "space-separated --set is rejected" "$([[ $EXIT_CODE -ne 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_stdout_stderr ORDER_NAME --json
assert_true "rejected set did not create secrets" "$([[ $EXIT_CODE -ne 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT $AKC_STDERR"

# --- exact value handling / stdin ---
run_akc_set padded "  padded-value  "
run_akc padded
assert_true "set preserves surrounding whitespace exactly" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == "  padded-value  " ]] && echo 0 || echo 1)" "[$AKC_OUTPUT]"
printf '%s' 'raw-value' | "$AKC" rawkey --set >/dev/null 2>&1
"$AKC" --raw rawkey > "$WORK/raw.out" 2>/dev/null
RAW_CODE=$?
assert_true "--raw prints exact bytes without a trailing newline" \
    "$([[ $RAW_CODE -eq 0 && "$(cat "$WORK/raw.out")" == "raw-value" && "$(wc -c < "$WORK/raw.out" | tr -d ' ')" == "9" ]] && echo 0 || echo 1)" "$(wc -c < "$WORK/raw.out")"
run_akc --raw rawkey --json
assert_true "--raw rejects combination with --json" \
    "$([[ $EXIT_CODE -eq 2 && "$AKC_OUTPUT" == *"--raw cannot be combined"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc_set blank ""
assert_true "empty value is rejected with an explanation" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"must not be empty"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc blank
assert_true "empty value was not stored" "$([[ $EXIT_CODE -ne 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc $'bad\nname'
assert_true "control characters in names are rejected" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"control characters"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc_set dash "-leading-dash"
run_akc dash
assert_true "leading-dash value round-trips via stdin" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == "-leading-dash" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- get several names ---
run_akc alpha zeta
assert_true "get accepts several names" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == $'updated-value\nlast-value' ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc alpha missing_key
assert_true "one missing name aborts the whole read" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"secret not found"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- json ---
run_akc alpha --json
assert_true "get --json emits an object" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *'"alpha"'* && "$AKC_OUTPUT" == *'"updated-value"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc_set JSON_SET "json-value" --json
assert_true "set --json emits pretty JSON" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *$'"status": "ok"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc JSON_SET --delete --yes --json
assert_true "delete --json emits pretty JSON" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *$'"status": "ok"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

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

# --- delete safety and aliases ---
run_akc zeta --delete
assert_true "non-interactive delete without --yes fails" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"--yes"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc zeta
assert_true "refused delete left the key alone" "$([[ $EXIT_CODE -eq 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc alpha missing_key --delete --yes
assert_true "delete of a missing name removes nothing" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"secret not found"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc alpha
assert_true "failed delete left the existing key alone" "$([[ $EXIT_CODE -eq 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc_set DUP "dup-value"
run_akc DUP DUP --delete --yes --json
assert_true "duplicate delete names are deduplicated" \
    "$([[ $EXIT_CODE -eq 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc DUP
assert_true "duplicate delete removed the key" "$([[ $EXIT_CODE -ne 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc zeta --delete --yes
assert_true "delete removes a key" "$([[ $EXIT_CODE -eq 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc zeta
assert_true "deleted key is gone" "$([[ $EXIT_CODE -ne 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc dash --drop --yes
assert_true "--drop is an alias for --delete" "$([[ $EXIT_CODE -eq 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc padded --remove --yes
assert_true "--remove is an alias for --delete" "$([[ $EXIT_CODE -eq 0 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- special names ---
DELETE_TMP=$(mktemp)
EXIT_CODE=0
printf '%s' "delete-value" | "$AKC" --set delete > "$DELETE_TMP" 2>&1 || EXIT_CODE=$?
AKC_OUTPUT=$(cat "$DELETE_TMP")
rm -f "$DELETE_TMP"
run_akc -- delete
assert_true "secret literally named delete can be fetched" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == "delete-value" ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc ..
assert_true "invalid dot names are rejected" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"must not be"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --status extra
assert_true "status rejects stray secret names" "$([[ $EXIT_CODE -eq 2 ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

# --- json errors / stderr contract ---
run_stdout_stderr MISSING_JSON --json
assert_true "runtime errors are JSON-only on stderr" \
    "$([[ $EXIT_CODE -eq 1 && -z "$AKC_OUTPUT" && "$AKC_STDERR" == *'"error"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT|$AKC_STDERR"
# permission warning suppression under --json
TMPCFG="$WORK/json-perm-config"; mkdir -p "$TMPCFG"
cp "$AKC_CONFIG_DIR/config" "$TMPCFG/config"
chmod 644 "$TMPCFG/config"
AKC_CONFIG_DIR="$TMPCFG" "$AKC" MISSING_JSON --json >"$WORK/o" 2>"$WORK/e" || true
assert_true "permission warning does not corrupt --json stderr" \
    "$(grep -q '"error"' "$WORK/e" && ! grep -q 'warning:' "$WORK/e" && echo 0 || echo 1)" "$(cat "$WORK/e")"
chmod 600 "$TMPCFG/config"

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
run_akc --server "http://127.0.0.1:1" alpha
assert_true "unreachable server gives an actionable error" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"cannot reach akc server"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --server "http://192.168.1.50:8787" --status
assert_true "plain HTTP to non-loopback is refused" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"refusing plaintext HTTP"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"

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
    "$AKC" --init-db --db "$TLS_DIR/akc.db" --key-file "$TLS_DIR/master.key" >/dev/null 2>&1
    TLS_PORT=$((PORT + 1000))
    "$AKC" --serve --db "$TLS_DIR/akc.db" --key-file "$TLS_DIR/master.key" --token "tls-token-0123456789abcdef" --listen "127.0.0.1:$TLS_PORT" --tls-cert "$TLS_DIR/tls/cert.pem" --tls-key "$TLS_DIR/tls/key.pem" >"$TLS_DIR/server.log" 2>&1 &
    TLS_PID=$!
    mkdir -p "$TLS_DIR/cfg" "$TLS_DIR/cfg-noca"
    printf 'server_url = https://127.0.0.1:%s\ntoken = tls-token-0123456789abcdef\nca_cert = %s\n' "$TLS_PORT" "$TLS_DIR/tls/ca.pem" > "$TLS_DIR/cfg/config"
    printf 'server_url = https://127.0.0.1:%s\ntoken = tls-token-0123456789abcdef\n' "$TLS_PORT" > "$TLS_DIR/cfg-noca/config"
    chmod 600 "$TLS_DIR/cfg/config" "$TLS_DIR/cfg-noca/config"
    TLS_READY=0
    for _ in $(seq 1 20); do
        AKC_CONFIG_DIR="$TLS_DIR/cfg" "$AKC" --status >/dev/null 2>&1 && TLS_READY=1 && break
        sleep 1
    done
    assert_true "TLS server starts and validates the private CA" "$([[ $TLS_READY -eq 1 ]] && echo 0 || echo 1)" "$(cat "$TLS_DIR/server.log" 2>/dev/null)"
    if [[ $TLS_READY -eq 1 ]]; then
        printf '%s' "tls-value" | AKC_CONFIG_DIR="$TLS_DIR/cfg" "$AKC" TLS_KEY --set >/dev/null 2>&1
        TLS_GET=$(AKC_CONFIG_DIR="$TLS_DIR/cfg" "$AKC" TLS_KEY 2>/dev/null)
        assert_true "TLS set/get round-trips" "$([[ "$TLS_GET" == "tls-value" ]] && echo 0 || echo 1)" "$TLS_GET"
        bad_ca=$(AKC_CONFIG_DIR="$TLS_DIR/cfg" "$AKC" --ca-cert "$TLS_DIR/tls/ca.key" --status 2>&1)
        assert_true "a bad CA certificate is rejected" "$([[ -n "$bad_ca" ]] && echo 0 || echo 1)" "$bad_ca"
        no_ca=$(AKC_CONFIG_DIR="$TLS_DIR/cfg-noca" "$AKC" --status --json 2>&1)
        no_ca_code=$?
        assert_true "TLS trust failures name ca_cert instead of claiming the server is down" \
            "$([[ $no_ca_code -ne 0 && "$no_ca" == *"TLS certificate"* && "$no_ca" == *"ca_cert"* && "$no_ca" != *"cannot reach akc server"* ]] && echo 0 || echo 1)" "$no_ca"
    fi
    kill "$TLS_PID" 2>/dev/null || true
    wait "$TLS_PID" 2>/dev/null || true

    # --- setup-server.sh recovery safety ---
    SETUP_FAIL="$WORK/setup-fail"
    mkdir -p "$SETUP_FAIL/data/tls" "$SETUP_FAIL/keys"
    printf 'existing-db' > "$SETUP_FAIL/data/akc.db"
    if AKC_DIR="$SETUP_FAIL/data" AKC_KEY_DIR="$SETUP_FAIL/keys" AKC_HOST=127.0.0.1 \
        bash scripts/setup-server.sh >"$SETUP_FAIL/out" 2>&1; then
        SETUP_RC=0
    else
        SETUP_RC=$?
    fi
    assert_true "setup script refuses to mint a new master key beside an existing database" \
        "$([[ $SETUP_RC -ne 0 && "$(cat "$SETUP_FAIL/out")" == *"master.key is missing"* && ! -e "$SETUP_FAIL/keys/master.key" ]] && echo 0 || echo 1)" "$(cat "$SETUP_FAIL/out")"
    SETUP_PARTIAL="$WORK/setup-partial"
    mkdir -p "$SETUP_PARTIAL/data/tls" "$SETUP_PARTIAL/keys"
    printf 'partial-master-pass-1234\n' > "$SETUP_PARTIAL/keys/master.key"
    printf 'existing-db' > "$SETUP_PARTIAL/data/akc.db"
    cp "$TLS_DIR/tls/ca.pem" "$SETUP_PARTIAL/data/tls/ca.pem"
    cp "$TLS_DIR/tls/cert.pem" "$SETUP_PARTIAL/data/tls/cert.pem"
    if AKC_DIR="$SETUP_PARTIAL/data" AKC_KEY_DIR="$SETUP_PARTIAL/keys" AKC_HOST=127.0.0.1 \
        bash scripts/setup-server.sh >"$SETUP_PARTIAL/out" 2>&1; then
        SETUP_PARTIAL_RC=0
    else
        SETUP_PARTIAL_RC=$?
    fi
    assert_true "setup script regenerates missing TLS private keys for an existing database" \
        "$([[ $SETUP_PARTIAL_RC -eq 0 && -f "$SETUP_PARTIAL/keys/tls/ca.key" && -f "$SETUP_PARTIAL/keys/tls/key.pem" && -f "$SETUP_PARTIAL/data/tls/cert.pem" && "$(cat "$SETUP_PARTIAL/out")" == *"Existing database found"* ]] && echo 0 || echo 1)" "$(cat "$SETUP_PARTIAL/out" 2>/dev/null)"
fi

# --- multi-token file + SIGHUP reload ---
TOK_DIR="$WORK/token-reload"
mkdir -p "$TOK_DIR/cfg-a" "$TOK_DIR/cfg-b"
printf 'alpha-token-0123456789\n' > "$TOK_DIR/tokens"
chmod 600 "$TOK_DIR/tokens"
printf 'tok-master-pass-123456\n' > "$TOK_DIR/master.key"
"$AKC" --init-db --db "$TOK_DIR/akc.db" --key-file "$TOK_DIR/master.key" >/dev/null 2>&1
TOK_PORT=$((PORT + 1500))
"$AKC" --serve --db "$TOK_DIR/akc.db" --key-file "$TOK_DIR/master.key" --token-file "$TOK_DIR/tokens" --listen "127.0.0.1:$TOK_PORT" >"$TOK_DIR/server.log" 2>&1 &
TOK_PID=$!
printf 'server_url = http://127.0.0.1:%s\ntoken = alpha-token-0123456789\n' "$TOK_PORT" > "$TOK_DIR/cfg-a/config"
printf 'server_url = http://127.0.0.1:%s\ntoken = beta-token-0123456789\n' "$TOK_PORT" > "$TOK_DIR/cfg-b/config"
chmod 600 "$TOK_DIR/cfg-a/config" "$TOK_DIR/cfg-b/config"
TOK_READY=0
for _ in $(seq 1 20); do
    AKC_CONFIG_DIR="$TOK_DIR/cfg-a" "$AKC" --status >/dev/null 2>&1 && TOK_READY=1 && break
    sleep 1
done
assert_true "multi-token server starts" "$([[ $TOK_READY -eq 1 ]] && echo 0 || echo 1)" "$(cat "$TOK_DIR/server.log" 2>/dev/null)"
if [[ $TOK_READY -eq 1 ]]; then
    printf '%s\n' 'beta-token-0123456789' > "$TOK_DIR/tokens"
    kill -HUP "$TOK_PID"
    sleep 1
    AKC_CONFIG_DIR="$TOK_DIR/cfg-a" "$AKC" --status >/dev/null 2>&1
    A_CODE=$?
    AKC_CONFIG_DIR="$TOK_DIR/cfg-b" "$AKC" --status >/dev/null 2>&1
    B_CODE=$?
    assert_true "SIGHUP reload revokes removed token and accepts new token" \
        "$([[ $A_CODE -ne 0 && $B_CODE -eq 0 ]] && echo 0 || echo 1)" "a=$A_CODE b=$B_CODE"
    chmod 644 "$TOK_DIR/tokens"
    printf '# no tokens: revoke all\n' > "$TOK_DIR/tokens"
    kill -HUP "$TOK_PID"
    sleep 1
    AKC_CONFIG_DIR="$TOK_DIR/cfg-b" "$AKC" --status >/dev/null 2>&1
    B_CODE=$?
    assert_true "SIGHUP with an empty token file revokes all clients" \
        "$([[ $B_CODE -ne 0 ]] && echo 0 || echo 1)" "b=$B_CODE"
    assert_true "token reload warns about permissive file mode" \
        "$(grep -q 'readable by other users' "$TOK_DIR/server.log" && echo 0 || echo 1)" "$(cat "$TOK_DIR/server.log")"
fi
kill "$TOK_PID" 2>/dev/null || true
wait "$TOK_PID" 2>/dev/null || true

# --- admin commands: live export, import, rekey ---
ADMIN_DIR="$WORK/admin"
mkdir -p "$ADMIN_DIR"
printf 'import-master-1234567890\n' > "$ADMIN_DIR/import.key"
printf 'rekey-master-1234567890\n' > "$ADMIN_DIR/rekey.key"
chmod 600 "$ADMIN_DIR/import.key" "$ADMIN_DIR/rekey.key"
run_akc --export-vault "$ADMIN_DIR/live.akc" --db "$DB" --key-file "$KEY" --vault-key-file "$WORK/recovery.key" --json
assert_true "export-vault works against a live server" \
    "$([[ $EXIT_CODE -eq 0 && -s "$ADMIN_DIR/live.akc" && "$AKC_OUTPUT" == *'"exported"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --import-vault "$ADMIN_DIR/live.akc" --db "$ADMIN_DIR/imported.db" --key-file "$ADMIN_DIR/import.key" --vault-key-file "$WORK/recovery.key" --json
assert_true "import-vault restores the export into a fresh database" \
    "$([[ $EXIT_CODE -eq 0 && -s "$ADMIN_DIR/imported.db" && "$AKC_OUTPUT" == *'"imported"'* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --import-vault "$ADMIN_DIR/live.akc" --db "$ADMIN_DIR/imported.db" --key-file "$ADMIN_DIR/import.key" --vault-key-file "$WORK/recovery.key" --json
assert_true "import-vault refuses an existing database path" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"already exists"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --rekey --db "$ADMIN_DIR/imported.db" --key-file "$ADMIN_DIR/import.key" --new-key-file "$ADMIN_DIR/rekey.key"
assert_true "rekey output is generic and does not mention container ownership" \
    "$([[ $EXIT_CODE -eq 0 && "$AKC_OUTPUT" == *"mode 600"* && "$AKC_OUTPUT" != *"99:100"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
run_akc --rekey --db "$ADMIN_DIR/imported.db" --key-file "$ADMIN_DIR/rekey.key" --new-key-file "$ADMIN_DIR/rekey.key" --json
assert_true "rekey refuses identical old and new master keys" \
    "$([[ $EXIT_CODE -ne 0 && "$AKC_OUTPUT" == *"must differ"* ]] && echo 0 || echo 1)" "$AKC_OUTPUT"
ADMIN_PORT=$((PORT + 1700))
"$AKC" --serve --db "$ADMIN_DIR/imported.db" --key-file "$ADMIN_DIR/rekey.key" --token "$TOKEN" --listen "127.0.0.1:$ADMIN_PORT" >"$ADMIN_DIR/server.log" 2>&1 &
ADMIN_PID=$!
ADMIN_GET=""
for _ in $(seq 1 20); do
    if ADMIN_GET=$("$AKC" --server "http://127.0.0.1:$ADMIN_PORT" alpha 2>/dev/null); then break; fi
    sleep 1
done
kill "$ADMIN_PID" 2>/dev/null || true
wait "$ADMIN_PID" 2>/dev/null || true
assert_true "rekeyed imported vault serves the exported secret" \
    "$([[ "$ADMIN_GET" == "updated-value" ]] && echo 0 || echo 1)" "$ADMIN_GET $(cat "$ADMIN_DIR/server.log" 2>/dev/null)"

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
    (printf '%s' "value$i" | "$AKC" "race$i" --set >/dev/null 2>&1) &
    RACE_PIDS+=($!)
done
for pid in "${RACE_PIDS[@]}"; do wait "$pid"; done
run_akc --list
RACE_KEYS=$(printf '%s\n' "$AKC_OUTPUT" | grep -c '^race')
assert_true "concurrent writers lose no secrets" \
    "$([[ "$RACE_KEYS" -eq 6 ]] && echo 0 || echo 1)" "stored $RACE_KEYS of 6"

echo ""
echo "Results: $PASS passed, $FAIL failed"
if [[ $FAIL -gt 0 ]]; then exit 1; fi
exit 0
