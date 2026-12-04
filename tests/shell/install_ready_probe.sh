#!/usr/bin/env bash
# Offline tests for check_panel_inventory in install.sh.
#
# A fake curl on PATH stands in for the panel API. install.sh is sourced with
# CB_INSTALL_LIB_ONLY=1 so only the probe functions run; main is never invoked.
set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "${SCRIPT_DIR}/../.." && pwd)
INSTALL_SH="${REPO_ROOT}/install.sh"
SECRET_TOKEN="SuperSecretToken-123"

# Use an explicit base instead of inheriting TMPDIR, which may be read-only in
# sandboxed CI. The probe's own mktemp calls then use the writable dir below.
WORK_DIR_BASE="${CB_TEST_TMPDIR:-/tmp}"
WORK_DIR=$(mktemp -d "${WORK_DIR_BASE}/cbnode-ready-probe.XXXXXX") || {
    echo "cannot create a temporary work directory under ${WORK_DIR_BASE}" >&2
    exit 1
}
if [ -z "$WORK_DIR" ] || [ ! -d "$WORK_DIR" ]; then
    echo "cannot create a temporary work directory under ${WORK_DIR_BASE}" >&2
    exit 1
fi
cleanup_work_dir() {
    if [ -n "${WORK_DIR:-}" ] && [ -d "$WORK_DIR" ]; then
        rm -rf "$WORK_DIR"
    fi
}
trap cleanup_work_dir EXIT
export TMPDIR="${WORK_DIR}/tmp"
BIN_DIR="${WORK_DIR}/bin"
STATE_DIR="${WORK_DIR}/state"
mkdir -p "$BIN_DIR" "$STATE_DIR" "$TMPDIR"

# Fake curl. FAKE_CURL_MODE selects the response; call count is persisted in
# $FAKE_STATE_DIR/calls so tests can assert retry/skip behavior.
cat >"${BIN_DIR}/curl" <<'FAKE_CURL'
#!/usr/bin/env bash
set -u
: "${FAKE_STATE_DIR:?}"
: "${FAKE_CURL_MODE:?}"
ORIG_ARGS="$*"
printf '%s' "$ORIG_ARGS" >"${FAKE_STATE_DIR}/argv"

count_file="${FAKE_STATE_DIR}/calls"
count=0
if [ -f "$count_file" ]; then
    count=$(cat "$count_file")
fi
count=$((count + 1))
printf '%s' "$count" >"$count_file"

out_file=""
url=""
method=""
content_type=""
data=""
data_arg=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o)
            out_file="$2"
            shift 2
            ;;
        -X)
            method="$2"
            shift 2
            ;;
        -H)
            if [ "$2" = "Content-Type: application/json" ]; then
                content_type="${2#Content-Type: }"
            fi
            shift 2
            ;;
        --data)
            data="$2"
            shift 2
            ;;
        --data-binary)
            data_arg="$2"
            shift 2
            ;;
        --max-time|-w)
            shift 2
            ;;
        -s|-S|-sS)
            shift
            ;;
        *)
            url="$1"
            shift
            ;;
    esac
done

if [ "$data_arg" = "@-" ]; then
    data=$(cat)
fi

{
    printf 'url=%s\n' "$url"
    printf 'method=%s\n' "$method"
    printf 'content_type=%s\n' "$content_type"
} >"${FAKE_STATE_DIR}/request_meta"
printf '%s' "$data" >"${FAKE_STATE_DIR}/request_data"

body=""
code=""
case "$FAKE_CURL_MODE" in
    nodes_empty)
        body='{"nodes":[]}'
        code="200"
        ;;
    nodes_one)
        body='{"nodes":[{"id":1}]}'
        code="200"
        ;;
    html_challenge)
        body='<html><head><title>Just a moment...</title></head><body>Checking your browser</body></html>'
        code="200"
        ;;
    forbidden)
        body='{"error":"forbidden"}'
        code="403"
        ;;
    sequence_500_200)
        if [ "$count" -eq 1 ]; then
            body='{"error":"internal"}'
            code="500"
        else
            body='{"nodes":[]}'
            code="200"
        fi
        ;;
    network_error)
        exit 7
        ;;
    missing_nodes)
        body='{"base_config":{}}'
        code="200"
        ;;
    nodes_null)
        body='{"nodes":null}'
        code="200"
        ;;
    always_500)
        body='{"error":"internal"}'
        code="500"
        ;;
    *)
        body='{"nodes":[]}'
        code="200"
        ;;
esac

if [ -n "$out_file" ]; then
    printf '%s' "$body" >"$out_file"
fi
printf '%s' "$code"
FAKE_CURL
chmod +x "${BIN_DIR}/curl"

export PATH="${BIN_DIR}:${PATH}"
export FAKE_STATE_DIR="${STATE_DIR}"

# Source install.sh as a library. It installs its own ERR/EXIT traps and enables
# set -e, so restore the test shell's settings and traps afterwards.
CB_INSTALL_LIB_ONLY=1
# shellcheck disable=SC1090
. "$INSTALL_SH"
trap - ERR EXIT
trap cleanup_work_dir EXIT
set +e
set -uo pipefail

PASS=0
FAIL=0
FAILED_NAMES=""

ok() {
    PASS=$((PASS + 1))
    printf 'PASS %s\n' "$1"
}

not_ok() {
    FAIL=$((FAIL + 1))
    FAILED_NAMES="${FAILED_NAMES}${FAILED_NAMES:+ }$1"
    printf 'FAIL %s\n' "$1"
}

assert_eq() {
    local desc="$1" expected="$2" actual="$3"
    if [ "$expected" = "$actual" ]; then
        ok "$desc"
    else
        not_ok "${desc} (expected [${expected}], got [${actual}])"
    fi
}

assert_contains() {
    local desc="$1" haystack="$2" needle="$3"
    case "$haystack" in
        *"$needle"*) ok "$desc" ;;
        *) not_ok "${desc} (missing [${needle}])" ;;
    esac
}

# Deliberately does not print the needle: it is the machine TOKEN.
assert_not_contains() {
    local desc="$1" haystack="$2" needle="$3"
    case "$haystack" in
        *"$needle"*) not_ok "$desc" ;;
        *) ok "$desc" ;;
    esac
}

assert_file_equals() {
    local desc="$1" expected="$2" file="$3"
    local actual=""
    if [ -f "$file" ]; then
        actual=$(cat "$file")
    fi
    if [ "$expected" = "$actual" ]; then
        ok "$desc"
    else
        not_ok "$desc (request body mismatch)"
    fi
}

reset_env() {
    local mode="$1"
    rm -rf "$STATE_DIR"
    mkdir -p "$STATE_DIR"
    export FAKE_CURL_MODE="$mode"
    PANEL_URL="https://panel.example.com"
    TOKEN="$SECRET_TOKEN"
    MACHINE_ID="42"
    REFRESH_BINARY_ONLY=0
    READY_MAX_ATTEMPTS=2
    READY_INTERVAL_SECONDS=0
}

curl_calls() {
    if [ -f "${STATE_DIR}/calls" ]; then
        cat "${STATE_DIR}/calls"
    else
        printf '0'
    fi
}

run_probe() {
    local mode="$1"
    reset_env "$mode"
    OUTPUT=$(check_panel_inventory 2>&1)
    RC=$?
    assert_not_contains "token not leaked to output (${mode})" "$OUTPUT" "$SECRET_TOKEN"
}

run_skip() {
    local desc="$1"
    OUTPUT=$(check_panel_inventory 2>&1)
    RC=$?
    assert_eq "${desc}: returns 0" "0" "$RC"
    assert_eq "${desc}: does not call curl" "0" "$(curl_calls)"
    assert_not_contains "${desc}: token not leaked" "$OUTPUT" "$SECRET_TOKEN"
}

# a) 200 {"nodes":[]}: an empty inventory is ready.
run_probe nodes_empty
assert_eq "a: empty nodes returns success" "0" "$RC"
assert_eq "a: empty nodes uses one request" "1" "$(curl_calls)"

# a2) Request shape (URL/trailing slash, POST, JSON body) is part of the contract.
reset_env nodes_empty
PANEL_URL="https://panel.example.com/"
OUTPUT=$(check_panel_inventory 2>&1)
RC=$?
assert_eq "a: trailing-slash panel URL succeeds" "0" "$RC"
assert_contains "a: request URL is normalized" "$(cat "${STATE_DIR}/request_meta")" \
    "url=https://panel.example.com/api/v2/server/machine/nodes"
assert_contains "a: request method is POST" "$(cat "${STATE_DIR}/request_meta")" "method=POST"
assert_contains "a: request is JSON" "$(cat "${STATE_DIR}/request_meta")" \
    "content_type=application/json"
assert_file_equals "a: request body carries token and machine_id" \
    '{"token":"SuperSecretToken-123","machine_id":42}' "${STATE_DIR}/request_data"
assert_not_contains "a: token is not passed in curl argv" \
    "$(cat "${STATE_DIR}/argv")" "$SECRET_TOKEN"
assert_not_contains "a: token not leaked to output (request shape)" "$OUTPUT" "$SECRET_TOKEN"

# b) 200 {"nodes":[{"id":1}]}: a non-empty inventory is ready.
run_probe nodes_one
assert_eq "b: populated nodes returns success" "0" "$RC"
assert_eq "b: populated nodes uses one request" "1" "$(curl_calls)"

# c) 200 HTML challenge page: fail immediately with Cloudflare/WAF guidance.
run_probe html_challenge
assert_eq "c: HTML challenge fails" "1" "$RC"
assert_contains "c: mentions Cloudflare" "$OUTPUT" "Cloudflare"
assert_contains "c: mentions WAF" "$OUTPUT" "WAF"
assert_contains "c: suggests Bot Fight Mode skip" "$OUTPUT" "Bot Fight Mode"
assert_contains "c: names the API path" "$OUTPUT" "/api/v2/server/"
assert_eq "c: HTML challenge is not retried" "1" "$(curl_calls)"

# d) 403: credential rejection is immediate.
run_probe forbidden
assert_eq "d: 403 fails" "1" "$RC"
assert_contains "d: reports HTTP 403" "$OUTPUT" "403"
assert_contains "d: reports credential rejection" "$OUTPUT" "credentials"
assert_eq "d: 403 is not retried" "1" "$(curl_calls)"

# e) 500 then 200: one retry, then success.
run_probe sequence_500_200
assert_eq "e: 500 then 200 succeeds" "0" "$RC"
assert_eq "e: 500 then 200 makes two requests" "2" "$(curl_calls)"

# f) curl rc=7: retries are exhausted, then fail with a reachability message.
run_probe network_error
assert_eq "f: network error fails after retries" "1" "$RC"
assert_eq "f: network error exhausts READY_MAX_ATTEMPTS" "2" "$(curl_calls)"
assert_contains "f: reports network error" "$OUTPUT" "network error"
assert_contains "f: reports curl exit code" "$OUTPUT" "curl exit code 7"
assert_contains "f: reports panel unreachable" "$OUTPUT" "unreachable"

# j) Persistent 5xx: retries are exhausted and the status is reported.
run_probe always_500
assert_eq "j: persistent 500 fails" "1" "$RC"
assert_eq "j: persistent 500 uses READY_MAX_ATTEMPTS" "2" "$(curl_calls)"
assert_contains "j: reports HTTP 500" "$OUTPUT" "HTTP 500"
assert_contains "j: reports panel unreachable" "$OUTPUT" "unreachable"

# g) Skip paths: no curl call at all.
reset_env nodes_empty
REFRESH_BINARY_ONLY=1
run_skip "g1: REFRESH_BINARY_ONLY=1"

reset_env nodes_empty
PANEL_URL=""
run_skip "g2: empty PANEL_URL"

reset_env nodes_empty
TOKEN=""
run_skip "g3: empty TOKEN"

reset_env nodes_empty
MACHINE_ID=""
run_skip "g4: empty MACHINE_ID"

# h) 200 JSON without a nodes key: fail even though the body is valid JSON.
run_probe missing_nodes
assert_eq "h: missing nodes fails" "1" "$RC"
assert_contains "h: reports missing nodes" "$OUTPUT" "nodes"
assert_contains "h: mentions Cloudflare/WAF" "$OUTPUT" "Cloudflare"
assert_eq "h: missing nodes is not retried" "1" "$(curl_calls)"

# k) 200 {"nodes":null}: the key exists but is not an inventory array.
run_probe nodes_null
assert_eq "k: null nodes fails" "1" "$RC"
assert_contains "k: reports nodes array" "$OUTPUT" "nodes"
assert_eq "k: null nodes is not retried" "1" "$(curl_calls)"

# i) Invalid machine_id must fail safe without sending credentials.
reset_env nodes_empty
MACHINE_ID="not-a-number"
OUTPUT=$(check_panel_inventory 2>&1)
RC=$?
assert_eq "i: invalid machine_id fails" "1" "$RC"
assert_eq "i: invalid machine_id does not call curl" "0" "$(curl_calls)"
assert_not_contains "i: token not leaked" "$OUTPUT" "$SECRET_TOKEN"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
if [ "$FAIL" -ne 0 ]; then
    printf 'Failed: %s\n' "$FAILED_NAMES"
    exit 1
fi
exit 0
