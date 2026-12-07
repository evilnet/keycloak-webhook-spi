#!/usr/bin/env bash
# Does this module still fit a Keycloak version? Needs only Docker.
#
#   check-keycloak.sh [--interface|--behaviour] [--postgres] [--only <check-name>] <keycloak-version>
#   check-keycloak.sh --interface --accept <keycloak-version>
#
# With neither --interface nor --behaviour, both layers run. Each failed check prints
#   FAIL <check-name>: <what was expected, what happened>
# and the script exits 1 at the end if any check failed; exit 0 means the module fits.
#
# The interface layer (no server) builds and unit-tests the module against that version's jars,
# compares the signatures of the Keycloak types the module relies on (javap) with the baseline in
# check/baseline/, and checks two facts about how Keycloak calls the module in that version's
# bytecode. --accept rewrites the baseline from that version instead of comparing (read the
# difference first, and run the behaviour layer after).
#
# The behaviour layer builds the jar for that version in a Maven container, starts that version's
# official Keycloak image with it on a docker network of its own, and drives the token endpoint and
# the admin REST API with curl from small containers on that network. --only runs one behaviour
# check (after provider-active). IRCBF_CHECK_LOG=<file> keeps the Keycloak log of the run.
# By default the server runs as `start-dev` (its built-in H2 database, local caches). --postgres
# runs it as a production `start` against a PostgreSQL container instead, which is what puts the
# per-account record's row under a real database's locking.
#
# Everything either layer creates is named ircbf-check-<random>-... and removed on exit; nothing
# publishes a host port; Maven and javap run as the calling user.
set -u -o pipefail
# In a pipeline, match with `grep -c ... >/dev/null`, never `grep -q`: -q exits at the first match, the
# writer of a large input then dies of SIGPIPE, and pipefail turns a match into a failure.

HERE=$(cd "$(dirname "$0")" && pwd)
MAVEN_IMAGE=maven:3.9-eclipse-temurin-21
CURL_IMAGE=curlimages/curl:8.11.0
POSTGRES_IMAGE=postgres:17-alpine
REALM=ircbf-check
ADMIN_USER=admin
ADMIN_PASSWORD=ircbf-check-admin
# The password grant's answer to a wrong password and to a refused login alike (400 invalid_grant
# since Keycloak 26.6; 26.5 and older answered 401).
REFUSED=400

usage() {
    echo "usage: $0 [--interface|--behaviour] [--postgres] [--only <check-name>] <keycloak-version>" >&2
    echo "       $0 --interface --accept <keycloak-version>" >&2
    exit 2
}

LAYER=both
ACCEPT=0
POSTGRES=0
ONLY=
VERSION=
while [ $# -gt 0 ]; do
    case "$1" in
        --interface) LAYER=interface ;;
        --behaviour) LAYER=behaviour ;;
        --accept) ACCEPT=1 ;;
        --postgres) POSTGRES=1 ;;
        --only) shift; [ $# -gt 0 ] || usage; ONLY=$1 ;;
        -h|--help) usage ;;
        -*) usage ;;
        *) [ -z "$VERSION" ] || usage; VERSION=$1 ;;
    esac
    shift
done
[ -n "$VERSION" ] || usage
if [ $POSTGRES = 1 ] && [ "$LAYER" = interface ]; then
    echo "--postgres is for the behaviour layer: the interface layer starts no server" >&2
    usage
fi
if [ $ACCEPT = 1 ] && [ "$LAYER" != interface ]; then
    echo "--accept rewrites the interface baseline: use it with --interface" >&2
    usage
fi
case "$VERSION" in *[!A-Za-z0-9._-]*) echo "bad version: $VERSION" >&2; exit 2 ;; esac

FAILED=0
fail() { echo "FAIL $1: $2"; FAILED=1; }
pass() { echo "PASS $1"; }

# ---------------------------------------------------------------- run-wide names and cleanup

RUN="ircbf-check-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
NET=$RUN
KC=$RUN-kc
DB=$RUN-db
ADMIN_RUNNER=$RUN-admin
TMP=
CREATED=()

cleanup() {
    local c
    # IRCBF_CHECK_LOG=<file> keeps the Keycloak log of the run.
    [ -n "${IRCBF_CHECK_LOG-}" ] && docker logs "$KC" >"$IRCBF_CHECK_LOG" 2>&1
    # Only what this run created: the names it recorded, and anything else carrying its random prefix.
    for c in "${CREATED[@]+"${CREATED[@]}"}" $(docker ps -aq --filter "name=^/$RUN-"); do
        docker rm -f "$c" >/dev/null 2>&1
    done
    docker network rm "$NET" >/dev/null 2>&1
    [ -n "$TMP" ] && rm -rf "$TMP"
}

# ---------------------------------------------------------------- behaviour layer

# start_runner NAME: a container on the check network whose only job is to run curl; each has an
# address of its own. Sets RUNNER to its name (not called in a subshell, so CREATED keeps it).
RUNNER=
start_runner() {
    RUNNER=$RUN-$1
    CREATED+=("$RUNNER")
    docker run -d --name "$RUNNER" --network "$NET" --entrypoint sleep "$CURL_IMAGE" 3600 >/dev/null
}

# wait_for_realm WHEN: until the check realm answers; WHEN (start, restart) is for the messages.
wait_for_realm() {
    local when=$1 waited=0
    until [ "$(docker exec "$ADMIN_RUNNER" curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$KC:8080/realms/$REALM")" = 200 ]; do
        if [ "$(docker inspect -f '{{.State.Running}}' "$KC" 2>/dev/null)" != true ]; then
            fail keycloak-$when "Keycloak exited during $when; last log lines:"
            docker logs --tail 30 "$KC" 2>&1
            return 1
        fi
        waited=$((waited + 2))
        if [ $waited -ge 300 ]; then
            fail keycloak-$when "realm $REALM not reachable after 300 s; last log lines:"
            docker logs --tail 30 "$KC" 2>&1
            return 1
        fi
        sleep 2
    done
}

# login RUNNER CLIENT USER PASSWORD [HEADER-ADDRESS [ONE-TIME-CODE]]: prints the token endpoint's
# HTTP status.
login() {
    local runner=$1 client=$2 user=$3 password=$4 addr=${5-} totp=${6-} secret=()
    case "$client" in
        relay) secret=(--data-urlencode client_secret=relay-secret) ;;
        plain) secret=(--data-urlencode client_secret=plain-secret) ;;
        unmarked) secret=(--data-urlencode client_secret=unmarked-secret) ;;
    esac
    local header=() code=()
    [ -n "$addr" ] && header=(-H "X-IRC-Client-Address: $addr")
    [ -n "$totp" ] && code=(--data-urlencode "totp=$totp")
    docker exec "$runner" curl -s -o /dev/null -w '%{http_code}' --max-time 60 \
        "${header[@]+"${header[@]}"}" \
        --data-urlencode grant_type=password --data-urlencode "client_id=$client" "${secret[@]}" \
        --data-urlencode "username=$user" --data-urlencode "password=$password" "${code[@]+"${code[@]}"}" \
        "http://$KC:8080/realms/$REALM/protocol/openid-connect/token"
}

# burst RUNNER CLIENT PASSWORD USER ADDRESS [USER ADDRESS ...]: one password-grant login per
# (user, header address) pair, all started at once from inside the runner; prints one HTTP status
# per line.
burst() {
    local runner=$1 client=$2 password=$3 secret=
    shift 3
    case "$client" in
        relay) secret=relay-secret ;;
        plain) secret=plain-secret ;;
        unmarked) secret=unmarked-secret ;;
    esac
    docker exec "$runner" sh -c '
        url=$1 client=$2 secret=$3 password=$4
        shift 4
        while [ $# -ge 2 ]; do
            user=$1 addr=$2
            shift 2
            curl -s -o /dev/null -w "%{http_code}\n" --max-time 60 -H "X-IRC-Client-Address: $addr" \
                --data-urlencode grant_type=password --data-urlencode "client_id=$client" \
                --data-urlencode "client_secret=$secret" --data-urlencode "username=$user" \
                --data-urlencode "password=$password" "$url" &
        done
        wait' sh "http://$KC:8080/realms/$REALM/protocol/openid-connect/token" "$client" "$secret" "$password" "$@"
}

# status USER-ID FIELD: one field of the admin console's brute-force status for that user.
status() {
    admin_get "/admin/realms/$REALM/attack-detection/brute-force/users/$1" | first_value "$2"
}

# first_string KEY: the first "KEY":"value" in the JSON on stdin.
first_string() { grep -o "\"$1\":\"[^\"]*\"" | head -1 | sed 's/^"[^"]*":"//; s/"$//'; }
# first_value KEY: the first "KEY":<number|true|false> in the JSON on stdin.
first_value() { grep -o "\"$1\":[^,}]*" | head -1 | sed 's/^"[^"]*"://'; }
# json_object KEY: the object value of the first "KEY":{...} in the JSON on stdin.
json_object() {
    tr -d '\n' | awk -v key="\"$1\":{" '{
        i = index($0, key); if (i == 0) exit 1
        s = substr($0, i + length(key) - 1); depth = 0; instr = 0; esc = 0
        for (j = 1; j <= length(s); j++) {
            c = substr(s, j, 1)
            if (instr) { if (esc) esc = 0; else if (c == "\\") esc = 1; else if (c == "\"") instr = 0; continue }
            if (c == "\"") instr = 1
            else if (c == "{") depth++
            else if (c == "}") { depth--; if (depth == 0) { print substr(s, 1, j); exit 0 } }
        }
        exit 1 }'
}

# json_array_objects: each top-level object of the JSON array on stdin, one per line.
json_array_objects() {
    tr -d '\n' | awk '{
        depth = 0; instr = 0; esc = 0; start = 0
        for (j = 1; j <= length($0); j++) {
            c = substr($0, j, 1)
            if (instr) { if (esc) esc = 0; else if (c == "\\") esc = 1; else if (c == "\"") instr = 0; continue }
            if (c == "\"") instr = 1
            else if (c == "{") { if (depth == 0) start = j; depth++ }
            else if (c == "}") { depth--; if (depth == 0) print substr($0, start, j - start + 1) }
        }
    }'
}

admin_token() {
    docker exec "$ADMIN_RUNNER" curl -s --max-time 30 \
        --data-urlencode grant_type=password --data-urlencode client_id=admin-cli \
        --data-urlencode "username=$ADMIN_USER" --data-urlencode "password=$ADMIN_PASSWORD" \
        "http://$KC:8080/realms/master/protocol/openid-connect/token" | first_string access_token
}

# admin_get PATH: prints the body.
admin_get() {
    docker exec "$ADMIN_RUNNER" curl -s --max-time 60 -H "Authorization: Bearer $(admin_token)" \
        "http://$KC:8080$1"
}

# admin_send METHOD PATH [JSON]: prints the HTTP status.
admin_send() {
    local body=()
    [ $# -ge 3 ] && body=(-H 'Content-Type: application/json' --data "$3")
    docker exec "$ADMIN_RUNNER" curl -s -o /dev/null -w '%{http_code}' --max-time 60 -X "$1" \
        -H "Authorization: Bearer $(admin_token)" "${body[@]+"${body[@]}"}" "http://$KC:8080$2"
}

user_id() {
    admin_get "/admin/realms/$REALM/users?username=$1&exact=true" | first_string id
}

# Pool counts (per-user records) go; pair locks go with them (their generation is stale).
# Familiar marks and source windows are not per user and stay, so every check uses its own addresses.
reset_counts() {
    local code
    code=$(admin_send DELETE "/admin/realms/$REALM/attack-detection/brute-force/users")
    [ "$code" = 204 ] || { echo "reset: DELETE attack-detection returned $code" >&2; return 1; }
}

# Each check owns its addresses (documentation ranges; 192.0.2.0/24 is the shared-address range):
#   stranger-locked-owner-open  198.51.100.1 (familiar), 203.0.113.7
#   pool-caps-spread            198.51.100.16 (familiar), 203.0.113.101-110
#   nonrelay-header-ignored     203.0.113.9, 203.0.113.10, and its runner's own address
#   unmarked-relay-warns        203.0.113.11, 203.0.113.12 (headers only), and its runner's own address
#   relay-no-header             its runner's own address only
#   shared-is-unknown           192.0.2.5
#   source-limit                203.0.113.50
#   parallel-two-addresses      198.51.100.32, 198.51.100.33 (both made familiar first)
#   same-moment-logins-all-get-in 198.51.100.96 (made familiar first), 203.0.113.140-144 (each new)
#   browser-flow-header-ignored 198.51.100.48, and its runner's own address
#   public-relay-not-relay      203.0.113.120, 203.0.113.121, and its runner's own address
#   anonymous-registration-makes-no-relay  none (no login)
#   pool-holds-under-burst      203.0.113.161-200 (40 strangers), 203.0.113.201
#   spray-counts-under-burst    203.0.113.70 (users spray01-spray12, and fifth)
#   pair-holds-under-burst      203.0.113.80
#   familiar-sources-in-parallel 198.51.100.64, 198.51.100.65 (both made familiar first)
#   console-shows-pair-lock     203.0.113.20
#   console-unlock-releases-pair 203.0.113.21
#   event-carries-source        203.0.113.30
#   lock-ends                   203.0.113.31
#   pool-ignores-quick-login    203.0.113.130-134
#   password-grant-success-is-counted 203.0.113.60 (owner; detection-off's user is fourth)
#   familiar-failures-keep-the-record 198.51.100.80 (made familiar first)
#   familiar-failure-leaves-the-pool-clock 198.51.100.81 (made familiar first), 203.0.113.90-99
#   detection-off               203.0.113.60
#   otp-failure-never-disables  203.0.113.51 (user otpuser)
#   permanent-lockout-not-applied 203.0.113.40
#   restart-keeps-the-account-lock 198.51.100.112 (made familiar first), 203.0.113.211-222
# Every check also runs curl from a container of its own, so the connection address is its own too.

check_provider_active() {
    local name=provider-active info obj provs ours max others log
    info=$(admin_get /admin/serverinfo)
    obj=$(printf '%s' "$info" | json_object bruteForceProtector) \
        || { fail $name "server-info lists no bruteForceProtector SPI"; return; }
    provs=$(printf '%s' "$obj" | grep -o '"[A-Za-z0-9_.-]*":{[^{}]*}' | sed 's/^"\([^"]*\)":.*"order":\(-\{0,1\}[0-9]*\).*/\1 \2/')
    ours=$(printf '%s\n' "$provs" | awk '$1 == "irc-brute-force" { print $2 }')
    if [ -z "$ours" ]; then
        fail $name "expected irc-brute-force among the bruteForceProtector providers, server-info lists: $obj"
        return
    fi
    max=$(printf '%s\n' "$provs" | awk '$1 != "irc-brute-force" { if (m == "" || $2 > m) m = $2 } END { print m }')
    if [ "$ours" -le 0 ] || { [ -n "$max" ] && [ "$ours" -le "$max" ]; }; then
        fail $name "expected irc-brute-force to have the highest order above 0 (Keycloak's default rule), got: $provs"
        return
    fi
    log=$(docker logs "$KC" 2>&1)
    if ! printf '%s\n' "$log" | grep -c -- 'Set default provider for bruteForceProtector to irc-brute-force' >/dev/null; then
        fail $name "expected Keycloak to log 'Set default provider for bruteForceProtector to irc-brute-force'; it did not"
        return
    fi
    if ! printf '%s\n' "$log" | grep 'irc-brute-force: settings' | grep -c -- 'shared-addresses=192.0.2.0/24 .*source-limit=8 ' >/dev/null; then
        fail $name "expected the provider's settings line with shared-addresses=192.0.2.0/24 and source-limit=8, got: $(printf '%s\n' "$log" | grep 'irc-brute-force: settings' || echo none)"
        return
    fi
    pass $name
}

check_stranger_locked_owner_open() {
    local name=stranger-locked-owner-open r code i
    start_runner stranger && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    code=$(login "$r" relay owner right-password 198.51.100.1)
    [ "$code" = 200 ] || { fail $name "setup: owner's familiar login from 198.51.100.1 returned $code"; return; }
    for i in 1 2 3; do
        code=$(login "$r" relay owner wrong-password 203.0.113.7)
        [ "$code" = "$REFUSED" ] || { fail $name "wrong password $i from 203.0.113.7 returned $code, expected $REFUSED"; return; }
    done
    code=$(login "$r" relay owner right-password 203.0.113.7)
    [ "$code" = "$REFUSED" ] || { fail $name "expected the right password from 203.0.113.7 to be refused (pair locked), got $code"; return; }
    code=$(login "$r" relay owner right-password 198.51.100.1)
    [ "$code" = 200 ] || { fail $name "expected the owner at familiar 198.51.100.1 to log in, got $code"; return; }
    pass $name
}

check_pool_caps_spread() {
    local name=pool-caps-spread r code i
    start_runner pool && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    code=$(login "$r" relay owner right-password 198.51.100.16)
    [ "$code" = 200 ] || { fail $name "setup: owner's familiar login from 198.51.100.16 returned $code"; return; }
    for i in 101 102 103 104 105 106 107 108 109; do
        code=$(login "$r" relay owner wrong-password "203.0.113.$i")
        [ "$code" = "$REFUSED" ] || { fail $name "wrong password from 203.0.113.$i returned $code, expected $REFUSED"; return; }
    done
    code=$(login "$r" relay owner right-password 203.0.113.110)
    [ "$code" = "$REFUSED" ] || { fail $name "expected the right password from a 10th address (203.0.113.110) to be refused (pool of 9 locked), got $code"; return; }
    code=$(login "$r" relay owner right-password 198.51.100.16)
    [ "$code" = 200 ] || { fail $name "expected the owner at familiar 198.51.100.16 to log in while the pool is locked, got $code"; return; }
    code=$(login "$r" relay owner right-password 203.0.113.110)
    [ "$code" = "$REFUSED" ] || { fail $name "expected 203.0.113.110 still refused after the owner's success (nothing forgiven), got $code"; return; }
    pass $name
}

check_nonrelay_header_ignored() {
    local name=nonrelay-header-ignored r code i
    start_runner nonrelay && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    for i in 1 2 3; do
        code=$(login "$r" plain other wrong-password 203.0.113.9)
        [ "$code" = "$REFUSED" ] || { fail $name "wrong password $i (plain, header 203.0.113.9) returned $code, expected $REFUSED"; return; }
    done
    code=$(login "$r" plain other right-password 203.0.113.10)
    [ "$code" = "$REFUSED" ] || { fail $name "expected plain + header 203.0.113.10 to be refused (all counted under the connection's address), got $code"; return; }
    # Control: the lock is that connection's pair, not the whole user.
    code=$(login "$r" relay other right-password 203.0.113.10)
    [ "$code" = 200 ] || { fail $name "expected relay + header 203.0.113.10 to log in (only the connection's address is locked), got $code"; return; }
    # The ignored header is logged by client id, never with its value (how and how often:
    # unmarked-relay-warns).
    local log
    log=$(docker logs "$KC" 2>&1)
    if printf '%s\n' "$log" | grep -c -- '203\.0\.113\.9\b' >/dev/null; then
        fail $name "the header's value 203.0.113.9 appears in the Keycloak log: $(printf '%s\n' "$log" | grep '203\.0\.113\.9\b' | head -1)"; return
    fi
    pass $name
}

check_unmarked_relay_warns() {
    local name=unmarked-relay-warns r code i log lines
    start_runner unmarked && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    # unmarked is confidential and not marked, and no other check uses it (the warning is logged
    # once per client, so a client another check used would prove nothing here): on the password
    # grant its header is a warning (a relay someone forgot to mark), once. web is public: its
    # header is debug only.
    for i in 1 2; do
        code=$(login "$r" unmarked fifth right-password 203.0.113.11)
        [ "$code" = 200 ] || { fail $name "setup: unmarked + header 203.0.113.11 returned $code, expected 200"; return; }
    done
    code=$(login "$r" web fifth right-password 203.0.113.12)
    [ "$code" = 200 ] || { fail $name "setup: web + header 203.0.113.12 returned $code, expected 200"; return; }
    log=$(docker logs "$KC" 2>&1)
    lines=$(printf '%s\n' "$log" | grep -E ' WARN +\[io\.github\.evilnet\.keycloak\.bruteforce\.' \
        | grep -F 'client unmarked in realm ircbf-check sent the X-IRC-Client-Address header' | grep -cF 'irc.relay=true')
    [ "$lines" = 1 ] || { fail $name "expected one WARN for client unmarked naming irc.relay=true, found $lines: $(printf '%s\n' "$log" | grep -F 'client unmarked in realm' || echo none)"; return; }
    lines=$(printf '%s\n' "$log" | grep -E ' WARN +\[io\.github\.evilnet\.keycloak\.bruteforce\.' | grep -cF 'client web ')
    [ "$lines" = 0 ] || { fail $name "expected no WARN for the public client web, found: $(printf '%s\n' "$log" | grep -E ' WARN .*client web ')"; return; }
    lines=$(printf '%s\n' "$log" | grep -E ' DEBUG +\[io\.github\.evilnet\.keycloak\.bruteforce\.' \
        | grep -cF 'ignored the X-IRC-Client-Address header from client web ')
    [ "$lines" = 1 ] || { fail $name "expected the public client's ignored header logged once at debug level, found $lines lines"; return; }
    if printf '%s\n' "$log" | grep -cE -- '203\.0\.113\.1[12]\b' >/dev/null; then
        fail $name "a header's value appears in the Keycloak log: $(printf '%s\n' "$log" | grep -E '203\.0\.113\.1[12]\b' | head -1)"; return
    fi
    pass $name
}

check_relay_no_header() {
    local name=relay-no-header r code i
    start_runner noheader && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    for i in 1 2 3; do
        code=$(login "$r" relay other wrong-password)
        [ "$code" = "$REFUSED" ] || { fail $name "wrong password $i (relay, no header) returned $code, expected $REFUSED"; return; }
    done
    code=$(login "$r" relay other right-password)
    [ "$code" = 200 ] || { fail $name "expected relay with no header to log in (unknown source: pool of 9, no pair), got $code"; return; }
    code=$(login "$r" plain other right-password)
    [ "$code" = 200 ] || { fail $name "expected plain from the relay's own address to log in (that address was never counted), got $code"; return; }
    pass $name
}

check_shared_is_unknown() {
    local name=shared-is-unknown r code i
    start_runner shared && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    for i in 1 2 3; do
        code=$(login "$r" relay other wrong-password 192.0.2.5)
        [ "$code" = "$REFUSED" ] || { fail $name "wrong password $i from 192.0.2.5 returned $code, expected $REFUSED"; return; }
    done
    code=$(login "$r" relay other right-password 192.0.2.5)
    [ "$code" = 200 ] || { fail $name "expected 192.0.2.5 (shared: unknown source, no pair) to log in, got $code"; return; }
    pass $name
}

check_source_limit() {
    local name=source-limit r code u i
    start_runner source && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    for u in owner other third fourth; do
        for i in 1 2; do
            code=$(login "$r" relay "$u" wrong-password 203.0.113.50)
            [ "$code" = "$REFUSED" ] || { fail $name "wrong password for $u from 203.0.113.50 returned $code, expected $REFUSED"; return; }
        done
    done
    code=$(login "$r" relay other right-password 203.0.113.50)
    [ "$code" = "$REFUSED" ] || { fail $name "expected 203.0.113.50 refused after 8 failures across 4 users (source-limit=8), got $code"; return; }
    pass $name
}

check_parallel_two_addresses() {
    local name=parallel-two-addresses r out ok round code a
    start_runner parallel && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    # Goal 5 is for the owner's familiar places: make both familiar first, one login each.
    for a in 198.51.100.32 198.51.100.33; do
        code=$(login "$r" relay owner right-password $a)
        [ "$code" = 200 ] || { fail $name "setup: owner's familiar login from $a returned $code"; return; }
    done
    ok=0
    for round in $(seq 1 20); do
        out=$(burst "$r" relay right-password owner 198.51.100.32 owner 198.51.100.33)
        ok=$((ok + $(printf '%s\n' "$out" | grep -c '^200$')))
    done
    [ "$ok" = 40 ] || { fail $name "expected all 40 parallel logins from familiar 198.51.100.32/.33 to succeed, $ok did"; return; }
    pass $name
}

check_same_moment_logins_all_get_in() {
    local name=same-moment-logins-all-get-in r out ok round code a
    start_runner samemoment && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    # Several connections of one user logging in again at the same moment (after a netsplit, say),
    # all from one address: each waits its turn, none is refused. First from a familiar address.
    code=$(login "$r" relay owner right-password 198.51.100.96)
    [ "$code" = 200 ] || { fail $name "setup: owner's familiar login from 198.51.100.96 returned $code"; return; }
    ok=0
    for round in $(seq 1 10); do
        out=$(burst "$r" relay right-password owner 198.51.100.96 owner 198.51.100.96 owner 198.51.100.96 owner 198.51.100.96)
        ok=$((ok + $(printf '%s\n' "$out" | grep -c '^200$')))
    done
    [ "$ok" = 40 ] || { fail $name "expected all 40 same-moment logins from familiar 198.51.100.96 to succeed, $ok did"; return; }
    # Then from addresses the owner has never used: four at once from each, all strangers until
    # the first of them has committed.
    for a in 203.0.113.140 203.0.113.141 203.0.113.142 203.0.113.143 203.0.113.144; do
        out=$(burst "$r" relay right-password owner $a owner $a owner $a owner $a)
        [ "$(printf '%s\n' "$out" | grep -c '^200$')" = 4 ] \
            || { fail $name "expected 4 same-moment logins from new address $a to succeed, got: $(echo $out)"; return; }
    done
    pass $name
}

check_browser_flow_header_ignored() {
    local name=browser-flow-header-ignored r page action code i id failures
    start_runner browser && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id third)
    # The real browser login, through a relay client that has the standard flow on: Keycloak puts
    # that client in the context, but it never authenticated, so the header must not count.
    page=$(docker exec "$r" curl -s --max-time 60 -c /tmp/cookies -b /tmp/cookies \
        "http://$KC:8080/realms/$REALM/protocol/openid-connect/auth?client_id=relay-browser&response_type=code&scope=openid&redirect_uri=http%3A%2F%2F127.0.0.1%2Fircbf-callback")
    for i in 1 2 3; do
        action=$(printf '%s' "$page" | grep -o 'action="[^"]*"' | head -1 | sed 's/^action="//; s/"$//; s/&amp;/\&/g')
        [ -n "$action" ] || { fail $name "no login form on the browser login page (before post $i)"; return; }
        page=$(docker exec "$r" curl -s --max-time 60 -c /tmp/cookies -b /tmp/cookies \
            -H "X-IRC-Client-Address: 198.51.100.48" \
            --data-urlencode username=third --data-urlencode password=wrong-password "$action")
    done
    printf '%s' "$page" | grep -c -- 'action="' >/dev/null || { fail $name "the third wrong post did not return the login form"; return; }
    code=$(login "$r" relay third right-password 198.51.100.48)
    [ "$code" = 200 ] || { fail $name "expected the relay password grant with header 198.51.100.48 to log in (browser failures not counted under that address), got $code"; return; }
    failures=$(status "$id" numFailures)
    [ -n "$failures" ] && [ "$failures" -gt 0 ] || { fail $name "expected the browser failures counted (numFailures > 0), got '$failures'"; return; }
    pass $name
}

check_anonymous_registration_makes_no_relay() {
    local name=anonymous-registration-makes-no-relay r code
    start_runner anonreg || { fail $name "setup failed"; return; }
    r=$RUNNER
    # The README's claim that only people the realm trusts with clients can make a relay rests on
    # this: as Keycloak ships, nobody registers a client without a token.
    code=$(docker exec "$r" curl -s -o /dev/null -w '%{http_code}' --max-time 30 -H 'Content-Type: application/json' \
        --data '{"clientId":"anon-relay","publicClient":false,"directAccessGrantsEnabled":true,"attributes":{"irc.relay":"true"}}' \
        "http://$KC:8080/realms/$REALM/clients-registrations/default")
    [ "$code" = 403 ] || { fail $name "expected an anonymous client registration refused (403), got $code"; return; }
    pass $name
}

check_public_relay_not_relay() {
    local name=public-relay-not-relay r code i
    start_runner public && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    # web is public and carries irc.relay=true: it never authenticates, so it is not a relay.
    for i in 1 2 3; do
        code=$(login "$r" web fourth wrong-password 203.0.113.120)
        [ "$code" = "$REFUSED" ] || { fail $name "wrong password $i (web, header 203.0.113.120) returned $code, expected $REFUSED"; return; }
    done
    code=$(login "$r" web fourth right-password 203.0.113.121)
    [ "$code" = "$REFUSED" ] || { fail $name "expected web + header 203.0.113.121 refused (all counted under the connection's address), got $code"; return; }
    code=$(login "$r" relay fourth right-password 203.0.113.121)
    [ "$code" = 200 ] || { fail $name "expected relay + header 203.0.113.121 to log in (only the connection's address is locked), got $code"; return; }
    pass $name
}

check_pool_holds_under_burst() {
    local name=pool-holds-under-burst r out i id failures code pairs=()
    start_runner poolburst && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id other)
    for i in $(seq 161 200); do pairs+=(other "203.0.113.$i"); done
    out=$(burst "$r" relay wrong-password "${pairs[@]}")
    [ "$(printf '%s\n' "$out" | grep -c "^$REFUSED\$")" = 40 ] || { fail $name "expected 40 refusals or wrong-password answers, got: $(echo $out)"; return; }
    failures=$(status "$id" numFailures)
    [ -n "$failures" ] && [ "$failures" -ge 1 ] && [ "$failures" -le 9 ] \
        || { fail $name "expected 1 <= numFailures <= 9 (the pool limit) after 40 parallel strangers, got '$failures'"; return; }
    code=$(login "$r" relay other right-password 203.0.113.201)
    if [ "$failures" = 9 ]; then
        [ "$code" = "$REFUSED" ] || { fail $name "the pool reached 9: expected a 41st stranger refused, got $code"; return; }
    else
        [ "$code" = 200 ] || { fail $name "the pool stayed at $failures: expected a 41st stranger to log in, got $code"; return; }
    fi
    echo "  ($name: $failures of 40 parallel failures counted)"
    pass $name
}

check_spray_counts_under_burst() {
    local name=spray-counts-under-burst r out wave code u i sum failures users=()
    start_runner spray && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    for i in $(seq -w 1 12); do users+=("spray$i"); done
    # One stranger address (203.0.113.70) sprays 12 users in 8 waves of 3 different users at once;
    # each user is in exactly 2 waves. Why these numbers (source-limit 8, pair limit 3, pool 9):
    # - First-time logins from one address go one at a time (the source's slot), so each wave lets
    #   in at least one attempt and refuses the rest as busy, or lets them in one after another.
    # - No user can be refused by its own records before the source locks: a user has at most one
    #   earlier failure from this address when its second wave comes (pair limit 3, pool 9). So
    #   the attempt holding the source's slot is counted unless the source is already locked.
    # - Hence after 8 waves the source has counted at least 8 and is locked; and because each
    #   attempt reads the source count only while holding the slot, after the previous holder's
    #   failure was committed, it cannot count past 8. Exactly 8.
    # - Waves of 3 (not 4) so that a provider which lets parallel attempts all pass the source
    #   check (one slot per user only) overshoots: 3, 6, then 9.
    # Every one of these failures is also counted on that user's pool (unfamiliar source), and
    # nothing else touches these users, so the sum of their numFailures is what the source counted.
    for wave in $(seq 0 7); do
        local args=()
        for i in 0 1 2; do args+=("${users[$(( (wave * 3 + i) % 12 ))]}" 203.0.113.70); done
        out=$(burst "$r" relay wrong-password "${args[@]}")
        [ "$(printf '%s\n' "$out" | grep -c "^$REFUSED\$")" = 3 ] || { fail $name "wave $((wave + 1)): expected 3 x $REFUSED, got: $(echo $out)"; return; }
    done
    code=$(login "$r" relay fifth right-password 203.0.113.70)
    [ "$code" = "$REFUSED" ] || { fail $name "expected 203.0.113.70 refused for fifth (source-limit=8 reached under parallel failures), got $code"; return; }
    sum=0
    for u in "${users[@]}"; do
        failures=$(status "$(user_id "$u")" numFailures)
        [ -n "$failures" ] || { fail $name "no brute-force status for $u"; return; }
        sum=$((sum + failures))
    done
    [ "$sum" = 8 ] || { fail $name "expected exactly 8 failures counted from 203.0.113.70 (the source limit; the sum of the 12 users' numFailures), got $sum"; return; }
    pass $name
}

check_pair_holds_under_burst() {
    local name=pair-holds-under-burst r out wave id failures disabled code
    start_runner pairburst && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id third)
    # 12 failures from one stranger address: four waves of three at once.
    for wave in 1 2 3 4; do
        out=$(burst "$r" relay wrong-password third 203.0.113.80 third 203.0.113.80 third 203.0.113.80)
        [ "$(printf '%s\n' "$out" | grep -c "^$REFUSED\$")" = 3 ] || { fail $name "wave $wave: expected 3 x $REFUSED, got: $(echo $out)"; return; }
    done
    code=$(login "$r" relay third right-password 203.0.113.80)
    [ "$code" = "$REFUSED" ] || { fail $name "expected 203.0.113.80 refused (pair locked), got $code"; return; }
    # Bound: exactly the pair limit. An attempt takes the user's slot before it reads any record,
    # and the slot is freed only after the holder's failure is committed, so no attempt is let
    # through on a stale count: counting stops at 3. (The pool counts the same failures.)
    failures=$(status "$id" numFailures)
    [ -n "$failures" ] && [ "$failures" -ge 1 ] && [ "$failures" -le 3 ] \
        || { fail $name "expected 1 <= numFailures <= 3 (the pair limit, no overshoot), got '$failures'"; return; }
    # The pool (<= 3 of 9) is open, so the console shows the user locked only through the pair lock.
    disabled=$(status "$id" disabled)
    [ "$disabled" = true ] || { fail $name "expected the console to show the pair lock (disabled true), got '$disabled'"; return; }
    pass $name
}

check_familiar_sources_in_parallel() {
    local name=familiar-sources-in-parallel r out round code a id failures disabled
    start_runner familiar && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id owner)
    for a in 198.51.100.64 198.51.100.65; do
        code=$(login "$r" relay owner right-password $a)
        [ "$code" = 200 ] || { fail $name "setup: owner's familiar login from $a returned $code"; return; }
    done
    # Three rounds, each two wrong passwords from each familiar address, all four at once. A
    # familiar address has a slot of its own, so in every round at least one attempt per address
    # is let in and counted on its pair: after three rounds both pairs (limit 3) are locked.
    # The guard is probabilistic: it shows the two addresses do not block each other only when
    # their attempts actually overlap, which parallel curls make likely, not certain. A provider
    # that serialised all of one user's familiar logins could pass a run whose attempts happened
    # not to overlap.
    for round in 1 2 3; do
        out=$(burst "$r" relay wrong-password owner 198.51.100.64 owner 198.51.100.64 owner 198.51.100.65 owner 198.51.100.65)
        [ "$(printf '%s\n' "$out" | grep -c "^$REFUSED\$")" = 4 ] || { fail $name "round $round: expected 4 x $REFUSED, got: $(echo $out)"; return; }
    done
    for a in 198.51.100.64 198.51.100.65; do
        code=$(login "$r" relay owner right-password $a)
        [ "$code" = "$REFUSED" ] || { fail $name "expected the right password from $a refused (its pair locked), got $code"; return; }
    done
    disabled=$(status "$id" disabled)
    [ "$disabled" = true ] || { fail $name "expected the console to show the pair locks (disabled true), got '$disabled'"; return; }
    failures=$(status "$id" numFailures)
    [ "$failures" = 0 ] || { fail $name "expected numFailures 0 (familiar failures never count on the pool), got '$failures'"; return; }
    pass $name
}

check_console_shows_pair_lock() {
    local name=console-shows-pair-lock r code i id disabled
    start_runner showlock && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id owner)
    for i in 1 2 3; do
        code=$(login "$r" relay owner wrong-password 203.0.113.20)
        [ "$code" = "$REFUSED" ] || { fail $name "wrong password $i from 203.0.113.20 returned $code, expected $REFUSED"; return; }
    done
    # 3 of the pool's 9: only the pair lock can make the console say disabled.
    disabled=$(status "$id" disabled)
    [ "$disabled" = true ] || { fail $name "expected the console's lock status disabled true (pair owner/203.0.113.20 locked), got '$disabled'"; return; }
    pass $name
}

check_console_unlock_releases_pair() {
    local name=console-unlock-releases-pair r code i id disabled
    start_runner unlock && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id owner)
    for i in 1 2 3; do
        code=$(login "$r" relay owner wrong-password 203.0.113.21)
        [ "$code" = "$REFUSED" ] || { fail $name "wrong password $i from 203.0.113.21 returned $code, expected $REFUSED"; return; }
    done
    code=$(login "$r" relay owner right-password 203.0.113.21)
    [ "$code" = "$REFUSED" ] || { fail $name "setup: expected the right password from 203.0.113.21 refused before the unlock (pair locked), got $code"; return; }
    disabled=$(status "$id" disabled)
    [ "$disabled" = true ] || { fail $name "setup: expected the console to show the lock before the unlock, got '$disabled'"; return; }
    code=$(admin_send DELETE "/admin/realms/$REALM/attack-detection/brute-force/users/$id")
    [ "$code" = 204 ] || { fail $name "the console's unlock (DELETE) returned $code"; return; }
    code=$(login "$r" relay owner right-password 203.0.113.21)
    [ "$code" = 200 ] || { fail $name "expected the right password from 203.0.113.21 to log in after the unlock, got $code"; return; }
    disabled=$(status "$id" disabled)
    [ "$disabled" = false ] || { fail $name "expected the console to show disabled false after the unlock, got '$disabled'"; return; }
    pass $name
}

check_event_carries_source() {
    local name=event-carries-source r code i id events
    start_runner event && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id owner)
    for i in 1 2 3; do
        code=$(login "$r" relay owner wrong-password 203.0.113.30)
        [ "$code" = "$REFUSED" ] || { fail $name "wrong password $i from 203.0.113.30 returned $code, expected $REFUSED"; return; }
    done
    events=$(admin_get "/admin/realms/$REALM/events?type=USER_DISABLED_BY_TEMPORARY_LOCKOUT&max=1000" | json_array_objects)
    printf '%s\n' "$events" | grep -F '"ipAddress":"203.0.113.30"' | grep -F "\"userId\":\"$id\"" \
        | grep -cF -- '"irc_bf_record":"pair"' >/dev/null \
        || { fail $name "expected a USER_DISABLED_BY_TEMPORARY_LOCKOUT event for owner with ipAddress 203.0.113.30 and details.irc_bf_record pair, got: $(printf '%s\n' "$events" | grep -F 203.0.113.30 || echo none for that address)"; return; }
    pass $name
}

# Changes the realm, and puts the setting back whatever happens. It sleeps: a lock
# ending is a matter of time passing, so it sets Wait increment to 3 s (the pair's first lock is
# then 3 s), waits 5 s, and expects the right password from the locked address to log in.
check_lock_ends() {
    local name=lock-ends r code problem= back
    start_runner lockends && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    code=$(admin_send PUT "/admin/realms/$REALM" '{"waitIncrementSeconds":3}')
    if [ "$code" = 204 ]; then
        problem=$(lock_ends_steps "$r")
    else
        problem="setting Wait increment to 3 s returned $code"
    fi
    back=$(admin_send PUT "/admin/realms/$REALM" '{"waitIncrementSeconds":60}')
    [ "$back" = 204 ] || { fail $name "setting Wait increment back to 60 s returned $back${problem:+; also: $problem}"; return; }
    [ -z "$problem" ] || { fail $name "$problem"; return; }
    pass $name
}

# lock_ends_steps RUNNER: prints what went wrong, or nothing.
lock_ends_steps() {
    local r=$1 code i
    for i in 1 2 3; do
        code=$(login "$r" relay other wrong-password 203.0.113.31)
        [ "$code" = "$REFUSED" ] || { echo "wrong password $i from 203.0.113.31 returned $code, expected $REFUSED"; return; }
    done
    code=$(login "$r" relay other right-password 203.0.113.31)
    [ "$code" = "$REFUSED" ] || { echo "expected the right password from 203.0.113.31 refused right after the third failure (pair locked for 3 s), got $code"; return; }
    sleep 5
    code=$(login "$r" relay other right-password 203.0.113.31)
    [ "$code" = 200 ] || { echo "expected the right password from 203.0.113.31 to log in 5 s later (the 3 s lock over), got $code"; return; }
}

check_password_grant_success_is_counted() {
    local name=password-grant-success-is-counted r code round i
    start_runner success && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    # A success Keycloak passed no counted credential type with would be ignored: the pair would
    # reach 4 failures and lock (limit 3), and the last right password would be refused.
    for round in 1 2; do
        for i in 1 2; do
            code=$(login "$r" relay owner wrong-password 203.0.113.60)
            [ "$code" = "$REFUSED" ] || { fail $name "round $round: wrong password $i from 203.0.113.60 returned $code, expected $REFUSED"; return; }
        done
        code=$(login "$r" relay owner right-password 203.0.113.60)
        [ "$code" = 200 ] || { fail $name "round $round: expected the right password from 203.0.113.60 to log in (the password-grant success before it cleared the pair), got $code"; return; }
    done
    pass $name
}

check_familiar_failures_keep_the_record() {
    local name=familiar-failures-keep-the-record r code i id status failures last
    start_runner keeprecord && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id owner)
    code=$(login "$r" relay owner right-password 198.51.100.80)
    [ "$code" = 200 ] || { fail $name "setup: owner's familiar login from 198.51.100.80 returned $code"; return; }
    # No other failure for owner since the reset: only familiar failures keep the per-user record
    # alive (Keycloak 26.8 drops it at once while its lastFailure is 0, and the pair would start a
    # new generation on every failure and never lock).
    for i in 1 2 3; do
        code=$(login "$r" relay owner wrong-password 198.51.100.80)
        [ "$code" = "$REFUSED" ] || { fail $name "wrong password $i from 198.51.100.80 returned $code, expected $REFUSED"; return; }
    done
    code=$(login "$r" relay owner right-password 198.51.100.80)
    [ "$code" = "$REFUSED" ] || { fail $name "expected the right password from familiar 198.51.100.80 refused (its pair locked), got $code"; return; }
    status=$(admin_get "/admin/realms/$REALM/attack-detection/brute-force/users/$id")
    last=$(printf '%s' "$status" | first_value lastFailure)
    failures=$(printf '%s' "$status" | first_value numFailures)
    [ -n "$last" ] && [ "$last" != 0 ] || { fail $name "expected the per-user record kept (lastFailure non-zero), got: $status"; return; }
    [ "$failures" = 0 ] || { fail $name "expected numFailures 0 (familiar failures never count on the pool), got: $status"; return; }
    pass $name
}

# Changes the realm, and puts the setting back whatever happens. It sleeps (9 s): the pool's clock
# shows only in when the pool's count starts again, which is a matter of time passing.
check_familiar_failure_leaves_the_pool_clock() {
    local name=familiar-failure-leaves-the-pool-clock r code problem= back id
    start_runner poolclock && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id owner)
    code=$(login "$r" relay owner right-password 198.51.100.81)
    [ "$code" = 200 ] || { fail $name "setup: owner's familiar login from 198.51.100.81 returned $code"; return; }
    code=$(admin_send PUT "/admin/realms/$REALM" '{"maxDeltaTimeSeconds":8}')
    if [ "$code" = 204 ]; then
        problem=$(pool_clock_steps "$r" "$id")
    else
        problem="setting Failure reset time to 8 s returned $code"
    fi
    back=$(admin_send PUT "/admin/realms/$REALM" '{"maxDeltaTimeSeconds":43200}')
    [ "$back" = 204 ] || { fail $name "setting Failure reset time back to 43200 s returned $back${problem:+; also: $problem}"; return; }
    [ -z "$problem" ] || { fail $name "$problem"; return; }
    pass $name
}

# pool_clock_steps RUNNER OWNER-ID: prints what went wrong, or nothing. Failure reset time is 8 s.
# Eight strangers' failures put the pool at 8 of 9. A familiar failure 5 s later sets the per-user
# record's lastFailure (and keeps the record alive) but not the pool's clock. 4 s after that the
# pool's last failure is more than 8 s old, so the next stranger's failure starts the pool's count
# again at 1 and a new address logs in. Were the pool timed by the record's lastFailure (4 s old),
# that failure would be the 9th and the pool would refuse the new address.
# Time budget: the familiar failure must come within 8 s of the eighth stranger's failure, and the
# numFailures read within 8 s of the familiar failure (about 3 s of slack each beyond the sleeps);
# a slower run fails at the numFailures guard and never passes for the wrong reason.
pool_clock_steps() {
    local r=$1 id=$2 code i failures
    for i in 90 91 92 93 94 95 96 97; do
        code=$(login "$r" relay owner wrong-password "203.0.113.$i")
        [ "$code" = "$REFUSED" ] || { echo "wrong password from 203.0.113.$i returned $code, expected $REFUSED"; return; }
    done
    sleep 5
    code=$(login "$r" relay owner wrong-password 198.51.100.81)
    [ "$code" = "$REFUSED" ] || { echo "wrong password from familiar 198.51.100.81 returned $code, expected $REFUSED"; return; }
    sleep 4
    # The record must still be there with the 8: were it gone (the run too slow), the next failure
    # would start at 1 for that reason and the check would prove nothing.
    failures=$(status "$id" numFailures)
    [ "$failures" = 8 ] || { echo "expected the per-user record still holding 8 strangers' failures before the last step, got numFailures=$failures (the run was too slow, or the familiar failure did not keep the record)"; return; }
    code=$(login "$r" relay owner wrong-password 203.0.113.98)
    [ "$code" = "$REFUSED" ] || { echo "wrong password from 203.0.113.98 returned $code, expected $REFUSED"; return; }
    code=$(login "$r" relay owner right-password 203.0.113.99)
    [ "$code" = 200 ] || { echo "expected the right password from new 203.0.113.99 to log in (the pool's count started again by its own clock; the familiar failure did not move it), got $code"; return; }
}

# Changes the realm, and puts the setting back whatever happens. Every other check runs with a
# Quick Login Check of 1 ms, which never applies; this one sets it to 60 s, so that any two
# failures of the run are "quick" however slowly the logins go (Keycloak's default is 1000 ms; the
# rule is the same).
check_pool_ignores_quick_login() {
    local name=pool-ignores-quick-login r code problem= back
    start_runner poolquick && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    code=$(admin_send PUT "/admin/realms/$REALM" '{"quickLoginCheckMilliSeconds":60000,"minimumQuickLoginWaitSeconds":60}')
    if [ "$code" = 204 ]; then
        problem=$(pool_quick_steps "$r")
    else
        problem="setting Quick Login Check to 60000 ms returned $code"
    fi
    back=$(admin_send PUT "/admin/realms/$REALM" '{"quickLoginCheckMilliSeconds":1,"minimumQuickLoginWaitSeconds":60}')
    [ "$back" = 204 ] || { fail $name "setting Quick Login Check back to 1 ms returned $back${problem:+; also: $problem}"; return; }
    [ -z "$problem" ] || { fail $name "$problem"; return; }
    pass $name
}

# pool_quick_steps RUNNER: prints what went wrong, or nothing. Two strangers' failures close
# together, from two addresses, do not lock the pool: a third new address logs in. The control:
# two failures from ONE address do lock that address (the rule is on in the realm and applies to
# each address's own count), and only that address.
pool_quick_steps() {
    local r=$1 code i
    for i in 130 131; do
        code=$(login "$r" relay owner wrong-password "203.0.113.$i")
        [ "$code" = "$REFUSED" ] || { echo "wrong password from 203.0.113.$i returned $code, expected $REFUSED"; return; }
    done
    code=$(login "$r" relay owner right-password 203.0.113.132)
    [ "$code" = 200 ] || { echo "expected the right password from new 203.0.113.132 to log in (two strangers' failures within the Quick Login Check do not lock the pool), got $code"; return; }
    for i in 1 2; do
        code=$(login "$r" relay owner wrong-password 203.0.113.133)
        [ "$code" = "$REFUSED" ] || { echo "wrong password $i from 203.0.113.133 returned $code, expected $REFUSED"; return; }
    done
    code=$(login "$r" relay owner right-password 203.0.113.133)
    [ "$code" = "$REFUSED" ] || { echo "control: expected the right password from 203.0.113.133 refused (two failures from one address within the Quick Login Check lock that address), got $code"; return; }
    code=$(login "$r" relay owner right-password 203.0.113.134)
    [ "$code" = 200 ] || { echo "expected the right password from new 203.0.113.134 to log in (the quick-login lock is 203.0.113.133's only), got $code"; return; }
}

# Changes the realm, and puts the setting back whatever happens.
check_otp_failure_never_disables() {
    local name=otp-failure-never-disables r code id problem= back warnings
    start_runner otp && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id otpuser)
    code=$(admin_send PUT "/admin/realms/$REALM" '{"maxSecondaryAuthFailures":2}')
    if [ "$code" = 204 ]; then
        problem=$(otp_failure_steps "$r" "$id")
    else
        problem="setting the second-factor failure limit to 2 returned $code"
    fi
    back=$(admin_send PUT "/admin/realms/$REALM" '{"maxSecondaryAuthFailures":0}')
    [ "$back" = 204 ] || { fail $name "setting the second-factor failure limit back to 0 returned $back${problem:+; also: $problem}"; return; }
    [ -z "$problem" ] || { fail $name "$problem"; return; }
    warnings=$(docker logs "$KC" 2>&1 | grep -c 'irc-brute-force: realm ircbf-check has a second-factor failure limit')
    [ "$warnings" = 1 ] || { fail $name "expected the provider's warning about the second-factor limit exactly once in the Keycloak log, found it $warnings times"; return; }
    pass $name
}

# otp_failure_steps RUNNER OTPUSER-ID: prints what went wrong, or nothing.
otp_failure_steps() {
    local r=$1 id=$2 code i enabled
    # The right password with a wrong code: refused only if the direct grant asks for a code.
    for i in 1 2 3; do
        code=$(login "$r" relay otpuser right-password 203.0.113.51 000000)
        [ "$code" = "$REFUSED" ] || { echo "right password with wrong code $i from 203.0.113.51 returned $code, expected $REFUSED (200: the direct grant did not ask otpuser for a code)"; return; }
    done
    enabled=$(admin_get "/admin/realms/$REALM/users/$id" | first_value enabled)
    [ "$enabled" = true ] || { echo "expected otpuser still enabled after 3 failed codes with a second-factor limit of 2, got enabled '$enabled'"; return; }
}

# Runs last: it changes the realm, and puts the setting back whatever happens.
check_permanent_lockout_not_applied() {
    local name=permanent-lockout-not-applied r code id problem= back warnings
    start_runner permanent && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id third)
    code=$(admin_send PUT "/admin/realms/$REALM" '{"permanentLockout":true}')
    if [ "$code" = 204 ]; then
        problem=$(permanent_lockout_steps "$r" "$id")
    else
        problem="turning Permanent Lockout on returned $code"
    fi
    back=$(admin_send PUT "/admin/realms/$REALM" '{"permanentLockout":false}')
    [ "$back" = 204 ] || { fail $name "turning Permanent Lockout back off returned $back${problem:+; also: $problem}"; return; }
    [ -z "$problem" ] || { fail $name "$problem"; return; }
    warnings=$(docker logs "$KC" 2>&1 | grep -c 'irc-brute-force: realm ircbf-check has Permanent Lockout on')
    [ "$warnings" = 1 ] || { fail $name "expected the provider's warning about Permanent Lockout exactly once in the Keycloak log, found it $warnings times"; return; }
    pass $name
}

# permanent_lockout_steps RUNNER THIRD-ID: prints what went wrong, or nothing.
permanent_lockout_steps() {
    local r=$1 id=$2 code i enabled
    for i in 1 2 3 4 5; do
        code=$(login "$r" relay third wrong-password 203.0.113.40)
        [ "$code" = "$REFUSED" ] || { echo "wrong password $i from 203.0.113.40 returned $code, expected $REFUSED"; return; }
    done
    code=$(login "$r" relay third right-password 203.0.113.40)
    [ "$code" = "$REFUSED" ] || { echo "expected the right password from 203.0.113.40 refused (the temporary pair lock still applies), got $code"; return; }
    enabled=$(admin_get "/admin/realms/$REALM/users/$id" | first_value enabled)
    [ "$enabled" = true ] || { echo "expected third still enabled after 5 failures with Permanent Lockout on, got enabled '$enabled'"; return; }
}

check_detection_off() {
    local name=detection-off r code i id status failures
    start_runner off && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id fourth)
    code=$(admin_send PUT "/admin/realms/$REALM" '{"bruteForceProtected":false}')
    [ "$code" = 204 ] || { fail $name "turning detection off returned $code"; return; }
    for i in 1 2 3 4 5; do
        code=$(login "$r" relay fourth wrong-password 203.0.113.60)
        [ "$code" = "$REFUSED" ] || { fail $name "wrong password $i from 203.0.113.60 returned $code, expected $REFUSED"; break; }
    done
    if [ "$code" = "$REFUSED" ]; then
        code=$(login "$r" relay fourth right-password 203.0.113.60)
        [ "$code" = 200 ] || fail $name "expected the right password to log in with detection off, got $code"
    fi
    local back
    back=$(admin_send PUT "/admin/realms/$REALM" '{"bruteForceProtected":true}')
    [ "$back" = 204 ] || { fail $name "turning detection back on returned $back"; return; }
    [ "$code" = 200 ] || return
    # Back on: nothing was stored while it was off.
    status=$(admin_get "/admin/realms/$REALM/attack-detection/brute-force/users/$id")
    failures=$(printf '%s' "$status" | first_value numFailures)
    [ "$failures" = 0 ] || { fail $name "expected numFailures 0 for fourth (nothing stored while off), got: $status"; return; }
    code=$(login "$r" relay fourth right-password 203.0.113.60)
    [ "$code" = 200 ] || { fail $name "expected 203.0.113.60 to log in after detection is back on (no pair lock stored), got $code"; return; }
    pass $name
}

check_restart_keeps_the_account_lock() {
    local name=restart-keeps-the-account-lock r code i id before after disabled
    start_runner restart && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id owner)
    code=$(login "$r" relay owner right-password 198.51.100.112)
    [ "$code" = 200 ] || { fail $name "setup: owner's familiar login from 198.51.100.112 returned $code"; return; }
    # Nine strangers' failures lock owner for all strangers (3 x pool-factor 3); three from one
    # address lock that address for third.
    for i in 1 2 3 4 5 6 7 8 9; do login "$r" relay owner wrong-password 203.0.113.21$i >/dev/null; done
    for i in 1 2 3; do login "$r" relay third wrong-password 203.0.113.220 >/dev/null; done
    code=$(login "$r" relay owner right-password 198.51.100.112)
    [ "$code" = 200 ] || { fail $name "before the restart: expected owner's familiar address open, got $code"; return; }
    code=$(login "$r" relay third right-password 203.0.113.220)
    [ "$code" = "$REFUSED" ] || { fail $name "before the restart: expected 203.0.113.220 locked for third, got $code"; return; }
    before=$(status "$id" numFailures)
    docker restart "$KC" >/dev/null || { fail $name "could not restart Keycloak"; return; }
    wait_for_realm restart || return
    # What the README says a single-node restart keeps and forgets, with persistent login failures
    # (Keycloak's default since 26.8). Kept: the per-account record, so the lock for all strangers.
    after=$(status "$id" numFailures)
    [ -n "$before" ] && [ "$after" = "$before" ] || { fail $name "expected the per-account record kept (numFailures $before), got '$after'"; return; }
    # The lock is a minute long and a restart can take most of that: one more stranger's failure is
    # refused while it is on, and puts it back on (a tenth failure on the kept count) if it has ended.
    login "$r" relay owner wrong-password 203.0.113.221 >/dev/null
    code=$(login "$r" relay owner right-password 203.0.113.222)
    [ "$code" = "$REFUSED" ] || { fail $name "expected owner locked for a new address after the restart, got $code"; return; }
    # Forgotten: familiar addresses (the owner is a stranger again, so the lock holds them too) ...
    code=$(login "$r" relay owner right-password 198.51.100.112)
    [ "$code" = "$REFUSED" ] || { fail $name "expected owner's formerly familiar address refused after the restart (README: Clusters), got $code"; return; }
    # ... and the locks of single addresses (a weak guard: that lock is a minute long too, and
    # passes this line as well once its time is up).
    code=$(login "$r" relay third right-password 203.0.113.220)
    [ "$code" = 200 ] || { fail $name "expected 203.0.113.220's lock for third gone after the restart, got $code"; return; }
    # Unlocking all users, as the README advises after a restart, opens the owner again.
    reset_counts || { fail $name "unlock all users failed"; return; }
    code=$(login "$r" relay owner right-password 198.51.100.112)
    [ "$code" = 200 ] || { fail $name "expected owner to log in after unlock all users, got $code"; return; }
    pass $name
}

# restart-keeps-the-account-lock restarts the server, which forgets every familiar address: keep it last.
CHECKS="provider-active stranger-locked-owner-open pool-caps-spread nonrelay-header-ignored unmarked-relay-warns
relay-no-header shared-is-unknown source-limit parallel-two-addresses same-moment-logins-all-get-in browser-flow-header-ignored public-relay-not-relay
anonymous-registration-makes-no-relay
pool-holds-under-burst spray-counts-under-burst pair-holds-under-burst familiar-sources-in-parallel
console-shows-pair-lock console-unlock-releases-pair event-carries-source lock-ends password-grant-success-is-counted
familiar-failures-keep-the-record familiar-failure-leaves-the-pool-clock pool-ignores-quick-login
detection-off otp-failure-never-disables
permanent-lockout-not-applied restart-keeps-the-account-lock"

behaviour_layer() {
    local c found=0
    if [ -n "$ONLY" ]; then
        for c in $CHECKS; do [ "$c" = "$ONLY" ] && found=1; done
        [ $found = 1 ] || { echo "unknown check: $ONLY (checks: $(echo $CHECKS))" >&2; exit 2; }
    fi

    mkdir -p "$TMP/import"
    cp "$HERE/check/realm.json" "$TMP/import/$REALM-realm.json"

    docker network create "$NET" >/dev/null || { fail keycloak-start "could not create docker network $NET"; return; }

    echo "building the provider for Keycloak $VERSION"
    CREATED+=("$RUN-build")
    # As the calling user, so nothing in ~/.m2 or the module becomes root's; the module is copied
    # (pom.xml and src/ only) and built inside the container.
    if ! docker run --name "$RUN-build" --user "$(id -u):$(id -g)" \
            -v "$HOME/.m2":/var/maven/.m2 -e MAVEN_CONFIG=/var/maven/.m2 -v "$HERE":/src:ro "$MAVEN_IMAGE" \
            sh -c 'mkdir /tmp/w && cp -r /src/pom.xml /src/src /tmp/w/ && cd /tmp/w \
                   && mvn -q -B -Duser.home=/var/maven -DskipTests -Dkeycloak.version="$1" package \
                   && cp target/keycloak-irc-brute-force-*.jar /tmp/provider.jar' sh "$VERSION"; then
        fail build "mvn package with -Dkeycloak.version=$VERSION failed (output above)"
        return
    fi
    docker cp "$RUN-build:/tmp/provider.jar" "$TMP/irc-brute-force.jar" >/dev/null || { fail build "could not copy the jar out"; return; }

    # start-dev: the built-in H2 database and local caches. --postgres: a production start against
    # PostgreSQL (plain HTTP inside the check's own network; the database password is the run's name).
    local mode=(start-dev) waited=0
    if [ $POSTGRES = 1 ]; then
        echo "starting PostgreSQL ($POSTGRES_IMAGE)"
        CREATED+=("$DB")
        docker run -d --name "$DB" --network "$NET" -e POSTGRES_DB=keycloak -e POSTGRES_USER=keycloak \
            -e POSTGRES_PASSWORD="$RUN" "$POSTGRES_IMAGE" >/dev/null \
            || { fail keycloak-start "could not start a PostgreSQL container ($POSTGRES_IMAGE)"; return; }
        until docker exec "$DB" pg_isready -q -U keycloak -d keycloak >/dev/null 2>&1; do
            waited=$((waited + 1))
            [ $waited -lt 60 ] || { fail keycloak-start "PostgreSQL not ready after 60 s"; docker logs --tail 20 "$DB" 2>&1; return; }
            sleep 1
        done
        mode=(start --db postgres --db-url-host "$DB" --db-url-database keycloak --db-username keycloak
              --db-password "$RUN" --http-enabled true --hostname-strict false)
    fi

    echo "starting Keycloak $VERSION (${mode[0]})"
    CREATED+=("$KC")
    docker create --name "$KC" --network "$NET" \
        -e KC_BOOTSTRAP_ADMIN_USERNAME=$ADMIN_USER -e KC_BOOTSTRAP_ADMIN_PASSWORD=$ADMIN_PASSWORD \
        "quay.io/keycloak/keycloak:$VERSION" "${mode[@]}" --import-realm \
        --log-level=INFO,org.keycloak.services.DefaultKeycloakSessionFactory:debug,io.github.evilnet.keycloak.bruteforce:debug \
        --spi-brute-force-protector--irc-brute-force--shared-addresses=192.0.2.0/24 \
        --spi-brute-force-protector--irc-brute-force--source-limit=8 >/dev/null \
        || { fail keycloak-start "docker create failed for quay.io/keycloak/keycloak:$VERSION"; return; }
    docker cp "$TMP/irc-brute-force.jar" "$KC:/opt/keycloak/providers/irc-brute-force.jar" >/dev/null \
        && docker cp "$TMP/import" "$KC:/opt/keycloak/data/import" >/dev/null \
        && docker start "$KC" >/dev/null || { fail keycloak-start "could not start the Keycloak container"; return; }

    start_runner admin || { fail keycloak-start "could not start a curl container ($CURL_IMAGE)"; return; }
    ADMIN_RUNNER=$RUNNER
    wait_for_realm start || return

    local internal
    internal=$(docker logs "$KC" 2>&1 | grep -i 'internal' | grep -i 'irc-brute-force\|bruteForceProtector' || true)
    [ -n "$internal" ] && echo "note: Keycloak says: $internal"

    for c in $CHECKS; do
        [ -n "$ONLY" ] && [ "$c" != "$ONLY" ] && [ "$c" != provider-active ] && continue
        "check_$(echo "$c" | tr - _)"
    done
}

# ---------------------------------------------------------------- interface layer

BASELINE=$HERE/check/baseline

# The Keycloak types the module relies on, one per line: class, filter, reason (split at the first
# two spaces, so a filter has no literal space; use [[:space:]]). The filter "-" keeps the whole
# class (public and protected members); anything else is an extended regex, and only the member
# lines matching it are kept. Internal types (keycloak-server-spi-private,
# keycloak-services) are listed for what the module uses of them; public ones (keycloak-server-spi,
# keycloak-common, keycloak-core) only where a behaviour hangs on them that the compile cannot see.
# Not listed: ClientModel, UserModel, KeycloakSession, KeycloakSessionFactory, RealmProvider and
# Config.Scope (public; the module uses plain getters whose signatures the compile step checks).
INTERFACE_CLASSES='
org.keycloak.services.managers.BruteForceProtector - internal SPI the provider implements: a new method with a default body would compile and silently run Keycloak code instead
org.keycloak.services.managers.BruteForceProtectorFactory - internal SPI the factory implements
org.keycloak.services.managers.BruteForceProtectorSpi - the SPI name behind the option names and the internal-SPI warning
org.keycloak.models.UserLoginFailureProvider - the per-user record that holds the pool, and that the console reads and removes
org.keycloak.models.UserLoginFailureModel - the pool counter fields in the per-user record
org.keycloak.models.SingleUseObjectProvider - where pair, familiar, source and index records live, with their lifespans
org.keycloak.models.RealmModel BruteForce|PermanentLockout|FailureFactor|WaitIncrement|QuickLogin|MaxFailureWait|MaxDeltaTime|MaxTemporaryLockouts|MaxSecondaryAuthFailures the realm Brute Force Detection settings the provider reads
org.keycloak.models.utils.KeycloakModelUtils [[:space:]]runJobInTransaction\( internal: records are written in their own transaction, committed before the call returns
org.keycloak.events.EventBuilder EventBuilder\(|[[:space:]](event|ipAddress|user|detail|success)\( internal: the lockout event and its fields
org.keycloak.events.EventType USER_DISABLED_BY_TEMPORARY_LOCKOUT internal: the lockout event type
org.keycloak.events.Details [[:space:]](REASON|NUM_FAILURES|NOT_BEFORE); internal: the lockout event detail names
org.keycloak.models.KeycloakTransactionManager enlistAfterCompletion the same-moment slots are released when the request transaction ends
org.keycloak.models.AbstractKeycloakTransaction (commit|rollback)Impl\( the release runs in these
org.keycloak.models.KeycloakContext getClient\(|getAuthenticationSession\(|getConnection\(|getUri\(|getHttpRequest\( where the relay decision and the source come from
org.keycloak.models.KeycloakUriInfo getPath\( the request path: token endpoint (relay) and admin API tests
org.keycloak.http.HttpRequest getDecodedFormParameters\(|getHttpHeaders\( the grant_type of the request (relay test) and the request headers (the address header)
org.keycloak.common.ClientConnection getRemoteAddr\( the connection address, the source of a non-relay login
org.keycloak.common.util.Time currentTimeMillis\( the clock every record is timed with
org.keycloak.representations.idm.RealmRepresentation$BruteForceStrategy - linear or multiple wait increase
'

# start_javap: a container with a JDK and read access to the local Maven repository, no network.
JAVAP=
start_javap() {
    JAVAP=$RUN-javap
    CREATED+=("$JAVAP")
    docker run -d --name "$JAVAP" --network none --user "$(id -u):$(id -g)" \
        -v "$HOME/.m2/repository/org/keycloak":/kc:ro --entrypoint sleep "$MAVEN_IMAGE" 3600 >/dev/null
}

# normalised_javap CLASS FILTER: the class signature, stable across runs: the "Compiled from" line
# dropped, the header first, the member lines (filtered) sorted, the closing brace last.
normalised_javap() {
    local raw header
    raw=$(docker exec "$JAVAP" javap -protected -cp "$JAVAP_CP" "$1" 2>/dev/null | grep -v '^Compiled from ') || return 1
    [ -n "$raw" ] || return 1
    header=$(printf '%s\n' "$raw" | head -1)
    printf '%s\n' "$header"
    printf '%s\n' "$raw" | sed '1d;$d' | if [ "$2" = - ]; then cat; else grep -E -- "$2" || true; fi | LC_ALL=C sort
    echo '}'
}

# method_calls CLASS METHOD: the methods that METHOD of CLASS calls, in bytecode order.
method_calls() {
    docker exec "$JAVAP" javap -c -p -cp "$JAVAP_CP" "$1" 2>/dev/null | awk -v m="$2" '
        /^  [^ ]/ { inm = ($0 ~ ("[ .]" m "\\(")); next }
        inm && /\/\/ (Interface)?Method / { sub(/.*\/\/ (Interface)?Method /, ""); print }'
}

# first_line PATTERN: the number of the first line on stdin containing PATTERN (fixed text), or nothing.
first_line() { grep -nF -- "$1" | head -1 | cut -d: -f1; }

# How Keycloak calls the module, which no signature shows. Each prints FAIL interface ... when the
# version's bytecode no longer does what the module's trust rules rest on.
interface_facts() {
    local calls check process
    # 1. The token endpoint authenticates the client (checkClient: AuthorizeClientUtil) before it
    #    hands the request to the grant (OAuth2GrantType.process): so a password grant whose client
    #    is a relay reaches the provider only after the relay authenticated (RelayRequest).
    calls=$(method_calls org.keycloak.protocol.oidc.endpoints.TokenEndpoint processGrantRequest)
    check=$(printf '%s\n' "$calls" | first_line 'checkClient:()V')
    process=$(printf '%s\n' "$calls" | first_line 'OAuth2GrantType.process:')
    if [ -z "$check" ] || [ -z "$process" ] || [ "$check" -ge "$process" ]; then
        fail "interface TokenEndpoint.processGrantRequest" "expected checkClient() before OAuth2GrantType.process() (client authentication before the grant); calls in that version: $(echo $calls)"
    elif ! method_calls org.keycloak.protocol.oidc.endpoints.TokenEndpoint checkClient | grep -cF -- 'AuthorizeClientUtil.authorizeClient:' >/dev/null; then
        fail "interface TokenEndpoint.checkClient" "expected it to call AuthorizeClientUtil.authorizeClient (client authentication); it does not in that version"
    fi
    # 2. The console's unlock removes the per-user record itself, without asking the provider: the
    #    provider reads "record gone" as "an admin cleared this user" and drops the pair locks.
    calls=$(method_calls org.keycloak.services.resources.admin.AttackDetectionResource clearBruteForceForUser)
    if ! printf '%s\n' "$calls" | grep -cF -- 'UserLoginFailureProvider.removeUserLoginFailure:' >/dev/null \
            || printf '%s\n' "$calls" | grep -cF -- 'BruteForceProtector' >/dev/null; then
        fail "interface AttackDetectionResource.clearBruteForceForUser" "expected the unlock to call UserLoginFailureProvider.removeUserLoginFailure directly and nothing on BruteForceProtector; calls in that version: $(echo $calls)"
    fi
}

interface_layer() {
    local line cls filter reason simple out a missing=() changed=0
    echo "interface layer: Keycloak $VERSION"
    # 1. Build and unit-test against that version: a changed or removed signature fails here.
    CREATED+=("$RUN-test")
    if ! docker run --name "$RUN-test" --user "$(id -u):$(id -g)" \
            -v "$HOME/.m2":/var/maven/.m2 -e MAVEN_CONFIG=/var/maven/.m2 -v "$HERE":/src:ro "$MAVEN_IMAGE" \
            sh -c 'mkdir /tmp/w && cp -r /src/pom.xml /src/src /tmp/w/ && cd /tmp/w \
                   && mvn -q -B -Duser.home=/var/maven -Dkeycloak.version="$1" test' sh "$VERSION"; then
        fail "interface build" "mvn test with -Dkeycloak.version=$VERSION failed (output above): a signature the module uses changed, or a unit test failed"
    fi
    docker rm -f "$RUN-test" >/dev/null 2>&1

    # 2. The version's jars, from the local Maven repository the build just filled.
    JAVAP_CP=
    for a in keycloak-server-spi keycloak-server-spi-private keycloak-services keycloak-common keycloak-core; do
        if [ -f "$HOME/.m2/repository/org/keycloak/$a/$VERSION/$a-$VERSION.jar" ]; then
            JAVAP_CP=${JAVAP_CP:+$JAVAP_CP:}/kc/$a/$VERSION/$a-$VERSION.jar
        else
            missing+=("$a-$VERSION.jar")
        fi
    done
    if [ ${#missing[@]} -gt 0 ]; then
        fail "interface jars" "not in $HOME/.m2/repository: ${missing[*]} (does Keycloak $VERSION exist on Maven Central?)"
        return
    fi
    start_javap || { fail "interface javap" "could not start a $MAVEN_IMAGE container"; return; }

    mkdir -p "$TMP/interface"
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        cls=${line%% *}; line=${line#* }
        filter=${line%% *}; reason=${line#* }
        simple=${cls##*.}; simple=${simple//\$/.}
        out=$TMP/interface/$simple.txt
        if ! normalised_javap "$cls" "$filter" >"$out"; then
            fail "interface $cls" "javap found no such class in Keycloak $VERSION ($reason)"
            continue
        fi
        if [ $ACCEPT = 1 ]; then
            continue # written below, once the build and the facts have passed
        elif [ ! -f "$BASELINE/$simple.txt" ]; then
            fail "interface $cls" "no baseline ($BASELINE/$simple.txt); run --interface --accept on the version the module was checked with"
        elif ! diff -q "$BASELINE/$simple.txt" "$out" >/dev/null; then
            fail "interface $cls" "differs from the baseline (taken from Keycloak $(cat "$BASELINE/keycloak-version" 2>/dev/null || echo '?')); the module relies on it for: $reason"
            diff -u --label "baseline/$simple.txt" --label "Keycloak $VERSION" "$BASELINE/$simple.txt" "$out"
            changed=1
        fi
    done <<<"$INTERFACE_CLASSES"

    interface_facts

    if [ $ACCEPT = 1 ] && [ $FAILED = 1 ]; then
        echo "baseline not rewritten: see the FAIL lines above"
    elif [ $ACCEPT = 1 ]; then
        mkdir -p "$BASELINE"
        rm -f "$BASELINE"/*.txt
        cp "$TMP/interface"/*.txt "$BASELINE/"
        echo "$VERSION" >"$BASELINE/keycloak-version"
        echo "baseline rewritten from Keycloak $VERSION in $BASELINE (review it with git diff; run the behaviour layer next)"
    elif [ $changed = 0 ] && [ $FAILED = 0 ]; then
        echo "PASS interface (build, $(grep -c . <<<"$INTERFACE_CLASSES") classes, 2 facts)"
    fi
}

# ---------------------------------------------------------------- run

trap cleanup EXIT
trap 'exit 130' INT TERM
TMP=$(mktemp -d)
mkdir -p "$HOME/.m2" # as the calling user, so Docker never creates it as root

case "$LAYER" in
    interface) interface_layer ;;
    behaviour) behaviour_layer ;;
    both) interface_layer; behaviour_layer ;;
esac

exit $FAILED
