#!/usr/bin/env bash
# Does this module still fit a Keycloak version? Needs only Docker.
#
#   check-keycloak.sh [--interface|--behaviour] [--accept] [--only <check-name>] <keycloak-version>
#
# --only runs one behaviour check (after provider-active). IRCBF_CHECK_LOG=<file> keeps the
# Keycloak log of the run.
#
# With neither --interface nor --behaviour, both layers run. Each failed check prints
#   FAIL <check-name>: <what was expected, what happened>
# and the script exits 1 at the end if any check failed; exit 0 means the module fits.
#
# The behaviour layer builds the jar for that version in a Maven container, starts that version's
# official Keycloak image with it on a docker network of its own, and drives the token endpoint and
# the admin REST API with curl from small containers on that network. Everything it creates is
# named ircbf-check-<random>-... and removed on exit; it publishes no host port.
set -u -o pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
MAVEN_IMAGE=maven:3.9-eclipse-temurin-21
CURL_IMAGE=curlimages/curl:8.11.0
REALM=ircbf-check
ADMIN_USER=admin
ADMIN_PASSWORD=ircbf-check-admin

usage() {
    echo "usage: $0 [--interface|--behaviour] [--accept] [--only <check-name>] <keycloak-version>" >&2
    exit 2
}

LAYER=both
ACCEPT=0
ONLY=
VERSION=
while [ $# -gt 0 ]; do
    case "$1" in
        --interface) LAYER=interface ;;
        --behaviour) LAYER=behaviour ;;
        --accept) ACCEPT=1 ;;
        --only) shift; [ $# -gt 0 ] || usage; ONLY=$1 ;;
        -h|--help) usage ;;
        -*) usage ;;
        *) [ -z "$VERSION" ] || usage; VERSION=$1 ;;
    esac
    shift
done
[ -n "$VERSION" ] || usage
case "$VERSION" in *[!A-Za-z0-9._-]*) echo "bad version: $VERSION" >&2; exit 2 ;; esac

FAILED=0
fail() { echo "FAIL $1: $2"; FAILED=1; }
pass() { echo "PASS $1"; }

# ---------------------------------------------------------------- interface layer

interface_layer() {
    echo "interface layer: not built yet"
    FAILED=1
}

# ---------------------------------------------------------------- behaviour layer

RUN="ircbf-check-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
NET=$RUN
KC=$RUN-kc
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

# start_runner NAME: a container on the check network whose only job is to run curl; each has an
# address of its own. Sets RUNNER to its name (not called in a subshell, so CREATED keeps it).
RUNNER=
start_runner() {
    RUNNER=$RUN-$1
    CREATED+=("$RUNNER")
    docker run -d --name "$RUNNER" --network "$NET" --entrypoint sleep "$CURL_IMAGE" 3600 >/dev/null
}

# login RUNNER CLIENT USER PASSWORD [HEADER-ADDRESS]: prints the token endpoint's HTTP status.
login() {
    local runner=$1 client=$2 user=$3 password=$4 addr=${5-} secret=()
    case "$client" in
        relay) secret=(--data-urlencode client_secret=relay-secret) ;;
        plain) secret=(--data-urlencode client_secret=plain-secret) ;;
    esac
    local header=()
    [ -n "$addr" ] && header=(-H "X-IRC-Client-Address: $addr")
    docker exec "$runner" curl -s -o /dev/null -w '%{http_code}' --max-time 60 \
        "${header[@]+"${header[@]}"}" \
        --data-urlencode grant_type=password --data-urlencode "client_id=$client" "${secret[@]}" \
        --data-urlencode "username=$user" --data-urlencode "password=$password" \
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
#   relay-no-header             its runner's own address only
#   shared-is-unknown           192.0.2.5
#   source-limit                203.0.113.50
#   parallel-two-addresses      198.51.100.32, 198.51.100.33 (both made familiar first)
#   browser-flow-header-ignored 198.51.100.48, and its runner's own address
#   public-relay-not-relay      203.0.113.120, 203.0.113.121, and its runner's own address
#   pool-holds-under-burst      203.0.113.161-200 (40 strangers), 203.0.113.201
#   spray-counts-under-burst    203.0.113.70
#   pair-holds-under-burst      203.0.113.80
#   detection-off               203.0.113.60
# (203.0.113.20, .30 and .40 are kept for the console and event checks.)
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
    if ! printf '%s\n' "$log" | grep -q 'Set default provider for bruteForceProtector to irc-brute-force'; then
        fail $name "expected Keycloak to log 'Set default provider for bruteForceProtector to irc-brute-force'; it did not"
        return
    fi
    if ! printf '%s\n' "$log" | grep 'irc-brute-force: settings' | grep -q 'shared-addresses=192.0.2.0/24 .*source-limit=8 '; then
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
        [ "$code" = 401 ] || { fail $name "wrong password $i from 203.0.113.7 returned $code, expected 401"; return; }
    done
    code=$(login "$r" relay owner right-password 203.0.113.7)
    [ "$code" = 401 ] || { fail $name "expected the right password from 203.0.113.7 to be refused (pair locked), got $code"; return; }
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
        [ "$code" = 401 ] || { fail $name "wrong password from 203.0.113.$i returned $code, expected 401"; return; }
    done
    code=$(login "$r" relay owner right-password 203.0.113.110)
    [ "$code" = 401 ] || { fail $name "expected the right password from a 10th address (203.0.113.110) to be refused (pool of 9 locked), got $code"; return; }
    code=$(login "$r" relay owner right-password 198.51.100.16)
    [ "$code" = 200 ] || { fail $name "expected the owner at familiar 198.51.100.16 to log in while the pool is locked, got $code"; return; }
    code=$(login "$r" relay owner right-password 203.0.113.110)
    [ "$code" = 401 ] || { fail $name "expected 203.0.113.110 still refused after the owner's success (nothing forgiven), got $code"; return; }
    pass $name
}

check_nonrelay_header_ignored() {
    local name=nonrelay-header-ignored r code i
    start_runner nonrelay && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    for i in 1 2 3; do
        code=$(login "$r" plain other wrong-password 203.0.113.9)
        [ "$code" = 401 ] || { fail $name "wrong password $i (plain, header 203.0.113.9) returned $code, expected 401"; return; }
    done
    code=$(login "$r" plain other right-password 203.0.113.10)
    [ "$code" = 401 ] || { fail $name "expected plain + header 203.0.113.10 to be refused (all counted under the connection's address), got $code"; return; }
    # Control: the lock is that connection's pair, not the whole user.
    code=$(login "$r" relay other right-password 203.0.113.10)
    [ "$code" = 200 ] || { fail $name "expected relay + header 203.0.113.10 to log in (only the connection's address is locked), got $code"; return; }
    pass $name
}

check_relay_no_header() {
    local name=relay-no-header r code i
    start_runner noheader && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    for i in 1 2 3; do
        code=$(login "$r" relay other wrong-password)
        [ "$code" = 401 ] || { fail $name "wrong password $i (relay, no header) returned $code, expected 401"; return; }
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
        [ "$code" = 401 ] || { fail $name "wrong password $i from 192.0.2.5 returned $code, expected 401"; return; }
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
            [ "$code" = 401 ] || { fail $name "wrong password for $u from 203.0.113.50 returned $code, expected 401"; return; }
        done
    done
    code=$(login "$r" relay other right-password 203.0.113.50)
    [ "$code" = 401 ] || { fail $name "expected 203.0.113.50 refused after 8 failures across 4 users (source-limit=8), got $code"; return; }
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
    printf '%s' "$page" | grep -q 'action="' || { fail $name "the third wrong post did not return the login form"; return; }
    code=$(login "$r" relay third right-password 198.51.100.48)
    [ "$code" = 200 ] || { fail $name "expected the relay password grant with header 198.51.100.48 to log in (browser failures not counted under that address), got $code"; return; }
    failures=$(status "$id" numFailures)
    [ -n "$failures" ] && [ "$failures" -gt 0 ] || { fail $name "expected the browser failures counted (numFailures > 0), got '$failures'"; return; }
    pass $name
}

check_public_relay_not_relay() {
    local name=public-relay-not-relay r code i
    start_runner public && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    # web is public and carries irc.relay=true: it never authenticates, so it is not a relay.
    for i in 1 2 3; do
        code=$(login "$r" web fourth wrong-password 203.0.113.120)
        [ "$code" = 401 ] || { fail $name "wrong password $i (web, header 203.0.113.120) returned $code, expected 401"; return; }
    done
    code=$(login "$r" web fourth right-password 203.0.113.121)
    [ "$code" = 401 ] || { fail $name "expected web + header 203.0.113.121 refused (all counted under the connection's address), got $code"; return; }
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
    [ "$(printf '%s\n' "$out" | grep -c '^401$')" = 40 ] || { fail $name "expected 40 refusals or wrong-password answers, got: $(echo $out)"; return; }
    failures=$(status "$id" numFailures)
    [ -n "$failures" ] && [ "$failures" -ge 1 ] && [ "$failures" -le 9 ] \
        || { fail $name "expected 1 <= numFailures <= 9 (the pool limit) after 40 parallel strangers, got '$failures'"; return; }
    code=$(login "$r" relay other right-password 203.0.113.201)
    if [ "$failures" = 9 ]; then
        [ "$code" = 401 ] || { fail $name "the pool reached 9: expected a 41st stranger refused, got $code"; return; }
    else
        [ "$code" = 200 ] || { fail $name "the pool stayed at $failures: expected a 41st stranger to log in, got $code"; return; }
    fi
    echo "  ($name: $failures of 40 parallel failures counted)"
    pass $name
}

check_spray_counts_under_burst() {
    local name=spray-counts-under-burst r out wave code
    start_runner spray && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    # 16 failures from one address, 4 per user: four waves, each the four users at once (each
    # user's attempts are one at a time by design, so a wave is the most that can run together).
    for wave in 1 2 3 4; do
        out=$(burst "$r" relay wrong-password owner 203.0.113.70 other 203.0.113.70 third 203.0.113.70 fourth 203.0.113.70)
        [ "$(printf '%s\n' "$out" | grep -c '^401$')" = 4 ] || { fail $name "wave $wave: expected 4 x 401, got: $(echo $out)"; return; }
    done
    code=$(login "$r" relay fifth right-password 203.0.113.70)
    [ "$code" = 401 ] || { fail $name "expected 203.0.113.70 refused for fifth (source-limit=8 reached under parallel failures), got $code"; return; }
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
        [ "$(printf '%s\n' "$out" | grep -c '^401$')" = 3 ] || { fail $name "wave $wave: expected 3 x 401, got: $(echo $out)"; return; }
    done
    code=$(login "$r" relay third right-password 203.0.113.80)
    [ "$code" = 401 ] || { fail $name "expected 203.0.113.80 refused (pair locked), got $code"; return; }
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

check_detection_off() {
    local name=detection-off r code i id status failures
    start_runner off && reset_counts || { fail $name "setup failed"; return; }
    r=$RUNNER
    id=$(user_id fourth)
    code=$(admin_send PUT "/admin/realms/$REALM" '{"bruteForceProtected":false}')
    [ "$code" = 204 ] || { fail $name "turning detection off returned $code"; return; }
    for i in 1 2 3 4 5; do
        code=$(login "$r" relay fourth wrong-password 203.0.113.60)
        [ "$code" = 401 ] || { fail $name "wrong password $i from 203.0.113.60 returned $code, expected 401"; break; }
    done
    if [ "$code" = 401 ]; then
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

CHECKS="provider-active stranger-locked-owner-open pool-caps-spread nonrelay-header-ignored relay-no-header
shared-is-unknown source-limit parallel-two-addresses browser-flow-header-ignored public-relay-not-relay
pool-holds-under-burst spray-counts-under-burst pair-holds-under-burst detection-off"

behaviour_layer() {
    local c found=0
    if [ -n "$ONLY" ]; then
        for c in $CHECKS; do [ "$c" = "$ONLY" ] && found=1; done
        [ $found = 1 ] || { echo "unknown check: $ONLY (checks: $(echo $CHECKS))" >&2; exit 2; }
    fi

    trap cleanup EXIT
    trap 'exit 130' INT TERM
    TMP=$(mktemp -d)
    mkdir -p "$TMP/import" "$HOME/.m2"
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

    echo "starting Keycloak $VERSION"
    CREATED+=("$KC")
    docker create --name "$KC" --network "$NET" \
        -e KC_BOOTSTRAP_ADMIN_USERNAME=$ADMIN_USER -e KC_BOOTSTRAP_ADMIN_PASSWORD=$ADMIN_PASSWORD \
        "quay.io/keycloak/keycloak:$VERSION" start-dev --import-realm \
        --log-level=INFO,org.keycloak.services.DefaultKeycloakSessionFactory:debug \
        --spi-brute-force-protector--irc-brute-force--shared-addresses=192.0.2.0/24 \
        --spi-brute-force-protector--irc-brute-force--source-limit=8 >/dev/null \
        || { fail keycloak-start "docker create failed for quay.io/keycloak/keycloak:$VERSION"; return; }
    docker cp "$TMP/irc-brute-force.jar" "$KC:/opt/keycloak/providers/irc-brute-force.jar" >/dev/null \
        && docker cp "$TMP/import" "$KC:/opt/keycloak/data/import" >/dev/null \
        && docker start "$KC" >/dev/null || { fail keycloak-start "could not start the Keycloak container"; return; }

    start_runner admin || { fail keycloak-start "could not start a curl container ($CURL_IMAGE)"; return; }
    ADMIN_RUNNER=$RUNNER
    local waited=0
    until [ "$(docker exec "$ADMIN_RUNNER" curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$KC:8080/realms/$REALM")" = 200 ]; do
        if [ "$(docker inspect -f '{{.State.Running}}' "$KC" 2>/dev/null)" != true ]; then
            fail keycloak-start "Keycloak exited during start; last log lines:"
            docker logs --tail 30 "$KC" 2>&1
            return
        fi
        waited=$((waited + 2))
        if [ $waited -ge 300 ]; then
            fail keycloak-start "realm $REALM not reachable after 300 s; last log lines:"
            docker logs --tail 30 "$KC" 2>&1
            return
        fi
        sleep 2
    done

    local internal
    internal=$(docker logs "$KC" 2>&1 | grep -i 'internal' | grep -i 'irc-brute-force\|bruteForceProtector' || true)
    [ -n "$internal" ] && echo "note: Keycloak says: $internal"

    for c in $CHECKS; do
        [ -n "$ONLY" ] && [ "$c" != "$ONLY" ] && [ "$c" != provider-active ] && continue
        "check_$(echo "$c" | tr - _)"
    done
}

case "$LAYER" in
    interface) interface_layer ;;
    behaviour) behaviour_layer ;;
    both) interface_layer; behaviour_layer ;;
esac

exit $FAILED
