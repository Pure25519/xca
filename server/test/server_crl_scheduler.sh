#!/bin/sh
# The CRL scheduler of a running xca-server (BTD-355), with three CAs:
# "Due CA" has a CRL past its re-issue point, "Short CA" one that is due 17 s
# after each issue, the CRL settings of "Broken CA" are damaged.
#  1. at the start the CRL of Due CA is issued, that of Broken CA is not: one
#     line on stderr, one failure entry, /health with "crl":"attention",
#     /ready 200; the metrics name both
#  2. while the server runs the CRL of Short CA is issued again and again, its
#     number rises; Broken CA gets no further line or entry
#  3. further starts add no entry for Broken CA; a stop ends with exit code 0
#  4. with the settings repaired /health has no "crl" any more, the audit log
#     verifies
#  5. crl.check_interval_s below 10 is refused
# Environment: SERVER, BXC_PKI, XCA, SQL_EXEC, OPENSSL, WORK, CMAKE,
# SERVER_TEST_DIR, CURL.

set -u
for v in SERVER BXC_PKI XCA SQL_EXEC OPENSSL WORK CMAKE SERVER_TEST_DIR CURL; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || { echo "FAIL: $v is not set" >&2; exit 1; }
done
[ -x "$SERVER" ] || { echo "FAIL: xca-server not built: $SERVER" >&2; exit 1; }

rm -rf "$WORK"
mkdir -p "$WORK/home" "$WORK/pki"
export HOME="$WORK/home"
unset QT_QPA_PLATFORM
cd "$WORK" || exit 1
P="$WORK/pki"
DB="$WORK/crl.xdb"
export XCA_SERVER_DB_PASSWORD="Server-Db-Pw-355"
PORT=$((19000 + ($$ % 490) * 2))
HPORT=$((PORT + 1))
PID=""
fails=0

log() { echo "$*" >&2; }
fail() { log "FAIL: $*"; fails=$((fails + 1)); }
ok() { log "ok $*"; }
die() {
    log "FAIL: $*"
    [ -n "$PID" ] && kill -KILL "$PID" 2> /dev/null
    exit 1
}

o() { "$OPENSSL" "$@" > /dev/null 2>&1 || die "openssl $1 failed"; }
o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/ca.key" \
    -out "$P/ca.pem" -subj "/CN=xca-server scheduler test CA" -days 2
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$P/server.ext"
printf 'extendedKeyUsage=clientAuth\n' > "$P/admin.ext"
for n in server admin; do
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$n.key" \
        -out "$P/$n.csr" -subj "/CN=$n"
    o x509 -req -in "$P/$n.csr" -CA "$P/ca.pem" -CAkey "$P/ca.key" -CAcreateserial \
        -out "$P/$n.pem" -days 2 -extfile "$P/$n.ext"
done

cli() {
    "$BXC_PKI" "$@" --db "$DB" --password env:XCA_SERVER_DB_PASSWORD \
        > "$WORK/cli.out" 2> "$WORK/cli.err"
}
sql() { "$SQL_EXEC" "$DB" -c "$1" 2>&1; }
stamp() { date -u -d "@$(($(date +%s) + $1))" +%Y-%m-%dT%H:%M:%SZ; }
for n in "Due CA" "Short CA" "Broken CA"; do
    cli init --cn "$n" --key ec-p256 --validity P1Y || die "init $n: $(cat "$WORK/cli.err")"
done
cli crl --ca "Due CA" --this-update "$(stamp -259200)" --allow-stale-crl ||
    die "crl of Due CA: $(cat "$WORK/cli.err")"
cli crl --ca "Short CA" --crl-validity P1D --crl-reissue-fraction 0.0002 ||
    die "crl of Short CA: $(cat "$WORK/cli.err")"
cli crl --ca "Broken CA" --crl-validity P9D || die "crl of Broken CA: $(cat "$WORK/cli.err")"
GOOD=$(sql "SELECT value FROM settings WHERE key_ LIKE 'crlset_%' AND value LIKE '%P9D%'")
KEY=$(sql "SELECT key_ FROM settings WHERE key_ LIKE 'crlset_%' AND value LIKE '%P9D%'")
[ -n "$KEY" ] || die "no CRL settings of Broken CA"
sql "UPDATE settings SET value='{' WHERE key_='$KEY'" > /dev/null

item() { sql "SELECT id FROM items WHERE name='$1' AND type=3"; }
DUE=$(item "Due CA"); SHORT=$(item "Short CA"); BROKEN=$(item "Broken CA")
[ -n "$DUE" ] && [ -n "$SHORT" ] && [ -n "$BROKEN" ] || die "item ids: '$DUE' '$SHORT' '$BROKEN'"
crlno() { sql "SELECT crlNo FROM authority WHERE item=$1"; }
# entries <item> <result>: the entries of the server about CRLs of a CA
entries() {
    sql "SELECT COUNT(*) FROM audit_log WHERE action='crl.generate' AND channel='rest' AND result='$2' AND (params LIKE '%\"ca_id\":$1,%' OR params LIKE '%\"ca_id\":$1}%')"
}

. "$SERVER_TEST_DIR/config/lib.sh"
xs_crl "$P" ca "$P/ca.crl.pem" || die "no CRL of the client CA"
config() {
    xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
        tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
        tls/client_ca "$(xs_str "$P/ca.pem")" tls/client_crl "$(xs_str "$P/ca.crl.pem")" \
        health "{ \"address\": \"127.0.0.1\", \"port\": $HPORT }" \
        crl "{ \"check_interval_s\": $1 }" \
        roles "[ $(xs_role ca-admin '"client_certs": [ { "subject": "CN=admin", "issuer": "CN=xca-server scheduler test CA" } ]') ]"
}
get() { "$CURL" -s --max-time 10 "http://127.0.0.1:$HPORT$1"; }
metrics() {
    "$CURL" -s --max-time 20 --cacert "$P/ca.pem" --cert "$P/admin.pem" \
        --key "$P/admin.key" "https://127.0.0.1:$PORT/v1/metrics" > "$WORK/metrics.txt"
}
value() { grep -F "$1 " "$WORK/metrics.txt" | sed 's/.* //'; }
# until <seconds> <command>...: polls until the command succeeds
until_ok() {
    left=$1; shift
    while ! "$@"; do
        left=$((left - 1))
        [ "$left" -gt 0 ] || return 1
        sleep 1
    done
}
ready() { [ "$(get /ready)" = '{"status":"ok"}' ]; }
checked() { metrics; grep -q '^xca_ca_crl_check_age_seconds ' "$WORK/metrics.txt"; }
start() {
    "$SERVER" --config "$WORK/xca-server.json" > "$WORK/server.out" 2> "$WORK/server.err" &
    PID=$!
    until_ok 60 ready || die "xca-server is not ready: $(cat "$WORK/server.err")"
    until_ok 60 checked || die "no check of the CRLs: $(cat "$WORK/server.err")"
}
stop() {
    kill -TERM "$PID"
    rc=0
    wait "$PID" || rc=$?
    PID=""
    [ "$rc" -eq 0 ] || fail "xca-server exit $rc after SIGTERM: $(cat "$WORK/server.err")"
}
config 10 > "$WORK/xca-server.json" || die "no configuration"

# 1. the start
before=$(crlno "$DUE")
start
[ "$(crlno "$DUE")" = $((before + 1)) ] || fail "CRL number of Due CA: $before, then $(crlno "$DUE")"
[ "$(entries "$DUE" success)" = 1 ] || fail "$(entries "$DUE" success) entries for Due CA"
[ "$(entries "$BROKEN" failure)" = 1 ] || fail "$(entries "$BROKEN" failure) failures of Broken CA"
[ "$(get /health)" = '{"status":"ok","crl":"attention"}' ] || fail "/health: $(get /health)"
ready || fail "/ready with a CA that cannot sign: $(get /ready)"
v=$(value "xca_ca_crl_expiry_seconds{ca_id=\"item-$DUE\"}")
[ "${v:-0}" -gt 600000 ] 2> /dev/null || fail "expiry of the CRL of Due CA: '$v'"
[ "$(value "xca_ca_crl_blocked{ca_id=\"item-$BROKEN\",reason=\"crl_settings_invalid\"}")" = 1 ] ||
    fail "Broken CA is not blocked: $(grep crl_blocked "$WORK/metrics.txt")"
[ "$(grep -c '^xca_ca_crl_blocked{' "$WORK/metrics.txt")" = 1 ] || fail "more than one CA is blocked"
[ -n "$(value "xca_ca_crl_issue_seconds{ca_id=\"item-$DUE\"}")" ] || fail "no duration of the CRL of Due CA"
ok "1. the start issues what is due and names what it cannot issue"

# 2. the timer
before=$(crlno "$SHORT")
risen() { [ "$(crlno "$SHORT")" -ge $((before + 2)) ] 2> /dev/null; }
until_ok 90 risen || fail "CRL number of Short CA: $before, then $(crlno "$SHORT")"
[ "$(entries "$SHORT" success)" -ge 2 ] || fail "$(entries "$SHORT" success) entries for Short CA"
[ "$(entries "$BROKEN" failure)" = 1 ] || fail "$(entries "$BROKEN" failure) failures of Broken CA after some checks"
n=$(grep -c '"event":"crl_not_issued"' "$WORK/server.err")
[ "$n" = 1 ] || fail "$n lines about Broken CA: $(cat "$WORK/server.err")"
[ "$(entries "$DUE" success)" = 1 ] || fail "Due CA got a CRL that was not due"
stop
ok "2. the timer issues again, a failure is told once"

# 3. restarts
for _ in 1 2; do start; stop; done
[ "$(entries "$BROKEN" failure)" = 1 ] || fail "$(entries "$BROKEN" failure) failures of Broken CA after restarts"
ok "3. a restart repeats no failure entry"

# 4. repaired
sql "UPDATE settings SET value='$GOOD' WHERE key_='$KEY'" > /dev/null
start
[ "$(get /health)" = '{"status":"ok"}' ] || fail "/health after the repair: $(get /health)"
stop
QT_QPA_PLATFORM=offscreen "$XCA" --no-gui --database="$DB" --password=env:XCA_SERVER_DB_PASSWORD \
    --audit-verify > "$WORK/verify.json" 2> "$WORK/verify.err" ||
    fail "xca --audit-verify: $(cat "$WORK/verify.json" "$WORK/verify.err")"
ok "4. repaired"

# 5. the configuration
config 9 > "$WORK/bad.json"
"$SERVER" --config "$WORK/bad.json" --check-config 2> "$WORK/bad.err" && fail "an interval of 9 s is accepted"
grep -q '/crl/check_interval_s' "$WORK/bad.err" || fail "the error names no member: $(cat "$WORK/bad.err")"
ok "5. the bounds of the interval"

[ "$fails" -eq 0 ] || { log "$fails failure(s)"; exit 1; }
log "all checks passed"
