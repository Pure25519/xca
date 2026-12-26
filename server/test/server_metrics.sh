#!/bin/sh
# GET /v1/metrics of xca-server (BTD-163), against a database with two
# bootstrap CAs (ca-a, ca-b):
#  1. before the start the command line issues certificates of ca-a,
#     revokes two, renews ca-a and fails one issuance (unknown CA): the
#     counters of the audit log show every issuance and renewal, 2
#     revocations (not again those the renewed CA takes over) and 1 error
#     of the channel cli
#  2. the remaining lifetime of all CA certificates (a renewed CA keeps its
#     ca_id) and of the certificates, also of two with the same serial;
#     none for a certificate without expiry; one whose notAfter cannot be
#     read has a count of its own; revoked and expired ones count
#     neither as expiring nor for the minimum; the nextUpdate of the client
#     CRL; no series twice; labels hold ids, serials and fingerprints, no
#     subject
#  3. ca_admin and auditor read the metrics (text/plain); reader and a
#     ca_admin limited to ca-a get 403
#  4. the audit counters are cached for metrics.audit_cache_s: a second
#     scrape at once shows the same refusals, one after the cache time the
#     new ones; latency, queue length and job counters are there
#  5. with metrics.certificates_max 1 the per-certificate values give way to
#     the per-CA aggregates; the counters survive the restart
#  6. xca_db_jobs_total counts the login entry a request waits for; a scrape
#     that waited behind a reload has the rights of the new roles (403) and
#     one value in the latency of getMetrics
# The first scrape is kept as $WORK/metrics.txt (promtool check metrics, in
# the pull request).
# Environment: SERVER, BXC_PKI, XCA, SQL_EXEC, OPENSSL, WORK, CMAKE,
# SERVER_TEST_DIR.

set -u
for v in SERVER BXC_PKI XCA SQL_EXEC OPENSSL WORK CMAKE SERVER_TEST_DIR; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || { echo "FAIL: $v is not set" >&2; exit 1; }
done
[ -x "$SERVER" ] || { echo "FAIL: xca-server not built: $SERVER" >&2; exit 1; }

rm -rf "$WORK"
mkdir -p "$WORK/home" "$WORK/pki" "$WORK/r"
export HOME="$WORK/home"
unset QT_QPA_PLATFORM
cd "$WORK" || exit 1
P="$WORK/pki"
R="$WORK/r"
DB="$WORK/metrics.xdb"
export XCA_SERVER_DB_PASSWORD="Server-Db-Pw-163m"
PORT=$((31000 + $$ % 1000))
PID=""
fails=0

log() { echo "$*" >&2; }
fail() { log "FAIL: $*"; fails=$((fails + 1)); }
ok() { log "ok $*"; }
die() {
    log "FAIL: $*"
    [ -n "$PID" ] && kill -KILL "$PID" 2>/dev/null
    exit 1
}

# --- the test PKI ---------------------------------------------------------------
o() { "$OPENSSL" "$@" > /dev/null 2>&1 || die "openssl $1 failed"; }
o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/ca.key" \
    -out "$P/ca.pem" -subj "/CN=xca-server metrics test CA" -days 2
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$P/server.ext"
printf 'extendedKeyUsage=clientAuth\n' > "$P/client.ext"
leaf() {
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$1.key" \
        -out "$P/$1.csr" -subj "/CN=$1"
    o x509 -req -in "$P/$1.csr" -CA "$P/ca.pem" -CAkey "$P/ca.key" -CAcreateserial \
        -out "$P/$1.pem" -days 2 -extfile "$P/$2.ext"
}
leaf server server
for n in admin auditor reader scoped; do
    leaf "$n" client
done
CA1="CN=xca-server metrics test CA"

# --- the database: two CAs, an issuance, a revocation, a failure ------------------
cat > "$WORK/bootstrap.json" <<EOF
{ "schema": "urn:bxc-pki:schema:bootstrap:v1",
  "database": { "type": "sqlite", "path": "$DB", "password": "env:XCA_SERVER_DB_PASSWORD" },
  "cas": [ { "id": "ca-a", "cn": "Metrics CA A", "key": "ec-p256", "validity": "P1Y" },
           { "id": "ca-b", "cn": "Metrics CA B", "key": "ec-p256", "validity": "P2Y" } ] }
EOF
"$BXC_PKI" bootstrap --file "$WORK/bootstrap.json" --db "$DB" > "$WORK/bootstrap.out" \
    2> "$WORK/bootstrap.err" || die "bxc-pki bootstrap failed: $(cat "$WORK/bootstrap.err")"
PW="--password env:XCA_SERVER_DB_PASSWORD"
# shellcheck disable=SC2086
cli() { "$BXC_PKI" "$@" --db "$DB" $PW > "$WORK/cli.out" 2> "$WORK/cli.err"; }
cli request-cert --cn device --key ec-p256 --dns device.example ||
    die "request-cert: $(cat "$WORK/cli.err")"
cli sign device --ca "Metrics CA A" || die "sign: $(cat "$WORK/cli.err")"
cli revoke device --reason keyCompromise || die "revoke: $(cat "$WORK/cli.err")"
cli sign device --ca "No Such CA" && die "sign with an unknown CA succeeded"
sql() { "$SQL_EXEC" "$DB" -c "$1" 2>&1; }
[ "$(sql "SELECT COUNT(*) FROM audit_log WHERE action = 'certificate.issue' AND result = 'failure' AND channel = 'cli'")" = 1 ] ||
    die "the failed issuance wrote no failure entry"
# of ca-a: one certificate valid for 5 days, one for 3 days that is revoked and
# one that has expired; ca-a renewed with its key, with a certificate of the
# new generation
for n in short gone expired second; do
    cli request-cert --cn "$n" --key ec-p256 || die "request-cert $n: $(cat "$WORK/cli.err")"
done
cli sign short --ca "Metrics CA A" --validity P5D || die "sign short: $(cat "$WORK/cli.err")"
cli sign gone --ca "Metrics CA A" --validity P3D || die "sign gone: $(cat "$WORK/cli.err")"
cli revoke gone --reason superseded || die "revoke gone: $(cat "$WORK/cli.err")"
# expired when the server starts: a certificate cannot start before its CA
EXPIRES=$(($(date +%s) + 20))
cli sign expired --ca "Metrics CA A" --not-after "$(date -u -d "@$EXPIRES" +%Y-%m-%dT%H:%M:%SZ)" ||
    die "sign expired: $(cat "$WORK/cli.err")"
cli renew "Metrics CA A" --name "Metrics CA A 2" || die "renew: $(cat "$WORK/cli.err")"
cli sign second --ca "Metrics CA A 2" || die "sign second: $(cat "$WORK/cli.err")"
# of two issuers that are not in the database: the same serial, one without
# an expiry (RFC 5280: 99991231235959Z)
for n in one two; do
    o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/out-$n.key" \
        -out "$P/out-$n.pem" -subj "/CN=outside $n" -days 9
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/ext-$n.key" \
        -out "$P/ext-$n.csr" -subj "/CN=ext-$n"
done
o x509 -req -in "$P/ext-one.csr" -CA "$P/out-one.pem" -CAkey "$P/out-one.key" -set_serial 0x4711 \
    -out "$P/ext-one.pem" -days 20
o x509 -req -in "$P/ext-two.csr" -CA "$P/out-two.pem" -CAkey "$P/out-two.key" -set_serial 0x4711 \
    -out "$P/ext-two.pem" -not_before 20250101000000Z -not_after 99991231235959Z
# a third one with a notAfter nobody can read: month 13
o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/ext-bad.key" \
    -out "$P/ext-bad.csr" -subj "/CN=ext-bad"
o x509 -req -in "$P/ext-bad.csr" -CA "$P/out-one.pem" -CAkey "$P/out-one.key" -set_serial 0x4712 \
    -outform DER -out "$P/ext-good.der" -not_before 20250101000000Z -not_after 20600102030405Z
LC_ALL=C sed 's/20600102030405Z/20601302030405Z/' "$P/ext-good.der" > "$P/ext-bad.der"
cmp -s "$P/ext-good.der" "$P/ext-bad.der" && die "the notAfter was not damaged"
QT_QPA_PLATFORM=offscreen "$XCA" --no-gui --database="$DB" $PW --import "$P/ext-one.pem" "$P/ext-two.pem" \
    "$P/ext-bad.der" \
    > "$WORK/import.out" 2>&1 || die "xca --import: $(cat "$WORK/import.out")"
SERIAL=$(sql "SELECT serial FROM certs JOIN items ON items.id = certs.item WHERE items.name = 'device'")
# bxc-pki bootstrap issues the two CA certificates with certificate.issue too
# and a renewal is an issuance
ISSUED=$(sql "SELECT COUNT(*) FROM audit_log WHERE action IN ('certificate.issue', 'certificate.renew') AND result = 'success' AND channel = 'cli'")
[ -n "$SERIAL" ] || die "no serial of the issued certificate"

# --- configuration, requests --------------------------------------------------------
. "$SERVER_TEST_DIR/config/lib.sh"
xs_crl "$P" ca "$P/ca.crl.pem" || die "no CRL of the client CA"
cc() { printf '[ { "subject": "CN=%s", "issuer": "%s" } ]' "$1" "$CA1"; }
ROLES="[ $(xs_role ca-admin "\"client_certs\": $(cc admin)"),
  $(xs_role auditor "\"client_certs\": $(cc auditor)"),
  $(xs_role reader "\"client_certs\": $(cc reader)"),
  $(xs_role ca-admin "\"client_certs\": $(cc scoped)" '[ "ca-a" ]') ]"
# config <certificates_max> [<pointer> <value>]
config() {
    xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
        tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
        tls/client_ca "$(xs_str "$P/ca.pem")" tls/client_crl "$(xs_str "$P/ca.crl.pem")" \
        metrics/certificates_max "$1" \
        metrics/audit_cache_s 10 roles "$ROLES" ${2:+"$2" "$3"}
}
# send <out> <cert> <path>: one GET over mTLS, the raw answer
send() {
    printf 'GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' "$3" |
        timeout 30 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" \
            -cert "$P/$2.pem" -key "$P/$2.key" > "$1" 2> /dev/null
}
status() { head -1 "$1" | tr -d '\r' | cut -d' ' -f2; }
# value <answer> <series>: the value of one series line, "" if absent; the
# HELP lines are no series
value() {
    grep -v '^#' "$1" | grep -F "$2 " | head -1 | sed 's/.* //' | tr -d '\r'
}
start() {
    "$SERVER" --config "$WORK/xca-server.json" > "$WORK/server.out" 2> "$WORK/server.err" &
    PID=$!
    for _ in $(seq 1 60); do
        kill -0 "$PID" 2> /dev/null || die "xca-server exited at start: $(cat "$WORK/server.err")"
        send "$R/up" admin /v1/health
        [ "$(status "$R/up")" = 200 ] && return 0
        sleep 1
    done
    die "xca-server does not answer: $(cat "$WORK/server.err")"
}
stop() {
    kill -TERM "$PID"
    rc=0
    wait "$PID" || rc=$?
    PID=""
    [ "$rc" -eq 0 ] || fail "xca-server exit $rc after SIGTERM: $(cat "$WORK/server.err")"
}

while [ "$(date +%s)" -le "$EXPIRES" ]; do sleep 1; done
config 100 > "$WORK/xca-server.json" || die "no configuration"
start
send "$R/status" admin /v1/status

# 1. the counters of the command line
send "$R/m1" admin /v1/metrics
[ "$(status "$R/m1")" = 200 ] || die "metrics as ca_admin: $(head -1 "$R/m1")"
grep -qi '^content-type: text/plain' "$R/m1" || fail "metrics are not text/plain"
for s in "xca_issuances_total{channel=\"cli\"} $ISSUED" 'xca_revocations_total{channel="cli"} 2' \
         'xca_errors_total{channel="cli",action="certificate.issue"} 1'; do
    grep -qF "$s" "$R/m1" || fail "no '$s': $(grep -E '^xca_(issuances|revocations|errors)' "$R/m1")"
done
ok "1. issuance, revocation and failure of the command line counted"

# 2. remaining lifetime
n=$(grep -c '^xca_ca_certificate_expiry_seconds{' "$R/m1")
[ "$n" = 3 ] || fail "$n CA certificate expiry series, expected 3"
n=$(grep -c '^xca_ca_certificate_expiry_seconds{ca_id="ca-a"' "$R/m1")
[ "$n" = 2 ] || fail "$n certificates of ca-a, expected 2 (it was renewed)"
for ca in ca-a ca-b; do
    grep -q "^xca_ca_certificate_expiry_seconds{ca_id=\"$ca\",fingerprint=\"[0-9a-f]\{64\}\"} [0-9]" "$R/m1" ||
        fail "no expiry of the CA certificate of $ca"
done
a=$(grep "^xca_ca_certificate_expiry_seconds{ca_id=\"ca-a\"" "$R/m1" | head -1 | sed 's/.* //')
b=$(grep "^xca_ca_certificate_expiry_seconds{ca_id=\"ca-b\"" "$R/m1" | sed 's/.* //')
[ "${a%.*}" -gt 0 ] 2> /dev/null && [ "${b%.*}" -gt "${a%.*}" ] 2> /dev/null ||
    fail "expiry of ca-a ($a) and ca-b ($b, one year longer)"
grep -q "^xca_certificate_expiry_seconds{ca_id=\"ca-a\",serial=\"$SERIAL\",fingerprint=\"[0-9a-f]\{64\}\"} " "$R/m1" ||
    fail "no expiry of the issued certificate $SERIAL"
# every series once
twice=$(grep -v '^#' "$R/m1" | grep '^xca_' | sed 's/ [^ ]*$//' | sort | uniq -d)
[ -z "$twice" ] || fail "series more than once: $twice"
n=$(grep -c '^xca_certificate_expiry_seconds{ca_id="none"' "$R/m1")
[ "$n" = 1 ] || fail "$n series of the certificates of unknown issuers, expected 1 (one never expires, one cannot be read)"
[ "$(value "$R/m1" 'xca_certificates{ca_id="none"}')" = 3 ] ||
    fail "certificates of unknown issuers: $(value "$R/m1" 'xca_certificates{ca_id="none"}'), expected 3"
# the one with the damaged notAfter is not silently one that never expires
for s in 'none 1' 'ca-a 0'; do
    v=$(value "$R/m1" "xca_certificates_unreadable_expiry{ca_id=\"${s% *}\"}")
    [ "$v" = "${s#* }" ] || fail "unreadable expiry of ${s% *}: '$v', expected ${s#* }"
done
[ "$(value "$R/m1" 'xca_certificates_expiring{ca_id="none",within="30d"}')" = 1 ] ||
    fail "expiring, unknown issuers: $(value "$R/m1" 'xca_certificates_expiring{ca_id="none",within="30d"}'), expected 1"
# the certificate of 5 days counts, not the revoked one of 3 days
[ "$(value "$R/m1" 'xca_certificates_expiring{ca_id="ca-a",within="7d"}')" = 1 ] ||
    fail "expiring in 7 days, ca-a: $(value "$R/m1" 'xca_certificates_expiring{ca_id="ca-a",within="7d"}'), expected 1"
m=$(value "$R/m1" 'xca_certificate_min_expiry_seconds{ca_id="ca-a"}')
[ "${m:-0}" -gt $((4 * 86400)) ] && [ "$m" -le $((5 * 86400)) ] ||
    fail "shortest lifetime of ca-a: $m s, expected that of the certificate of 5 days"
grep -q 'ca_id="item-' "$R/m1" && fail "a certificate of the renewed CA has no bootstrap id: $(grep -m 2 'ca_id="item-' "$R/m1")"
# the CRL of the client CA: 2 days
FP=$("$OPENSSL" x509 -in "$P/ca.pem" -outform DER | "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1)
c=$(value "$R/m1" "xca_client_crl_expiry_seconds{fingerprint=\"$FP\"}")
[ "${c:-0}" -gt 86400 ] && [ "$c" -le $((2 * 86400)) ] || fail "time to the nextUpdate of the client CRL: '$c'"
sed -n '/^\r\{0,1\}$/,$p' "$R/m1" | tail -n +2 > "$WORK/metrics.txt"
grep -q 'CN=\|Metrics CA\|device' "$R/m1" && fail "a subject or a name in the metrics: $(grep 'CN=\|Metrics CA\|device' "$R/m1" | head -2)"
ok "2. remaining lifetime of the CA certificates and the issued certificate"

# 3. access
send "$R/aud" auditor /v1/metrics
[ "$(status "$R/aud")" = 200 ] || fail "metrics as auditor: $(head -1 "$R/aud")"
send "$R/rdr" reader /v1/metrics
[ "$(status "$R/rdr")" = 403 ] || fail "metrics as reader: $(head -1 "$R/rdr")"
send "$R/scp" scoped /v1/metrics
[ "$(status "$R/scp")" = 403 ] || fail "metrics as ca_admin of ca-a: $(head -1 "$R/scp")"
ok "3. ca_admin and auditor read the metrics, reader and a limited role get 403"

# 4. the cache of the audit counters
denied='xca_errors_total{channel="rest",action="auth.denied"}'
send "$R/m2" admin /v1/metrics
d1=$(value "$R/m1" "$denied")
d2=$(value "$R/m2" "$denied")
[ "${d2:-0}" = "${d1:-0}" ] || fail "the audit counters were not cached: $d1, then $d2"
sleep 11
send "$R/m3" admin /v1/metrics
d3=$(value "$R/m3" "$denied")
[ "${d3:-0}" -ge $((${d1:-0} + 2)) ] 2> /dev/null ||
    fail "the 2 refusals are not counted after the cache time: $d1, then $d3"
for s in xca_db_queue_length xca_db_jobs_total 'xca_http_request_duration_seconds_count{operation_id="getStatus"}'; do
    grep -q "^$s" "$R/m3" || fail "no $s"
done
ok "4. audit counters cached for 10 s, then current; latency and queue"
stop

# 5. above certificates_max: per-CA aggregates only; the counters are kept
config 1 > "$WORK/xca-server.json" || die "no configuration"
start
send "$R/m5" admin /v1/metrics
grep -q '^xca_certificate_expiry_seconds{' "$R/m5" &&
    fail "per-certificate values above certificates_max"
[ "$(value "$R/m5" 'xca_metrics_certificates_limited')" = 1 ] || fail "no xca_metrics_certificates_limited 1"
# itself, its renewal and five of its own
[ "$(value "$R/m5" 'xca_certificates{ca_id="ca-a"}')" = 7 ] ||
    fail "xca_certificates of ca-a: $(value "$R/m5" 'xca_certificates{ca_id="ca-a"}'), expected 7"
for s in 'xca_certificate_min_expiry_seconds{ca_id="ca-a"}' \
         'xca_certificates_expiring{ca_id="ca-a",within="30d"}'; do
    [ -n "$(value "$R/m5" "$s")" ] || fail "no $s"
done
grep -qF "xca_issuances_total{channel=\"cli\"} $ISSUED" "$R/m5" || fail "the issuance counter after the restart"
ok "5. certificates_max 1: per-CA aggregates, counters kept"
stop

# 6. jobs and latency. Between two scrapes: the login and the read of
# /v1/status, the login of the second scrape and one read of the metrics
config 100 limits/job_timeout_s 20 > "$WORK/xca-server.json" || die "no configuration"
start
send "$R/j1" admin /v1/metrics
send "$R/j" admin /v1/status
send "$R/j2" admin /v1/metrics
jobs='xca_db_jobs_total{state="done"}'
n=$(($(value "$R/j2" "$jobs") - $(value "$R/j1" "$jobs")))
[ "$n" = 4 ] || fail "$n jobs between two scrapes, expected 4 with the two login entries"
send "$R/j3" admin /v1/metrics
# read at the SIGHUP; written now, since an idle connection is closed after 5 s
ROLES="[ $(xs_role ca-admin "\"client_certs\": $(cc admin)"),
  $(xs_role reader "\"client_certs\": $(cc auditor)") ]"
config 100 limits/job_timeout_s 20 > "$WORK/xca-server.json" || die "no configuration"
# one connection of the auditor, whose login is done before the reload
# a connection closed early is a failed check, not the end of the shell
trap '' PIPE
mkfifo "$WORK/pipe"
timeout 90 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" \
    -cert "$P/auditor.pem" -key "$P/auditor.key" < "$WORK/pipe" > "$R/open" 2> /dev/null &
open=$!
exec 4> "$WORK/pipe"
say() { printf 'GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n' "$1" >&4; }
say /v1/status
for _ in $(seq 1 60); do grep -q '"actor"\|"database"' "$R/open" && break; sleep 0.5; done
"$SQL_EXEC" "$DB" -c "BEGIN IMMEDIATE" -c "SELECT 'locked'" --sleep 6 -c "COMMIT" > "$WORK/hold.out" 2>&1 &
hold=$!
for _ in $(seq 1 100); do grep -q locked "$WORK/hold.out" && break; sleep 0.1; done
grep -q locked "$WORK/hold.out" || fail "the database is not locked: $(cat "$WORK/hold.out")"
kill -HUP "$PID"
sleep 1
say /v1/metrics
wait "$hold"
for _ in $(seq 1 60); do grep -q '"forbidden"\|^xca_' "$R/open" && break; sleep 0.5; done
grep -q '"forbidden"' "$R/open" || fail "a scrape behind a reload ran with the old role: $(tail -c 300 "$R/open")"
exec 4>&-
kill "$open" 2> /dev/null
wait "$open" 2> /dev/null
send "$R/j4" admin /v1/metrics
count='xca_http_request_duration_seconds_count{operation_id="getMetrics"}'
n=$(($(value "$R/j4" "$count") - $(value "$R/j3" "$count")))
[ "$n" = 2 ] || fail "$n latency values for the refused scrape and the one before it, expected 2"
n=$(value "$R/j4" 'xca_db_jobs_total{state="failed"}')
[ "${n:-0}" -ge 1 ] || fail "the scrape did not start again after the reload"
ok "6. login entries counted, a scrape behind a reload"
stop

[ "$fails" -eq 0 ] || { log "FAIL: $fails check(s)"; exit 1; }
log "ok: xca-server metrics"
