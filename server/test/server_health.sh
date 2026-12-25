#!/bin/sh
# The health listener of xca-server (BTD-163): plain HTTP on loopback,
# exactly GET /health and GET /ready, no details, no client certificate.
#  1. /health 200 {"status":"ok"}, /ready 200 once the server runs; every
#     other path and method 404, a declared body is not read
#  2. the database is unavailable (another process holds BEGIN EXCLUSIVE):
#     /ready 503 {"status":"not_ready"}, /health still 200 at once; ready
#     again when the lock is gone
#  3. the database worker is stuck (test seam, BXC_PKI_TEST_SEAMS=1): /ready
#     503 while it stalls, /health 200, ready again afterwards
#  4. without BXC_PKI_TEST_SEAMS the seam path is 404 like any other
#  5. without "health" in xca-server.json nothing listens on that port
#  6. an audit entry was lost while the database was locked: ready again as
#     soon as it can be written, without a further entry
#  7. silent connections: their number is bounded, and /health answers
#     within seconds while four of them hold the threads
#  8. a second server on the port of the TLS or the health listener does
#     not start (listen_failed)
#  9. while the server waits for the database at its start: /health 200,
#     /ready 503
# Environment: SERVER, BXC_PKI, SQL_EXEC, OPENSSL, WORK, CMAKE,
# SERVER_TEST_DIR, CURL, PYTHON.

set -u
for v in SERVER BXC_PKI SQL_EXEC OPENSSL WORK CMAKE SERVER_TEST_DIR CURL PYTHON; do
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
DB="$WORK/health.xdb"
export XCA_SERVER_DB_PASSWORD="Server-Db-Pw-163"
# four ports: TLS and health, two for the second server of section 8
PORT=$((30000 + ($$ % 250) * 4))
HPORT=$((PORT + 1))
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

o() { "$OPENSSL" "$@" > /dev/null 2>&1 || die "openssl $1 failed"; }
o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/ca.key" \
    -out "$P/ca.pem" -subj "/CN=xca-server health test CA" -days 2
o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/server.key" \
    -out "$P/server.csr" -subj "/CN=server"
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$P/server.ext"
o x509 -req -in "$P/server.csr" -CA "$P/ca.pem" -CAkey "$P/ca.key" -CAcreateserial \
    -out "$P/server.pem" -days 2 -extfile "$P/server.ext"

"$BXC_PKI" init --db "$DB" --password env:XCA_SERVER_DB_PASSWORD \
    --cn "Health Test CA" --validity P1Y > "$WORK/init.json" 2> "$WORK/init.err" ||
    die "bxc-pki init failed: $(cat "$WORK/init.err")"

. "$SERVER_TEST_DIR/config/lib.sh"
xs_crl "$P" ca "$P/ca.crl.pem" || die "no CRL of the client CA"
# config [<health JSON> [<pointer> <value>]...]: the base config with this test's members; a job
# timeout of 2 s, so a stuck worker shows quickly
config() {
    if [ $# -ge 1 ]; then
        xs_health=$1
        shift
        set -- health "$xs_health" "$@"
    fi
    xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
        tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
        tls/client_ca "$(xs_str "$P/ca.pem")" tls/client_crl "$(xs_str "$P/ca.crl.pem")" \
        limits/job_timeout_s 2 "$@"
}

# get <out> <method> <path> [curl options]: one plain HTTP request to the
# health listener; <out> gets the status line and the body
get() {
    out=$1; method=$2; path=$3; shift 3
    "$CURL" -s -o "$out.body" -w '%{http_code}' -X "$method" --max-time 10 "$@" \
        "http://127.0.0.1:$HPORT$path" > "$out.code" 2> "$out.err"
}
code() { cat "$1.code" 2> /dev/null; }
body() { cat "$1.body" 2> /dev/null; }

start() {
    "$SERVER" --config "$WORK/xca-server.json" > "$WORK/server.out" 2> "$WORK/server.err" &
    PID=$!
    for _ in $(seq 1 60); do
        kill -0 "$PID" 2> /dev/null || die "xca-server exited at start: $(cat "$WORK/server.err")"
        get "$WORK/up" GET /ready
        [ "$(code "$WORK/up")" = 200 ] && return 0
        sleep 1
    done
    die "xca-server is not ready: $(cat "$WORK/server.err")"
}
stop() {
    kill -TERM "$PID"
    rc=0
    wait "$PID" || rc=$?
    PID=""
    [ "$rc" -eq 0 ] || fail "xca-server exit $rc after SIGTERM: $(cat "$WORK/server.err")"
}
# until_code <label> <path> <code> <seconds>: polls until the code comes
until_code() {
    i=0
    while [ $i -lt "$4" ]; do
        get "$WORK/poll" GET "$2"
        [ "$(code "$WORK/poll")" = "$3" ] && return 0
        sleep 1
        i=$((i + 1))
    done
    fail "$1: $2 did not answer $3 within $4 s (last $(code "$WORK/poll"): $(body "$WORK/poll"))"
    return 1
}

# hold <mode> <seconds>: another process holds the database lock; returns once
# it has it. LOCK is its process id
hold() {
    : > "$WORK/lock.out"
    "$SQL_EXEC" "$DB" -c "BEGIN $1" -c "SELECT 'locked'" --sleep "$2" > "$WORK/lock.out" 2>&1 &
    LOCK=$!
    for _ in $(seq 1 100); do
        grep -qx locked "$WORK/lock.out" && return 0
        sleep 0.1
    done
    die "no database lock: $(cat "$WORK/lock.out")"
}

HEALTH="{ \"address\": \"127.0.0.1\", \"port\": $HPORT }"

# 1. the two probes, nothing else
config "$HEALTH" > "$WORK/xca-server.json" || die "no configuration"
BXC_PKI_TEST_SEAMS=1
export BXC_PKI_TEST_SEAMS
start
get "$WORK/h" GET /health
[ "$(code "$WORK/h")" = 200 ] && [ "$(body "$WORK/h")" = '{"status":"ok"}' ] ||
    fail "/health: $(code "$WORK/h") $(body "$WORK/h")"
get "$WORK/r" GET /ready
[ "$(code "$WORK/r")" = 200 ] && [ "$(body "$WORK/r")" = '{"status":"ok"}' ] ||
    fail "/ready: $(code "$WORK/r") $(body "$WORK/r")"
for path in / /v1/health /v1/status /metrics /v1/metrics /health/x /ready/ "/health?x=1"; do
    get "$WORK/p" GET "$path"
    case "$path" in
    "/health?x=1") want=200 ;;
    *) want=404 ;;
    esac
    [ "$(code "$WORK/p")" = "$want" ] || fail "GET $path: $(code "$WORK/p"), expected $want"
done
for method in POST PUT DELETE HEAD; do
    get "$WORK/m" "$method" /health
    [ "$(code "$WORK/m")" = 404 ] || fail "$method /health: $(code "$WORK/m"), expected 404"
done
# a declared body of 100 MB that never comes: the answer is there at once
get "$WORK/b" POST /health -H 'Content-Length: 104857600' --max-time 5
[ "$(code "$WORK/b")" = 404 ] || fail "POST /health with a declared body: $(code "$WORK/b")"
grep -q 'xca-server' "$WORK/h.body" "$WORK/r.body" && fail "the probes name the server"
ok "1. /health and /ready 200, everything else 404"

# 2. the database is unavailable
hold EXCLUSIVE 8
until_code "database locked" /ready 503 6 &&
    { [ "$(body "$WORK/poll")" = '{"status":"not_ready"}' ] ||
        fail "/ready while locked: $(body "$WORK/poll")"; }
t0=$(date +%s)
get "$WORK/h2" GET /health
t1=$(date +%s)
[ "$(code "$WORK/h2")" = 200 ] || fail "/health while the database is locked: $(code "$WORK/h2")"
[ $((t1 - t0)) -le 1 ] || fail "/health took $((t1 - t0)) s while the database is locked"
wait "$LOCK"
until_code "lock released" /ready 200 15
ok "2. database locked: not ready, ready again"

# 3. the worker is stuck
get "$WORK/s" POST "/_test/stall?seconds=6"
[ "$(code "$WORK/s")" = 202 ] || fail "the stall seam: $(code "$WORK/s") $(body "$WORK/s")"
until_code "worker stuck" /ready 503 4
get "$WORK/h3" GET /health
[ "$(code "$WORK/h3")" = 200 ] || fail "/health while the worker is stuck: $(code "$WORK/h3")"
until_code "worker free again" /ready 200 15
ok "3. worker stuck: not ready, ready again"
stop

# 4. without the seam variable the seam path is like any other
unset BXC_PKI_TEST_SEAMS
start
get "$WORK/s2" POST "/_test/stall?seconds=6"
[ "$(code "$WORK/s2")" = 404 ] || fail "the seam without BXC_PKI_TEST_SEAMS: $(code "$WORK/s2")"
get "$WORK/r4" GET /ready
[ "$(code "$WORK/r4")" = 200 ] || fail "/ready after the refused seam: $(code "$WORK/r4")"
ok "4. no seam without BXC_PKI_TEST_SEAMS"
stop

# 5. without "health" nothing listens there
config > "$WORK/xca-server.json" || die "no configuration"
"$SERVER" --config "$WORK/xca-server.json" > "$WORK/server.out" 2> "$WORK/server.err" &
PID=$!
for _ in $(seq 1 60); do
    kill -0 "$PID" 2> /dev/null || die "xca-server without health exited: $(cat "$WORK/server.err")"
    [ "$("$SQL_EXEC" "$DB" -c "SELECT action FROM audit_log ORDER BY seq DESC LIMIT 1" 2> /dev/null)" = server.start ] && break
    sleep 0.5
done
get "$WORK/n" GET /health --max-time 3
[ "$(code "$WORK/n")" = 000 ] || fail "something answers on $HPORT without a health listener: $(code "$WORK/n")"
stop
ok "5. no health listener unless configured"

# 6. an audit entry is lost: the entry of a refused handshake waits 10 s for
# the lock and fails; nothing else is written afterwards
config "$HEALTH" > "$WORK/xca-server.json" || die "no configuration"
start
hold IMMEDIATE 25
timeout 20 "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" \
    < /dev/null > /dev/null 2>&1
i=0
while [ $i -lt 24 ] && ! grep -q audit_entry_lost "$WORK/server.err"; do sleep 1; i=$((i + 1)); done
grep -q audit_entry_lost "$WORK/server.err" || fail "the audit entry was not lost: $(cat "$WORK/server.err")"
wait "$LOCK"
entries=$("$SQL_EXEC" "$DB" -c "SELECT COUNT(*) FROM audit_log" 2>&1)
until_code "audit entry lost" /ready 200 15
[ "$("$SQL_EXEC" "$DB" -c "SELECT COUNT(*) FROM audit_log" 2>&1)" = "$entries" ] ||
    fail "/ready wrote an audit entry"
grep -q 'MISSING Transaction' "$WORK/server.err" &&
    fail "the probes write outside a transaction: $(grep -m 2 'MISSING Transaction' "$WORK/server.err")"
ok "6. ready again after a lost audit entry"

# 7. sixty connections that send nothing: four threads and sixteen that wait,
# the others are closed at once; then four, which hold every thread
"$PYTHON" - "$HPORT" > "$WORK/silent.out" 2>&1 <<'EOF' || fail "silent connections: $(cat "$WORK/silent.out")"
import http.client, select, socket, sys, time
port = int(sys.argv[1])
def silent(n):
    return [socket.create_connection(("127.0.0.1", port), 10) for _ in range(n)]
conns = silent(60)
time.sleep(1)
closed = len(select.select(conns, [], [], 0)[0])
for c in conns:
    c.close()
if closed < 40:
    sys.exit("only %d of 60 were closed" % closed)
time.sleep(1)
conns = silent(4)
time.sleep(0.3)
start = time.monotonic()
probe = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
probe.request("GET", "/health")
status = probe.getresponse().status
took = time.monotonic() - start
if status != 200 or took > 4:
    sys.exit("/health beside four of them: %d after %.1f s" % (status, took))
EOF
ok "7. silent connections are bounded"

# 8. a second server with a database of its own on one of the ports
"$BXC_PKI" init --db "$WORK/second.xdb" --password env:XCA_SERVER_DB_PASSWORD \
    --cn "Second CA" --validity P1Y > "$WORK/init2.json" 2> "$WORK/init2.err" ||
    die "bxc-pki init of the second database: $(cat "$WORK/init2.err")"
second() {
    config "{ \"address\": \"127.0.0.1\", \"port\": $3 }" listen/port "$2" \
        database/path "$(xs_str "$WORK/second.xdb")" > "$WORK/second.json" || die "no configuration"
    timeout -s KILL 30 "$SERVER" --config "$WORK/second.json" > "$WORK/second.out" 2> "$WORK/second.err"
    grep '"listen_failed"' "$WORK/second.err" | grep -q "127.0.0.1:$4" || fail "a second server on the $1 port: $(cat "$WORK/second.err")"
}
second TLS "$PORT" $((PORT + 2)) "$PORT"
second health $((PORT + 3)) "$HPORT" "$HPORT"
ok "8. no second server on a port in use"
stop

# 9. the database is locked at the start
hold EXCLUSIVE 9
"$SERVER" --config "$WORK/xca-server.json" > "$WORK/server.out" 2> "$WORK/server.err" &
PID=$!
for _ in $(seq 1 80); do
    get "$WORK/h9" GET /health --max-time 1
    [ "$(code "$WORK/h9")" = 200 ] && break
    kill -0 "$LOCK" 2> /dev/null || break
    sleep 0.1
done
get "$WORK/r9" GET /ready --max-time 1
kill -0 "$LOCK" 2> /dev/null || fail "/health did not answer while the database was locked: $(code "$WORK/h9")"
[ "$(code "$WORK/h9")" = 200 ] || fail "/health while the database is opened: $(code "$WORK/h9")"
[ "$(code "$WORK/r9")" = 503 ] || fail "/ready while the database is opened: $(code "$WORK/r9")"
wait "$LOCK"
until_code "database free at the start" /ready 200 20
ok "9. the probes answer while the database is opened"
stop

[ "$fails" -eq 0 ] || { log "FAIL: $fails check(s)"; exit 1; }
log "ok: xca-server health listener"
