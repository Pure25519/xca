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
#  7. silent connections: their number is bounded, and /health answers at
#     once while a peer keeps opening new ones and drips bytes; one that
#     drips is closed after its deadline as well
#  8. a second server on the port of the TLS or the health listener does
#     not start (listen_failed)
#  9. while the server waits for the database at its start: /health 200,
#     /ready 503
# 10. several /ready at the same time share one job and get its answer; many
#     of them while the worker is stuck leave a thread for /health
# 11. a /ready that waits for the lock of another process keeps the worker
#     for a second, not for the busy timeout of the connection
# 12. an audit entry is lost with the transaction around it (the export of
#     the audit log): not ready until an entry can be committed again
# 13. a stop that waits for the database: /health 200, /ready 503 until the
#     entry server.stop is written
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
o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/auditor.key" \
    -out "$P/auditor.csr" -subj "/CN=auditor"
printf 'extendedKeyUsage=clientAuth\n' > "$P/client.ext"
o x509 -req -in "$P/auditor.csr" -CA "$P/ca.pem" -CAkey "$P/ca.key" -CAcreateserial \
    -out "$P/auditor.pem" -days 2 -extfile "$P/client.ext"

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
# while_locked <out> <path> <code>: asks with a limit of 1 s until the code
# comes or the lock of hold is gone. The state lasts as long as the lock: a
# server that does not answer in it is still found, one slow answer is not
while_locked() {
    while :; do
        get "$1" GET "$2" --max-time 1
        [ "$(code "$1")" != "$3" ] && kill -0 "$LOCK" 2> /dev/null || return 0
        sleep 0.1
    done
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
# /ready waits 2 s for the worker at most: one check of a loaded host can miss that
until_code "ready after the start" /ready 200 5
cp "$WORK/poll.body" "$WORK/r.body"
[ "$(body "$WORK/r")" = '{"status":"ok"}' ] || fail "/ready: $(body "$WORK/r")"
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
# two checks only: both are over before a stall of 6 s would be
until_code "ready after the refused seam" /ready 200 2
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

# 7. sixty connections that send nothing: at most sixteen stay. Then one that
# drips, and a peer that opens a new connection for every one that is closed
"$PYTHON" - "$HPORT" > "$WORK/silent.out" 2>&1 <<'EOF' || fail "silent connections: $(cat "$WORK/silent.out")"
import select, socket, sys, time
port = int(sys.argv[1])
conns = [socket.create_connection(("127.0.0.1", port), 10) for _ in range(60)]
time.sleep(1)
closed = len(select.select(conns, [], [], 0)[0])
for c in conns:
    c.close()
if closed < 40:
    sys.exit("only %d of 60 were closed" % closed)
c = socket.create_connection(("127.0.0.1", port), 10)
c.sendall(b"GET /health HTTP/1.1\r\nX: ")
start = time.monotonic()
while time.monotonic() - start < 8:
    if select.select([c], [], [], 0.3)[0]:
        break
    c.sendall(b"x")
took = time.monotonic() - start
if took > 4:
    sys.exit("a connection that drips was open for %.1f s" % took)
EOF
cat > "$WORK/refill.py" <<'EOF'
import os, select, socket, sys, time
# until the file <stop> is there, for at most 90 s
port, stop = int(sys.argv[1]), sys.argv[2]
def new(i):
    c = socket.create_connection(("127.0.0.1", port), 10)
    if i % 2:
        c.sendall(b"GET /health HTTP/1.1\r\nX: ")
    return c
conns = [new(i) for i in range(40)]
print("full", flush=True)
end = time.monotonic() + 90
opened = 0
while time.monotonic() < end and not os.path.exists(stop):
    for c in select.select(conns, [], [], 0.05)[0]:
        i = conns.index(c)
        c.close()
        conns[i] = new(i)
        opened += 1
    for c in conns[1::2]:
        try:
            c.send(b"x")
        except OSError:
            pass
    # 24 new ones a round: a probe has a round or so between its connect and
    # its request, also on a loaded host
    time.sleep(0.05)
print(opened)
EOF
"$PYTHON" "$WORK/refill.py" "$HPORT" "$WORK/refill.stop" > "$WORK/refill.out" 2>&1 &
refill=$!
for _ in $(seq 1 100); do grep -q full "$WORK/refill.out" && break; sleep 0.1; done
# within 1 s each. A loaded host may be too slow for up to five (curl 28). A
# closed connection is a place that was lost: one can go when curl sends its
# request late, more mean that the silent ones do not give way (BTD-375)
answered=0
slow=0
missed=""
for i in $(seq 1 20); do
    rc=0
    get "$WORK/h7" GET /health --max-time 1 || rc=$?
    if [ "$(code "$WORK/h7")" = 200 ]; then
        answered=$((answered + 1))
    else
        [ "$rc" = 28 ] && slow=$((slow + 1))
        missed="$missed $i:curl=$rc,code=$(code "$WORK/h7")"
    fi
    sleep 0.1
done
kill -0 "$refill" 2> /dev/null || fail "the peer that refills ended early: $(cat "$WORK/refill.out")"
: > "$WORK/refill.stop"
wait "$refill" || fail "the peer that refills: $(cat "$WORK/refill.out")"
[ "$(tail -1 "$WORK/refill.out")" -ge 100 ] 2> /dev/null ||
    fail "the places were not refilled: $(cat "$WORK/refill.out")"
[ -z "$missed" ] || log "missed beside the peer that refills:$missed"
[ "$slow" -le 5 ] && [ $((20 - answered - slow)) -le 1 ] ||
    fail "$answered of 20 /health beside a peer that refills the places, $slow too slow:$missed"
ok "7. silent connections are bounded and give way"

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

# 14. certificates that do not load completely: the server would answer its
# lists as complete and sign nothing, so it does not start (BTD-371)
sql2() { "$SQL_EXEC" "$WORK/second.xdb" -c "$1" || die "sql_exec: $1"; }
# the column cert fails on every row
"$SQL_EXEC" "$WORK/second.xdb" -c "PRAGMA writable_schema=ON" \
    -c "UPDATE sqlite_master SET sql=replace(sql, 'cert TEXT', 'cert_raw TEXT, cert TEXT AS (CASE WHEN item IS NOT NULL THEN abs(-9223372036854775808) ELSE cert_raw END)') WHERE type='table' AND name='certs'" \
    || die "sql_exec"
config "{ \"address\": \"127.0.0.1\", \"port\": $((PORT + 3)) }" listen/port $((PORT + 2)) \
    database/path "$(xs_str "$WORK/second.xdb")" > "$WORK/second.json" || die "no configuration"
rc=0
timeout -s KILL 30 "$SERVER" --config "$WORK/second.json" > "$WORK/second.out" 2> "$WORK/second.err" || rc=$?
[ "$rc" -ne 0 ] && [ "$rc" -ne 137 ] || fail "a server with a half-loaded database: exit $rc"
grep -q database_damaged "$WORK/second.err" || fail "a server with a half-loaded database: $(cat "$WORK/second.err")"
ok "14. no server on a database that does not load"

# 15. a duplicate that REINDEX cannot repair: no server, and the table is
# named (BTD-372)
"$BXC_PKI" init --db "$WORK/third.xdb" --password env:XCA_SERVER_DB_PASSWORD \
    --cn "Third CA" --validity P1Y > "$WORK/init3.json" 2> "$WORK/init3.err" ||
    die "bxc-pki init of the third database: $(cat "$WORK/init3.err")"
row="INSERT INTO revocations (caId, serial) VALUES (1, '0A')"
"$SQL_EXEC" "$WORK/third.xdb" -c "$row" -c "$row" \
    -c "PRAGMA writable_schema=ON" \
    -c "UPDATE sqlite_master SET sql='CREATE UNIQUE INDEX i_revocations_caId_serial ON revocations (caId, serial)' WHERE name='i_revocations_caId_serial'" \
    || die "sql_exec"
config "{ \"address\": \"127.0.0.1\", \"port\": $((PORT + 3)) }" listen/port $((PORT + 2)) \
    database/path "$(xs_str "$WORK/third.xdb")" > "$WORK/third.json" || die "no configuration"
rc=0
timeout -s KILL 30 "$SERVER" --config "$WORK/third.json" > "$WORK/third.out" 2> "$WORK/third.err" || rc=$?
[ "$rc" -ne 0 ] && [ "$rc" -ne 137 ] || fail "a server with a damaged index: exit $rc"
grep '"code":"database_index_damaged"' "$WORK/third.err" | grep -q revocations ||
    fail "a server with a damaged index: $(cat "$WORK/third.err")"
ok "15. no server on a database with a damaged index"
stop

# 16. a damaged index that REINDEX repairs: the server repairs like any other
# opening and starts (BTD-372)
"$BXC_PKI" init --db "$WORK/fourth.xdb" --password env:XCA_SERVER_DB_PASSWORD \
    --cn "Fourth CA" --validity P1Y > "$WORK/init4.json" 2> "$WORK/init4.err" ||
    die "bxc-pki init of the fourth database: $(cat "$WORK/init4.err")"
"$SQL_EXEC" "$WORK/fourth.xdb" \
    -c "INSERT INTO revocations (caId, serial, reasonBit) VALUES (1, '0A', 0)" \
    -c "DROP INDEX i_revocations_caId_serial" \
    -c "CREATE INDEX i_revocations_caId_serial ON revocations (caId, reasonBit)" \
    -c "PRAGMA writable_schema=ON" \
    -c "UPDATE sqlite_master SET sql='CREATE INDEX i_revocations_caId_serial ON revocations (caId, serial)' WHERE name='i_revocations_caId_serial'" \
    || die "sql_exec"
config "{ \"address\": \"127.0.0.1\", \"port\": $((PORT + 5)) }" listen/port $((PORT + 4)) \
    database/path "$(xs_str "$WORK/fourth.xdb")" > "$WORK/fourth.json" || die "no configuration"
"$SERVER" --config "$WORK/fourth.json" > "$WORK/fourth.out" 2> "$WORK/fourth.err" &
PID=$!
for _ in $(seq 1 100); do
    grep -q database_reindexed "$WORK/fourth.err" && break
    kill -0 "$PID" 2> /dev/null || break
    sleep 0.1
done
sleep 1
kill -0 "$PID" 2> /dev/null && grep -q database_reindexed "$WORK/fourth.err" ||
    fail "a server on a repairable database: $(cat "$WORK/fourth.err")"
stop
ok "16. a damaged index is repaired at the start"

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
while_locked "$WORK/r9" /ready 503
kill -0 "$LOCK" 2> /dev/null ||
    fail "the probes did not answer while the database was locked: /health $(code "$WORK/h9"), /ready $(code "$WORK/r9")"
[ "$(code "$WORK/h9")" = 200 ] || fail "/health while the database is opened: $(code "$WORK/h9")"
[ "$(code "$WORK/r9")" = 503 ] || fail "/ready while the database is opened: $(code "$WORK/r9")"
wait "$LOCK"
until_code "database free at the start" /ready 200 20
ok "9. the probes answer while the database is opened"
stop

# 10. three at once while the worker is busy for a second; then ten while it
# is stuck for longer than they wait
CC="[ { \"subject\": \"CN=auditor\", \"issuer\": \"CN=xca-server health test CA\" } ]"
# 5 s for the reads over the connections below, so that a loaded host does not
# miss them (BTD-373); /ready still waits 2 s, and the locks last longer than 5 s
config "$HEALTH" roles "[ $(xs_role auditor "\"client_certs\": $CC") ]" limits/job_timeout_s 5 \
    > "$WORK/xca-server.json" || die "no configuration"
BXC_PKI_TEST_SEAMS=1
export BXC_PKI_TEST_SEAMS
start
# together <n>: n GET /ready at the same time, the codes in $WORK/t.<i>.code
together() {
    pids=""
    for i in $(seq 1 "$1"); do
        get "$WORK/t.$i" GET /ready &
        pids="$pids $!"
    done
}
# the stall of 1 s leaves 1 s of the 2 s that /ready waits, a loaded host may
# need more: the step is repeated, for at most 20 s (BTD-373)
t0=$(date +%s)
while :; do
    get "$WORK/s10" POST "/_test/stall?seconds=1"
    [ "$(code "$WORK/s10")" = 202 ] || fail "the stall seam: $(code "$WORK/s10")"
    together 3
    # shellcheck disable=SC2086
    wait $pids
    [ "$(code "$WORK/t.1") $(code "$WORK/t.2") $(code "$WORK/t.3")" != "200 200 200" ] &&
        [ $(($(date +%s) - t0)) -lt 20 ] || break
    sleep 1
done
for i in 1 2 3; do
    [ "$(code "$WORK/t.$i")" = 200 ] || fail "/ready $i of 3 at the same time: $(code "$WORK/t.$i")"
done
# /health has 1 s while the ten wait for 2 s: without a thread for it, it
# misses that; a loaded host gets the step again, begun within 20 s
t0=$(date +%s)
while :; do
    get "$WORK/s10" POST "/_test/stall?seconds=4"
    together 10
    sleep 0.5
    get "$WORK/h10" GET /health --max-time 1
    # shellcheck disable=SC2086
    wait $pids
    [ "$(code "$WORK/h10")" != 200 ] && [ $(($(date +%s) - t0)) -lt 20 ] || break
    until_code "worker free before the step again" /ready 200 15 || break
done
[ "$(code "$WORK/h10")" = 200 ] || fail "/health beside ten /ready: $(code "$WORK/h10")"
for i in $(seq 1 10); do
    [ "$(code "$WORK/t.$i")" = 503 ] || fail "/ready $i of 10, worker stuck: $(code "$WORK/t.$i")"
done
until_code "worker free after ten /ready" /ready 200 15
unset BXC_PKI_TEST_SEAMS
ok "10. /ready at the same time share one answer"

# connect: a connection of the auditor, whose login is done before the lock;
# an idle one is closed after 5 s. A connection closed early is a failed
# check, not the end of the shell
trap '' PIPE
mkfifo "$WORK/pipe"
connect() {
    : > "$WORK/open"
    timeout 60 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" \
        -cert "$P/auditor.pem" -key "$P/auditor.key" < "$WORK/pipe" > "$WORK/open" 2> /dev/null &
    open=$!
    exec 4> "$WORK/pipe"
    say /v1/status
    answers 1
}
disconnect() {
    exec 4>&-
    kill "$open" 2> /dev/null
    wait "$open" 2> /dev/null
}
say() { printf 'GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n' "$1" >&4; }
# the status codes of the connection; a body ends without a newline
codes() { grep -ao 'HTTP/1.1 [0-9]*' "$WORK/open" | cut -d' ' -f2; }
# answers <n>: waits up to 15 s until the connection has n answers
answers() {
    for _ in $(seq 1 75); do
        [ "$(codes | wc -l)" -ge "$1" ] && return 0
        sleep 0.2
    done
    fail "no answer $1 on the open connection: $(tail -c 300 "$WORK/open")"
}

# 11. another process writes: the read after the probe is answered in time
connect
hold IMMEDIATE 8
get "$WORK/r11" GET /ready
[ "$(code "$WORK/r11")" = 503 ] || fail "/ready while another process writes: $(code "$WORK/r11")"
say /v1/status
answers 2
kill -0 "$LOCK" 2> /dev/null || fail "the lock was gone before the answer"
[ "$(codes | tail -1)" = 200 ] ||
    fail "a read after /ready while another process writes: $(codes | tail -1)"
disconnect
wait "$LOCK"
until_code "write lock released" /ready 200 15
ok "11. /ready gives the worker back after a second"

# 12. another process reads: the export writes its entry, but the COMMIT of the
# transaction around it fails after 10 s
connect
: > "$WORK/lock.out"
"$SQL_EXEC" "$DB" -c BEGIN -c "SELECT COUNT(*) FROM audit_log" -c "SELECT 'locked'" --sleep 20 \
    > "$WORK/lock.out" 2>&1 &
LOCK=$!
for _ in $(seq 1 100); do grep -qx locked "$WORK/lock.out" && break; sleep 0.1; done
: > "$WORK/server.err"
say /v1/audit
i=0
while [ $i -lt 15 ] && ! grep -q 'COMMIT failed' "$WORK/server.err"; do sleep 1; i=$((i + 1)); done
grep -q 'COMMIT failed' "$WORK/server.err" || fail "the export did not fail: $(cat "$WORK/server.err")"
get "$WORK/r12" GET /ready
kill -0 "$LOCK" 2> /dev/null || fail "the lock was gone before /ready"
[ "$(code "$WORK/r12")" = 503 ] || fail "/ready after the lost entry of an export: $(code "$WORK/r12")"
wait "$LOCK"
until_code "entry can be committed" /ready 200 15
disconnect
ok "12. an entry lost with its transaction: not ready"

# 13. a stop while another process has the lock: server.stop waits for it
hold IMMEDIATE 6
kill -TERM "$PID"
sleep 2
while_locked "$WORK/h13" /health 200
while_locked "$WORK/r13" /ready 503
kill -0 "$LOCK" 2> /dev/null || fail "the lock was gone before the probes of the stop"
[ "$(code "$WORK/h13")" = 200 ] || fail "/health while the stop waits: $(code "$WORK/h13")"
[ "$(code "$WORK/r13")" = 503 ] || fail "/ready while the stop waits: $(code "$WORK/r13")"
wait "$LOCK"
rc=0
wait "$PID" || rc=$?
PID=""
[ "$rc" -eq 0 ] || fail "xca-server exit $rc after a stop that waited: $(cat "$WORK/server.err")"
[ "$("$SQL_EXEC" "$DB" -c "SELECT action FROM audit_log ORDER BY seq DESC LIMIT 1")" = server.stop ] ||
    fail "no server.stop after the lock"
ok "13. the probes answer until the stop is written"

[ "$fails" -eq 0 ] || { log "FAIL: $fails check(s)"; exit 1; }
log "ok: xca-server health listener"
