#!/bin/sh
# Slow and silent clients (BTD-304): none of them holds the server.
#   - connections that send nothing do not hold a worker thread
#   - the TLS handshake and a request (line, headers, body) have a total
#     deadline (limits.read_timeout_s), however the bytes are spread
#   - limits.connections_per_peer_max and the sum of worker_threads and
#     accept_queue_max bound the open connections; the refusals are logged
#     at most once a second
#   - a stop closes the waiting connections at once, server.stop is written
#   - keep-alive and pipelined requests are served
# The checks are in slow_clients.py; this script sets up the PKI, the
# database and the configuration.
# Environment: SERVER, BXC_PKI, SQL_EXEC, PYTHON, OPENSSL, WORK, CMAKE,
# SERVER_TEST_DIR.

set -u
for v in SERVER BXC_PKI SQL_EXEC PYTHON OPENSSL WORK CMAKE SERVER_TEST_DIR; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || { echo "FAIL: $v is not set" >&2; exit 1; }
done
[ -x "$SERVER" ] || { echo "FAIL: xca-server not built: $SERVER" >&2; exit 1; }
[ -x "$PYTHON" ] || { echo "FAIL: python3 not found: $PYTHON" >&2; exit 1; }

rm -rf "$WORK"
mkdir -p "$WORK/home" "$WORK/pki"
export HOME="$WORK/home"
unset QT_QPA_PLATFORM
cd "$WORK" || exit 1
P="$WORK/pki"
DB="$WORK/server.xdb"
export XCA_SERVER_DB_PASSWORD="Server-Db-Pw-304"
# a range of its own: the server sets SO_REUSEPORT (cpp-httplib), so two
# tests on one port would share its connections instead of failing
PORT=$((40100 + $$ % 9000))

die() { echo "FAIL: $*" >&2; exit 1; }
o() { "$OPENSSL" "$@" > /dev/null 2>&1 || die "openssl $1 failed"; }
o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/ca.key" \
    -out "$P/ca.pem" -subj "/CN=xca-server slow test CA" -days 2
for n in server client; do
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$n.key" \
        -out "$P/$n.csr" -subj "/CN=$n"
done
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$P/server.ext"
printf 'extendedKeyUsage=clientAuth\n' > "$P/client.ext"
o x509 -req -in "$P/server.csr" -CA "$P/ca.pem" -CAkey "$P/ca.key" -CAcreateserial \
    -out "$P/server.pem" -days 2 -extfile "$P/server.ext"
o x509 -req -in "$P/client.csr" -CA "$P/ca.pem" -CAkey "$P/ca.key" -CAcreateserial \
    -out "$P/client.pem" -days 2 -extfile "$P/client.ext"

"$BXC_PKI" init --db "$DB" --password env:XCA_SERVER_DB_PASSWORD \
    --cn "Slow Test CA" --validity P1Y > "$WORK/init.json" 2> "$WORK/init.err" ||
    die "bxc-pki init failed: $(cat "$WORK/init.err")"
# the base config of the server tests with this test's members (BTD-320)
. "$SERVER_TEST_DIR/config/lib.sh"
# config <accept_queue_max> [<pointer> <value>]...
config() {
    queue=$1
    shift
    xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
        tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
        tls/client_ca "$(xs_str "$P/ca.pem")" \
        limits/read_timeout_s 5 \
        limits/worker_threads 2 \
        limits/accept_queue_max "$queue" \
        auth/denied_per_minute 1000 \
        roles "[ $(xs_role reader '"client_certs": [ { "subject": "CN=client", "issuer": "CN=xca-server slow test CA" } ]') ]" \
        "$@"
}
config 14 limits/connections_per_peer_max 6 > "$WORK/xca-server.json" ||
    die "xs_config failed"
# limits.connections_per_peer_max left to its default
config 64 > "$WORK/default.json" || die "xs_config failed"
# a read timeout far longer than a stop takes, so that the stop check does
# not depend on the speed of the host
config 14 limits/connections_per_peer_max 6 limits/read_timeout_s 60 \
    > "$WORK/stop.json" || die "xs_config failed"
# one worker, for the limit of the credit for waits in its queue
config 5 limits/worker_threads 1 limits/read_timeout_s 2 \
    > "$WORK/credit.json" || die "xs_config failed"
# with API keys a handshake needs no certificate
export SLOW_API_KEY
SLOW_API_KEY=$("$OPENSSL" rand -hex 32) || die "openssl rand failed"
config 14 limits/connections_per_peer_max 6 auth/api_keys true \
    roles "[ $(xs_role reader '"api_keys": [ { "id": "k", "secret": "env:SLOW_API_KEY" } ]') ]" \
    > "$WORK/apikeys.json" || die "xs_config failed"

"$PYTHON" "$SERVER_TEST_DIR/slow_clients.py" "$SERVER" "$WORK/xca-server.json" \
    "$PORT" "$P" "$WORK/server.err" "$WORK/default.json" \
    "$WORK/apikeys.json" "$WORK/stop.json" \
    "$WORK/credit.json" || exit 1
"$SQL_EXEC" "$DB" -c "SELECT action FROM audit_log WHERE action LIKE 'server.%' ORDER BY seq" \
    > "$WORK/server-entries.txt" 2>&1
[ "$(tr '\n' ' ' < "$WORK/server-entries.txt")" = "server.start server.stop server.start server.stop server.start server.stop server.start server.stop server.start server.stop " ] ||
    die "audit entries of the server: $(cat "$WORK/server-entries.txt")"
echo "ok: slow clients" >&2
