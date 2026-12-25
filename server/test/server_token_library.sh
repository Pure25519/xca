#!/bin/sh
# PKCS#11 libraries named in the database of xca-server (BTD-370).
# MARKER_LIB creates the file XCA_TEST_LIBRARY_MARKER when it is loaded:
#  1. the server opens the database and answers, the library is not loaded
#  2. the same after the user accepted it, which bxc-pki then loads
#  3. a name without a directory, found in the current directory: the same
# Environment: SERVER, BXC_PKI, SQL_EXEC, MARKER_LIB, OPENSSL, WORK, CMAKE,
# SERVER_TEST_DIR.

set -u
for v in SERVER BXC_PKI SQL_EXEC MARKER_LIB OPENSSL WORK CMAKE SERVER_TEST_DIR; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || { echo "FAIL: $v is not set" >&2; exit 1; }
done
[ -x "$SERVER" ] || { echo "FAIL: xca-server not built: $SERVER" >&2; exit 1; }

rm -rf "$WORK"
mkdir -p "$WORK/home" "$WORK/pki"
export HOME="$WORK/home"
unset QT_QPA_PLATFORM XDG_DATA_HOME
cd "$WORK" || exit 1
P="$WORK/pki"
DB="$WORK/server.xdb"
export XCA_SERVER_DB_PASSWORD="Server-Db-Pw-370"
export XCA_TEST_LIBRARY_MARKER="$WORK/marker"
PORT=$((29000 + $$ % 990))
PID=""
fails=0

log() { echo "$*" >&2; }
fail() { log "FAIL: $*"; fails=$((fails + 1)); }
ok() { log "ok $*"; }
die() { log "FAIL: $*"; exit 1; }
cleanup() { [ -n "$PID" ] && kill -KILL "$PID" 2>/dev/null; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

o() { "$OPENSSL" "$@" > /dev/null 2>&1 || die "openssl $1 failed"; }
o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/ca.key" \
    -out "$P/ca.pem" -subj "/CN=xca-server library test CA" -days 2
for n in server client; do
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$n.key" \
        -out "$P/$n.csr" -subj "/CN=$n"
done
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$P/server.ext"
printf 'extendedKeyUsage=clientAuth\n' > "$P/client.ext"
for n in server client; do
    o x509 -req -in "$P/$n.csr" -CA "$P/ca.pem" -CAkey "$P/ca.key" -CAcreateserial \
        -out "$P/$n.pem" -days 2 -extfile "$P/$n.ext"
done

"$BXC_PKI" init --db "$DB" --password env:XCA_SERVER_DB_PASSWORD \
    --cn "Library Test CA" --validity P1Y > "$WORK/init.json" 2> "$WORK/init.err" ||
    die "bxc-pki init failed: $(cat "$WORK/init.err")"
. "$SERVER_TEST_DIR/config/lib.sh"
# the CRL of the client CA, required by tls/client_crl (BTD-313)
xs_crl "$P" ca "$P/ca-crl.pem" || die "the CRL of the test CA failed"
xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
    tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
    tls/client_ca "$(xs_str "$P/ca.pem")" tls/client_crl "$(xs_str "$P/ca-crl.pem")" \
    roles "[ $(xs_role reader '"client_certs": [ { "subject": "CN=client", "issuer": "CN=xca-server library test CA" } ]') ]" \
    > "$WORK/xca-server.json" || die "no configuration"

# names <libraries>: the settings row of the database
names() {
    "$SQL_EXEC" "$DB" -c "DELETE FROM settings WHERE key_ LIKE 'pkcs11path%'" \
        -c "INSERT INTO settings (key_, value) VALUES ('pkcs11path', '$1')" ||
        die "sql_exec failed"
}

health() {
    printf 'GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' |
        timeout 30 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" \
            -CAfile "$P/ca.pem" -cert "$P/client.pem" -key "$P/client.key" 2> /dev/null |
        grep -q '^HTTP/1.1 200'
}

# serve <tag>: the server starts, answers and stops without loading
serve() {
    "$SERVER" --config "$WORK/xca-server.json" > "$WORK/$1.out" 2> "$WORK/$1.err" &
    PID=$!
    up=""
    for _ in $(seq 1 60); do
        kill -0 "$PID" 2> /dev/null || break
        health && { up=1; break; }
        sleep 1
    done
    kill -TERM "$PID" 2> /dev/null
    wait "$PID" 2> /dev/null
    PID=""
    [ -n "$up" ] || die "$1: the server does not answer: $(cat "$WORK/$1.err")"
    if [ -e "$XCA_TEST_LIBRARY_MARKER" ]; then
        rm -f "$XCA_TEST_LIBRARY_MARKER"
        fail "$1: the server loaded the library"
    else
        ok "$1"
    fi
}

names "1:$MARKER_LIB"
serve absolute
grep -q 'libraries that the database names are not loaded' "$WORK/absolute.err" ||
    fail "the server does not say that it loads no library"

"$BXC_PKI" token-library-accept "$MARKER_LIB" || die "token-library-accept failed"
"$BXC_PKI" list --db "$DB" --password env:XCA_SERVER_DB_PASSWORD > "$WORK/list.json" ||
    die "bxc-pki list failed"
[ -e "$XCA_TEST_LIBRARY_MARKER" ] || fail "bxc-pki does not load the accepted library"
rm -f "$XCA_TEST_LIBRARY_MARKER"
serve accepted

cp "$MARKER_LIB" "$WORK/local.so"
names "1:local.so"
serve relative

[ "$fails" -eq 0 ] || die "$fails checks failed"
log "xca-server loads no library named in the database"
