#!/bin/sh
# The three public listeners of a running xca-server (BTD-357): REST, EST and
# plain HTTP.
#  1. the start: est_port and http_port in server.start, /ready 200
#  2. no operation of roles.json answers on EST or HTTP, also not with a valid
#     API key: 404 without a body; no path of theirs answers on REST
#  3. EST goes on with any client certificate or none; a refused handshake is
#     auth.denied with the listener, also in the summary over the limit, and
#     does not count against REST
#  4. a full listener is named in accept_queue_full
#  5. reload: a new certificate of EST and of REST without a restart; a key
#     that does not fit, a file that is gone and a FIFO for the password of a
#     changed key change nothing; what needs a restart is named, also by SIGHUP
#  6. a port that is taken: no start, and nothing is written to the database;
#     the descriptors are counted for all listeners; no start without the
#     certificate of EST
#  7. SIGTERM while a request of REST waits for the database: it gets its
#     answer, exit 0
#  8. a listener that ends by itself ends the server: exit 1, server.stop
# Environment: SERVER, BXC_PKI, SQL_EXEC, OPENSSL, WORK, CMAKE, PYTHON, CURL,
# SERVER_TEST_DIR, ROLES. POSIX sh (dash).

set -u
for v in SERVER BXC_PKI SQL_EXEC OPENSSL WORK CMAKE PYTHON CURL SERVER_TEST_DIR ROLES; do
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
DB="$WORK/public.xdb"
CONF="$WORK/xca-server.json"
export XCA_SERVER_DB_PASSWORD="Server-Db-Pw-357"
export XCA_SERVER_KEY="0123456789abcdef0123456789abcdef"
export BXC_PKI_TEST_SEAMS=1
PORT=$((17000 + ($$ % 240) * 4))
EST=$((PORT + 1)) HTTP=$((PORT + 2)) HPORT=$((PORT + 3))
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
    -out "$P/ca.pem" -subj "/CN=xca-server listener test CA" -days 2
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$P/server.ext"
printf 'extendedKeyUsage=clientAuth\n' > "$P/admin.ext"
# issue <name> <CN> <extensions>
issue() {
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$1.key" \
        -out "$P/$1.csr" -subj "/CN=$2"
    o x509 -req -in "$P/$1.csr" -CA "$P/ca.pem" -CAkey "$P/ca.key" -CAcreateserial \
        -out "$P/$1.pem" -days 2 -extfile "$P/$3.ext"
}
for n in rest1 rest2 est1 est2; do issue "$n" "$n" server; done
issue admin admin admin
o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/self.key" \
    -out "$P/self.pem" -subj "/CN=anybody" -days 2
o pkey -in "$P/est2.key" -aes256 -passout pass:est-key-password -out "$P/est2.enc.key"
"$BXC_PKI" init --cn "Listener CA" --key ec-p256 --validity P1Y --db "$DB" \
    --password env:XCA_SERVER_DB_PASSWORD > "$WORK/init.out" 2>&1 || die "init: $(cat "$WORK/init.out")"
sql() { "$SQL_EXEC" "$DB" -c "$1" 2>&1; }
. "$SERVER_TEST_DIR/config/lib.sh"
xs_crl "$P" ca "$P/ca.crl.pem" || die "no CRL of the client CA"
# the files the server reads; put replaces one as a deployment does
put() { cp "$P/$1" "$P/new" && mv "$P/new" "$P/$2"; }
put rest1.pem rest.pem; put rest1.key rest.key; put est1.pem est.pem; put est1.key est.key

LIMITS='{ "payload_max_bytes": 131072, "header_max_bytes": 8192, "read_timeout_s": 60,
 "write_timeout_s": 60, "keep_alive_max_count": 100, "job_timeout_s": 60,
 "worker_threads": 2, "accept_queue_max": 6 }'
EST_TLS="{ \"cert\": \"$P/est.pem\", \"key\": \"$P/est.key\" }"
# config [<pointer> <value>]...: est and http are taken from $ESTC and $HTTPC
ESTC="{ \"address\": \"127.0.0.1\", \"port\": $EST, \"tls\": $EST_TLS, \"limits\": $LIMITS }"
HTTPC="{ \"address\": \"127.0.0.1\", \"port\": $HTTP, \"limits\": $LIMITS }"
config() {
    [ -n "$ESTC" ] && set -- est "$ESTC" "$@"
    [ -n "$HTTPC" ] && set -- http "$HTTPC" "$@"
    xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
        tls/cert "$(xs_str "$P/rest.pem")" tls/key "$(xs_str "$P/rest.key")" \
        tls/client_ca "$(xs_str "$P/ca.pem")" tls/client_crl "$(xs_str "$P/ca.crl.pem")" \
        limits/keep_alive_max_count 100 \
        auth/api_keys true auth/denied_per_minute 1 \
        health "{ \"address\": \"127.0.0.1\", \"port\": $HPORT }" \
        roles "[ $(xs_role ca-admin '"client_certs": [ { "subject": "CN=admin", "issuer": "CN=xca-server listener test CA" } ], "api_keys": [ { "id": "test", "secret": "env:XCA_SERVER_KEY" } ]') ]" \
        "$@" > "$CONF.new" && mv "$CONF.new" "$CONF" || die "no configuration"
}
curl_() { "$CURL" -s --max-time 60 --cacert "$P/ca.pem" "$@"; }
until_ok() {
    left=$1; shift
    while ! "$@"; do
        left=$((left - 1))
        [ "$left" -gt 0 ] || return 1
        sleep 1
    done
}
ready() { [ "$(curl_ "http://127.0.0.1:$HPORT/ready")" = '{"status":"ok"}' ]; }
start() {
    "$SERVER" --config "$CONF" > "$WORK/server.out" 2> "$WORK/server.err" &
    PID=$!
    until_ok 60 ready || die "xca-server is not ready: $(cat "$WORK/server.err")"
}
# ended: a child nobody has waited for is a zombie
ended() { [ ! -d "/proc/$PID" ] || grep -q '^State:[[:space:]]*Z' "/proc/$PID/status"; }
# ends <expected exit code>; a server that hangs is killed after two minutes
ends() {
    rc=0
    until_ok 120 ended || kill -KILL "$PID"
    wait "$PID" || rc=$?
    PID=""
    [ "$rc" -eq "$1" ] || fail "xca-server exit $rc, expected $1: $(cat "$WORK/server.err")"
}
rest() { curl_ --cert "$P/admin.pem" --key "$P/admin.key" "$@"; }
# served <port>: the CN of the certificate the listener shows
served() {
    "$OPENSSL" s_client -connect "127.0.0.1:$1" < /dev/null 2> /dev/null |
        "$OPENSSL" x509 -noout -subject -nameopt RFC2253 | sed 's/subject=CN=//'
}
last() { sql "SELECT params FROM audit_log WHERE action='$1' ORDER BY seq DESC LIMIT 1"; }

# 1. the start
config
start
case "$(last server.start)" in
*"\"est_port\":$EST"*"\"http_port\":$HTTP"*) ;;
*) fail "server.start: $(last server.start)" ;;
esac
[ "$(served "$PORT")" = rest1 ] && [ "$(served "$EST")" = est1 ] ||
    fail "certificates: $(served "$PORT") and $(served "$EST")"
[ "$(rest -o /dev/null -w '%{http_code}' "https://127.0.0.1:$PORT/v1/status")" = 200 ] ||
    fail "REST does not answer"
ok "1. three listeners"

# 2. the routes; one connection for each listener
before=$(sql "SELECT COUNT(*) FROM audit_log")
"$PYTHON" - "$ROLES" "$P" "$PORT" "$EST" "$HTTP" > "$WORK/routes.out" 2>&1 <<'PY' || fail "routes: $(cat "$WORK/routes.out")"
import http.client, json, re, ssl, sys
roles, pki, rest, est, plain = sys.argv[1], sys.argv[2], *map(int, sys.argv[3:])
key = {"X-API-Key": "0123456789abcdef0123456789abcdef"}
def tls(cert=None):
    c = ssl.create_default_context(cafile=pki + "/ca.pem")
    c.verify_flags &= ~ssl.VERIFY_X509_STRICT  # the test CA has no key usage
    if cert:
        c.load_cert_chain(pki + "/" + cert + ".pem", pki + "/" + cert + ".key")
    return c
bad = []
def ask(kind, port, cert, method, path, headers):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60) if kind == "http" else \
        http.client.HTTPSConnection("127.0.0.1", port, timeout=60, context=tls(cert))
    c.request(method, path, body=b"{}" if method in ("POST", "PUT", "PATCH") else None,
              headers=headers)
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, body
ops = [(o["method"], "/v1" + re.sub(r"\{[^}]*\}", "1", o["path"]))
       for o in json.load(open(roles))["operations"]]
assert len(ops) > 50
for method, path in ops:
    for kind, port, cert in (("est", est, "admin"), ("http", plain, None)):
        got = ask(kind, port, cert, method, path, key)
        if got != (404, b""):
            bad.append((kind, method, path, got))
public = [("GET", "/.well-known/est/cacerts"), ("GET", "/.well-known/est/opcua/cacerts"),
          ("POST", "/.well-known/est/simpleenroll"), ("POST", "/.well-known/est/a/simpleenroll"),
          ("POST", "/.well-known/cmp"), ("POST", "/pkix/"), ("GET", "/crl/ca.crl"),
          ("GET", "/ca/ca.cer"), ("POST", "/ocsp"), ("GET", "/health"), ("GET", "/ready")]
for method, path in public:
    # until their handlers exist these are unknown on every listener
    for kind, port, cert in (("rest", rest, "admin"), ("est", est, None), ("http", plain, None)):
        status, body = ask(kind, port, cert, method, path, {})
        if status != 404 or (kind != "rest" and body):
            bad.append((kind, method, path, status, body))
print(len(ops), "operations,", len(public), "public paths")
sys.exit(1 if bad and not print(bad) else 0)
PY
# REST wrote its auth.login entries, the others nothing
others=$(sql "SELECT COUNT(*) FROM audit_log WHERE seq>$before AND action<>'auth.login'")
[ "$others" = 0 ] || fail "$others audit entries for unknown paths"
ok "2. $(head -1 "$WORK/routes.out"): each listener has its own"

# 3. client certificates and refusals
for c in "" "--cert $P/self.pem --key $P/self.key"; do
    # shellcheck disable=SC2086
    [ "$(curl_ $c -o /dev/null -w '%{http_code}' "https://127.0.0.1:$EST/x")" = 404 ] ||
        fail "EST with '$c' does not answer"
done
# no common cipher: the server ends the handshake with an alert
refused() {
    "$OPENSSL" s_client -connect "127.0.0.1:$1" -tls1_2 -cipher AES128-SHA256 \
        < /dev/null > "$WORK/refused.out" 2>&1 && fail "a handshake without a common cipher"
}
for i in 1 2 3; do refused "$EST"; done
refused "$PORT"
denied() {
    sql "SELECT COUNT(*) FROM audit_log WHERE action='auth.denied' AND error_code='$2' AND params LIKE '%\"listener\":\"$1\"%'"
}
both_denied() {
    [ "$(denied est tls_handshake_failed)" = 1 ] && [ "$(denied rest tls_handshake_failed)" = 1 ]
}
until_ok 60 both_denied ||
    fail "refusals: $(denied est tls_handshake_failed) of EST, $(denied rest tls_handshake_failed) of REST"
ok "3. any client certificate, refusals counted for each listener"

# 4. more connections than the HTTP listener takes: 2 threads and 6 beside them
"$PYTHON" - "$HTTP" <<'PY' || fail "the connections"
import socket, sys, time
held = [socket.create_connection(("127.0.0.1", int(sys.argv[1]))) for _ in range(12)]
time.sleep(2)
PY
named() { grep '"accept_queue_full"' "$WORK/server.err" | grep '"listener":"http"' | grep -q 'http.limits.accept_queue_max'; }
until_ok 30 named || fail "accept_queue_full does not name the listener: $(cat "$WORK/server.err")"
ok "4. a full listener is named"

# 5. the reload
# reload <expected status> <expected text>...
reload() {
    want=$1; shift
    got=$(rest -X POST -o "$WORK/reload.json" -w '%{http_code}' "https://127.0.0.1:$PORT/v1/reload")
    [ "$got" = "$want" ] || fail "reload $got, expected $want: $(cat "$WORK/reload.json")"
    for t in "$@"; do
        grep -qF -- "$t" "$WORK/reload.json" || fail "reload without $t: $(cat "$WORK/reload.json")"
    done
}
reload 200 '"changed":[]' '"restart_required":[]'
put est2.pem est.pem
reload 422 '"field":"/est/tls/key"'
[ "$(served "$EST")" = est1 ] || fail "a certificate without its key is served: $(served "$EST")"
put est2.key est.key
reload 200 '"id":"est"' '"kind":"tls"' '"restart_required":[]'
[ "$(served "$EST")" = est2 ] && [ "$(served "$PORT")" = rest1 ] ||
    fail "after the reload: $(served "$EST") and $(served "$PORT")"
case "$(last config.reload)" in
*'"changed":"tls:est:updated"'*) ;;
*) fail "config.reload: $(last config.reload)" ;;
esac
put rest2.pem rest.pem; put rest2.key rest.key; put est1.pem est.pem
# all or nothing: the key of EST does not fit any more. The new CRL revokes the
# caller, the new roles are none
cp "$P/ca.crl.pem" "$P/old.crl.pem"
xs_revoke "$P" ca admin && xs_crl "$P" ca "$P/new.crl.pem" && put new.crl.pem ca.crl.pem ||
    die "no CRL that revokes the administrator"
config roles '[]'
reload 422 '"field":"/est/tls/key"'
[ "$(served "$PORT")" = rest1 ] &&
    [ "$(rest -o /dev/null -w '%{http_code}' "https://127.0.0.1:$PORT/v1/status")" = 200 ] ||
    fail "half of a reload"
put old.crl.pem ca.crl.pem
config
put est2.pem est.pem
reload 200 '"id":"rest"'
[ "$(served "$PORT")" = rest2 ] || fail "REST still shows $(served "$PORT")"
rm "$P/est.key"
reload 422 '"field":"/est/tls/key"'
# an encrypted key: its password is read for a changed key only
put est2.enc.key est.key
printf 'est-key-password' > "$P/pw"
EST_PW="{ \"cert\": \"$P/est.pem\", \"key\": \"$P/est.key\", \"key_password\": \"file:$P/pw\" }"
config est/tls "$EST_PW" tls/key_password '"env:XCA_SERVER_KEY"'
reload 200 '"id":"est"' '"restart_required":[]'
# the password is right, the key belongs to another certificate
put est1.pem est.pem
reload 422 '"field":"/est/tls/key"' 'does not belong to the certificate'
put est2.pem est.pem
rm "$P/pw"
reload 200 '"changed":[]'
mkfifo "$P/pw" || die "mkfifo failed"
reload 200 '"changed":[]'
put est1.pem est.pem; put est1.key est.key
reload 422 '"field":"/est/tls/key_password"' 'not a regular file'
[ "$(served "$EST")" = est2 ] || fail "EST shows $(served "$EST")"
# what needs a restart
keep=$HTTPC
HTTPC=""
config est/port $((EST + 1000)) est/limits/worker_threads 3 auth/denied_per_minute 2
reload 200 '"/est/port"' '"/est/limits/worker_threads"' '"/auth/denied_per_minute"' '"/http"'
grep -q '"/tls\|"/roles\|"/est/tls' "$WORK/reload.json" && fail "restart_required: $(cat "$WORK/reload.json")"
[ "$(served "$EST")" = est1 ] || fail "EST does not go on with its new certificate"
[ "$(curl_ -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP/x")" = 404 ] ||
    fail "a listener whose section is gone does not go on"
keep_est=$ESTC
ESTC="" HTTPC=$keep
config
reload 200 '"changed":[]' '"restart_required":["/est"]'
[ "$(served "$EST")" = est1 ] || fail "EST does not go on without its section"
ESTC=$keep_est HTTPC=""
config
kill -HUP "$PID"
told() { grep '"config_reload"' "$WORK/server.err" | grep -q '"restart_required":.*"/http"'; }
until_ok 60 told || fail "SIGHUP: $(cat "$WORK/server.err")"
HTTPC=$keep
config
kill -TERM "$PID"
ends 0
[ "$(denied est rate_limited)" = 1 ] || fail "no summary for the refusals of EST: $(last auth.denied)"
ok "5. reload of the certificates, all or nothing"

# a section that is new needs a restart, its files are not read
ESTC=""
config
start
case "$(last server.start)" in *est_port*) fail "est_port without EST" ;; esac
ESTC="{ \"address\": \"127.0.0.1\", \"port\": $EST, \"tls\": { \"cert\": \"/none\", \"key\": \"/none\" }, \"limits\": $LIMITS }"
config
reload 200 '"restart_required":["/est"]'
kill -TERM "$PID"
ends 0
ok "5. a new section waits for the restart"

# 6. a port that is taken
ESTC="{ \"address\": \"127.0.0.1\", \"port\": $EST, \"tls\": $EST_TLS, \"limits\": $LIMITS }"
config
for l in "est $EST" "http $HTTP" "rest $PORT"; do
    # shellcheck disable=SC2086
    set -- $l
    sum=$(sha256sum < "$DB")
    # not the "bound" of the port before
    rm -f "$WORK/bound"
    "$PYTHON" -c "import socket, sys, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', $2)); s.listen(); print('bound', flush=True); time.sleep(120)" > "$WORK/bound" &
    holder=$!
    until_ok 30 grep -qs bound "$WORK/bound" || die "port $2 cannot be taken"
    rc=0
    timeout -s KILL 60 "$SERVER" --config "$CONF" > /dev/null 2> "$WORK/taken.err" || rc=$?
    kill "$holder"; wait "$holder" 2> /dev/null
    [ "$rc" -eq 1 ] && grep '"listen_failed"' "$WORK/taken.err" | grep -q "127.0.0.1:$2 ($1)" ||
        fail "port of $1 taken: exit $rc: $(cat "$WORK/taken.err")"
    [ "$sum" = "$(sha256sum < "$DB")" ] || fail "port of $1 taken: the database has changed"
done
config http/limits/accept_queue_max 1024
rc=0
(ulimit -n 512; "$SERVER" --config "$CONF" --check-config) > /dev/null 2> "$WORK/few.err" || rc=$?
[ "$rc" -eq 2 ] && grep -q "/http/limits/accept_queue_max.*file descriptors" "$WORK/few.err" ||
    fail "512 descriptors for 1024 connections of HTTP: exit $rc: $(cat "$WORK/few.err")"
config
config est/tls "{ \"cert\": \"$P/none.pem\", \"key\": \"$P/est.key\" }"
rc=0
timeout -s KILL 60 "$SERVER" --config "$CONF" > /dev/null 2> "$WORK/none.err" || rc=$?
[ "$rc" -eq 2 ] && grep '"invalid_config"' "$WORK/none.err" | grep -q '/est/tls/cert: ' ||
    fail "a start without the certificate of EST: exit $rc: $(cat "$WORK/none.err")"
config
ok "6. no start with a port that is taken, the database is unchanged"

# 7. a stop during a request; the test seam keeps the worker busy
start
curl_ -X POST "http://127.0.0.1:$HPORT/_test/stall?seconds=20"
rest -o /dev/null -w '%{http_code}' "https://127.0.0.1:$PORT/v1/status" > "$WORK/during" &
asked=$!
sleep 5
[ -s "$WORK/during" ] && fail "the request did not wait: $(cat "$WORK/during")"
kill -TERM "$PID"
ends 0
wait "$asked"
[ "$(cat "$WORK/during")" = 200 ] || fail "a request during the stop: $(cat "$WORK/during")"
[ "$(sql "SELECT action FROM audit_log ORDER BY seq DESC LIMIT 1")" = server.stop ] ||
    fail "no server.stop after a request during the stop"
ok "7. a request that waits gets its answer before the stop"

# 8. a listener that ends by itself; one test seam, not in a release build
for l in est http rest; do
    start
    curl_ -X POST "http://127.0.0.1:$HPORT/_test/end?listener=$l"
    ends 1
    grep '"listen_failed"' "$WORK/server.err" | grep -q "($l)" || fail "$l ended: $(cat "$WORK/server.err")"
    [ "$(sql "SELECT action FROM audit_log ORDER BY seq DESC LIMIT 1")" = server.stop ] ||
        fail "$l ended: no server.stop"
done
ok "8. a listener that ends stops the server"

[ "$fails" -eq 0 ] || { log "FAIL: $fails check(s)"; exit 1; }
log "ok: the public listeners of xca-server"
