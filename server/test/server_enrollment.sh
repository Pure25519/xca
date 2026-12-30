#!/bin/sh
# What xca-server checks for the enrollment when it starts and reloads
# (BTD-356), with the CAs "Enroll CA" (of an EST alias), "Plain CA" and
# "Own CA" (its key has a password of its own):
#  1. a role that names a client certificate of Enroll CA without sha256
#     refuses the start: exit 2, role_needs_sha256 with the JSON pointer, no
#     server.start; --check-config opens no database and accepts it
#  2. with sha256, and without it for Plain CA, the server starts; it names
#     Own CA once on stderr and in server.start, and no other CA
#  3. POST /v1/reload with such a role is refused with 422, SIGHUP on stderr;
#     each is one failure entry of config.reload, and the old roles stay
#  4. with the alias disabled the role is accepted
#  5. of the CAs without a private key only that of an enabled alias is named,
#     once also when the CA has been renewed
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
DB="$WORK/enroll.xdb"
export XCA_SERVER_DB_PASSWORD="Server-Db-Pw-356"
export OWN_KEY_PASSWORD="Own-Key-Pw-356"
export DEVICE_SECRET="Device-Secret-Of-356"
PORT=$((18000 + ($$ % 490) * 2))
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
    -out "$P/ca.pem" -subj "/CN=xca-server enrollment test CA" -days 2
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$P/server.ext"
printf 'extendedKeyUsage=clientAuth\n' > "$P/admin.ext"
for n in server admin; do
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$n.key" \
        -out "$P/$n.csr" -subj "/CN=$n"
    o x509 -req -in "$P/$n.csr" -CA "$P/ca.pem" -CAkey "$P/ca.key" -CAcreateserial \
        -out "$P/$n.pem" -days 2 -extfile "$P/$n.ext"
done

cp -r "$SERVER_TEST_DIR/../../test/service/data/profiles" "$WORK/profiles" || die "no profiles"
# bootstrap <enabled>: the alias at Enroll CA, a name with a comma to escape
bootstrap() {
    cat > "$WORK/bootstrap.json" <<EOT
{ "schema": "urn:bxc-pki:schema:bootstrap:v1",
  "database": { "type": "sqlite", "path": "$DB", "password": "env:XCA_SERVER_DB_PASSWORD" },
  "profiles": [ "profiles/opcua-server.json" ],
  "cas": [ { "id": "enroll", "cn": "Enroll, CA", "key": "ec-p256", "validity": "P1Y",
             "profiles": [ "opcua-server" ] },
           { "id": "plain", "cn": "Plain CA", "key": "ec-p256", "validity": "P1Y" },
           { "id": "own", "cn": "Own CA", "key": "ec-p256", "validity": "P1Y",
             "key_password": "env:OWN_KEY_PASSWORD" } ],
  "enrollment": [ { "protocol": "est", "label": "plc", "enabled": $1, "ca": "enroll",
    "profile": "opcua-server", "auth": "basic", "registrations": [
      { "name": "dev", "secret": "env:DEVICE_SECRET", "application_uri": "urn:bxc:lab:plc1" } ] } ] }
EOT
    "$BXC_PKI" bootstrap --file "$WORK/bootstrap.json" --db "$DB" > "$WORK/bootstrap.out" \
        2> "$WORK/bootstrap.err" || die "bootstrap: $(cat "$WORK/bootstrap.err")"
}
bootstrap true
sql() { "$SQL_EXEC" "$DB" -c "$1" 2>&1; }
OWN=$(sql "SELECT id FROM items WHERE name='Own CA' AND type=3")
[ -n "$OWN" ] || die "no item id of Own CA"

. "$SERVER_TEST_DIR/config/lib.sh"
xs_crl "$P" ca "$P/ca.crl.pem" || die "no CRL of the client CA"
# config <issuer of the second certificate> [<sha256>]: the admin first, so
# that the pointer is not that of the first entry
config() {
    pin=""
    [ $# -ge 2 ] && pin=", \"sha256\": \"$2\""
    xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
        tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
        tls/client_ca "$(xs_str "$P/ca.pem")" tls/client_crl "$(xs_str "$P/ca.crl.pem")" \
        health "{ \"address\": \"127.0.0.1\", \"port\": $HPORT }" \
        roles "[ $(xs_role ca-admin "\"client_certs\": [
            { \"subject\": \"CN=admin\", \"issuer\": \"CN=xca-server enrollment test CA\" } ]"),
          $(xs_role reader "\"client_certs\": [
            { \"subject\": \"CN=admin\", \"issuer\": \"CN=xca-server enrollment test CA\" },
            { \"subject\": \"CN=boss\", \"issuer\": $(xs_str "$1")$pin } ]") ]" \
        > "$WORK/xca-server.json" || die "no configuration"
}
POINTER=/roles/1/client_certs/1
ENROLL='CN=Enroll\, CA'
PIN=$(printf '%064d' 7)

ready() { [ "$("$CURL" -s --max-time 10 "http://127.0.0.1:$HPORT/ready")" = '{"status":"ok"}' ]; }
until_ok() {
    left=$1; shift
    while ! "$@"; do
        left=$((left - 1))
        [ "$left" -gt 0 ] || return 1
        sleep 1
    done
}
start() {
    "$SERVER" --config "$WORK/xca-server.json" > "$WORK/server.out" 2> "$WORK/server.err" &
    PID=$!
    until_ok 60 ready || die "xca-server is not ready: $(cat "$WORK/server.err")"
}
stop() {
    kill -TERM "$PID"
    rc=0
    wait "$PID" || rc=$?
    PID=""
    [ "$rc" -eq 0 ] || fail "xca-server exit $rc after SIGTERM: $(cat "$WORK/server.err")"
}
entries() { sql "SELECT COUNT(*) FROM audit_log WHERE $1"; }
# reload: POST /v1/reload, the status in $code and the body in reload.json
reload() {
    code=$("$CURL" -s --max-time 30 -X POST -H 'Content-Type: application/json' -d '{}' \
        --cacert "$P/ca.pem" --cert "$P/admin.pem" --key "$P/admin.key" \
        -o "$WORK/reload.json" -w '%{http_code}' "https://127.0.0.1:$PORT/v1/reload")
}

# 1. the start is refused
config "$ENROLL"
"$SERVER" --config "$WORK/xca-server.json" --check-config > "$WORK/check.out" 2>&1 ||
    fail "--check-config: $(cat "$WORK/check.out")"
rc=0
timeout 60 "$SERVER" --config "$WORK/xca-server.json" > "$WORK/refused.out" 2> "$WORK/refused.err" || rc=$?
[ "$rc" -eq 2 ] || fail "a role without sha256: exit $rc: $(cat "$WORK/refused.err")"
grep -q '"code": *"role_needs_sha256"' "$WORK/refused.err" &&
    grep -q "$POINTER: " "$WORK/refused.err" || fail "the refusal: $(cat "$WORK/refused.err")"
[ "$(entries "action='server.start'")" = 0 ] || fail "server.start of a refused start"
ok "1. a role without sha256 refuses the start"

# 2. it starts
config "$ENROLL" "$PIN"
start
n=$(grep -c '"event":"ca_cannot_sign"' "$WORK/server.err")
[ "$n" = 1 ] || fail "$n lines about CAs that cannot sign: $(cat "$WORK/server.err")"
line=$(grep '"event":"ca_cannot_sign"' "$WORK/server.err")
for part in "\"ca_id\":$OWN" '"ca_name":"Own CA"' '"code":"key_password_required"'; do
    case $line in *"$part"*) ;; *) fail "no $part: $line" ;; esac
done
[ "$(entries "action='server.start' AND params LIKE '%\"cannot_sign\":\"$OWN\"%'")" = 1 ] ||
    fail "server.start: $(sql "SELECT params FROM audit_log WHERE action='server.start'")"
ok "2. a CA that cannot sign is named once"

# 3. the reload
config "$ENROLL"
reload
[ "$code" = 422 ] || fail "reload: status $code: $(cat "$WORK/reload.json")"
grep -q '"code": *"role_needs_sha256"' "$WORK/reload.json" &&
    grep -q "\"field\": *\"$POINTER\"" "$WORK/reload.json" || fail "reload: $(cat "$WORK/reload.json")"
FAILED="action='config.reload' AND result='failure' AND error_code='role_needs_sha256'"
[ "$(entries "$FAILED")" = 1 ] || fail "$(entries "$FAILED") entries of the refused reload"
kill -HUP "$PID"
hup() { [ "$(entries "$FAILED")" = 2 ]; }
until_ok 30 hup || fail "$(entries "$FAILED") entries after SIGHUP"
told() { grep -q '"code": *"role_needs_sha256"' "$WORK/server.err"; }
until_ok 10 told || fail "SIGHUP: $(cat "$WORK/server.err")"
config "$ENROLL" "$PIN"
reload
[ "$code" = 200 ] && grep -q '"changed": *\[ *\]' "$WORK/reload.json" ||
    fail "the old roles did not stay: status $code: $(cat "$WORK/reload.json")"
config "CN=Plain CA"
reload
[ "$code" = 200 ] || fail "reload with a role of Plain CA: status $code: $(cat "$WORK/reload.json")"
stop
ok "3. the reload refuses it too"

# 4. nobody enrolls there any more
bootstrap false
config "$ENROLL"
start
stop
ok "4. a disabled alias does not count"

# 5. no private key
bootstrap true
"$BXC_PKI" renew "$(sql "SELECT id FROM items WHERE name='Enroll, CA' AND type=3")" \
    --name "Enroll second" --db "$DB" --password env:XCA_SERVER_DB_PASSWORD \
    > "$WORK/renew.out" 2> "$WORK/renew.err" || die "renew: $(cat "$WORK/renew.err")"
sql "DELETE FROM private_keys" > /dev/null
config "$ENROLL" "$PIN"
start
stop
n=$(grep -c '"event":"ca_cannot_sign"' "$WORK/server.err")
[ "$n" = 1 ] && grep '"event":"ca_cannot_sign"' "$WORK/server.err" | grep '"ca_name":"Enroll second"' |
    grep -q '"code":"no_private_key"' || fail "CAs without a private key: $(cat "$WORK/server.err")"
ok "5. a CA without its private key"

QT_QPA_PLATFORM=offscreen "$XCA" --no-gui --database="$DB" --password=env:XCA_SERVER_DB_PASSWORD \
    --audit-verify > "$WORK/verify.json" 2> "$WORK/verify.err" ||
    fail "xca --audit-verify: $(cat "$WORK/verify.json" "$WORK/verify.err")"
[ "$fails" -eq 0 ] || { log "$fails failure(s)"; exit 1; }
log "all checks passed"
