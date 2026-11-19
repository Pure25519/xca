#!/bin/sh
# The inventory filters of xca-server (BTD-162), against a real database with
# two bootstrap CAs (ca-a, ca-b), certificates of three key types, a revoked
# one and SANs, made with bxc-pki:
#  A. AC1: for every filter of a list, GET /v1/{collection}?<filter> returns
#     the same ids as bxc-pki list with the same options on the same database
#     (the CLI runs before the server, which owns the database while it runs)
#  B. any spelling of subject and san gives the canonical result; the filter
#     and keyset paging (limit, after, next) together
#  C. the CA scope of a role limited to ca-a: filters only narrow it; ca of
#     ca-b gives an empty list, not 404
#  D. 400 invalid_filter for a field of another collection, an unknown status,
#     a time without zone, a ca that is no id, a subject that is no DN
#  E. saved queries: POST /v1/queries (201; 409 query_exists, 400
#     invalid_query_name and invalid_filter), GET /v1/queries and
#     /v1/queries/{name} (404 unknown_query), ?query=<name> gives the ids of its
#     filter and is 400 invalid_filter beside another filter parameter or on
#     another collection, inside the CA scope of the role that runs it;
#     DELETE /v1/queries/{name} (404 the second time)
# Environment: SERVER, BXC_PKI, SQL_EXEC, OPENSSL, WORK, CMAKE,
# SERVER_TEST_DIR. POSIX sh (dash).

set -u
for v in SERVER BXC_PKI SQL_EXEC OPENSSL WORK CMAKE SERVER_TEST_DIR; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || { echo "FAIL: $v is not set" >&2; exit 1; }
done
[ -x "$SERVER" ] || { echo "FAIL: xca-server not built: $SERVER" >&2; exit 1; }

rm -rf "$WORK"
mkdir -p "$WORK/home" "$WORK/pki" "$WORK/srv" "$WORK/r"
export HOME="$WORK/home"
unset QT_QPA_PLATFORM
cd "$WORK" || exit 1
P="$WORK/pki"
R="$WORK/r"
DB="$WORK/filter.xdb"
export XCA_SERVER_DB_PASSWORD="Server-Db-Pw-162"
PW="--password env:XCA_SERVER_DB_PASSWORD"
PORT=$((20000 + $$ % 20000))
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
sql() { "$SQL_EXEC" "$DB" -c "$1" 2>&1; }

# --- the client PKI -------------------------------------------------------------
o() { "$OPENSSL" "$@" > /dev/null 2>&1 || die "openssl $1 failed"; }
o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/ca.key" \
    -out "$P/ca.pem" -subj "/CN=filter test CA" -days 2
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$P/server.ext"
printf 'extendedKeyUsage=clientAuth\n' > "$P/client.ext"
for n in server admin scoped; do
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$n.key" \
        -out "$P/$n.csr" -subj "/CN=$n"
    ext=client
    [ "$n" = server ] && ext=server
    o x509 -req -in "$P/$n.csr" -CA "$P/ca.pem" -CAkey "$P/ca.key" -CAcreateserial \
        -out "$P/$n.pem" -days 2 -extfile "$P/$ext.ext"
done
CA1="CN=filter test CA"

# --- the database ------------------------------------------------------------------
cat > "$WORK/bootstrap.json" <<EOF
{ "schema": "urn:bxc-pki:schema:bootstrap:v1",
  "database": { "type": "sqlite", "path": "$DB", "password": "env:XCA_SERVER_DB_PASSWORD" },
  "cas": [ { "id": "ca-a", "cn": "Filter CA A", "key": "ec-p256", "validity": "P1Y" },
           { "id": "ca-b", "cn": "Filter CA B", "key": "rsa-2048", "validity": "P1Y" } ] }
EOF
"$BXC_PKI" bootstrap --file "$WORK/bootstrap.json" --db "$DB" > "$WORK/bootstrap.out" \
    2> "$WORK/bootstrap.err" || die "bxc-pki bootstrap failed: $(cat "$WORK/bootstrap.err")"
bxc() {
    label=$1
    shift
    # shellcheck disable=SC2086
    "$BXC_PKI" "$@" --db "$DB" $PW > "$WORK/bxc-$label.out" 2> "$WORK/bxc-$label.err" ||
        die "bxc-pki $label failed: $(cat "$WORK/bxc-$label.err")"
}
bxc req-a1 request-cert --cn a1 --dns a1.example --key ec-p256
bxc sign-a1 sign a1 --ca "Filter CA A"
bxc req-a2 request-cert --cn a2 --dns a2.example --key ed25519
bxc sign-a2 sign a2 --ca "Filter CA A"
bxc req-a3 request-cert --cn a3 --ip 2001:db8::7 --key rsa-2048
bxc sign-a3 sign a3 --ca "Filter CA A"
bxc req-b1 request-cert --cn b1 --dns b1.example --key rsa-2048
bxc sign-b1 sign b1 --ca "Filter CA B"
bxc req-unused request-cert --cn unused --key rsa-3072
bxc revoke-a2 revoke a2 --reason keyCompromise
ID_A=$(sql "SELECT c.item FROM certs c JOIN items i ON i.id = c.item WHERE i.name = 'Filter CA A' AND i.del = 0")
ID_B=$(sql "SELECT c.item FROM certs c JOIN items i ON i.id = c.item WHERE i.name = 'Filter CA B' AND i.del = 0")
[ -n "$ID_A" ] && [ -n "$ID_B" ] || die "no item ids of the CAs"

# --- A, first half: the CLI answers, before the server owns the database -------------
# The filters as query string and as options of bxc-pki list (same order, '|'
# separates the two forms)
FILTERS="certificates?status=valid|--type certificate --status valid
certificates?status=revoked|--type certificate --status revoked
certificates?status=expired,revoked|--type certificate --status expired,revoked
certificates?ca=$ID_A|--type certificate --ca $ID_A
certificates?ca=$ID_B&status=valid|--type certificate --ca $ID_B --status valid
certificates?key_type=RSA|--type certificate --key-type RSA
certificates?key_type=ED25519,EC|--type certificate --key-type ED25519,EC
certificates?key_bits_min=2048|--type certificate --key-bits-min 2048
certificates?subject=CN%3Da1|--type certificate --subject CN=a1
certificates?subject_contains=cn%3Da|--type certificate --subject-contains cn=a
certificates?san=a1.example|--type certificate --san a1.example
certificates?san=2001%3Adb8%3A%3A7|--type certificate --san 2001:db8::7
certificates?expires_before=2000-01-01T00%3A00%3A00Z|--type certificate --expires-before 2000-01-01T00:00:00Z
certificates?expires_after=2000-01-01T00%3A00%3A00Z|--type certificate --expires-after 2000-01-01T00:00:00Z
keys?key_type=RSA|--type key --key-type RSA
keys?used=false|--type key --used false
keys?key_bits_min=3072|--type key --key-bits-min 3072
requests?subject_contains=a|--type request --subject-contains a
crls?ca=$ID_B|--type crl --ca $ID_B"
ids_json() { grep -o '"id": *[0-9]*' "$1" | sed 's/.*: *//' | sort -n | tr '\n' ' '; }
n=0
echo "$FILTERS" | while IFS='|' read -r q opts; do
    n=$((n + 1))
    # shellcheck disable=SC2086
    "$BXC_PKI" list $opts --db "$DB" $PW > "$R/cli-$n.json" 2> "$R/cli-$n.err" ||
        { echo "FAIL: bxc-pki list $opts: $(cat "$R/cli-$n.err")" >&2; exit 1; }
    echo "$n|$q|$(ids_json "$R/cli-$n.json")" >> "$R/cli.txt"
done || die "a bxc-pki list run failed"

# --- configuration ---------------------------------------------------------------
. "$SERVER_TEST_DIR/config/lib.sh"
cc() { printf '{ "subject": "CN=%s", "issuer": "%s" }' "$1" "$CA1"; }
xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
    tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
    tls/client_ca "$(xs_str "$P/ca.pem")" \
    roles "[ $(xs_role ca-admin "\"client_certs\": [ $(cc admin) ]"),
             $(xs_role ca-admin "\"client_certs\": [ $(cc scoped) ]" '[ "ca-a" ]') ]" \
    > "$WORK/xca-server.json" || die "no configuration"

get() {
    {
        printf 'GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' "$3"
    } | timeout 60 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" \
        -CAfile "$P/ca.pem" -cert "$P/$2.pem" -key "$P/$2.key" > "$1" 2> "$1.tls"
    awk 'b { print } /^\r?$/ { b = 1 }' "$1" > "$1.body"
}
# send <out> <cert> <method> <target> [<json body>]
send() {
    body=${5:-}
    {
        printf '%s %s HTTP/1.1
Host: 127.0.0.1
Connection: close
' "$3" "$4"
        printf 'Content-Type: application/json
Content-Length: %s

%s'             "$(printf '%s' "$body" | wc -c | tr -d ' ')" "$body"
    } | timeout 60 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT"         -CAfile "$P/ca.pem" -cert "$P/$2.pem" -key "$P/$2.key" > "$1" 2> "$1.tls"
    awk 'b { print } /^?$/ { b = 1 }' "$1" > "$1.body"
}
status() { head -1 "$1" 2> /dev/null | tr -d '\r' | cut -d' ' -f2; }
code_is() { grep -q "\"code\": *\"$2\"" "$1"; }
expect() {
    s=$(status "$2")
    if [ "$s" != "$3" ]; then
        fail "$1: status '${s:-no answer}', expected $3: $(tail -c 300 "$2" 2> /dev/null)"
        return 1
    fi
    if [ $# -ge 4 ] && ! code_is "$2" "$4"; then
        fail "$1: code is not $4: $(tail -c 300 "$2")"
        return 1
    fi
    return 0
}
same() {
    [ "$(echo $2)" = "$(echo $3)" ] || fail "$1: got [$2], expected [$3]"
}
start() {
    "$SERVER" --config "$WORK/xca-server.json" > "$WORK/srv/$1.out" 2> "$WORK/srv/$1.err" &
    PID=$!
    for _ in $(seq 1 60); do
        kill -0 "$PID" 2> /dev/null || die "xca-server exited at start: $(cat "$WORK/srv/$1.err")"
        get "$R/up" admin /v1/health
        [ "$(status "$R/up")" = 200 ] && return 0
        sleep 1
    done
    die "xca-server does not answer /v1/health: $(cat "$WORK/srv/$1.err")"
}
stop() {
    kill -TERM "$PID"
    rc=0
    wait "$PID" || rc=$?
    PID=""
    [ "$rc" -eq 0 ] || fail "xca-server exit $rc after SIGTERM: $(cat "$WORK/srv/$1.err")"
}

start filter

# === A. the same ids through REST as through bxc-pki list ===========================
while IFS='|' read -r n q want; do
    get "$R/rest-$n" admin "/v1/$q&limit=1000"
    expect "A $q" "$R/rest-$n" 200 || continue
    same "A $q (REST = CLI)" "$(ids_json "$R/rest-$n.body")" "$want"
done < "$R/cli.txt"
[ "$(grep -c . "$R/cli.txt")" -eq 19 ] || fail "A: $(grep -c . "$R/cli.txt") of 19 filters ran"
ok "A. 19 filters: REST and bxc-pki list return the same ids"

# === B. spelling and paging ========================================================
get "$R/canon" admin "/v1/certificates?subject=CN%3Da1"
get "$R/spelled" admin "/v1/certificates?subject=cn%20%3D%20a1"
same "B subject spelling" "$(ids_json "$R/spelled.body")" "$(ids_json "$R/canon.body")"
get "$R/upper" admin "/v1/certificates?san=A1.EXAMPLE"
same "B san case" "$(ids_json "$R/upper.body")" "$(ids_json "$R/canon.body")"
get "$R/full6" admin "/v1/certificates?san=2001%3A0db8%3A0%3A0%3A0%3A0%3A0%3A7"
get "$R/short6" admin "/v1/certificates?san=2001%3Adb8%3A%3A7"
same "B IPv6 spelling" "$(ids_json "$R/full6.body")" "$(ids_json "$R/short6.body")"
get "$R/all-valid" admin "/v1/certificates?status=valid&limit=1000"
pages=""
after=0
for _ in 1 2 3 4 5 6; do
    get "$R/page" admin "/v1/certificates?status=valid&limit=2&after=$after"
    expect "B page after $after" "$R/page" 200 || break
    pages="$pages $(grep -o '"id": *[0-9]*' "$R/page.body" | sed 's/.*: *//' | tr '\n' ' ')"
    next=$(grep -o '"next": *[0-9a-z]*' "$R/page.body" | sed 's/.*: *//')
    [ "$next" = null ] && break
    after=$next
done
same "B paged filter" "$(echo $pages | tr ' ' '\n' | sort -n | tr '\n' ' ')" \
    "$(ids_json "$R/all-valid.body")"
ok "B. subject and san spellings, filter with keyset paging"

# === C. CA scope ====================================================================
get "$R/scoped-valid" scoped "/v1/certificates?status=valid&limit=1000"
A_VALID=$(sql "SELECT c.item FROM certs c JOIN items i ON i.id = c.item WHERE i.del = 0 AND (c.item = $ID_A OR c.issuer = $ID_A) AND i.name <> 'a2' ORDER BY c.item" | tr '\n' ' ')
same "C scoped valid" "$(ids_json "$R/scoped-valid.body")" "$A_VALID"
get "$R/scoped-b" scoped "/v1/certificates?ca=$ID_B"
expect "C ca outside the scope" "$R/scoped-b" 200 &&
    same "C ca outside the scope" "$(ids_json "$R/scoped-b.body")" ""
ok "C. the CA scope stays; a CA outside it gives an empty list"

# === D. refusals ====================================================================
d=0
for q in "keys?status=valid" "certificates?status=lost" \
         "certificates?expires_before=2027-01-01T00%3A00%3A00" \
         "certificates?ca=Filter%20CA%20A" "certificates?subject=CN" \
         "certificates?key_bits_min=many" "keys?used=maybe" "crls?san=a1.example"; do
    d=$((d + 1))
    get "$R/bad-$d" admin "/v1/$q"
    expect "D $q" "$R/bad-$d" 400 invalid_filter
done
ok "D. 400 invalid_filter for $d refused filters"

# === E. saved queries ===============================================================
Q='{"name": "rsa-valid", "collection": "certificates", "filter": {"key_type": ["RSA"], "status": ["valid"]}}'
send "$R/q-create" admin POST /v1/queries "$Q"
expect "E create" "$R/q-create" 201 && grep -q '"created_by": *"cert:' "$R/q-create.body" ||
    fail "E create: no created_by of the client certificate: $(cat "$R/q-create.body")"
send "$R/q-dup" admin POST /v1/queries "$Q"
expect "E duplicate" "$R/q-dup" 409 query_exists
send "$R/q-name" admin POST /v1/queries '{"name": "Bad Name", "collection": "keys", "filter": {}}'
expect "E bad name" "$R/q-name" 400 invalid_query_name
send "$R/q-filter" admin POST /v1/queries '{"name": "x", "collection": "keys", "filter": {"status": ["valid"]}}'
expect "E bad filter" "$R/q-filter" 400 invalid_filter
get "$R/q-list" admin /v1/queries
expect "E list" "$R/q-list" 200 && grep -q '"name": *"rsa-valid"' "$R/q-list.body" ||
    fail "E list: $(cat "$R/q-list.body")"
get "$R/q-get" admin /v1/queries/rsa-valid
expect "E get" "$R/q-get" 200
get "$R/q-none" admin /v1/queries/none
expect "E get unknown" "$R/q-none" 404 unknown_query
get "$R/q-run" admin "/v1/certificates?query=rsa-valid&limit=1000"
get "$R/q-direct" admin "/v1/certificates?key_type=RSA&status=valid&limit=1000"
expect "E run" "$R/q-run" 200 &&
    same "E run = the filter" "$(ids_json "$R/q-run.body")" "$(ids_json "$R/q-direct.body")"
[ -n "$(ids_json "$R/q-run.body")" ] || fail "E run: no ids"
get "$R/q-extra" admin "/v1/certificates?query=rsa-valid&status=revoked"
expect "E query and filter" "$R/q-extra" 400 invalid_filter
get "$R/q-coll" admin "/v1/keys?query=rsa-valid"
expect "E query of another collection" "$R/q-coll" 400 invalid_filter
get "$R/q-scoped" scoped "/v1/certificates?query=rsa-valid&limit=1000"
A_RSA=$(sql "SELECT c.item FROM certs c JOIN items i ON i.id = c.item JOIN cert_index x ON x.item = c.item WHERE i.del = 0 AND (c.item = $ID_A OR c.issuer = $ID_A) AND x.key_type = 'RSA' ORDER BY c.item" | tr '
' ' ')
expect "E scoped run" "$R/q-scoped" 200 &&
    same "E scoped run" "$(ids_json "$R/q-scoped.body")" "$A_RSA"
send "$R/q-del" admin DELETE /v1/queries/rsa-valid
expect "E delete" "$R/q-del" 200
send "$R/q-del2" admin DELETE /v1/queries/rsa-valid
expect "E delete again" "$R/q-del2" 404 unknown_query
ok "E. saved queries over REST"

stop filter
AUDIT=$(sql "SELECT action || ' ' || result || ' ' || coalesce(error_code, '') FROM audit_log WHERE action LIKE 'query.%' AND object_id = 'rsa-valid' ORDER BY seq" | tr '
' ';')
[ "$AUDIT" = "query.save success ;query.save failure query_exists;query.delete success ;query.delete failure unknown_query;" ] ||
    fail "E audit entries of rsa-valid: $AUDIT"
[ "$fails" -eq 0 ] || { log "$fails failure(s)"; exit 1; }
log "ok: inventory filters of xca-server"
