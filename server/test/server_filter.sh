#!/bin/sh
# The inventory filters and saved queries of xca-server (BTD-162), against a
# real database with the bootstrap CAs ca-a (renewed), ca-b and ca-c (below
# ca-b), made with bxc-pki:
#  A. for every filter of a list, GET /v1/{collection}?<filter> returns the
#     same ids as bxc-pki list with the same options on the same database (the
#     CLI runs before the server, which owns the database while it runs)
#  B. any spelling of subject and san gives the canonical result; ca with the
#     id of any generation of a renewed CA gives what all of them issued;
#     filter and keyset paging (limit, after, next) together
#  C. the CA scope: a filter only narrows what the role sees. ca with either
#     generation of ca-a gives a role of ca-a all of ca-a; a CA outside, an id
#     that does not exist and a certificate that is no CA get one answer, the
#     empty list. A role of ca-c sees its CA certificate, but neither ca nor
#     profile tells that ca-b issued it, or under which profile. No page is
#     cut short and no next names a request the role does not see
#  D. 400 invalid_filter for a field of another collection, an unknown
#     status, a time without zone, a ca that is no id, a subject that is no
#     DN, a parameter given twice
#  E. saved queries: POST /v1/queries (201; 409 query_exists, 400
#     invalid_query_name, invalid_filter, invalid_value), GET /v1/queries and
#     /v1/queries/{name} (404 unknown_query), ?query=<name> gives the ids of
#     its filter and is 400 invalid_filter beside another filter or on another
#     collection; DELETE; the audit entries. A role limited to some CAs may run
#     one, but gets the empty list for one of a CA outside, also when nothing
#     is left of that CA (404 for who sees every CA), and may not manage them
#  F. certificates without their filter columns are counted in
#     X-Filter-Index-Missing, for a role those it sees only; a saved query
#     that cannot be read in X-Unreadable-Queries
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
PORT=$((20000 + $$ % 990))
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
for n in server admin scoped subscoped; do
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$n.key" \
        -out "$P/$n.csr" -subj "/CN=$n"
    ext=client
    [ "$n" = server ] && ext=server
    o x509 -req -in "$P/$n.csr" -CA "$P/ca.pem" -CAkey "$P/ca.key" -CAcreateserial \
        -out "$P/$n.pem" -days 2 -extfile "$P/$ext.ext"
done
CA1="CN=filter test CA"
. "$SERVER_TEST_DIR/config/lib.sh"
xs_crl "$P" ca "$P/ca.crl.pem" || die "no CRL of the client CA"

# --- the database ------------------------------------------------------------------
cat > "$WORK/bootstrap.json" <<EOT
{ "schema": "urn:bxc-pki:schema:bootstrap:v1",
  "database": { "type": "sqlite", "path": "$DB", "password": "env:XCA_SERVER_DB_PASSWORD" },
  "cas": [ { "id": "ca-a", "cn": "Filter CA A", "key": "ec-p256", "validity": "P1Y" },
           { "id": "ca-b", "cn": "Filter CA B", "key": "rsa-2048", "validity": "P1Y" },
           { "id": "ca-c", "cn": "Filter CA C", "key": "ec-p256", "validity": "P6M",
             "parent": "ca-b" } ] }
EOT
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
bxc req-b1 request-cert --cn b1 --dns b1.example --key rsa-2048
bxc sign-b1 sign b1 --ca "Filter CA B"
bxc req-b2 request-cert --cn ab2 --dns b2.example --key ec-p256
bxc sign-b2 sign ab2 --ca "Filter CA B"
bxc req-c1 request-cert --cn c1 --dns c1.example --key ec-p256
bxc sign-c1 sign c1 --ca "Filter CA C"
bxc revoke-a2 revoke a2 --reason keyCompromise
bxc crl-a crl --ca "Filter CA A"
bxc crl-b crl --ca "Filter CA B"
# ca-a renewed with its key: the bootstrap row names the old certificate, a3 is
# signed with the new one
bxc renew-a renew "Filter CA A" --name "Filter CA A 2"
bxc req-a3 request-cert --cn a3 --ip 2001:db8::7 --key rsa-2048
bxc sign-a3 sign a3 --ca "Filter CA A 2"
bxc req-unused request-cert --cn unused --key rsa-3072
cert_id() { sql "SELECT id FROM items WHERE del = 0 AND name = '$1' AND type = 3"; }
req_id() { sql "SELECT id FROM items WHERE del = 0 AND name = '$1' AND type = 2"; }
ID_A=$(cert_id "Filter CA A")
ID_A2=$(cert_id "Filter CA A 2")
ID_B=$(cert_id "Filter CA B")
ID_C=$(cert_id "Filter CA C")
A1=$(cert_id a1) A3=$(cert_id a3) B1=$(cert_id b1) C1=$(cert_id c1)
RA1=$(req_id a1) RA3=$(req_id a3) RB2=$(req_id ab2) RC1=$(req_id c1) RU=$(req_id unused)
for v in ID_A ID_A2 ID_B ID_C A1 A3 B1 C1 RA1 RA3 RB2 RC1 RU; do
    eval "val=\$$v"
    case "$val" in ''|*[!0-9]*) die "no item id $v: '$val'" ;; esac
done
# the renewal moved a1 to the new certificate of ca-a; back to the old one, so
# that both generations have issued a certificate
sql "UPDATE certs SET issuer = $ID_A WHERE item = $A1"
# ca-b issued the certificate of ca-c under b-only, ca-c issued c1 under both
sql "INSERT INTO issued_profiles (item, profile, version, policy_names) VALUES ($ID_C, 'b-only', 1, ''), ($C1, 'shared', 1, ''), ($B1, 'shared', 1, '')"

# --- A, first half: the CLI answers, before the server owns the database -------------
# The filters as query string and as options of bxc-pki list, '|' between them
FILTERS="certificates?status=valid|--type certificate --status valid
certificates?status=revoked|--type certificate --status revoked
certificates?status=expired,revoked|--type certificate --status expired,revoked
certificates?ca=$ID_A|--type certificate --ca $ID_A
certificates?ca=$ID_A2|--type certificate --ca $ID_A2
certificates?ca=$ID_B&status=valid|--type certificate --ca $ID_B --status valid
certificates?profile=shared|--type certificate --profile shared
certificates?key_type=RSA|--type certificate --key-type RSA
certificates?key_type=ED25519,EC|--type certificate --key-type ED25519,EC
certificates?key_bits_min=2048|--type certificate --key-bits-min 2048
certificates?subject=CN%3Da1|--type certificate --subject CN=a1
certificates?subject_contains=cn%3Da|--type certificate --subject-contains cn=a
certificates?san=a1.example|--type certificate --san a1.example
certificates?san=2001%3Adb8%3A%3A7|--type certificate --san 2001:db8::7
certificates?expires_before=2100-01-01T00%3A00%3A00Z|--type certificate --expires-before 2100-01-01T00:00:00Z
certificates?expires_after=2000-01-01T00%3A00%3A00Z|--type certificate --expires-after 2000-01-01T00:00:00Z
keys?key_type=RSA|--type key --key-type RSA
keys?used=false|--type key --used false
keys?used=true|--type key --used true
keys?key_bits_min=3072|--type key --key-bits-min 3072
requests?subject_contains=a|--type request --subject-contains a
requests?key_type=RSA&key_bits_min=3000|--type request --key-type RSA --key-bits-min 3000
crls?ca=$ID_A2|--type crl --ca $ID_A2
crls?next_update_before=2100-01-01T00%3A00%3A00Z|--type crl --next-update-before 2100-01-01T00:00:00Z"
ids_json() { grep -o '"id": *[0-9]*' "$1" | sed 's/.*: *//' | sort -n | tr '\n' ' '; }
n=0
echo "$FILTERS" | while IFS='|' read -r q opts; do
    n=$((n + 1))
    # shellcheck disable=SC2086
    "$BXC_PKI" list $opts --db "$DB" $PW > "$R/cli-$n.json" 2> "$R/cli-$n.err" ||
        { echo "FAIL: bxc-pki list $opts: $(cat "$R/cli-$n.err")" >&2; exit 1; }
    ids=$(ids_json "$R/cli-$n.json")
    [ -n "$ids" ] || { echo "FAIL: bxc-pki list $opts finds nothing" >&2; exit 1; }
    echo "$n|$q|$ids" >> "$R/cli.txt"
done || die "a bxc-pki list run failed"

# --- configuration ---------------------------------------------------------------
cc() { printf '{ "subject": "CN=%s", "issuer": "%s" }' "$1" "$CA1"; }
xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
    tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
    tls/client_ca "$(xs_str "$P/ca.pem")" tls/client_crl "$(xs_str "$P/ca.crl.pem")" \
    roles "[ $(xs_role ca-admin "\"client_certs\": [ $(cc admin) ]"),
             $(xs_role ca-admin "\"client_certs\": [ $(cc scoped) ]" '[ "ca-a" ]'),
             $(xs_role ca-admin "\"client_certs\": [ $(cc subscoped) ]" '[ "ca-c" ]') ]" \
    > "$WORK/xca-server.json" || die "no configuration"

# send <out> <cert> <method> <target> [<JSON body>]: one request over TLS, the
# raw answer in <out>, its body in <out>.body
send() {
    {
        printf '%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n' "$3" "$4"
        [ -z "${5:-}" ] || printf 'Content-Type: application/json\r\nContent-Length: %d\r\n' "${#5}"
        printf '\r\n%s' "${5:-}"
    } | timeout 60 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" \
        -CAfile "$P/ca.pem" -cert "$P/$2.pem" -key "$P/$2.key" > "$1" 2> "$1.tls"
    awk 'b { print } /^\r?$/ { b = 1 }' "$1" > "$1.body"
}
get() { send "$1" "$2" GET "$3"; }
status() { head -1 "$1" 2> /dev/null | tr -d '\r' | cut -d' ' -f2; }
header() { sed '/^\r*$/q' "$1" | grep -i "^$2:" | cut -d: -f2- | tr -d ' \r'; }
code_is() { grep -q "\"code\": *\"$2\"" "$1"; }
next_of() { grep -o '"next": *[0-9a-z]*' "$1" | sed 's/.*: *//'; }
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
# list <label> <cert> <target> <expected ids>: a list in one page
nr=0
list() {
    nr=$((nr + 1))
    get "$R/list-$nr" "$2" "/v1/$3&limit=1000"
    expect "$1" "$R/list-$nr" 200 || return 1
    same "$1" "$(ids_json "$R/list-$nr.body")" "$4"
    [ "$(next_of "$R/list-$nr.body")" = null ] || fail "$1: next is not null"
}
# pages <label> <cert> <target> <expected ids>: by 1; no page is empty, and
# next is always an id of the list
pages() {
    after=0 joined=""
    for _ in $(seq 1 30); do
        get "$R/page" "$2" "/v1/$3&limit=1&after=$after"
        expect "$1 after $after" "$R/page" 200 || return 1
        page=$(ids_json "$R/page.body")
        [ -n "$page" ] || fail "$1: the page after $after is empty"
        joined="$joined $page"
        after=$(next_of "$R/page.body")
        [ "$after" != null ] || break
        echo " $4 " | grep -q " $after " || fail "$1: next $after is not in the list"
    done
    same "$1" "$joined" "$4"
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
    list "A $q (REST = CLI)" admin "$q" "$want"
done < "$R/cli.txt"
[ "$(grep -c . "$R/cli.txt")" -eq 24 ] || fail "A: $(grep -c . "$R/cli.txt") of 24 filters ran"
ok "A. 24 filters: REST and bxc-pki list return the same ids"

# === B. spelling, generations and paging ============================================
list "B subject spelling" admin "certificates?subject=cn%20%3D%20a1" "$A1"
list "B san case" admin "certificates?san=A1.EXAMPLE" "$A1"
list "B IPv6 spelling" admin "certificates?san=2001%3A0db8%3A0%3A0%3A0%3A0%3A0%3A7" "$A3"
OF_A=$(sql "SELECT c.item FROM certs c JOIN items i ON i.id = c.item WHERE i.del = 0 AND c.issuer IN ($ID_A, $ID_A2) ORDER BY c.item" | tr '\n' ' ')
echo " $OF_A " | grep " $A1 " | grep -q " $A3 " || die "a1 and a3 are not both of ca-a: $OF_A"
for id in "$ID_A" "$ID_A2"; do
    list "B ca=$id, a generation of ca-a" admin "certificates?ca=$id" "$OF_A"
done
VALID=$(sql "SELECT c.item FROM certs c JOIN items i ON i.id = c.item WHERE i.del = 0 AND i.name <> 'a2' ORDER BY c.item" | tr '\n' ' ')
pages "B valid by 1" admin "certificates?status=valid" "$VALID"
ok "B. subject and san spellings, generations, filter with keyset paging"

# === C. CA scope ====================================================================
for id in "$ID_A" "$ID_A2"; do
    list "C ca=$id as ca-a" scoped "certificates?ca=$id" "$OF_A"
    pages "C ca=$id as ca-a by 1" scoped "certificates?ca=$id" "$OF_A"
done
list "C valid as ca-a" scoped "certificates?status=valid" \
    "$(sql "SELECT c.item FROM certs c JOIN items i ON i.id = c.item WHERE i.del = 0 AND c.issuer IN ($ID_A, $ID_A2) AND i.name <> 'a2' ORDER BY c.item" | tr '\n' ' ')"
list "C subject of ca-b as ca-a" scoped "certificates?subject=CN%3Db1" ""
list "C keys as ca-a" scoped "keys?key_type=RSA" "$(sql "SELECT pkey FROM x509super WHERE item = $A3")"
# one answer for a CA outside, no object and no CA
get "$R/c-none" scoped "/v1/certificates?ca=999999"
expect "C ca without an object" "$R/c-none" 200 && same "C ca without an object" "$(ids_json "$R/c-none.body")" ""
[ "$(next_of "$R/c-none.body")" = null ] || fail "C ca without an object: next is not null"
for id in "$ID_B" "$ID_C" "$B1"; do
    get "$R/c-out" scoped "/v1/certificates?ca=$id"
    cmp -s "$R/c-out.body" "$R/c-none.body" || fail "C ca=$id: not the answer of an unknown id: $(cat "$R/c-out.body")"
done
list "C CRLs of ca-b as ca-a" scoped "crls?ca=$ID_B" ""
[ -n "$(sql "SELECT item FROM crls WHERE issuer = $ID_B")" ] || fail "C: ca-b has no CRL to hide"
# the certificate of ca-c is visible to its role, its issuer is not
list "C certificates as ca-c" subscoped "certificates?status=valid" "$ID_C $C1"
list "C ca-b issued ca-c, as admin" admin "certificates?ca=$ID_B&subject=CN%3DFilter%20CA%20C" "$ID_C"
list "C the issuer of ca-c as ca-c" subscoped "certificates?ca=$ID_B" ""
list "C ca-c as ca-c" subscoped "certificates?ca=$ID_C" "$C1"
list "C profile of ca-b, as admin" admin "certificates?profile=b-only" "$ID_C"
list "C the profile of ca-c's certificate as ca-c" subscoped "certificates?profile=b-only" ""
list "C a shared profile as ca-c" subscoped "certificates?profile=shared" "$C1"
# the request of ab2 gets the key hash of a1: found by the SQL, dropped by the
# comparison of the keys, and no page or next shows that
sql "UPDATE x509super SET key_hash = (SELECT key_hash FROM x509super WHERE item = $RA1) WHERE item = $RB2"
[ "$RA1" -lt "$RB2" ] && [ "$RB2" -lt "$RA3" ] || die "the request of ab2 is not between those of ca-a"
list "C requests as ca-a" scoped "requests?subject_contains=cn%3Da" \
    "$(sql "SELECT id FROM items WHERE type = 2 AND del = 0 AND name IN ('a1', 'a2', 'a3') ORDER BY id" | tr '\n' ' ')"
pages "C requests as ca-a by 1" scoped "requests?subject_contains=cn%3Da" \
    "$(sql "SELECT id FROM items WHERE type = 2 AND del = 0 AND name IN ('a1', 'a2', 'a3') ORDER BY id" | tr '\n' ' ')"
# the same with the last request: next after the last visible one is null, else
# it would tell that a hidden request matches the filter
sql "UPDATE x509super SET key_hash = (SELECT key_hash FROM x509super WHERE item = $RA1) WHERE item = $RU"
[ "$RU" -gt "$RC1" ] && [ "$RC1" -gt "$RB2" ] || die "the request unused is not behind the others"
get "$R/c-last" admin "/v1/requests?after=$RC1&limit=1&subject_contains=unused"
same "C the hidden request, as admin" "$(ids_json "$R/c-last.body")" "$RU"
for q in "subject_contains=cn%3D" "key_type=EC,ED25519,RSA"; do
    pages "C requests as ca-a, a hidden one last, $q" scoped "requests?$q" \
        "$(sql "SELECT id FROM items WHERE type = 2 AND del = 0 AND name IN ('a1', 'a2', 'a3') ORDER BY id" | tr '\n' ' ')"
done
ok "C. a filter only narrows the CA scope and tells nothing of another CA"

# === D. refusals ====================================================================
d=0
for q in "keys?status=valid" "certificates?status=lost" \
         "certificates?expires_before=2027-01-01T00%3A00%3A00" \
         "certificates?ca=Filter%20CA%20A" "certificates?ca=0" "certificates?subject=CN" \
         "certificates?key_bits_min=many" "keys?used=maybe" "crls?san=a1.example" \
         "certificates?san=" "certificates?status=valid&status=revoked" \
         "certificates?statsu=revoked" "requests?Limit=1" "certificates?query=x&query=y"; do
    d=$((d + 1))
    get "$R/bad-$d" admin "/v1/$q"
    expect "D $q" "$R/bad-$d" 400 invalid_filter
done
for q in "limit=1&limit=2" "after=1&after=2"; do
    get "$R/bad-page" admin "/v1/certificates?$q"
    expect "D $q" "$R/bad-page" 400 invalid_value
done
list "D no UTF-8" admin "certificates?subject_contains=%FF" ""
list "D a NUL" admin "certificates?subject_contains=a%00" ""
ok "D. 400 invalid_filter for $d refused filters"

# === E. saved queries ===============================================================
Q='{"name": "rsa-valid", "collection": "certificates", "filter": {"key_type": ["rsa"], "status": ["valid"]}}'
send "$R/q-create" admin POST /v1/queries "$Q"
expect "E create" "$R/q-create" 201 && {
    grep -q '"created_by": *"cert:' "$R/q-create.body" || fail "E create: created_by is not the client: $(cat "$R/q-create.body")"
    grep -q '"schema": *"urn:bxc-pki:schema:saved-query:v1"' "$R/q-create.body" || fail "E create: not a saved-query document"
    grep -q '"RSA"' "$R/q-create.body" || fail "E create: the filter is not canonical: $(cat "$R/q-create.body")"
}
send "$R/q-dup" admin POST /v1/queries "$Q"
expect "E duplicate" "$R/q-dup" 409 query_exists
send "$R/q-name" admin POST /v1/queries '{"name": "Bad Name", "collection": "keys", "filter": {}}'
expect "E bad name" "$R/q-name" 400 invalid_query_name
send "$R/q-filter" admin POST /v1/queries '{"name": "x", "collection": "keys", "filter": {"status": ["valid"]}}'
expect "E bad filter" "$R/q-filter" 400 invalid_filter
n=0
for b in '{}' '[]' 'x' '{"name": "x", "collection": "keys"}' '{"name": "x", "collection": "keys", "filter": []}' \
         '{"name": "x", "collection": "keys", "filter": {}, "comment": "y"}'; do
    n=$((n + 1))
    send "$R/q-body-$n" admin POST /v1/queries "$b"
    expect "E body $b" "$R/q-body-$n" 400 invalid_value
done
# text that is too long in its canonical form is refused before it is saved
NUL=$(printf '\\u0000%.0s' $(seq 1 1366))
send "$R/q-nul" admin POST /v1/queries "{\"name\": \"nul\", \"collection\": \"certificates\", \"filter\": {\"profile\": \"$NUL\"}}"
expect "E a filter too long" "$R/q-nul" 400 invalid_filter
DEEP=$(printf '[%.0s' $(seq 1 5000))
send "$R/q-deep" admin POST /v1/queries "{\"name\": \"deep\", \"collection\": \"keys\", \"filter\": {\"key_type\": $DEEP}}"
expect "E a deep body" "$R/q-deep" 400 invalid_value
get "$R/q-list" admin /v1/queries
expect "E list" "$R/q-list" 200 && {
    [ "$(grep -o '"name": *"[^"]*"' "$R/q-list.body")" = "$(grep -o '"name": *"rsa-valid"' "$R/q-list.body")" ] &&
        grep -q '"kind": *"queries"' "$R/q-list.body" || fail "E list: not exactly rsa-valid: $(cat "$R/q-list.body")"
    [ -z "$(header "$R/q-list" X-Unreadable-Queries)" ] || fail "E list: X-Unreadable-Queries without one"
}
get "$R/q-get" admin /v1/queries/rsa-valid
expect "E get" "$R/q-get" 200
cmp -s "$R/q-get.body" "$R/q-create.body" || fail "E get: not the answer of the create"
get "$R/q-none" admin /v1/queries/none
expect "E get unknown" "$R/q-none" 404 unknown_query
list "E run = the filter" admin "certificates?query=rsa-valid" "$ID_B $B1 $A3"
list "E run as ca-a" scoped "certificates?query=rsa-valid" "$A3"
for q in "certificates?query=rsa-valid&status=revoked" "keys?query=rsa-valid" \
         "certificates?query=rsa-valid&query=none"; do
    get "$R/q-bad" admin "/v1/$q"
    expect "E $q" "$R/q-bad" 400 invalid_filter
done
for c in admin scoped; do
    for q in none ""; do
        get "$R/q-run-none" "$c" "/v1/certificates?query=$q"
        expect "E run '$q' as $c" "$R/q-run-none" 404 unknown_query
    done
done
# queries with ca: the one of ca-a through its other generation, one of ca-b,
# one of a CA of which nothing is left
for q in "of-a $ID_A2" "of-b $ID_B" "gone $ID_B"; do
    send "$R/q-${q% *}" admin POST /v1/queries \
        "{\"name\": \"${q% *}\", \"collection\": \"certificates\", \"filter\": {\"ca\": ${q#* }}}"
    expect "E create ${q% *}" "$R/q-${q% *}" 201
done
sql "UPDATE saved_queries SET filter = '{\"ca\":999998}', ca_issuer = 'gone' WHERE name = 'gone'"
list "E of-a as ca-a" scoped "certificates?query=of-a" "$OF_A"
list "E of-a as ca-c" subscoped "certificates?query=of-a" ""
get "$R/q-gone" admin "/v1/certificates?query=gone"
expect "E gone as admin" "$R/q-gone" 404 unknown_reference
for q in of-b gone; do
    get "$R/q-$q-s" scoped "/v1/certificates?query=$q"
    expect "E $q as ca-a" "$R/q-$q-s" 200
    cmp -s "$R/q-$q-s.body" "$R/c-none.body" || fail "E $q as ca-a: not the empty list: $(cat "$R/q-$q-s.body")"
    get "$R/q-$q-k" scoped "/v1/crls?query=$q"
    expect "E $q as ca-a for crls" "$R/q-$q-k" 400 invalid_filter
    sed "s/$q/NAME/g" "$R/q-$q-k.body" > "$R/q-$q-k.named"
done
cmp -s "$R/q-of-b-k.named" "$R/q-gone-k.named" ||
    fail "E the refusals of of-b and gone differ: $(cat "$R/q-of-b-k.named" "$R/q-gone-k.named")"
for r in "GET /v1/queries" "GET /v1/queries/of-b" "DELETE /v1/queries/of-b" "POST /v1/queries"; do
    body=""
    [ "${r%% *}" = POST ] && body='{"name": "s", "collection": "keys", "filter": {}}'
    send "$R/q-manage" scoped "${r%% *}" "${r#* }" "$body"
    expect "E $r as ca-a" "$R/q-manage" 403 forbidden
done
get "$R/q-unread" admin /v1/queries
expect "F list with an unreadable query" "$R/q-unread" 200 && {
    same "F X-Unreadable-Queries" "$(header "$R/q-unread" X-Unreadable-Queries)" 1
    grep -q '"name": *"gone"' "$R/q-unread.body" && fail "F the unreadable query is listed"
}
send "$R/q-del" admin DELETE /v1/queries/rsa-valid
expect "E delete" "$R/q-del" 200
send "$R/q-del2" admin DELETE /v1/queries/rsa-valid
expect "E delete again" "$R/q-del2" 404 unknown_query
LONG=$(printf 'n%.0s' $(seq 1 3000))
send "$R/q-del-long" admin DELETE "/v1/queries/$LONG"
expect "E delete a name that is none" "$R/q-del-long" 400 invalid_query_name
send "$R/q-del3" admin DELETE /v1/queries/gone
expect "E delete gone" "$R/q-del3" 200
ok "E. saved queries over REST"

# === F. certificates without filter columns ===========================================
get "$R/f-full" admin "/v1/certificates?status=valid"
[ -z "$(header "$R/f-full" X-Filter-Index-Missing)" ] || fail "F X-Filter-Index-Missing on a complete index"
sql "DELETE FROM cert_index WHERE item IN ($A1, $B1)"
for w in "admin 2" "scoped 1" "subscoped "; do
    c=${w%% *}
    get "$R/f-$c" "$c" "/v1/certificates?status=valid"
    expect "F as $c" "$R/f-$c" 200
    same "F X-Filter-Index-Missing as $c" "$(header "$R/f-$c" X-Filter-Index-Missing)" "${w#* }"
done
get "$R/f-plain" admin "/v1/certificates?limit=1000"
[ -z "$(header "$R/f-plain" X-Filter-Index-Missing)" ] || fail "F X-Filter-Index-Missing without a filter"
get "$R/f-out" scoped "/v1/certificates?ca=$ID_B"
cmp -s "$R/f-out.body" "$R/c-none.body" || fail "F ca outside the scope: $(cat "$R/f-out.body")"
ok "F. an incomplete index is counted, for a role what it sees"

stop filter
AUDIT=$(sql "SELECT action || ' ' || channel || ' ' || substr(actor, 1, 5) || ' ' || result || ' ' || coalesce(error_code, '') FROM audit_log WHERE action LIKE 'query.%' AND object_id = 'rsa-valid' ORDER BY seq" | tr '\n' ';')
WANT="query.save rest cert: success ;query.save rest cert: failure query_exists;query.delete rest cert: success ;query.delete rest cert: failure unknown_query;"
[ "$AUDIT" = "$WANT" ] || fail "E audit entries of rsa-valid: $AUDIT"
[ "$(sql "SELECT COUNT(*) FROM audit_log WHERE LENGTH(object_id) > 512 OR object_id = 'nul'")" = 0 ] ||
    fail "E a name that is none, or a filter that was refused, has an audit entry"
[ "$fails" -eq 0 ] || { log "$fails failure(s)"; exit 1; }
log "ok: inventory filters of xca-server"
