#!/bin/sh
# The read resources of xca-server (BTD-156), against a real database with two
# bootstrap CAs (ca-a, ca-b), objects made with bxc-pki and mTLS:
#  A. every read with every CA: listObjects of keys, requests, certificates,
#     crls with keyset paging (limit, after, next; the pages joined are the
#     whole list in item id order; 400 invalid_value for a bad limit or
#     after, also above 2^53-1), getObject of every object, a missing one 404 unknown_reference,
#     one of another collection 404 wrong_object_type; listProfiles/
#     getProfile, listPolicies/getPolicy, exportIndex flat and by issuer,
#     listTokens
#     A and C also with damaged foreign objects (D4IO-01, BTD-345):
#     certificates whose basicConstraints does not decode, with a very long
#     OID or an unreadable public key, a request with such a key, leaves
#     and a further certificate of ca-a: one GET of the first ended the server
#  B. no private key material in any answer: every key of every key type
#     (RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA) read with getObject
#  C. the CA scope of a role limited to ca-a (BTD-311, decisions of
#     2026-11-19): exactly the certificates of ca-a, its CRL, the keys of its
#     certificates and the requests they were issued from, also those of the
#     renewed CA certificate and a request whose key is not stored; an object of ca-b
#     and the request no certificate was issued from are 404 unknown_reference;
#     the unbound profile and policy are seen, the ones bound to ca-b are not
#     (404 document_not_found); the index has only certificates of ca-a; the
#     tokens and the audit log stay refused (ca_scope_unfiltered). A role
#     limited to ca-c, whose issuer ca-b is outside: issuer_item and the
#     issuer of the hierarchy node are null, the counters count what it sees,
#     a policy bound through a profile and documents bound by an issued
#     certificate follow the CA, and what is hidden answers like what does
#     not exist (404 of a document, 403 of the CA of a write)
#  D. GET /v1/audit/verify is the report of xca --audit-verify on the same
#     database, byte for byte; GET /v1/audit is the JSON Lines of
#     xca --audit-export, byte for byte (the export of the CLI signs a new
#     checkpoint at its end, the server's GET signs nothing), with
#     X-Unanchored-Entries; after and limit select a part; each export
#     writes one audit.export with its range and count, and no checkpoint;
#     a limit below 10 is refused, such parts would never reach the end;
#     HEAD is 405, a Range header changes nothing; a failed export has an
#     entry too; a connection closed without close_notify is no refusal
#  E. another process holds the database: a refused handshake does not keep
#     its thread until the entry is written, a login that waits too long is
#     503 job_timeout and its entry comes late, an export whose client has got
#     its 503 is not done any more
# Environment: SERVER, BXC_PKI, XCA, SQL_EXEC, OPENSSL, WORK, CMAKE,
# SERVER_TEST_DIR. POSIX sh (dash).

set -u
for v in SERVER BXC_PKI XCA SQL_EXEC OPENSSL WORK CMAKE SERVER_TEST_DIR; do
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
DB="$WORK/read.xdb"
export XCA_SERVER_DB_PASSWORD="Server-Db-Pw-156"
PW="--password env:XCA_SERVER_DB_PASSWORD"
PORT=$((32000 + $$ % 750))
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
    -out "$P/ca.pem" -subj "/CN=read test CA" -days 2
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$P/server.ext"
printf 'extendedKeyUsage=clientAuth\n' > "$P/client.ext"
for n in server admin scoped subscoped bscoped auditor; do
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$n.key" \
        -out "$P/$n.csr" -subj "/CN=$n"
    ext=client
    [ "$n" = server ] && ext=server
    o x509 -req -in "$P/$n.csr" -CA "$P/ca.pem" -CAkey "$P/ca.key" -CAcreateserial \
        -out "$P/$n.pem" -days 2 -extfile "$P/$ext.ext"
done
CA1="CN=read test CA"
. "$SERVER_TEST_DIR/config/lib.sh"
xs_crl "$P" ca "$P/ca.crl.pem" || die "no CRL of the client CA"

# --- the database: two CAs, a profile and a policy bound to ca-b, one each free ---
D="$SERVER_TEST_DIR/../../cli/test/data/bootstrap"
sed -e 's/"id": "tls-server"/"id": "free-profile"/' "$D/profiles/tls-server.json" > "$WORK/free-profile.json"
sed -e 's/"id": "tls-server"/"id": "b-profile"/' "$D/profiles/tls-server.json" > "$WORK/b-profile.json"
sed -e 's/"id": "lab-names"/"id": "free-policy"/' "$D/policies/lab-names.json" > "$WORK/free-policy.json"
sed -e 's/"id": "lab-names"/"id": "b-policy"/' "$D/policies/lab-names.json" > "$WORK/b-policy.json"
cat > "$WORK/bootstrap.json" <<EOF
{ "schema": "urn:bxc-pki:schema:bootstrap:v1",
  "database": { "type": "sqlite", "path": "$DB", "password": "env:XCA_SERVER_DB_PASSWORD" },
  "profiles": [ "$WORK/free-profile.json", "$WORK/b-profile.json" ],
  "policies": [ "$WORK/free-policy.json", "$WORK/b-policy.json" ],
  "cas": [ { "id": "ca-a", "cn": "Scope CA A", "key": "ec-p256", "validity": "P1Y" },
           { "id": "ca-b", "cn": "Scope CA B", "key": "ec-p256", "validity": "P1Y",
             "profiles": [ "b-profile" ], "policies": [ "b-policy" ] },
           { "id": "ca-c", "cn": "Scope CA C", "key": "ec-p256", "validity": "P6M",
             "parent": "ca-b" } ] }
EOF
"$BXC_PKI" bootstrap --file "$WORK/bootstrap.json" --db "$DB" > "$WORK/bootstrap.out" \
    2> "$WORK/bootstrap.err" || die "bxc-pki bootstrap failed: $(cat "$WORK/bootstrap.err")"
item() {
    sql "SELECT json_extract(value, '\$.item') FROM settings WHERE key_ LIKE 'bootstrap_%' AND json_extract(value, '\$.bootstrap_id') = '$1'"
}
ID_A=$(item ca-a)
ID_B=$(item ca-b)
ID_C=$(item ca-c)
[ -n "$ID_A" ] && [ -n "$ID_B" ] && [ -n "$ID_C" ] ||
    die "no item ids of the bootstrap CAs: '$ID_A' '$ID_B' '$ID_C'"
# bxc <label> <arguments>: one bxc-pki command that must succeed
bxc() {
    label=$1
    shift
    # shellcheck disable=SC2086
    "$BXC_PKI" "$@" --db "$DB" $PW > "$WORK/bxc-$label.out" 2> "$WORK/bxc-$label.err" ||
        die "bxc-pki $label failed: $(cat "$WORK/bxc-$label.err")"
}
# certificates of ca-a with keys of every key type, one of ca-b, a request
# without certificate, a CRL of each CA
KEYTYPES="rsa-2048 ec-p256 ed25519 ed448 ml-dsa-44 slh-dsa-sha2-128f"
for kt in $KEYTYPES; do
    bxc "req-$kt" request-cert --cn "a-$kt" --key "$kt"
    bxc "sign-$kt" sign "a-$kt" --ca "Scope CA A"
done
bxc req-b request-cert --cn b-leaf --key ec-p256
bxc sign-b sign b-leaf --ca "Scope CA B"
bxc req-orphan request-cert --cn orphan --key ec-p256
bxc crl-a crl --ca "Scope CA A"
bxc crl-b crl --ca "Scope CA B"
# ca-a renewed with its key: the bootstrap row names the old certificate
bxc renew-a renew "Scope CA A" --name "Scope CA A 2"
bxc req-a2 request-cert --cn a2-leaf --key ec-p256
bxc sign-a2 sign a2-leaf --ca "Scope CA A 2"
# requests whose key is not in the database, one of them with a certificate
for n in a-nokey orphan-nokey; do
    o genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$P/$n.key"
    bxc "req-$n" request-cert --cn "$n" --key-file "$P/$n.key"
done
bxc sign-a-nokey sign a-nokey --ca "Scope CA A"
# one request with a certificate of ca-a and one of ca-c
bxc req-both request-cert --cn both --key ec-p256
bxc sign-both-a sign both --ca "Scope CA A" --name both-a
bxc sign-both-c sign both --ca "Scope CA C" --name both-c
# a CRL of ca-c, a CA below ca-b
bxc crl-c crl --ca "Scope CA C"
id_of() { sql "SELECT id FROM items WHERE del = 0 AND name = '$1' AND type = $2"; }
ID_A2=$(id_of "Scope CA A 2" 3)
BOTH_REQ=$(id_of both 2)
BOTH_KEY=$(sql "SELECT pkey FROM x509super WHERE item = $BOTH_REQ")
BOTH_C=$(id_of both-c 3)
[ -n "$ID_A2" ] && [ -n "$BOTH_REQ" ] && [ -n "$BOTH_KEY" ] && [ -n "$BOTH_C" ] ||
    die "the objects of the renewed CA or of two CAs are missing"
[ -z "$(sql "SELECT pkey FROM x509super WHERE item = $(id_of a-nokey 2) AND pkey > 0")" ] ||
    die "the key of a-nokey is in the database"
# as the GUI writes it for a public key taken from a certificate
sql "UPDATE items SET comment = 'Extracted from Certificate both-c' WHERE id = $BOTH_KEY"
# a renewal request that no CA has signed yet, with the key of certificates
sql "UPDATE requests SET signed = 0 WHERE item = $BOTH_REQ"
# documents bound to ca-c: a policy through a profile (by-assignment), a
# profile and a policy by the certificate both-c; a_c differs from a-c only
# in a wildcard character of LIKE
sql "INSERT INTO assignments (owner_type, owner, kind, name) VALUES ('ca', '$ID_C', 'profile', 'c-profile'), ('profile', 'c-profile', 'policy', 'c-policy')"
sql "INSERT INTO issued_profiles (item, profile, version, policy_names) VALUES ($BOTH_C, 'issued-profile', 1, 'other,a-c')"
# a profile whose one certificate was deleted from the database
sql "INSERT INTO issued_profiles (item, profile, version, policy_names) VALUES (999998, 'gone-profile', 1, '')"
for d in c-profile issued-profile gone-profile; do
    sql "INSERT INTO profiles (name, version, document, created, retired) SELECT '$d', 1, replace(document, 'free-profile', '$d'), created, 0 FROM profiles WHERE name = 'free-profile'"
done
for d in c-policy a-c a_c; do
    sql "INSERT INTO policies (name, version, document, created, retired) SELECT '$d', 1, replace(document, 'free-policy', '$d'), created, 0 FROM policies WHERE name = 'free-policy'"
done
# damaged foreign objects. dmg <name> <OID> <DER value> <openssl x509 arguments>:
# one imported certificate with this extension value
o ecparam -genkey -name prime256v1 -noout -out "$P/dmg.key"
dmg() {
    name=$1
    printf '%s=DER:%s\n' "$2" "$3" > "$P/$name.cnf"
    shift 3
    o x509 "$@" -days 200 -extfile "$P/$name.cnf" -out "$P/$name.pem"
    import "$name"
}
import() {
    QT_QPA_PLATFORM=offscreen "$XCA" --no-gui --database="$DB" $PW --import "$P/$1.pem" > "$WORK/import-$1.out" 2>&1 ||
        die "import of $1 failed: $(cat "$WORK/import-$1.out")"
}
bc=2.5.29.19
dmg dmg-null $bc 05:00 -new -force_pubkey "$P/dmg.key" -key "$P/dmg.key" -subj /CN=dmg-null
dmg dmg-bool $bc 01:01:ff -new -force_pubkey "$P/dmg.key" -key "$P/dmg.key" -subj /CN=dmg-bool
dmg dmg-cut $bc 30:05:01 -new -force_pubkey "$P/dmg.key" -key "$P/dmg.key" -subj /CN=dmg-cut
# two leaves of ca-a and one more certificate of ca-a itself, its name and key.
# OpenSSL finds no issuer for a certificate with an extension that does not
# decode, so dmg-leaf belongs to no CA; an unknown OID does not matter there
mkdir "$P/a-key" "$P/a-crt"
bxc exp-key export "Scope CA A" --type certificate --format pkcs8 --key-unencrypted --out "$P/a-key"
bxc exp-crt export "Scope CA A" --type certificate --format pem --out "$P/a-crt"
A_KEY_FILE=$(ls "$P"/a-key/*)
A_CRT_FILE=$(ls "$P"/a-crt/*)
LONG_OID="1.2$(printf '.127%.0s' $(seq 1 500))"
dmg dmg-oid "$LONG_OID" 05:00 \
    -new -force_pubkey "$P/dmg.key" -subj /CN=dmg-oid -CA "$A_CRT_FILE" -CAkey "$A_KEY_FILE"
dmg dmg-leaf $bc 05:00 -new -force_pubkey "$P/dmg.key" -subj /CN=dmg-leaf -CA "$A_CRT_FILE" -CAkey "$A_KEY_FILE"
dmg dmg-ca $bc 05:00 -in "$A_CRT_FILE" -clrext -signkey "$A_KEY_FILE" -set_serial 0x345
# an unknown algorithm in the public key: id-ecPublicKey ...2.1 becomes ...2.9
unreadable() {
    o "$1" -in "$P/$2" -outform DER -out "$P/$3.der"
    LC_ALL=C sed 's/\x2a\x86\x48\xce\x3d\x02\x01/\x2a\x86\x48\xce\x3d\x02\x09/' "$P/$3.der" > "$P/$3.pem"
    cmp -s "$P/$3.der" "$P/$3.pem" && die "$3: the public key was not changed"
    import "$3"
}
o req -new -key "$P/dmg.key" -subj /CN=dmg-req -out "$P/dmg.csr"
unreadable x509 dmg-null.pem dmg-key
unreadable req dmg.csr dmg-req
DMG_CERTS=$(sql "SELECT id FROM items WHERE del = 0 AND type = 3 AND id > $BOTH_C ORDER BY id" | tr '\n' ' ')
DMG_REQ=$(sql "SELECT id FROM items WHERE del = 0 AND type = 2 AND id > $BOTH_C")
[ "$(echo $DMG_CERTS | wc -w)" = 7 ] && [ -n "$DMG_REQ" ] ||
    die "damaged objects in the database: certificates [$DMG_CERTS], request [$DMG_REQ]"
ID_AD=$(sql "SELECT item FROM certs WHERE item IN ($(echo $DMG_CERTS | tr ' ' ',')) AND serial = '0345'")
[ -n "$ID_AD" ] || die "the damaged certificate of ca-a is missing: $(sql "SELECT item, serial, ca, issuer FROM certs")"
ids_of() { sql "SELECT id FROM items WHERE del = 0 AND type IN ($1) ORDER BY id" | tr '\n' ' '; }
# the item types (lib/pki_export.h): asym_key 1, x509_req 2, x509 3, revocation 4, smartCard 7
ALL_KEYS=$(ids_of "1,7")
ALL_REQS=$(ids_of "2")
ALL_CERTS=$(ids_of "3")
ALL_CRLS=$(ids_of "4")
of_a="(c.item IN ($ID_A, $ID_A2, $ID_AD) OR c.issuer IN ($ID_A, $ID_A2, $ID_AD))"
A_CERTS=$(sql "SELECT c.item FROM certs c JOIN items i ON i.id = c.item WHERE i.del = 0 AND $of_a ORDER BY c.item" | tr '\n' ' ')
A_KEYS=$(sql "SELECT DISTINCT x.pkey FROM x509super x JOIN certs c ON c.item = x.item WHERE $of_a AND x.pkey > 0 ORDER BY x.pkey" | tr '\n' ' ')
A_REQS=$(sql "SELECT r.item FROM x509super r JOIN items i ON i.id = r.item WHERE i.type = 2 AND i.del = 0 AND r.key_hash IN (SELECT x.key_hash FROM x509super x JOIN certs c ON c.item = x.item WHERE $of_a) ORDER BY r.item" | tr '\n' ' ')
A_CRLS=$(sql "SELECT item FROM crls WHERE issuer IN ($ID_A, $ID_A2, $ID_AD) ORDER BY item" | tr '\n' ' ')
ORPHAN=$(sql "SELECT id FROM items WHERE name = 'orphan' AND type = 2")
B_LEAF=$(sql "SELECT id FROM items WHERE name = 'b-leaf' AND type = 3")
[ -n "$ORPHAN" ] && [ -n "$B_LEAF" ] && [ -n "$A_REQS" ] || die "the test objects are missing"
[ "$(for id in $DMG_CERTS; do echo " $A_CERTS " | grep -o " $id "; done | wc -l)" = 2 ] ||
    die "not two damaged certificates of ca-a: [$DMG_CERTS] in [$A_CERTS]"
DMG_LEAF=$(id_of dmg-leaf 3)
# imported last; it has the name of dmg-null
DMG_KEY=$(echo $DMG_CERTS | sed 's/.* //')
DMG_OID=$(id_of dmg-oid 3)
[ -n "$DMG_LEAF" ] && [ -n "$DMG_KEY" ] && [ -n "$DMG_OID" ] || die "damaged certificates not found by name"

# --- configuration ---------------------------------------------------------------
cc() { printf '{ "subject": "CN=%s", "issuer": "%s" }' "$1" "$CA1"; }
xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
    tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
    tls/client_ca "$(xs_str "$P/ca.pem")" tls/client_crl "$(xs_str "$P/ca.crl.pem")" \
    limits/keep_alive_max_count 100 \
    roles "[ $(xs_role ca-admin "\"client_certs\": [ $(cc admin) ]"),
             $(xs_role ca-admin "\"client_certs\": [ $(cc scoped) ]" '[ "ca-a" ]'),
             $(xs_role ca-admin "\"client_certs\": [ $(cc subscoped) ]" '[ "ca-c" ]'),
             $(xs_role ca-admin "\"client_certs\": [ $(cc bscoped) ]" '[ "ca-b" ]'),
             $(xs_role auditor "\"client_certs\": [ $(cc auditor) ]") ]" > "$WORK/xca-server.json" ||
    die "no configuration"

# --- requests ---------------------------------------------------------------------
# send <out> <cert> <method> <target> [<header>] [<JSON body>]: one request over
# TLS, the raw answer in <out>, its body in <out>.body
send() {
    {
        printf '%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n' "$3" "$4"
        [ -z "${5:-}" ] || printf '%s\r\n' "$5"
        [ -z "${6:-}" ] || printf 'Content-Type: application/json\r\nContent-Length: %d\r\n' "${#6}"
        printf '\r\n%s' "${6:-}"
    } | timeout 60 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" \
        -CAfile "$P/ca.pem" -cert "$P/$2.pem" -key "$P/$2.key" > "$1" 2> "$1.tls"
    # the body: everything after the empty line of the head
    awk 'b { print } /^\r?$/ { b = 1 }' "$1" > "$1.body"
}
get() { send "$1" "$2" GET "$3"; }
status() { head -1 "$1" 2> /dev/null | tr -d '\r' | cut -d' ' -f2; }
header() { grep -i "^$2:" "$1" | head -1 | cut -d: -f2- | tr -d ' \r'; }
code_is() { grep -q "\"code\": *\"$2\"" "$1"; }
# expect <label> <out> <status> [<code>]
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
# list_ids <body>: the ids of an item list, in order
list_ids() { grep -o '"id": *[0-9]*' "$1" | sed 's/.*: *//' | tr '\n' ' '; }
# same <label> <got> <want>: two space separated lists are equal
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

start read

# === A. every read with every CA =====================================================
# list <cert> <collection> <expected ids>: one list in one page, next null
list() {
    get "$R/l-$1-$2" "$1" "/v1/$2"
    expect "list $2 as $1" "$R/l-$1-$2" 200 || return 1
    same "list $2 as $1" "$(list_ids "$R/l-$1-$2.body")" "$3"
    grep -q '"next": *null' "$R/l-$1-$2.body" || fail "list $2 as $1: next is not null"
}
list admin keys "$ALL_KEYS"
list admin requests "$ALL_REQS"
list admin certificates "$ALL_CERTS"
list admin crls "$ALL_CRLS"
# paging of the certificates by 3: the pages joined are the list
after=0 pages=0 joined=""
while :; do
    get "$R/p-$pages" admin "/v1/certificates?limit=3&after=$after"
    expect "page $pages" "$R/p-$pages" 200 || break
    page=$(list_ids "$R/p-$pages.body")
    [ "$(echo $page | wc -w)" -le 3 ] || fail "page $pages: more than 3 items: $page"
    joined="$joined $page"
    pages=$((pages + 1))
    next=$(grep -o '"next": *[0-9]*' "$R/p-$((pages - 1)).body" | sed 's/.*: *//')
    [ -n "$next" ] || break
    after=$next
    [ "$pages" -lt 20 ] || { fail "paging does not end"; break; }
done
same "the pages joined" "$joined" "$ALL_CERTS"
[ "$pages" -ge 3 ] || fail "paging: $pages pages for $(echo $ALL_CERTS | wc -w) certificates by 3"
for q in "limit=0" "limit=1001" "limit=x" "after=-1" "after=9007199254740992"; do
    get "$R/bad-$q" admin "/v1/certificates?$q"
    expect "bad paging $q" "$R/bad-$q" 400 invalid_value
done
ok "A1 lists and keyset paging"
for id in $ALL_CERTS; do
    get "$R/g-$id" admin "/v1/certificates/$id"
    expect "certificate $id" "$R/g-$id" 200 &&
        { grep -q '"schema": *"urn:bxc-pki:schema:certificate:v1"' "$R/g-$id.body" ||
            fail "certificate $id: not a certificate document"; }
done
for id in $DMG_CERTS; do
    grep -q '"ca": *false' "$R/g-$id.body" || fail "damaged certificate $id: ca is not false"
done
get "$R/g-dmg-req" admin "/v1/requests/$DMG_REQ"
expect "request with an unreadable key" "$R/g-dmg-req" 200
grep -q "\"oid\": *\"$LONG_OID\"" "$R/g-$DMG_OID.body" || fail "the long OID is not complete or has more behind it"
for f in "$DMG_KEY" dmg-req; do
    tr -d ' \n' < "$R/g-$f.body" | grep -q '"public_key":{}' || fail "$f: an unreadable public key is not {}"
done
for id in $ALL_CRLS; do
    get "$R/g-$id" admin "/v1/crls/$id"
    expect "CRL $id" "$R/g-$id" 200
done
get "$R/g-none" admin /v1/certificates/999999
expect "missing object" "$R/g-none" 404 unknown_reference
get "$R/g-wrong" admin "/v1/keys/$B_LEAF"
expect "object of another collection" "$R/g-wrong" 404 wrong_object_type
get "$R/g-word" admin /v1/certificates/abc
expect "id that is no number" "$R/g-word" 404 unknown_reference
ok "A2 objects"
get "$R/prof" admin /v1/profiles
expect "profiles" "$R/prof" 200
for p in free-profile b-profile; do
    grep -q "\"id\": *\"$p\"" "$R/prof.body" || fail "profiles: no $p"
    get "$R/prof-$p" admin "/v1/profiles/$p"
    expect "profile $p" "$R/prof-$p" 200
done
get "$R/pol" admin /v1/policies
expect "policies" "$R/pol" 200
for p in free-policy b-policy; do
    grep -q "\"id\": *\"$p\"" "$R/pol.body" || fail "policies: no $p"
done
get "$R/prof-none" admin /v1/profiles/no-such-profile
expect "missing profile" "$R/prof-none" 404 document_not_found
get "$R/idx" admin /v1/export/index
expect "index" "$R/idx" 200 && { grep -q '"kind": *"index"' "$R/idx.body" || fail "index: kind"; }
n=$(grep -o '"serial"' "$R/idx.body" | wc -l)
[ "$n" = "$(echo $ALL_CERTS | wc -w)" ] || fail "index: $n entries for $(echo $ALL_CERTS | wc -w) certificates"
get "$R/hier" admin "/v1/export/index?hierarchy=true"
expect "hierarchy" "$R/hier" 200 && { grep -q '"kind": *"hierarchy"' "$R/hier.body" || fail "hierarchy: kind"; }
get "$R/idx-bad" admin "/v1/export/index?hierarchy=yes"
expect "hierarchy=yes" "$R/idx-bad" 400 invalid_value
get "$R/tok" admin /v1/tokens
expect "tokens" "$R/tok" 200 && { [ "$(tr -d ' \r\n' < "$R/tok.body")" = '[]' ] || fail "tokens: the server loads no library, but: $(cat "$R/tok.body")"; }
ok "A3 profiles, policies, index, tokens"

# === B. no private key material ========================================================
for id in $ALL_KEYS; do
    get "$R/k-$id" admin "/v1/keys/$id"
    expect "key $id" "$R/k-$id" 200 || continue
    if grep -qi 'PRIVATE KEY\|"private_key"\|"private_pem"' "$R/k-$id.body"; then
        fail "key $id: private key material in the answer"
    fi
done
for kt in $KEYTYPES; do
    grep -l "\"name\": *\"a-$kt\"" "$R"/k-*.body > /dev/null 2>&1 || fail "no key document of the key type $kt"
done
ok "B no private key material ($(echo $ALL_KEYS | wc -w) keys)"

# === C. the CA scope of a role limited to ca-a ==========================================
list scoped keys "$A_KEYS"
list scoped requests "$A_REQS"
list scoped certificates "$A_CERTS"
list scoped crls "$A_CRLS"
for id in $B_LEAF $ID_B $DMG_LEAF $DMG_KEY $ORPHAN; do
    coll=certificates
    [ "$id" = "$ORPHAN" ] && coll=requests
    get "$R/s-g-$id" scoped "/v1/$coll/$id"
    expect "scoped $coll $id (not of ca-a)" "$R/s-g-$id" 404 unknown_reference
done
for id in $A_CERTS; do
    get "$R/s-ga-$id" scoped "/v1/certificates/$id"
    expect "scoped certificate $id of ca-a" "$R/s-ga-$id" 200
done
get "$R/s-prof" scoped /v1/profiles
expect "scoped profiles" "$R/s-prof" 200 && {
    grep -q '"id": *"free-profile"' "$R/s-prof.body" || fail "scoped profiles: the unbound profile is missing"
    grep -q '"id": *"b-profile"' "$R/s-prof.body" && fail "scoped profiles: the profile of ca-b is listed"
}
get "$R/s-prof-b" scoped /v1/profiles/b-profile
expect "scoped profile of ca-b" "$R/s-prof-b" 404 document_not_found
get "$R/s-prof-f" scoped /v1/profiles/free-profile
expect "scoped unbound profile" "$R/s-prof-f" 200
get "$R/s-pol" scoped /v1/policies
expect "scoped policies" "$R/s-pol" 200 && {
    grep -q '"id": *"free-policy"' "$R/s-pol.body" || fail "scoped policies: the unbound policy is missing"
    grep -q '"id": *"b-policy"' "$R/s-pol.body" && fail "scoped policies: the policy of ca-b is listed"
}
get "$R/s-pol-b" scoped /v1/policies/b-policy
expect "scoped policy of ca-b" "$R/s-pol-b" 404 document_not_found
get "$R/s-idx" scoped /v1/export/index
expect "scoped index" "$R/s-idx" 200 && {
    n=$(grep -o '"serial"' "$R/s-idx.body" | wc -l)
    [ "$n" = "$(echo $A_CERTS | wc -w)" ] || fail "scoped index: $n entries, expected $(echo $A_CERTS | wc -w) of ca-a"
    grep -q 'CN=b-leaf' "$R/s-idx.body" && fail "scoped index: a certificate of ca-b"
}
get "$R/s-hier" scoped "/v1/export/index?hierarchy=true"
expect "scoped hierarchy" "$R/s-hier" 200 && { grep -q 'Scope CA B' "$R/s-hier.body" && fail "scoped hierarchy: ca-b"; }
get "$R/s-tok" scoped /v1/tokens
expect "scoped tokens" "$R/s-tok" 403 forbidden
get "$R/s-req-both" scoped "/v1/requests/$BOTH_REQ"
expect "scoped request of two CAs" "$R/s-req-both" 200 &&
    { grep -q '"certificate_count": *1\b' "$R/s-req-both.body" || fail "certificate_count for ca-a is not 1"; }
for n in orphan-nokey; do
    get "$R/s-$n" scoped "/v1/requests/$(id_of "$n" 2)"
    expect "scoped request $n" "$R/s-$n" 404 unknown_reference
done
# two keys with one hash: the row the database finds for ca-a is dropped after
# the comparison of the keys, in a list, in its pages and as an object; the
# same for a request whose key cannot be read
sql "UPDATE x509super SET key_hash = (SELECT key_hash FROM x509super WHERE item = $BOTH_REQ) WHERE item IN ($ORPHAN, $DMG_REQ)"
list scoped requests "$A_REQS"
after=0 joined=""
for _ in $(seq 1 20); do
    get "$R/s-p" scoped "/v1/requests?limit=1&after=$after"
    expect "scoped requests by 1" "$R/s-p" 200 || break
    joined="$joined $(list_ids "$R/s-p.body")"
    after=$(grep -o '"next": *[0-9]*' "$R/s-p.body" | sed 's/.*: *//')
    [ "$after" != "$ORPHAN" ] || fail "scoped requests by 1: next is a hidden request"
    [ -n "$after" ] || break
done
same "scoped requests by 1" "$joined" "$A_REQS"
get "$R/s-hash" scoped "/v1/requests/$ORPHAN"
expect "scoped request with the hash of another key" "$R/s-hash" 404 unknown_reference
get "$R/s-dmg-req" scoped "/v1/requests/$DMG_REQ"
expect "scoped request with an unreadable key" "$R/s-dmg-req" 404 unknown_reference
ok "C1 CA scope of ca-a, renewed CA and requests without a stored key"

# the issuer of ca-c is outside the scope
get "$R/c-ca" subscoped "/v1/certificates/$ID_C"
expect "ca-c" "$R/c-ca" 200 &&
    { grep -q '"issuer_item": *null' "$R/c-ca.body" || fail "ca-c: issuer_item names ca-b"; }
get "$R/c-ca-all" admin "/v1/certificates/$ID_C"
grep -q '"issuer_item": *{' "$R/c-ca-all.body" || fail "ca-c with every CA: no issuer_item"
get "$R/c-leaf" subscoped "/v1/certificates/$BOTH_C"
expect "certificate of ca-c" "$R/c-leaf" 200 &&
    { grep -q '"issuer_item": *{' "$R/c-leaf.body" || fail "certificate of ca-c: no issuer_item"; }
get "$R/c-hier" subscoped "/v1/export/index?hierarchy=true"
expect "hierarchy of ca-c" "$R/c-hier" 200 && {
    grep -q '"issuer": *null' "$R/c-hier.body" || fail "hierarchy of ca-c: no node without issuer"
    grep -q '"name": *"Scope CA C"' "$R/c-hier.body" || fail "hierarchy of ca-c: no node of ca-c"
    grep -q '"name": *"Scope CA B"' "$R/c-hier.body" && fail "hierarchy of ca-c names ca-b"
}
# count <who> <collection> <id> <member>
count() {
    get "$R/n-$1-$2" "$1" "/v1/$2/$3"
    grep -o "\"$4\": *[0-9]*" "$R/n-$1-$2.body" | sed 's/.*: *//'
}
same "certificate_count, every CA" "$(count admin requests "$BOTH_REQ" certificate_count)" 2
same "certificate_count, ca-c" "$(count subscoped requests "$BOTH_REQ" certificate_count)" 1
same "use_count, every CA" "$(count admin keys "$BOTH_KEY" use_count)" 3
same "use_count, ca-c" "$(count subscoped keys "$BOTH_KEY" use_count)" 2
# the comment of a request and a key names the CAs that signed the request
comment() {
    get "$R/m-$1-$2" "$1" "/v1/$2/$3"
    grep -o '"comment": *"[^"]*"' "$R/m-$1-$2.body"
}
comment admin requests "$BOTH_REQ" | grep -q 'Scope CA C' || fail "the comment of the request does not name ca-c"
for c in "requests $BOTH_REQ" "keys $BOTH_KEY"; do
    # shellcheck disable=SC2086
    same "comment of $c, ca-a" "$(comment scoped $c | sed 's/: */:/')" '"comment":""'
done
# signed is the stored value for every role
signed() {
    get "$R/z-$1" "$1" "/v1/requests/$2"
    grep -o '"signed": *[a-z]*' "$R/z-$1.body" | sed 's/.*: *//'
}
same "signed of a waiting request, ca-a" "$(signed scoped "$BOTH_REQ")" false
same "signed of a waiting request, every CA" "$(signed admin "$BOTH_REQ")" false
same "signed of a signed request, ca-a" "$(signed scoped "${A_REQS%% *}")" true
# crl_expiration is the nextUpdate of a CRL
crl_expiration() { grep -o '"crl_expiration": *[^,}]*' "$1" | sed 's/"crl_expiration": *//'; }
get "$R/x-all" admin "/v1/certificates/$ID_C"
case "$(crl_expiration "$R/x-all.body")" in '"'2*) ;; *) fail "crl_expiration of ca-c: $(crl_expiration "$R/x-all.body")" ;; esac
get "$R/x-b" bscoped "/v1/certificates/$ID_C"
expect "ca-c as its issuer" "$R/x-b" 200
same "crl_expiration of ca-c, ca-b" "$(crl_expiration "$R/x-b.body")" null
ok "C2 nothing of the issuer outside the scope"
# doc <who> <status> <path>
doc() {
    get "$R/doc" "$1" "/v1/$3"
    expect "$3 as $1" "$R/doc" "$2"
}
for d in profiles/c-profile profiles/issued-profile policies/c-policy policies/a-c; do
    doc subscoped 200 "$d"
    doc scoped 404 "$d"
done
doc scoped 200 policies/a_c
doc admin 200 profiles/gone-profile
doc scoped 404 profiles/gone-profile
# hidden <label> <out 1> <name 1> <out 2> <name 2>: the same answer but for the name
hidden() {
    [ "$(sed "s/$3/NAME/g" "$2.body")" = "$(sed "s/$5/NAME/g" "$4.body")" ] ||
        fail "$1: $(cat "$2.body") / $(cat "$4.body")"
}
get "$R/h-none" scoped /v1/profiles/no-profile
hidden "missing and hidden profile" "$R/h-none" no-profile "$R/s-prof-b" b-profile
for ca in "$ID_B" 999999 '"no such CA"'; do
    send "$R/w-$(echo "$ca" | tr -dc 'a-zA-Z0-9')" scoped POST /v1/crls "" "{ \"issuer\": $ca }"
done
expect "CRL of ca-b" "$R/w-$ID_B" 403 forbidden
hidden "unknown and foreign CA id" "$R/w-999999" - "$R/w-$ID_B" -
hidden "unknown and foreign CA name" "$R/w-nosuchCA" - "$R/w-$ID_B" -
# the renewed certificate of ca-a passes the CA check of a write
send "$R/w-a2" scoped POST /v1/crls "" "{ \"issuer\": $ID_A2 }"
expect "CRL of the renewed ca-a" "$R/w-a2" 501
# a read refused by the CA scope is an auth.denied; so is one for a missing
# object, else the time of the next request would tell them apart
denials() { sql "SELECT COUNT(*) FROM audit_log WHERE action = 'auth.denied' AND json_extract(CAST(params AS TEXT), '\$.reason') = '$3' AND error_code = 'forbidden' AND json_extract(CAST(params AS TEXT), '\$.$1') = $2"; }
get "$R/h-none" scoped /v1/certificates/999999
for c in "item_id $B_LEAF ca_scope" "name 'b-profile' ca_scope" \
    "item_id 999999 unknown_reference" "name 'no-profile' unknown_reference"; do
    # shellcheck disable=SC2086
    for _ in $(seq 1 60); do [ "$(denials $c)" -ge 1 ] && break; sleep 0.5; done
    # shellcheck disable=SC2086
    [ "$(denials $c)" -ge 1 ] || fail "no auth.denied for $c"
done
# an id the canonical JSON of the log cannot hold is no entry that gets lost
get "$R/h-big" scoped /v1/certificates/9007199254740992
expect "an id above 2^53 - 1" "$R/h-big" 404 unknown_reference
# the client chooses the name of a missing document: only its start is logged,
# with the length and the hash of all of it (BTD-351)
LONG=$(printf 'n%.0s' $(seq 1 1000))
get "$R/h-long" scoped "/v1/profiles/$LONG"
expect "a long name" "$R/h-long" 404 document_not_found
names() { sql "SELECT MAX(LENGTH(json_extract(CAST(params AS TEXT), '\$.name'))) FROM audit_log WHERE action = 'auth.denied' AND json_extract(CAST(params AS TEXT), '\$.name') LIKE 'nnn%[cut: 1000 bytes, sha256 %]'"; }
for _ in $(seq 1 60); do [ "$(names)" = 510 ] && break; sleep 0.5; done
[ "$(names)" = 510 ] || fail "the name of a missing document in auth.denied has $(names) characters, expected 510"
grep -q 'audit_entry_lost' "$WORK"/srv/*.err && fail "an auth.denied was lost: $(grep -h audit_entry_lost "$WORK"/srv/*.err)"
ok "C3 documents bound to a CA, one answer for hidden and missing"

# a table whose rows cannot all be read, as with a damaged page: SQLite gives
# the first rows and then an error. broken <table> <column> <key> <key value>:
# a view in the place of the table whose <column> fails in that row
broken() {
    cols=$(sql "SELECT group_concat(CASE name WHEN '$2' THEN 'CASE WHEN $3 = $4 THEN abs(-9223372036854775807 - ($3 > 0)) ELSE $2 END AS $2' ELSE name END, ', ') FROM pragma_table_info('$1')")
    out=$("$SQL_EXEC" "$DB" -c "BEGIN IMMEDIATE" -c "ALTER TABLE $1 RENAME TO $1_real" \
        -c "CREATE VIEW $1 AS SELECT $cols FROM $1_real" \
        -c "CREATE TRIGGER $1_stamp INSTEAD OF UPDATE ON $1 BEGIN SELECT 1; END" -c "COMMIT" 2>&1) ||
        die "view of $1: $out"
}
mended() {
    out=$("$SQL_EXEC" "$DB" -c "BEGIN IMMEDIATE" -c "DROP VIEW $1" \
        -c "ALTER TABLE $1_real RENAME TO $1" -c "COMMIT" 2>&1) || die "table $1: $out"
}
LAST_CERT=$(echo $ALL_CERTS | sed 's/.* //')
broken items del id "$LAST_CERT"
get "$R/e-list" admin /v1/certificates
expect "list with an unreadable row" "$R/e-list" 500 database_error
mended items
broken certs item item "$LAST_CERT"
for q in "" "?hierarchy=true"; do
    get "$R/e-idx" admin "/v1/export/index$q"
    expect "index$q with an unreadable row" "$R/e-idx" 500 database_error
done
mended certs
# the row that binds gone-profile: without it scoped would see the profile
broken issued_profiles profile item 999998
get "$R/e-prof" scoped /v1/profiles/gone-profile
expect "a binding that cannot be read" "$R/e-prof" 500 database_error
mended issued_profiles
list admin certificates "$ALL_CERTS"
get "$R/e-prof" scoped /v1/profiles/gone-profile
expect "the binding is read again" "$R/e-prof" 404 document_not_found
ok "C4 an error while the rows are read is no short list"

# a damaged revocation row: no index; the role with a CA scope learns
# neither the CA nor the serial of the row, which may be another's (BTD-372)
sql "INSERT INTO revocations (caId, serial) VALUES (999999, 'ZZFOREIGN')"
for q in "" "?hierarchy=true"; do
    get "$R/d-idx" admin "/v1/export/index$q"
    expect "index$q with a damaged revocation row" "$R/d-idx" 500 database_damaged
    grep -q ZZFOREIGN "$R/d-idx.body" || fail "index$q: admin is not told the row"
    get "$R/d-sidx" scoped "/v1/export/index$q"
    expect "scoped index$q with a damaged revocation row" "$R/d-sidx" 500 database_damaged
    grep -q 'ZZFOREIGN\|999999' "$R/d-sidx.body" && fail "scoped index$q names the row"
done
sql "DELETE FROM revocations WHERE serial = 'ZZFOREIGN'"
ok "C5 no index while a revocation row is damaged"

# === D. the audit log ===================================================================
cli_db() {
    cp "$DB" "$WORK/$1.xdb" || die "copy of the database"
    printf '%s' "$WORK/$1.xdb"
}
get "$R/verify" auditor /v1/audit/verify
expect "audit verify" "$R/verify" 200
copy=$(cli_db verify)
QT_QPA_PLATFORM=offscreen "$XCA" --no-gui --database="$copy" $PW --audit-verify \
    > "$WORK/verify-cli.json" 2> "$WORK/verify-cli.err"
# the CLI writes one line with a newline, the server the same bytes
printf '%s\n' "$(cat "$R/verify.body")" | cmp -s - "$WORK/verify-cli.json" ||
    fail "audit verify differs from xca --audit-verify: $(cat "$R/verify.body") / $(cat "$WORK/verify-cli.json")"
grep -q '"ok":true' "$R/verify.body" || fail "audit verify: not ok: $(cat "$R/verify.body")"
ok "D1 /audit/verify is the report of --audit-verify"

checkpoints() { sql "SELECT COUNT(*) FROM audit_log WHERE action = 'audit.checkpoint'"; }
# (the server signs one by itself every 100 entries; the requests before this
# one are the same in every run and do not end there)
cp_before=$(checkpoints)
get "$R/export" auditor /v1/audit
expect "audit export" "$R/export" 200
case "$(header "$R/export" content-type)" in application/x-ndjson*) ;; *) fail "audit export: content type $(header "$R/export" content-type)" ;; esac
unanchored=$(header "$R/export" x-unanchored-entries)
[ -n "$unanchored" ] && [ "$unanchored" -ge 1 ] 2> /dev/null ||
    fail "audit export: X-Unanchored-Entries '$unanchored'"
[ "$(checkpoints)" = "$cp_before" ] || fail "audit export signed a checkpoint"
lines=$(wc -l < "$R/export.body")
copy=$(cli_db export)
QT_QPA_PLATFORM=offscreen "$XCA" --no-gui --database="$copy" $PW --audit-export="$WORK/export-cli.jsonl" \
    > "$WORK/export-cli.out" 2>&1 || fail "xca --audit-export: $(cat "$WORK/export-cli.out")"
# the CLI export: the server's lines, then audit.export and its own checkpoint
head -n "$lines" "$WORK/export-cli.jsonl" | cmp -s - "$R/export.body" ||
    fail "audit export: the $lines lines differ from xca --audit-export"
last=$(tail -1 "$R/export.body" | grep -o '"seq":[0-9]*' | cut -d: -f2)
get "$R/export-after" auditor "/v1/audit?after=$((last - 2))"
expect "audit export after" "$R/export-after" 200
n=$(wc -l < "$R/export-after.body")
# the last two of the first export, its audit.export and the auth.login of the connection
[ "$n" -ge 3 ] || fail "audit export after $((last - 2)): $n lines"
grep -q "\"seq\":$((last - 2))," "$R/export-after.body" && fail "audit export after: the entry after itself"
for q in after=x after=9007199254740992 limit=0 limit=9; do
    get "$R/export-bad" auditor "/v1/audit?$q"
    expect "audit export $q" "$R/export-bad" 400 invalid_value
done
exports() { sql "SELECT COUNT(*) FROM audit_log WHERE action = 'audit.export' AND channel = 'rest'"; }
[ "$(exports)" = 2 ] || fail "audit.export entries: $(exports), expected 2"
send "$R/export-head" auditor HEAD /v1/audit
expect "HEAD of the audit export" "$R/export-head" 405
[ "$(header "$R/export-head" allow)" = GET ] || fail "HEAD of the audit export: Allow '$(header "$R/export-head" allow)'"
[ "$(exports)" = 2 ] || fail "HEAD of the audit export wrote an audit.export"
send "$R/export-range" auditor GET "/v1/audit?after=1&limit=10" "Range: bytes=0-9"
expect "audit export with Range" "$R/export-range" 200
sed -n 2,11p "$R/export.body" | cmp -s - "$R/export-range.body" ||
    fail "audit export after=1 limit=10: $(cat "$R/export-range.body")"
[ "$(header "$R/export-range" x-unanchored-entries)" -ge "$unanchored" ] 2> /dev/null ||
    fail "a part of the export: X-Unanchored-Entries $(header "$R/export-range" x-unanchored-entries)"
# a log longer than one part: 1000 entries by default, X-Next-After names the
# after of the next part, the last part has none
[ -z "$(header "$R/export" x-next-after)" ] || fail "audit export of the whole log: X-Next-After"
[ "$(header "$R/export-range" x-next-after)" = 11 ] ||
    fail "audit export after=1 limit=10: X-Next-After '$(header "$R/export-range" x-next-after)'"
sql "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1200) INSERT INTO audit_log (seq, created, actor, channel, action, object_type, object_id, params, result, error_code, prev_hash, hash) SELECT (SELECT MAX(seq) FROM audit_log) + i, '2026-01-01T00:00:00Z', 'filler', 'cli', 'object.create', 'key', '1', '{}', 'success', '', '00', '00' FROM n"
get "$R/part-1" auditor /v1/audit
expect "first part" "$R/part-1" 200
[ "$(wc -l < "$R/part-1.body")" = 1000 ] || fail "first part: $(wc -l < "$R/part-1.body") entries, expected 1000"
next=$(header "$R/part-1" x-next-after)
[ "$next" = 1000 ] || fail "first part: X-Next-After '$next'"
get "$R/part-2" auditor "/v1/audit?after=${next:-0}&limit=10000"
expect "second part" "$R/part-2" 200
[ -z "$(header "$R/part-2" x-next-after)" ] || fail "last part: X-Next-After $(header "$R/part-2" x-next-after)"
same "the parts joined" "$(cat "$R/part-1.body" "$R/part-2.body" | grep -o '^.*"seq":[0-9]*' | grep -o '[0-9]*$' | awk 'NR != $1 { print "gap at", NR; exit } END { print "end" }')" end
get "$R/export-bad" auditor "/v1/audit?limit=10001"
expect "audit export limit=10001" "$R/export-bad" 400 invalid_value
# a client that is gone without close_notify is no refused handshake
# (one per protocol); a real refusal after it marks that the server has
# noticed the end of the connection
refused() { sql "SELECT COUNT(*) FROM audit_log WHERE action = 'auth.denied' AND error_code = 'tls_handshake_failed'"; }
mkfifo "$WORK/gone"
marks=0
for proto in tls1_2 tls1_3; do
    "$OPENSSL" s_client -quiet "-$proto" -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" \
        -cert "$P/auditor.pem" -key "$P/auditor.key" < "$WORK/gone" > "$R/gone-$proto" 2> /dev/null &
    gone=$!
    exec 3> "$WORK/gone"
    printf 'GET /v1/audit/verify HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n' >&3
    for _ in $(seq 1 60); do grep -q '"ok"' "$R/gone-$proto" && break; sleep 0.5; done
    grep -q '"ok"' "$R/gone-$proto" || fail "$proto: no answer before the client goes"
    kill -KILL "$gone"
    wait "$gone" 2> /dev/null
    exec 3>&-
    sleep 2
    timeout 20 "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" < /dev/null > /dev/null 2>&1
    marks=$((marks + 1))
    for _ in $(seq 1 60); do [ "$(refused)" -ge "$marks" ] && break; sleep 0.5; done
    [ "$(refused)" = "$marks" ] || fail "$proto: $(refused) refused handshakes, expected $marks"
done
# (the checkpoint and its key, written by themselves, never carry it)
n=$(sql "SELECT COUNT(*) FROM audit_log WHERE actor LIKE 'cert:%' AND action NOT IN ('audit.checkpoint', 'audit.key_create') AND json_extract(CAST(params AS TEXT), '\$.db_unlock_verified') IS NOT 1")
[ "$n" = 0 ] || fail "$n entries of clients without db_unlock_verified"
# an entry that no export can write
sql "INSERT INTO audit_log (seq, created, actor, channel, action, object_type, object_id, params, result, error_code, prev_hash, hash) SELECT seq + 1, created, actor, channel, action, object_type, object_id, '{\"count\":1.5}', result, error_code, prev_hash, hash FROM audit_log ORDER BY seq DESC LIMIT 1"
get "$R/export-broken" auditor "/v1/audit?limit=10000"
expect "audit export of a broken entry" "$R/export-broken" 500
n=$(sql "SELECT COUNT(*) FROM audit_log WHERE action = 'audit.export' AND result = 'failure' AND error_code <> ''")
[ "$n" = 1 ] || fail "failed audit export: $n entries"
stop read
n=$(sql "SELECT COUNT(*) FROM audit_log WHERE action = 'audit.export' AND channel = 'rest' AND json_extract(CAST(params AS TEXT), '\$.count') > 0 AND json_extract(CAST(params AS TEXT), '\$.last_seq') >= json_extract(CAST(params AS TEXT), '\$.first_seq')")
[ "$n" = 5 ] || fail "audit.export entries: $n, expected 5"
n=$(sql "SELECT COUNT(*) FROM audit_log WHERE action = 'audit.export' AND json_extract(CAST(params AS TEXT), '\$.count') = $lines AND json_extract(CAST(params AS TEXT), '\$.after') = 0")
[ "$n" = 1 ] || fail "audit.export of the whole log: count $lines expected"
ok "D2 /audit is the export of --audit-export, audited, nothing signed"

# === E. the database worker is busy ======================================================
xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
    tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
    tls/client_ca "$(xs_str "$P/ca.pem")" tls/client_crl "$(xs_str "$P/ca.crl.pem")" \
    limits/job_timeout_s 3 limits/worker_threads 3 limits/queue_max 8 \
    roles "[ $(xs_role ca-admin "\"client_certs\": [ $(cc admin) ]"),
             $(xs_role auditor "\"client_certs\": [ $(cc auditor) ]") ]" > "$WORK/xca-server.json" ||
    die "no configuration"
start busy
before=$(exports)
marks=$(refused)
# The kept connection: its first request only logs in and reads the status, so
# that the export below waits for the worker. On a loaded host even that can
# take longer than the job timeout; the 503 closes the connection, so a new one
# is tried, for at most 20 s (BTD-373)
t0=$(date +%s)
n=0
while :; do
    n=$((n + 1))
    {
        printf 'GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'
        until [ -f "$WORK/held$n" ]; do sleep 0.1; done
        sleep 1
        printf 'GET /v1/audit?limit=10 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
    } | timeout 60 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" \
        -cert "$P/auditor.pem" -key "$P/auditor.key" > "$R/late" 2> /dev/null &
    late=$!
    for _ in $(seq 1 60); do grep -q '"database"\|"code"' "$R/late" && break; sleep 0.5; done
    code_is "$R/late" job_timeout && [ $(($(date +%s) - t0)) -lt 20 ] || break
    : > "$WORK/held$n"
    wait "$late"
done
expect "first answer on the kept connection" "$R/late" 200
# held for less than the 10 s that the worker waits for the lock, and for more
# than the job timeout
"$SQL_EXEC" "$DB" -c "BEGIN IMMEDIATE" --sleep 8 -c "COMMIT" > "$WORK/hold.out" 2>&1 &
hold=$!
sleep 0.5
# twelve without a certificate: more than there are worker threads and places
# in the job queue
nocerts=""
for i in $(seq 1 12); do
    timeout 20 "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" \
        < /dev/null > "$R/nocert$i" 2>&1 &
    nocerts="$nocerts $!"
done
# shellcheck disable=SC2086
wait $nocerts
: > "$WORK/held$n"
t0=$(date +%s)
get "$R/busy-health" admin /v1/health
expect "health while the database is held" "$R/busy-health" 200
[ $(($(date +%s) - t0)) -lt 5 ] || fail "refused handshakes held the worker threads: $(($(date +%s) - t0)) s"
get "$R/busy-login" admin /v1/status
expect "login while the database is held" "$R/busy-login" 503 job_timeout
wait "$late" "$hold"
grep -q '"job_timeout"' "$R/late" || fail "export while the database is held: $(tail -c 300 "$R/late")"
# the worker still writes the entries of the refused handshakes, on a loaded
# host for longer than the job timeout: ask again, for at most 20 s (BTD-373)
t0=$(date +%s)
while get "$R/after" admin /v1/status; [ "$(status "$R/after")" = 503 ] &&
    code_is "$R/after" job_timeout && [ $(($(date +%s) - t0)) -lt 20 ]; do
    sleep 0.5
done
expect "after the database is free" "$R/after" 200
[ "$(exports)" = "$before" ] || fail "an export was done although its client had got 503"
grep -q 'audit_entry_delayed' "$WORK/srv/busy.err" || fail "no audit_entry_delayed: $(cat "$WORK/srv/busy.err")"
grep -q 'audit_entry_lost' "$WORK/srv/busy.err" && fail "an entry that came late was reported as lost"
# the places of the queued entries are free again
nocert() { timeout 20 "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" < /dev/null > /dev/null 2>&1; }
before=$(refused)
nocert
for _ in $(seq 1 60); do [ "$(refused)" -gt "$before" ] && break; sleep 0.5; done
stop busy
# a stop waits for the queued entries: the database is held once more, and the
# new server has no summary whose entry would wait instead
start stopped
"$SQL_EXEC" "$DB" -c "BEGIN IMMEDIATE" --sleep 3 -c "COMMIT" > "$WORK/hold.out" 2>&1 &
hold=$!
sleep 0.5
nocert
nocert
sleep 1
stop stopped
wait "$hold"
[ "$(refused)" = $((before + 3)) ] || fail "refusals after the busy time and at the stop: $(($(refused) - before)) entries, expected 3"
marks=$((marks + 3))
# every refusal is an entry of its own or counted in the summary
single=$(($(refused) - marks))
held=$(sql "SELECT COALESCE(SUM(json_extract(CAST(params AS TEXT), '\$.suppressed')), 0) FROM audit_log WHERE action = 'auth.denied' AND error_code = 'rate_limited_total'")
[ $((single + held)) = 12 ] || fail "refused handshakes: $single entries and $held counted, expected 12"
[ "$held" -gt 0 ] || fail "refused handshakes: none counted, the job queue was not kept free"
ok "E the database worker is busy"


# === F. threads that wait for the database, and a reload before a read ===================
# the server closes a connection that is idle for 5 s: a write to it is a failed
# check, not the end of the shell
trap '' PIPE
# open <n> <cert>: a kept connection that has its auth.login; say <n> <target>: a
# request on it; hangup <n>
open() {
    t_open=$(date +%s)
    while :; do
        rm -f "$WORK/pipe$1" "$R/open$1"
        mkfifo "$WORK/pipe$1"
        timeout 90 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" \
            -cert "$P/$2.pem" -key "$P/$2.key" < "$WORK/pipe$1" > "$R/open$1" 2> /dev/null &
        eval "open$1=\$!"
        eval "exec $1> \"$WORK/pipe$1\""
        say "$1" /v1/status
        for _ in $(seq 1 60); do grep -q '"database"\|"code"' "$R/open$1" && break; sleep 0.5; done
        grep -q '"database"' "$R/open$1" && return
        # longer than the job timeout on a loaded host: a new connection, for at
        # most 20 s (BTD-373)
        code_is "$R/open$1" job_timeout && [ $(($(date +%s) - t_open)) -lt 20 ] || break
        hangup "$1"
    done
    fail "no first answer on connection $1: $(cat "$R/open$1")"
}
say() { printf 'GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n' "$2" >&"$1"; }
hangup() {
    eval "exec $1>&-"
    eval "kill \$open$1" 2> /dev/null
    eval "wait \$open$1" 2> /dev/null
}
# hold <seconds>: the database is locked when it returns
hold() {
    "$SQL_EXEC" "$DB" -c "BEGIN IMMEDIATE" -c "SELECT 'locked'" --sleep "$1" -c "COMMIT" > "$WORK/hold.out" 2>&1 &
    hold=$!
    for _ in $(seq 1 100); do grep -q locked "$WORK/hold.out" && return; sleep 0.1; done
    fail "the database is not locked: $(cat "$WORK/hold.out")"
}
# conf <job timeout> <role of admin>
conf() {
    xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
        tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
        tls/client_ca "$(xs_str "$P/ca.pem")" tls/client_crl "$(xs_str "$P/ca.crl.pem")" \
        limits/job_timeout_s "$1" limits/worker_threads 4 \
        roles "[ $(xs_role "$2" "\"client_certs\": [ $(cc admin) ]"),
                 $(xs_role auditor "\"client_certs\": [ $(cc auditor) ]") ]" > "$WORK/xca-server.json" ||
        die "no configuration"
}
conf 20 ca-admin
start places
# the lock is waited for at most 10 s
hold 7
# four threads: three for requests, two of them for one client
jobs=""
for i in $(seq 1 8); do
    get "$R/place$i" auditor /v1/status &
    jobs="$jobs $!"
done
# a second client takes the last share of the requests, not the last thread
for i in 9 10; do
    get "$R/place$i" admin /v1/status &
    jobs="$jobs $!"
done
sleep 3
t0=$(date +%s)
get "$R/place-health" admin /v1/health
expect "health while reads wait" "$R/place-health" 200
[ $(($(date +%s) - t0)) -le 2 ] || fail "waiting reads held every thread: health after $(($(date +%s) - t0)) s"
get "$R/place-admin" admin /v1/status
expect "another client has a thread" "$R/place-admin" 200
# shellcheck disable=SC2086
wait $jobs "$hold"
for i in $(seq 1 10); do expect "read $i after the wait" "$R/place$i" 200; done
ok "F1 one client leaves threads to the others"

# two exports of a client have a thread, two wait for their share: these are
# not done when the client has gone meanwhile
before=$(exports)
for i in 4 5 6 7; do open "$i" auditor; done
hold 6
for i in 4 5 6 7; do say "$i" "/v1/audit?limit=10"; done
sleep 2
for i in 4 5 6 7; do hangup "$i"; done
wait "$hold"
# its share is free after them
get "$R/gone-after" auditor /v1/status
expect "after the client has gone" "$R/gone-after" 200
[ "$(exports)" = $((before + 2)) ] ||
    fail "$(($(exports) - before)) of 4 exports done for a client that has gone, expected 2"
ok "F1a a waiting request of a client that has gone"

# one verification of the whole log at a time
open 4 auditor
open 5 auditor
hold 6
get "$R/verify-block" admin /v1/status &
block=$!
sleep 1
say 4 /v1/audit/verify
sleep 0.5
say 5 /v1/audit/verify
for _ in $(seq 1 20); do grep -q 'verification' "$R/open5" && break; sleep 0.1; done
grep -q 'Another verification' "$R/open5" || fail "a second verification was not refused: $(tail -c 300 "$R/open5")"
wait "$block" "$hold"
for _ in $(seq 1 60); do grep -q '"entries"' "$R/open4" && break; sleep 0.5; done
get "$R/verify-again" auditor /v1/audit/verify
expect "a verification after the first one" "$R/verify-again" 200
hangup 4
hangup 5
stop places
# an export that has started when its caller gives up records that
conf 4 ca-admin
start giveup
open 4 auditor
given_up() { sql "SELECT COUNT(*) FROM audit_log WHERE action = 'audit.export' AND result = 'failure' AND error_code = 'job_timeout'"; }
hold 7
say 4 "/v1/audit?limit=10"
wait "$hold"
for _ in $(seq 1 60); do [ "$(given_up)" -ge 1 ] && break; sleep 0.5; done
[ "$(given_up)" = 1 ] || fail "$(given_up) exports recorded as given up, expected 1"
grep -q '"job_timeout"' "$R/open4" || fail "export with a held database: $(tail -c 300 "$R/open4")"
hangup 4
# two have a thread, two get it after the job timeout, and the last two have
# waited for longer than that
hold 7
jobs=""
for i in $(seq 1 6); do
    get "$R/wait$i" auditor /v1/status &
    jobs="$jobs $!"
done
# shellcheck disable=SC2086
wait $jobs "$hold"
full=0
for i in $(seq 1 6); do
    code_is "$R/wait$i" queue_full || continue
    full=$((full + 1))
    [ "$(header "$R/wait$i" retry-after)" = 1 ] || fail "queue_full without Retry-After"
done
[ "$full" -ge 2 ] || fail "$full of 6 requests that waited too long got queue_full, expected 2 or more"
stop giveup
ok "F2 one verification at a time"

# a read that waited behind a reload has the rights of the new configuration
conf 20 auditor
start reload
# read at the SIGHUP; written now, for the idle time of the connection
conf 20 ca-admin
open 4 admin
hold 6
kill -HUP "$PID"
sleep 1
say 4 /v1/audit/verify
wait "$hold"
for _ in $(seq 1 60); do grep -q '"forbidden"\|"entries"' "$R/open4" && break; sleep 0.5; done
grep -q '"forbidden"' "$R/open4" || fail "a read behind a reload ran with the old role: $(tail -c 300 "$R/open4")"
hangup 4
stop reload
ok "F3 a read behind a reload"

[ "$fails" -eq 0 ] || { log "FAIL: $fails check(s)"; exit 1; }
log "ok: xca-server read resources"
