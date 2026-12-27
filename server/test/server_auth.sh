#!/bin/sh
# xca-server authentication, roles and access rules (BTD-155), against a real
# database with two bootstrap CAs (ca-a, ca-b) and mTLS:
#  A. auth.api_keys false (the default): no client certificate, a certificate of
#     a foreign CA and a TLS 1.1 client get no HTTP answer, and auth.denied
#     names the peer address and the reason; a certificate with a role passes
#     (status 200, a stub 501), one without a role, the same subject under a
#     second trusted client CA and a wrong sha256 pin get 403 + auth.denied;
#     every operation of roles.json x every role is 403 or 501 (200 for the
#     real handlers getStatus, reloadConfiguration and the reads of BTD-156,
#     404 for a read of an object that does not exist), never another 2xx; an
#     unknown path is 404, another method 405; a role with cas [ca-a] gets 403
#     for an operation that names ca-b and 501 for ca-a; auth.login is written
#     once per connection and identity (keep-alive); the TLS protocol and
#     cipher are recorded
#  B. auth.api_keys true, encrypted server key with tls.key_password: no
#     certificate and no key, a wrong key and a key in the query string are 401;
#     the right key (env: and file:) passes as apikey:<id>; certificates still
#     work and a foreign certificate still gets no answer
#  C. a key shorter than 32 bytes and a wrong tls.key_password refuse the start
#     (exit 2, invalid_config with the JSON pointer)
#  D. rate limit: more refusals than auth.denied_per_minute from one peer give
#     exactly denied_per_minute single entries and one summary entry with the
#     number left out (written at the stop at the latest)
#  E. POST /v1/reload (ca_admin only) re-reads the roles, an invalid file
#     changes nothing; one config.reload entry each
#  G. revocation (BTD-313), tls.client_crl with one CRL per client CA: a
#     revoked client certificate gets no answer (TLS alert certificate
#     revoked) and auth.denied with reason revoked, a valid one passes;
#     server.start names crl_next_update; POST /v1/reload takes a new CRL
#     (the formerly valid certificate is then refused) and keeps the old
#     one for an invalid file; the start is refused (exit 2, invalid_config
#     /tls/client_crl) for an expired CRL, a client CA without CRL, a CRL
#     of a foreign CA and a file that holds no CRL; the further cases are
#     in server_crl.sh
#  F. no key value in the server's output or the audit export; xca
#     --audit-verify is ok
# BTD-311, BTD-312, BTD-314:
#  A8. a role limited to ca-a (cas [ca-a]) sees only ca-a in GET /v1/status
#     (its CA certificate, the certificates it issued, their keys and CRLs;
#     no counters that belong to no CA), a role with cas ["*"] sees both CAs;
#     every other read without a CA in the request is 403 for it until its
#     handler filters by CA (reason ca_scope_unfiltered); the table test runs
#     the limited role over every operation with ca-b as the CA
#  D3. a certificate with 700 RDNs writes an entry of bounded size, and two of
#     them that differ at the end stay different (BTD-351)
#  D2. auth.denied_total_per_minute caps the single entries of all peers;
#     what it holds back is one summary entry rate_limited_total (peer "*")
# Environment: SERVER, BXC_PKI, XCA, SQL_EXEC, OPENSSL, WORK, ROLES_TSV (the
# operation table of server/roles.json, made by CMake), CMAKE and
# SERVER_TEST_DIR (the base config, BTD-320). POSIX sh (dash).

set -u
for v in SERVER BXC_PKI XCA SQL_EXEC OPENSSL WORK ROLES_TSV CMAKE SERVER_TEST_DIR; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || { echo "FAIL: $v is not set" >&2; exit 1; }
done
[ -x "$SERVER" ] || { echo "FAIL: xca-server not built: $SERVER" >&2; exit 1; }
[ -s "$ROLES_TSV" ] || { echo "FAIL: no operation table: $ROLES_TSV" >&2; exit 1; }

rm -rf "$WORK"
mkdir -p "$WORK/home" "$WORK/pki" "$WORK/srv" "$WORK/r"
export HOME="$WORK/home"
unset QT_QPA_PLATFORM
cd "$WORK" || exit 1
P="$WORK/pki"
R="$WORK/r"
DB="$WORK/auth.xdb"
export XCA_SERVER_DB_PASSWORD="Server-Db-Pw-155"
BASE=$((21000 + $$ % 990))
PORT=$BASE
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

# --- the test PKI -------------------------------------------------------------
o() { "$OPENSSL" "$@" > /dev/null 2>&1 || die "openssl $1 failed"; }
newca() {
    o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$1.key" \
        -out "$P/$1.pem" -subj "/CN=$2" -days 2
}
# leaf <name> <CN> <issuing ca> <ext>
leaf() {
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$1.key" \
        -out "$P/$1.csr" -subj "/CN=$2"
    o x509 -req -in "$P/$1.csr" -CA "$P/$3.pem" -CAkey "$P/$3.key" -CAcreateserial \
        -out "$P/$1.pem" -days 2 -extfile "$P/$4.ext"
}
fp() {
    "$OPENSSL" x509 -in "$P/$1.pem" -noout -fingerprint -sha256 | cut -d= -f2 |
        tr -d : | tr 'A-F' 'a-f'
}
newca ca "xca-server test CA"
newca ca2 "second client CA"
newca other "foreign CA"
cat "$P/ca.pem" "$P/ca2.pem" > "$P/clients.pem"
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$P/server.ext"
printf 'extendedKeyUsage=clientAuth\n' > "$P/client.ext"
leaf server server ca server
for n in reader ra admin auditor norole pinned pinok scoped keepalive; do
    leaf "$n" "$n" ca client
done
leaf twin admin ca2 client
leaf foreign foreign other client
leaf revoked revoked ca client
leaf rvalid rvalid ca client
. "$SERVER_TEST_DIR/config/lib.sh"
# the CRLs in use unless a section sets CRLFILE: none revoked
xs_crl "$P" ca "$P/ca-crl.pem"
xs_crl "$P" ca2 "$P/ca2-crl.pem"
cat "$P/ca-crl.pem" "$P/ca2-crl.pem" > "$P/clients-crl.pem"
CRLFILE="$P/clients-crl.pem"
# withcrl <crl file> <config arguments>: config with another tls.client_crl
withcrl() {
    CRLFILE=$1
    shift
    config "$@"
    CRLFILE="$P/clients-crl.pem"
}
CA1="CN=xca-server test CA"
export XCA_TEST_TLS_KEY_PW="Tls-Key-Pw-155-0123"
export XCA_TEST_TLS_KEY_WRONG="Not-The-Tls-Key-Pw-1"
o pkey -in "$P/server.key" -out "$P/server-enc.key" -aes256 -passout env:XCA_TEST_TLS_KEY_PW

# --- the database: two CAs of a bootstrap file ----------------------------------
cat > "$WORK/bootstrap.json" <<EOF
{ "schema": "urn:bxc-pki:schema:bootstrap:v1",
  "database": { "type": "sqlite", "path": "$DB", "password": "env:XCA_SERVER_DB_PASSWORD" },
  "cas": [ { "id": "ca-a", "cn": "Scope CA A", "key": "ec-p256", "validity": "P1Y" },
           { "id": "ca-b", "cn": "Scope CA B", "key": "ec-p256", "validity": "P1Y" } ] }
EOF
"$BXC_PKI" bootstrap --file "$WORK/bootstrap.json" --db "$DB" > "$WORK/bootstrap.out" \
    2> "$WORK/bootstrap.err" || die "bxc-pki bootstrap failed: $(cat "$WORK/bootstrap.err")"
item() {
    "$SQL_EXEC" "$DB" -c "SELECT json_extract(value, '\$.item') FROM settings WHERE key_ LIKE 'bootstrap_%' AND json_extract(value, '\$.bootstrap_id') = '$1'"
}
ID_A=$(item ca-a)
ID_B=$(item ca-b)
[ -n "$ID_A" ] && [ -n "$ID_B" ] || die "no item ids of the bootstrap CAs: '$ID_A' '$ID_B'"

# --- keys -----------------------------------------------------------------------
KEY_READER=$("$OPENSSL" rand -hex 20)            # 40 bytes
KEY_ADMIN=$("$OPENSSL" rand -hex 24)             # 48 bytes
KEY_WRONG=$("$OPENSSL" rand -hex 20)
KEY_SHORT=$("$OPENSSL" rand -hex 16 | cut -c1-31) # 31 bytes
export XCA_TEST_READER_KEY="$KEY_READER"
export XCA_TEST_SHORT_KEY="$KEY_SHORT"
printf '%s\n' "$KEY_ADMIN" > "$WORK/admin-api.key"

# --- configuration ---------------------------------------------------------------
# the bound of the peer table and the total cap of auth.denied (BTD-314); D2
# lowers the total cap
PEERS_MAX=1024
TOTAL_MAX=100000
# the base config of the server tests with this test's members (BTD-320)
. "$SERVER_TEST_DIR/config/lib.sh"
# config <port> <api_keys> <denied_per_minute> <roles JSON> [<tls key> <key_password>]
config() {
    port=$1 keys=$2 denied=$3 roles=$4
    if [ $# -ge 6 ]; then
        set -- tls/key "$(xs_str "$5")" tls/key_password "$(xs_str "$6")"
    else
        set -- tls/key "$(xs_str "$P/server.key")"
    fi
    xs_config listen/port "$port" database/path "$(xs_str "$DB")" \
        tls/cert "$(xs_str "$P/server.pem")" tls/client_ca "$(xs_str "$P/clients.pem")" \
        tls/client_crl "$(xs_str "$CRLFILE")" "$@" \
        auth/api_keys "$keys" auth/denied_per_minute "$denied" \
        auth/denied_peers_max "$PEERS_MAX" auth/denied_total_per_minute "$TOTAL_MAX" \
        roles "$roles"
}
cc() { printf '{ "subject": "CN=%s", "issuer": "%s" }' "$1" "$CA1"; }
ROLES_A="[
  $(xs_role reader "\"client_certs\": [ $(cc reader), $(cc keepalive) ]"),
  $(xs_role ra-operator "\"client_certs\": [ $(cc ra) ]"),
  $(xs_role ca-admin "\"client_certs\": [ $(cc admin),
      { \"subject\": \"CN=pinned\", \"issuer\": \"$CA1\", \"sha256\": \"$(printf '%064d' 0)\" },
      { \"subject\": \"CN=pinok\", \"issuer\": \"$CA1\", \"sha256\": \"$(fp pinok)\" } ]"),
  $(xs_role auditor "\"client_certs\": [ $(cc auditor) ]"),
  $(xs_role ca-admin "\"client_certs\": [ $(cc scoped) ]" '[ "ca-a" ]')
]"

# --- requests ---------------------------------------------------------------------
# send <out> <cert name or ""> <method> <target> [<body> [<header line>]]:
# one request over TLS, the raw answer in <out>
send() {
    out=$1; cert=$2; method=$3; target=$4; body=${5:-}; hdr=${6:-}
    auth=""
    [ -n "$cert" ] && auth="-cert $P/$cert.pem -key $P/$cert.key"
    {
        printf '%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n' "$method" "$target"
        printf 'Content-Type: application/json\r\nContent-Length: %s\r\n' "${#body}"
        [ -n "$hdr" ] && printf '%s\r\n' "$hdr"
        printf '\r\n%s' "$body"
    } | {
        # shellcheck disable=SC2086
        timeout 30 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" \
            -CAfile "$P/ca.pem" $auth > "$out" 2> "$out.tls"
    }
}
status() { head -1 "$1" 2> /dev/null | tr -d '\r' | cut -d' ' -f2; }
code_is() { grep -q "\"code\": *\"$2\"" "$1"; }
problem() { grep -qi '^content-type: application/problem+json' "$1"; }
# expect <label> <out> <status> [<code>]
expect() {
    s=$(status "$2")
    if [ "$s" != "$3" ]; then
        fail "$1: status '${s:-no answer}', expected $3: $(tail -1 "$2" 2> /dev/null)"
        return 1
    fi
    if [ $# -ge 4 ]; then
        problem "$2" || { fail "$1: not application/problem+json"; return 1; }
        code_is "$2" "$4" || { fail "$1: code is not $4: $(tail -1 "$2")"; return 1; }
    fi
    return 0
}
no_answer() {
    if grep -q '^HTTP/' "$2"; then
        fail "$1: an HTTP answer: $(head -1 "$2")"
        return 1
    fi
    return 0
}

# --- server start and stop ----------------------------------------------------------
# start <label> <config file>; sets PID and PORT (from the file)
start() {
    PORT=$(sed -n 's/.*"port" *: *\([0-9]*\).*/\1/p' "$2" | head -1)
    "$SERVER" --config "$2" > "$WORK/srv/$1.out" 2> "$WORK/srv/$1.err" &
    PID=$!
    for _ in $(seq 1 60); do
        if ! kill -0 "$PID" 2> /dev/null; then
            fail "$1: xca-server exited at start: $(cat "$WORK/srv/$1.err")"
            PID=""
            return 1
        fi
        send "$R/$1-up" admin GET /v1/health
        [ "$(status "$R/$1-up")" = 200 ] && return 0
        sleep 1
    done
    fail "$1: xca-server does not answer /v1/health: $(cat "$WORK/srv/$1.err")"
    kill -KILL "$PID" 2> /dev/null
    PID=""
    return 1
}
# stop <label>: SIGTERM, exit 0; sets START, the seq of the run's server.start
stop() {
    START=0
    [ -n "$PID" ] || return 1
    kill -TERM "$PID"
    rc=0
    wait "$PID" || rc=$?
    PID=""
    [ "$rc" -eq 0 ] || fail "$1: xca-server exit $rc after SIGTERM: $(cat "$WORK/srv/$1.err")"
    START=$("$SQL_EXEC" "$DB" -c "SELECT MAX(seq) FROM audit_log WHERE action = 'server.start'")
    [ -n "$START" ] || START=0
}
# entries of the last run: count <where>
count() {
    "$SQL_EXEC" "$DB" -c "SELECT COUNT(*) FROM audit_log WHERE seq > $START AND $1" 2>&1
}
pj() { printf "json_extract(CAST(params AS TEXT), '\$.%s')" "$1"; }
# have <label> <expected count, or +N for at least N> <where>
have() {
    n=$(count "$3")
    case "$2" in
    +*) [ "$n" -ge "${2#+}" ] 2> /dev/null && return 0 ;;
    *) [ "$n" = "$2" ] && return 0 ;;
    esac
    fail "$1: $n audit entries, expected $2 ($3)"
    return 1
}

# === A. auth.api_keys false ==========================================================
PORT=$BASE
config "$PORT" false 1000 "$ROLES_A" > "$WORK/a.json"
if start a "$WORK/a.json"; then
    # A1: no answer without a certificate of the client CAs
    send "$R/a-nocert" "" GET /v1/status
    no_answer "no client certificate" "$R/a-nocert"
    send "$R/a-foreign" foreign GET /v1/status
    no_answer "certificate of a foreign CA" "$R/a-foreign"
    ok "A1 no answer without a certificate of the client CAs"

    # A2: a role passes
    send "$R/a-status" admin GET /v1/status
    expect "ca-admin status" "$R/a-status" 200 &&
        { grep -q "\"actor\": *\"cert:$(fp admin)\"" "$R/a-status" ||
            fail "ca-admin status: actor is not cert:$(fp admin)"; }
    send "$R/a-crl" admin POST /v1/crls '{"issuer":"Scope CA A"}'
    expect "ca-admin generateCrl" "$R/a-crl" 501 not_implemented
    ok "A2 a certificate with a role passes"

    # A3: no role, issuer mismatch, pin mismatch
    send "$R/a-norole" norole GET /v1/status
    expect "no role" "$R/a-norole" 403 forbidden
    send "$R/a-twin" twin GET /v1/status
    expect "same subject, second client CA" "$R/a-twin" 403 forbidden
    send "$R/a-pinned" pinned GET /v1/status
    expect "sha256 pin mismatch" "$R/a-pinned" 403 forbidden
    send "$R/a-pinok" pinok GET /v1/status
    expect "sha256 pin match" "$R/a-pinok" 200
    ok "A3 no role, other issuer, other pin: 403"

    # A4: every operation x every role
    table=0
    while read -r op method path roles caparam; do
        target=/v1$(printf '%s' "$path" | sed -e 's/{collection}/keys/' -e 's/{id}/1/' \
            -e 's/{profileId}/p1/' -e 's/{policyId}/p1/' -e 's/{slot}/0/' \
            -e 's/{tokenObjectId}/AB/' -e 's/{approvalId}/aaaaaaaaaaaaaaaaaaaaaaaaaa/' \
            -e 's/{queryName}/q1/')
        body=""
        case "$method" in POST|PUT|PATCH) body='{}' ;; esac
        for pair in reader:reader ra:ra_operator admin:ca_admin auditor:auditor; do
            cert=${pair%%:*}
            role=${pair#*:}
            out="$R/t-$op-$cert"
            send "$out" "$cert" "$method" "$target" "$body" 'If-Match: "1"'
            case ",$roles," in
            *",$role,"*)
                case "$op" in
                # getHealth, getMetrics: BTD-163
                getStatus|reloadConfiguration|getHealth|getMetrics|listObjects|listProfiles|listPolicies|exportIndex|listTokens|exportAudit|verifyAudit)
                    expect "$op as $role" "$out" 200 ;;
                # BTD-156: object 1 of keys may exist or not; p1 does not
                getObject)
                    case "$(status "$out")" in 200|404) ;; *) fail "$op as $role: $(status "$out")" ;; esac ;;
                getProfile|getPolicy) expect "$op as $role" "$out" 404 document_not_found ;;
                # BTD-162: no saved query q1; an empty body is no query
                listQueries) expect "$op as $role" "$out" 200 ;;
                getQuery|deleteQuery) expect "$op as $role" "$out" 404 unknown_query ;;
                createQuery) expect "$op as $role" "$out" 400 invalid_value ;;
                *) expect "$op as $role" "$out" 501 not_implemented ;;
                esac
                ;;
            *) expect "$op as $role" "$out" 403 forbidden ;;
            esac
            table=$((table + 1))
        done
        # BTD-311: the role limited to ca-a, every CA in the request is ca-b:
        # only getHealth (no data) and the operations that filter by CA pass
        # (getStatus and the reads of BTD-156), an object of ca-b is unknown
        # to it (404)
        target=/v1$(printf '%s' "$path" | sed -e 's/{collection}/keys/' -e "s/{id}/$ID_B/" \
            -e 's/{profileId}/p1/' -e 's/{policyId}/p1/' -e 's/{slot}/0/' \
            -e 's/{tokenObjectId}/AB/' -e 's/{approvalId}/aaaaaaaaaaaaaaaaaaaaaaaaaa/' \
            -e 's/{queryName}/q1/')
        case "$method" in POST|PUT|PATCH) body="{\"issuer\":$ID_B}" ;; esac
        out="$R/t-$op-scoped"
        send "$out" scoped "$method" "$target" "$body" 'If-Match: "1"'
        case ",$roles,:$op" in
        *",ca_admin,"*:getStatus|*",ca_admin,"*:getHealth|*",ca_admin,"*:listObjects|*",ca_admin,"*:listProfiles|*",ca_admin,"*:listPolicies|*",ca_admin,"*:exportIndex)
            expect "$op as ca_admin of ca-a" "$out" 200 ;;
        *",ca_admin,"*:getObject) expect "$op as ca_admin of ca-a" "$out" 404 unknown_reference ;;
        *",ca_admin,"*:getProfile|*",ca_admin,"*:getPolicy)
            expect "$op as ca_admin of ca-a" "$out" 404 document_not_found ;;
        *) expect "$op as ca_admin of ca-a" "$out" 403 forbidden ;;
        esac
        table=$((table + 1))
    done < "$ROLES_TSV"
    send "$R/a-404" admin GET /v1/nothing-here
    expect "unknown path" "$R/a-404" 404 not_found
    send "$R/a-405" admin DELETE /v1/profiles
    expect "other method" "$R/a-405" 405 method_not_allowed
    ok "A4 operation table: $table requests"

    # A5: CA scope (role ca-admin with cas [ca-a])
    send "$R/a-scope-b" scoped POST /v1/crls '{"issuer":"Scope CA B"}'
    expect "scoped generateCrl ca-b by name" "$R/a-scope-b" 403 forbidden
    send "$R/a-scope-a" scoped POST /v1/crls '{"issuer":"Scope CA A"}'
    expect "scoped generateCrl ca-a by name" "$R/a-scope-a" 501 not_implemented
    send "$R/a-scope-bid" scoped POST /v1/crls "{\"issuer\":$ID_B}"
    expect "scoped generateCrl ca-b by id" "$R/a-scope-bid" 403 forbidden
    send "$R/a-scope-aid" scoped POST /v1/crls "{\"issuer\":$ID_A}"
    expect "scoped generateCrl ca-a by id" "$R/a-scope-aid" 501 not_implemented
    send "$R/a-scope-rb" scoped PUT "/v1/certificates/$ID_B/revocations" '{}'
    expect "scoped setRevocations ca-b" "$R/a-scope-rb" 403 forbidden
    send "$R/a-scope-ra" scoped PUT "/v1/certificates/$ID_A/revocations" '{}'
    expect "scoped setRevocations ca-a" "$R/a-scope-ra" 501 not_implemented
    send "$R/a-scope-prof" scoped POST /v1/profiles '{}'
    expect "scoped createProfile (names no CA)" "$R/a-scope-prof" 403 forbidden
    send "$R/a-scope-status" scoped GET /v1/status
    expect "scoped status" "$R/a-scope-status" 200
    ok "A5 CA scope"

    # A8: what a role limited to ca-a reads (BTD-311)
    sql() { "$SQL_EXEC" "$DB" -c "$1" 2>&1; }
    # counter <answer> <name>: a counter of the objects of a status answer
    counter() { grep -o "\"$2\": *[0-9]*" "$1" | head -1 | sed 's/.*: *//'; }
    of_a="items.del = 0 AND (certs.item = $ID_A OR certs.issuer = $ID_A)"
    want_certs=$(sql "SELECT COUNT(*) FROM certs JOIN items ON items.id = certs.item WHERE $of_a")
    want_keys=$(sql "SELECT COUNT(DISTINCT x509super.pkey) FROM certs JOIN items ON items.id = certs.item JOIN x509super ON x509super.item = certs.item WHERE $of_a AND x509super.pkey IS NOT NULL")
    want_crls=$(sql "SELECT COUNT(*) FROM crls JOIN items ON items.id = crls.item WHERE items.del = 0 AND crls.issuer = $ID_A")
    all_certs=$(sql "SELECT COUNT(*) FROM certs JOIN items ON items.id = certs.item WHERE items.del = 0")
    f="$R/a-scope-status"
    got=$(counter "$f" certificates)
    [ "$got" = "$want_certs" ] || fail "scoped status: '$got' certificates, expected $want_certs of ca-a: $(tail -1 "$f")"
    got=$(counter "$f" keys)
    [ "$got" = "$want_keys" ] || fail "scoped status: '$got' keys, expected $want_keys of ca-a: $(tail -1 "$f")"
    got=$(counter "$f" crls)
    [ "$got" = "$want_crls" ] || fail "scoped status: '$got' CRLs, expected $want_crls of ca-a: $(tail -1 "$f")"
    for m in requests templates audit_entries; do
        grep -q "\"$m\"" "$f" && fail "scoped status: the counter $m belongs to no CA: $(tail -1 "$f")"
    done
    grep -q '"ca_scope": *\["ca-a"\]' "$f" || fail "scoped status: no ca_scope [ca-a]: $(tail -1 "$f")"
    [ "$want_certs" -lt "$all_certs" ] 2> /dev/null ||
        fail "scoped status: ca-b has no certificate to hide ($want_certs of $all_certs)"
    f="$R/a-status"
    got=$(counter "$f" certificates)
    [ "$got" = "$all_certs" ] || fail "status with cas [*]: '$got' certificates, expected $all_certs: $(tail -1 "$f")"
    grep -q '"ca_scope": *\["\*"\]' "$f" || fail "status with cas [*]: no ca_scope [*]: $(tail -1 "$f")"
    grep -q '"audit_entries"' "$f" || fail "status with cas [*]: no audit_entries: $(tail -1 "$f")"
    # BTD-156: the reads filter by CA
    send "$R/a-scope-list" scoped GET /v1/certificates
    expect "scoped listObjects" "$R/a-scope-list" 200 &&
        { grep -q "\"id\": *$ID_A[,}]" "$R/a-scope-list" && ! grep -q "\"id\": *$ID_B[,}]" "$R/a-scope-list" ||
            fail "scoped listObjects: not exactly the certificates of ca-a: $(tail -1 "$R/a-scope-list")"; }
    send "$R/a-scope-get" scoped GET "/v1/certificates/$ID_B"
    expect "scoped getObject of ca-b" "$R/a-scope-get" 404 unknown_reference
    ok "A8 a role of ca-a sees nothing of ca-b"

    # A6: keep-alive, one connection with two requests
    {
        printf 'GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'
        sleep 1
        printf 'GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
    } | timeout 30 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" \
        -cert "$P/keepalive.pem" -key "$P/keepalive.key" > "$R/a-ka" 2> /dev/null
    # the second status line follows the first body, which ends without a newline
    n=$(grep -o 'HTTP/1.1 200' "$R/a-ka" | wc -l | tr -d ' ')
    [ "$n" = 2 ] || fail "keep-alive: $n answers 200 on one connection, expected 2"
    send "$R/a-ka2" keepalive GET /v1/status
    expect "keep-alive, second connection" "$R/a-ka2" 200
    ok "A6 keep-alive"

    # A7: TLS protocol and cipher; TLS 1.1 is refused
    "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" \
        -cert "$P/admin.pem" -key "$P/admin.key" < /dev/null > "$R/a-tls" 2>&1
    proto=$(sed -n 's/^ *Protocol *: *//p' "$R/a-tls" | head -1)
    cipher=$(sed -n 's/^ *Cipher *: *//p' "$R/a-tls" | head -1)
    case "$proto" in
    TLSv1.2|TLSv1.3) ok "A7 TLS: $proto, $cipher" ;;
    *) fail "TLS: protocol '$proto', cipher '$cipher'" ;;
    esac
    printf 'GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' |
        timeout 30 "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -CAfile "$P/ca.pem" \
            -cert "$P/admin.pem" -key "$P/admin.key" -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0' \
            > "$R/a-tls11" 2>&1
    no_answer "TLS 1.1 client" "$R/a-tls11"
    grep -q 'Cipher is (NONE)' "$R/a-tls11" ||
        fail "TLS 1.1 client: a cipher was negotiated: $(grep 'Cipher is' "$R/a-tls11")"
    ok "A7 TLS 1.1 refused"
    stop a

    # audit of run A
    w_peer="$(pj peer_address) = '127.0.0.1'"
    have "handshake refusals" +3 "action = 'auth.denied' AND error_code = 'tls_handshake_failed' AND $w_peer AND $(pj tls_alert) IS NOT NULL AND $(pj listener) = 'rest'"
    have "foreign certificate refusal" +1 "action = 'auth.denied' AND error_code = 'tls_handshake_failed' AND $(pj subject) = 'CN=foreign' AND $(pj issuer) = 'CN=foreign CA'"
    have "TLS 1.1 refusal" +1 "action = 'auth.denied' AND error_code = 'tls_handshake_failed' AND $(pj tls_alert) LIKE '%protocol%'"
    have "no role" 1 "action = 'auth.denied' AND actor = 'cert:$(fp norole)' AND error_code = 'forbidden' AND $(pj reason) = 'role' AND $(pj operation_id) = 'getStatus' AND $(pj subject) = 'CN=norole' AND $(pj issuer) = '$CA1' AND $w_peer AND result = 'denied' AND $(pj listener) = 'rest'"
    have "other issuer" 1 "action = 'auth.denied' AND actor = 'cert:$(fp twin)' AND $(pj issuer) = 'CN=second client CA'"
    have "pin mismatch" 1 "action = 'auth.denied' AND actor = 'cert:$(fp pinned)' AND $(pj reason) = 'role'"
    # 3 of A5 and 2 of the table test (generateCrl, setRevocations for ca-b)
    have "CA scope" 5 "action = 'auth.denied' AND actor = 'cert:$(fp scoped)' AND $(pj reason) = 'ca_scope' AND $(pj operation_id) IN ('generateCrl', 'setRevocations')"
    # the slots of the server belong to no CA (BTD-156: tokens and audit stay unfiltered)
    have "unfiltered reads of a scoped role" +1 "action = 'auth.denied' AND actor = 'cert:$(fp scoped)' AND $(pj reason) = 'ca_scope_unfiltered' AND $(pj operation_id) = 'listTokens'"
    # 1 of A5 and 1 of the table test
    have "write without CA for a scoped role" 2 "action = 'auth.denied' AND actor = 'cert:$(fp scoped)' AND $(pj reason) = 'role' AND $(pj operation_id) = 'createProfile'"
    have "auth.login of ca-admin" +1 "action = 'auth.login' AND actor = 'cert:$(fp admin)' AND result = 'success' AND $(pj actor_kind) = 'cert' AND $(pj subject) = 'CN=admin' AND $(pj issuer) = '$CA1' AND $w_peer"
    have "auth.login once per connection" 2 "action = 'auth.login' AND actor = 'cert:$(fp keepalive)'"
    have "table refusals" +60 "action = 'auth.denied' AND error_code = 'forbidden'"
    ok "A audit entries"
fi

# === B. auth.api_keys true ===========================================================
PORT=$((BASE + 1))
ROLES_B="[
  $(xs_role reader "\"api_keys\": [ { \"id\": \"reader-key\", \"secret\": \"env:XCA_TEST_READER_KEY\" } ]"),
  $(xs_role ca-admin "\"client_certs\": [ $(cc admin) ],
    \"api_keys\": [ { \"id\": \"admin-key\", \"secret\": \"file:$WORK/admin-api.key\" } ]")
]"
config "$PORT" true 1000 "$ROLES_B" "$P/server-enc.key" env:XCA_TEST_TLS_KEY_PW > "$WORK/b.json"
if start b "$WORK/b.json"; then
    send "$R/b-none" "" GET /v1/status
    expect "no certificate, no key" "$R/b-none" 401 unauthenticated
    send "$R/b-health" "" GET /v1/health
    expect "health without certificate and key" "$R/b-health" 401 unauthenticated
    send "$R/b-wrong" "" GET /v1/status "" "X-API-Key: $KEY_WRONG"
    expect "wrong key" "$R/b-wrong" 401 unauthenticated
    send "$R/b-query" "" GET "/v1/status?X-API-Key=$KEY_READER"
    expect "key in the query (X-API-Key)" "$R/b-query" 401 unauthenticated
    send "$R/b-query2" "" GET "/v1/status?api_key=$KEY_READER"
    expect "key in the query (api_key)" "$R/b-query2" 401 unauthenticated
    send "$R/b-reader" "" GET /v1/status "" "X-API-Key: $KEY_READER"
    expect "reader key" "$R/b-reader" 200 &&
        { grep -q '"actor": *"apikey:reader-key"' "$R/b-reader" ||
            fail "reader key: actor is not apikey:reader-key: $(tail -1 "$R/b-reader")"; }
    send "$R/b-reader-crl" "" POST /v1/crls '{"issuer":"Scope CA A"}' "X-API-Key: $KEY_READER"
    expect "reader key, generateCrl" "$R/b-reader-crl" 403 forbidden
    send "$R/b-reader-prof" "" GET /v1/profiles "" "X-API-Key: $KEY_READER"
    expect "reader key, listProfiles" "$R/b-reader-prof" 200
    send "$R/b-admin-key" "" POST /v1/crls '{"issuer":"Scope CA A"}' "X-API-Key: $KEY_ADMIN"
    expect "admin key from file:" "$R/b-admin-key" 501 not_implemented
    send "$R/b-admin-cert" admin GET /v1/status
    expect "admin certificate with API keys on" "$R/b-admin-cert" 200
    send "$R/b-foreign" foreign GET /v1/status
    no_answer "foreign certificate with API keys on" "$R/b-foreign"
    ok "B API keys"
    stop b
    w_peer="$(pj peer_address) = '127.0.0.1'"
    have "no credentials" 4 "action = 'auth.denied' AND error_code = 'unauthenticated' AND $(pj reason) = 'no_credentials' AND $w_peer"
    have "wrong key" 1 "action = 'auth.denied' AND error_code = 'unauthenticated' AND $(pj reason) = 'unknown_api_key' AND $w_peer"
    have "auth.login of a key" 3 "action = 'auth.login' AND actor = 'apikey:reader-key' AND $(pj actor_kind) = 'apikey' AND $(pj api_key_id) = 'reader-key' AND $w_peer"
    have "role refusal of a key" 1 "action = 'auth.denied' AND actor = 'apikey:reader-key' AND error_code = 'forbidden' AND $(pj operation_id) = 'generateCrl'"
    have "foreign certificate refusal with API keys on" +1 "action = 'auth.denied' AND error_code = 'tls_handshake_failed' AND $(pj subject) = 'CN=foreign'"
    ok "B audit entries"
fi

# === C. start refused ===============================================================
ROLES_C="[ $(xs_role reader "\"api_keys\": [ { \"id\": \"short\", \"secret\": \"env:XCA_TEST_SHORT_KEY\" } ]") ]"
config $((BASE + 2)) true 10 "$ROLES_C" > "$WORK/c-short.json"
timeout 60 "$SERVER" --config "$WORK/c-short.json" > "$WORK/srv/c-short.out" 2> "$WORK/srv/c-short.err"
rc=$?
[ "$rc" = 2 ] && grep -q '"code": *"invalid_config"' "$WORK/srv/c-short.err" &&
    grep -q '/roles/0/api_keys/0/secret' "$WORK/srv/c-short.err" ||
    fail "a key of 31 bytes: exit $rc, $(cat "$WORK/srv/c-short.err")"
config $((BASE + 2)) false 10 "$ROLES_A" "$P/server-enc.key" env:XCA_TEST_TLS_KEY_WRONG > "$WORK/c-kpw.json"
timeout 60 "$SERVER" --config "$WORK/c-kpw.json" > "$WORK/srv/c-kpw.out" 2> "$WORK/srv/c-kpw.err"
rc=$?
[ "$rc" = 2 ] && grep -q '"code": *"invalid_config"' "$WORK/srv/c-kpw.err" &&
    grep -q '/tls/key_password' "$WORK/srv/c-kpw.err" ||
    fail "a wrong tls.key_password: exit $rc, $(cat "$WORK/srv/c-kpw.err")"
ok "C start refused for a short key and a wrong key password"

# === D. rate limit ==================================================================
PORT=$((BASE + 3))
config "$PORT" false 3 "$ROLES_A" > "$WORK/d.json"
if start d "$WORK/d.json"; then
    i=0
    while [ $i -lt 5 ]; do
        send "$R/d-$i" norole GET /v1/status
        expect "rate limit request $i" "$R/d-$i" 403 forbidden
        i=$((i + 1))
    done
    stop d
    have "single refusals" 3 "action = 'auth.denied' AND error_code = 'forbidden'"
    have "summary" 1 "action = 'auth.denied' AND error_code = 'rate_limited' AND result = 'denied' AND $(pj peer_address) = '127.0.0.1' AND $(pj suppressed) = 2 AND $(pj listener) = 'rest'"
    ok "D rate limit: 3 entries and a summary of 2"
fi
# D2: the total cap (BTD-314) below the limit of the peer
PORT=$((BASE + 5))
TOTAL_MAX=2
config "$PORT" false 5 "$ROLES_A" > "$WORK/d2.json"
TOTAL_MAX=100000
if start d2 "$WORK/d2.json"; then
    i=0
    while [ $i -lt 5 ]; do
        send "$R/d2-$i" norole GET /v1/status
        expect "total cap request $i" "$R/d2-$i" 403 forbidden
        i=$((i + 1))
    done
    stop d2
    have "single refusals under the total cap" 2 "action = 'auth.denied' AND error_code = 'forbidden'"
    have "total summary" 1 "action = 'auth.denied' AND error_code = 'rate_limited_total' AND result = 'denied' AND $(pj peer_address) = '*' AND $(pj suppressed) = 3 AND $(pj denied_per_minute) = 2"
    have "no peer summary under the total cap" 0 "action = 'auth.denied' AND error_code = 'rate_limited'"
    ok "D2 total cap: 2 entries and a summary of 3"
fi

# D3: the size of an entry (BTD-351). The certificates of two clients of an unknown
# CA with some 700 RDNs of 64 characters and 200 SANs differ in the last RDN only
PORT=$((BASE + 6))
config "$PORT" false 1000 "$ROLES_A" > "$WORK/d3.json"
rdns=$(i=0; while [ $i -lt 700 ]; do printf '/OU=%04d%060d' $i 0; i=$((i + 1)); done)
{
    cat "$P/client.ext"
    printf 'subjectAltName='
    i=0
    while [ $i -lt 200 ]; do printf 'DNS:host%d.example,' $i; i=$((i + 1)); done
    printf 'DNS:last.example\n'
} > "$P/large.ext"
for n in large1 large2; do
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$n.key" \
        -out "$P/$n.csr" -subj "$rdns/CN=$n"
    o x509 -req -in "$P/$n.csr" -CA "$P/other.pem" -CAkey "$P/other.key" -CAcreateserial \
        -out "$P/$n.pem" -days 2 -extfile "$P/large.ext"
done
if start d3 "$WORK/d3.json"; then
    for n in large1 large2; do
        send "$R/d3-$n" $n GET /v1/status
        no_answer "certificate $n" "$R/d3-$n"
    done
    stop d3
    refused="action = 'auth.denied' AND error_code = 'tls_handshake_failed'"
    have "large certificates" 2 "$refused AND $(pj subject) LIKE '%[cut: % bytes, sha256 %]'"
    have "entries above the largest size" 0 "$refused AND length(CAST(params AS BLOB)) > 8192"
    have "subjects above the largest size" 0 "$refused AND length(CAST($(pj subject) AS BLOB)) > 512"
    n=$("$SQL_EXEC" "$DB" -c "SELECT COUNT(DISTINCT $(pj subject)) FROM audit_log WHERE seq > $START AND $refused")
    [ "$n" = 2 ] || fail "two large subjects look the same: $n"
    ok "D3 large certificates: bounded entries, two subjects"
fi

# === E. reload ======================================================================
PORT=$((BASE + 4))
ROLES_E1="[ $(xs_role ca-admin "\"client_certs\": [ $(cc admin) ]"),
  $(xs_role auditor "\"client_certs\": [ $(cc auditor) ]") ]"
ROLES_E2="[ $(xs_role ca-admin "\"client_certs\": [ $(cc admin) ]"),
  $(xs_role auditor "\"client_certs\": [ $(cc auditor) ]"),
  $(xs_role reader "\"client_certs\": [ $(cc norole) ]") ]"
ROLES_E3="[ $(xs_role boss "\"client_certs\": [ $(cc admin) ]") ]"
config "$PORT" false 1000 "$ROLES_E1" > "$WORK/e.json"
if start e "$WORK/e.json"; then
    send "$R/e-before" norole GET /v1/status
    expect "before the reload" "$R/e-before" 403 forbidden
    config "$PORT" false 1000 "$ROLES_E2" > "$WORK/e.json"
    send "$R/e-auditor" auditor POST /v1/reload
    expect "reload as auditor" "$R/e-auditor" 403 forbidden
    send "$R/e-reload" admin POST /v1/reload
    expect "reload as ca-admin" "$R/e-reload" 200 &&
        { grep -q '"changed"' "$R/e-reload" || fail "reload: no member changed: $(tail -1 "$R/e-reload")"; }
    send "$R/e-after" norole GET /v1/status
    expect "after the reload" "$R/e-after" 200
    config "$PORT" false 1000 "$ROLES_E3" > "$WORK/e.json"
    send "$R/e-bad" admin POST /v1/reload
    expect "reload of an invalid file" "$R/e-bad" 422 invalid_config &&
        { grep -q '/roles/0/name' "$R/e-bad" || fail "invalid reload: no pointer: $(tail -1 "$R/e-bad")"; }
    send "$R/e-kept" norole GET /v1/status
    expect "roles kept after an invalid reload" "$R/e-kept" 200
    ok "E reload"
    stop e
    have "reload entries" 1 "action = 'config.reload' AND result = 'success' AND actor = 'cert:$(fp admin)'"
    have "failed reload entry" 1 "action = 'config.reload' AND result = 'failure' AND error_code = 'invalid_config'"
    ok "E audit entries"
fi

# === G. revocation (BTD-313) ==========================================================
# refused_start <label> <config file> <text in the detail>
refused_start() {
    timeout 60 "$SERVER" --config "$2" > "$WORK/srv/$1.out" 2> "$WORK/srv/$1.err"
    rc=$?
    if [ "$rc" = 2 ] && grep -q '"code": *"invalid_config"' "$WORK/srv/$1.err" &&
        grep -q '/tls/client_crl' "$WORK/srv/$1.err" && grep -q "$3" "$WORK/srv/$1.err"; then
        ok "G start refused: $1"
    else
        fail "$1: exit $rc, expected 2 with invalid_config /tls/client_crl ($3): $(cat "$WORK/srv/$1.err")"
    fi
}
# revoked_alert <label> <out>: no HTTP answer, the client saw the alert
revoked_alert() {
    no_answer "$1" "$2" || return 1
    grep -qi 'certificate revoked' "$2.tls" ||
        { fail "$1: no TLS alert certificate revoked: $(tr '\n' ' ' < "$2.tls")"; return 1; }
    return 0
}
ROLES_G="[ $(xs_role ca-admin "\"client_certs\": [ $(cc admin) ]"),
  $(xs_role reader "\"client_certs\": [ $(cc revoked), $(cc rvalid) ]") ]"
xs_revoke "$P" ca revoked
xs_crl "$P" ca "$P/g-ca-crl.pem"
cat "$P/g-ca-crl.pem" "$P/ca2-crl.pem" > "$P/g-crl.pem"
PORT=$((BASE + 5))
withcrl "$P/g-crl.pem" "$PORT" false 1000 "$ROLES_G" > "$WORK/g.json"
if start g "$WORK/g.json"; then
    # G1: the revoked certificate is refused in the handshake, the valid one passes
    send "$R/g-revoked" revoked GET /v1/status
    revoked_alert "revoked client certificate" "$R/g-revoked"
    send "$R/g-valid" rvalid GET /v1/status
    expect "valid client certificate" "$R/g-valid" 200
    ok "G1 revoked certificate refused, valid one passes"

    # G2: a reload takes a new CRL; an invalid CRL file changes nothing
    xs_revoke "$P" ca rvalid
    xs_crl "$P" ca "$P/g-ca-crl2.pem"
    cat "$P/g-ca-crl2.pem" "$P/ca2-crl.pem" > "$P/g-crl.pem"
    send "$R/g-still" rvalid GET /v1/status
    expect "before the reload the old CRL holds" "$R/g-still" 200
    send "$R/g-reload" admin POST /v1/reload
    expect "reload with a new CRL" "$R/g-reload" 200 &&
        { grep -q '"crl_next_update"' "$R/g-reload" ||
            fail "reload: no crl_next_update: $(tail -1 "$R/g-reload")"; }
    send "$R/g-after" rvalid GET /v1/status
    revoked_alert "revoked after the reload" "$R/g-after"
    printf 'no CRL here\n' > "$P/g-crl.pem"
    send "$R/g-bad" admin POST /v1/reload
    expect "reload of a file without CRL" "$R/g-bad" 422 invalid_config &&
        { grep -q '/tls/client_crl' "$R/g-bad" || fail "invalid CRL reload: no pointer: $(tail -1 "$R/g-bad")"; }
    send "$R/g-kept" admin GET /v1/status
    expect "CRLs kept after an invalid reload" "$R/g-kept" 200
    send "$R/g-kept2" rvalid GET /v1/status
    revoked_alert "revocation kept after an invalid reload" "$R/g-kept2"
    ok "G2 reload of the CRLs"
    stop g
    have "auth.denied revoked" +3 "action = 'auth.denied' AND error_code = 'tls_handshake_failed' AND $(pj reason) = 'revoked' AND $(pj subject) IN ('CN=revoked', 'CN=rvalid')"
    # the run's own server.start is START itself (count() reads after it)
    n=$("$SQL_EXEC" "$DB" -c "SELECT COUNT(*) FROM audit_log WHERE seq = $START AND action = 'server.start' AND $(pj crl_next_update) LIKE '20%Z'" 2>&1)
    [ "$n" = 1 ] || fail "server.start of the run has no crl_next_update: $n"
    have "reload with the CRL" 1 "action = 'config.reload' AND result = 'success' AND $(pj crl_next_update) LIKE '20%Z'"
    have "failed CRL reload" 1 "action = 'config.reload' AND result = 'failure' AND $(pj reason) LIKE '/tls/client_crl:%'"
    ok "G1/G2 audit entries"
fi

# G3: the start is refused for a CRL that cannot be used
xs_crl "$P" ca "$P/g-old.pem" -crl_lastupdate 20200101000000Z -crl_nextupdate 20200102000000Z
cat "$P/g-old.pem" "$P/ca2-crl.pem" > "$P/g3-expired.pem"
withcrl "$P/g3-expired.pem" $((BASE + 6)) false 10 "$ROLES_G" > "$WORK/g3-expired.json"
refused_start g3-expired "$WORK/g3-expired.json" "expired at 2020-01-02T00:00:00Z"
withcrl "$P/ca-crl.pem" $((BASE + 6)) false 10 "$ROLES_G" > "$WORK/g3-missing.json"
refused_start g3-missing "$WORK/g3-missing.json" "no CRL of the client CA 'CN=second client CA'"
xs_crl "$P" other "$P/other-crl.pem"
cat "$P/ca-crl.pem" "$P/ca2-crl.pem" "$P/other-crl.pem" > "$P/g3-foreign.pem"
withcrl "$P/g3-foreign.pem" $((BASE + 6)) false 10 "$ROLES_G" > "$WORK/g3-foreign.json"
refused_start g3-foreign "$WORK/g3-foreign.json" "CN=foreign CA' is not signed by a CA"
cat "$P/ca-crl.pem" "$P/ca-crl.pem" "$P/ca2-crl.pem" > "$P/g3-twice.pem"
withcrl "$P/g3-twice.pem" $((BASE + 6)) false 10 "$ROLES_G" > "$WORK/g3-twice.json"
refused_start g3-twice "$WORK/g3-twice.json" "two CRLs of"
cp "$P/server.pem" "$P/g3-nocrl.pem"
withcrl "$P/g3-nocrl.pem" $((BASE + 6)) false 10 "$ROLES_G" > "$WORK/g3-nocrl.json"
refused_start g3-nocrl "$WORK/g3-nocrl.json" "no CRL of the client CA"
withcrl "$P/does-not-exist.pem" $((BASE + 6)) false 10 "$ROLES_G" > "$WORK/g3-absent.json"
refused_start g3-absent "$WORK/g3-absent.json" "is not a readable file"

# === F. no secret anywhere; the audit log verifies ===================================
QT_QPA_PLATFORM=offscreen "$XCA" --no-gui --database="$DB" --password=env:XCA_SERVER_DB_PASSWORD \
    --audit-export="$WORK/audit-export.jsonl" > "$WORK/audit-export.out" 2>&1 ||
    fail "xca --audit-export: $(cat "$WORK/audit-export.out")"
[ -s "$WORK/audit-export.jsonl" ] || fail "xca --audit-export wrote nothing"
for k in "$KEY_READER" "$KEY_ADMIN" "$KEY_WRONG" "$KEY_SHORT" "$XCA_TEST_TLS_KEY_PW" \
    "$XCA_TEST_TLS_KEY_WRONG"; do
    if grep -rqF "$k" "$WORK/srv" "$WORK/audit-export.jsonl"; then
        fail "a secret appears in the server output or the audit export: $(grep -rlF "$k" "$WORK/srv" "$WORK/audit-export.jsonl")"
    fi
done
ok "F no key in the server output or the audit export"
QT_QPA_PLATFORM=offscreen "$XCA" --no-gui --database="$DB" --password=env:XCA_SERVER_DB_PASSWORD \
    --audit-verify > "$WORK/audit-verify.json" 2> "$WORK/audit-verify.err" ||
    fail "xca --audit-verify: $(cat "$WORK/audit-verify.json" "$WORK/audit-verify.err")"
ok "F audit verified"

[ "$fails" -eq 0 ] || { log "FAIL: $fails check(s)"; exit 1; }
log "ok: xca-server authentication and roles"
