#!/bin/sh
# xca-server and the CRLs of the client CAs (BTD-313), beyond the basic cases
# of server_auth.sh section G. Test PKI: a root CA, an intermediate CA of it,
# client certificates of both.
#  H1. no session resumption, TLS 1.2 and 1.3: a session saved before the
#      revocation brings no answer after it
#  H2. the whole chain counts: a certificate of a revoked intermediate CA is
#      refused (reason revoked); an intermediate CA that only the client
#      sends has no CRL (crl_missing)
#  H3. open connections: a request that was begun before the reload with the
#      revocation is 401 (reason revoked) and ends the connection, before
#      its header is complete as well as while its body is awaited; a role
#      taken away by the reload is gone for a request whose body is awaited
#  H4. a CRL that no handshake could use is refused at the start and by the
#      reload, which keeps the old ones: delta CRL, limited or indirect CRL,
#      unknown critical extension, a CA that may not sign CRLs, a
#      distribution point the CA certificate does not name; a reload that
#      would lock out its caller for such a reason is refused, one that
#      revokes its caller applies; a missing file at the reload changes
#      nothing
#  H5. another content of tls.client_ca at the same path is no reload
#  H6. the issuer counts, not the certificate: one CRL is enough for a CA and
#      its renewal with the same key; a CA renewed with a new key needs the
#      CRL of each key, told apart by the authority key identifier; a CRL
#      whose identifier names only one of the certificates is refused
#  H8. a self-signed client certificate in tls.client_ca is refused: OpenSSL
#      checks no CRL for it
#  H7. a CRL that expires while the server runs refuses every handshake
#      (crl_expired) and is logged once; SIGHUP reloads without a client and
#      without a restart, a bad file at SIGHUP changes nothing
#  H9. several client CAs, the CRLs of some expired: their clients are refused,
#      also those of a CA whose key was renewed with a certificate from its
#      old key (one name, a chain through both CAs, the CRL of the old key in
#      force); a reload still brings a revocation of another CA and the
#      removal of an API key; an expired CRL does not replace one in force
#      and is refused at the start. What would make OpenSSL prefer the CRL of
#      the old key for another reason is refused at the start: a distribution
#      point while two client CAs have one name, an empty issuing distribution
#      point; so is a client CA that only looks self-signed
#  H10. SIGHUP while the server still starts: it goes on and reloads then
# Environment: SERVER, BXC_PKI, SQL_EXEC, OPENSSL, WORK, CMAKE and
# SERVER_TEST_DIR (the base config, BTD-320). POSIX sh (dash).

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
DB="$WORK/crl.xdb"
export XCA_SERVER_DB_PASSWORD="Server-Db-Pw-313"
BASE=$((28000 + $$ % 990))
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
. "$SERVER_TEST_DIR/config/lib.sh"

# --- the test PKI -------------------------------------------------------------
o() { "$OPENSSL" "$@" > /dev/null 2>&1 || die "openssl $1 failed: $*"; }
# newca <name> <CN> [options of openssl req]
newca() {
    n=$1 cn=$2
    shift 2
    o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$n.key" \
        -out "$P/$n.pem" -subj "/CN=$cn" -days 2 "$@"
}
# leaf <name> <CN> <issuing ca> <ext>
leaf() {
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$P/$1.key" \
        -out "$P/$1.csr" -subj "/CN=$2"
    o x509 -req -in "$P/$1.csr" -CA "$P/$3.pem" -CAkey "$P/$3.key" -CAcreateserial \
        -out "$P/$1.pem" -days 2 -extfile "$P/$4.ext"
}
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$P/server.ext"
# with the key identifier of the CA: H6 has two CAs of one name
printf 'extendedKeyUsage=clientAuth\nauthorityKeyIdentifier=keyid:always\n' > "$P/client.ext"
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' \
    > "$P/ca.ext"
newca root "crl test root"
leaf sub "crl test sub" root ca
leaf stray "crl test stray" root ca
leaf server server root server
for n in admin admin2 resumed header body demoted; do
    leaf "$n" "$n" root client
done
for n in subclient subadmin; do
    leaf "$n" "$n" sub client
done
leaf strayclient strayclient stray client
cat "$P/root.pem" "$P/sub.pem" > "$P/clients.pem"
ROOT="CN=crl test root"
SUB="CN=crl test sub"

# crlexts <ca>: CRL extension sections in the configuration of xs_crl
crlexts() {
    xs_cadb "$P" "$1" || die "no CA index of $1"
    cat >> "$P/$1.db/ca.cnf" <<EOT
[ aki ]
authorityKeyIdentifier = keyid:always
[ delta ]
2.5.29.27 = critical,ASN1:INTEGER:1
[ unknown ]
1.2.3.4.5 = critical,ASN1:NULL
[ akiserial ]
authorityKeyIdentifier = keyid:always,issuer:always
[ onlyuser ]
issuingDistributionPoint = critical,@idp_onlyuser
[ idp_onlyuser ]
onlyuser = TRUE
[ onlyca ]
issuingDistributionPoint = critical,@idp_onlyca
[ idp_onlyca ]
onlyCA = TRUE
[ reasons ]
issuingDistributionPoint = critical,@idp_reasons
[ idp_reasons ]
onlysomereasons = keyCompromise
[ indirect ]
issuingDistributionPoint = critical,@idp_indirect
[ idp_indirect ]
indirectCRL = TRUE
[ empty ]
authorityKeyIdentifier = keyid:always
2.5.29.28 = critical,DER:3000
[ akiuri ]
authorityKeyIdentifier = keyid:always
issuingDistributionPoint = critical,@idp_uri
[ uri ]
issuingDistributionPoint = critical,@idp_uri
[ idp_uri ]
fullname = URI:http://crl.example.test/x.crl
EOT
}
crlexts root
crlexts sub
# crl <ca> <out> [options]: a CRL of the CA in <out>.pem
crl() {
    c=$1 f=$2
    shift 2
    xs_crl "$P" "$c" "$P/$f.pem" "$@" || die "the CRL $f of $c failed"
}
# both <root crl> <sub crl> <file>: tls.client_crl of the two CAs
both() { cat "$P/$1.pem" "$P/$2.pem" > "$P/$3.pem"; }
crl root root-crl
crl sub sub-crl
both root-crl sub-crl clients-crl

# --- database and configuration -------------------------------------------------
"$BXC_PKI" init --db "$DB" --password env:XCA_SERVER_DB_PASSWORD \
    --cn "CRL Test CA" --validity P1Y > "$WORK/init.json" 2> "$WORK/init.err" ||
    die "bxc-pki init failed: $(cat "$WORK/init.err")"
cc() { printf '{ "subject": "CN=%s", "issuer": "%s" }' "$1" "$2"; }
# roles <certs of ca-admin>
roles() { printf '[ %s ]' "$(xs_role ca-admin "\"client_certs\": [ $1 ]")"; }
KEPT="$(cc admin "$ROOT"), $(cc admin2 "$ROOT"), $(cc resumed "$ROOT"), $(cc header "$ROOT"), $(cc body "$ROOT"), $(cc subclient "$SUB"), $(cc subadmin "$SUB"), $(cc strayclient "CN=crl test stray")"
ALL="$KEPT, $(cc demoted "$ROOT")"
# config <port> <client_ca> <client_crl> <certs of ca-admin>
config() {
    xs_config listen/port "$1" database/path "$(xs_str "$DB")" \
        tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
        tls/client_ca "$(xs_str "$P/$2.pem")" tls/client_crl "$(xs_str "$P/$3.pem")" \
        limits/read_timeout_s 150 auth/denied_per_minute 1000 \
        roles "$(roles "$4")" || die "xs_config failed"
}

# --- requests ---------------------------------------------------------------------
# tls <out> <cert> [options of s_client]: stdin over TLS, the answer in <out>
tls() {
    out=$1 cert=$2
    shift 2
    timeout 180 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" -CAfile "$P/root.pem" \
        -cert "$P/$cert.pem" -key "$P/$cert.key" "$@" > "$out" 2> "$out.tls"
}
# send <out> <cert> <method> <target> [options of s_client]
send() {
    sout=$1 scert=$2 smethod=$3 starget=$4
    shift 4
    printf '%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n' \
        "$smethod" "$starget" | tls "$sout" "$scert" "$@"
}
status() { head -1 "$1" 2> /dev/null | tr -d '\r' | cut -d' ' -f2; }
# expect <label> <out> <status> [<text of the answer>]
expect() {
    s=$(status "$2")
    [ "$s" = "$3" ] || {
        fail "$1: status '${s:-no answer}', expected $3: $(tail -1 "$2" 2> /dev/null) $(tail -1 "$2.tls" 2> /dev/null)"
        return 1
    }
    [ $# -lt 4 ] || grep -q "$4" "$2" || {
        fail "$1: no '$4' in the answer: $(tail -1 "$2")"
        return 1
    }
}
# refused <label> <out> [<alert>]: no HTTP answer, the client saw the alert
refused() {
    if grep -q '^HTTP/' "$2"; then
        fail "$1: an HTTP answer: $(head -1 "$2")"
        return 1
    fi
    [ $# -lt 3 ] || grep -qi "$3" "$2.tls" ||
        fail "$1: no TLS alert '$3': $(tr '\n' ' ' < "$2.tls")"
}
sql() { "$SQL_EXEC" "$DB" -c "$1" 2>&1; }
pj() { printf "json_extract(CAST(params AS TEXT), '\$.%s')" "$1"; }
fp() {
    "$OPENSSL" x509 -in "$P/$1.pem" -noout -fingerprint -sha256 | cut -d= -f2 |
        tr -d : | tr 'A-F' 'a-f'
}
# have <label> <count, or +N for at least N> <where>: entries of the last run
have() {
    n=$(sql "SELECT COUNT(*) FROM audit_log WHERE seq > $START AND $3")
    case "$2" in
    +*) [ "$n" -ge "${2#+}" ] 2> /dev/null && return 0 ;;
    *) [ "$n" = "$2" ] && return 0 ;;
    esac
    fail "$1: $n audit entries, expected $2 ($3)"
}
# until_true <seconds> <command>...: polls
until_true() {
    left=$(($1 * 5))
    shift
    until "$@"; do
        left=$((left - 1))
        [ "$left" -gt 0 ] || return 1
        sleep 0.2
    done
}
start() {
    "$SERVER" --config "$2" > "$WORK/srv/$1.out" 2> "$WORK/srv/$1.err" &
    PID=$!
    up "$1"
}
# up <label>: waits until the server PID answers
up() {
    for _ in $(seq 1 60); do
        kill -0 "$PID" 2> /dev/null || {
            fail "$1: xca-server exited at start: $(cat "$WORK/srv/$1.err")"
            PID=""
            return 1
        }
        send "$R/$1-up" admin GET /v1/health
        [ "$(status "$R/$1-up")" = 200 ] && return 0
        sleep 1
    done
    fail "$1: xca-server does not answer /v1/health: $(cat "$WORK/srv/$1.err")"
    kill -KILL "$PID" 2> /dev/null
    PID=""
    return 1
}
# logged <label> <n>: the server has logged n reloads by SIGHUP
logged() { [ "$(grep -c 'SIGHUP: nothing changed\|"config_reload"' "$WORK/srv/$1.err")" = "$2" ]; }
# stop <label>: SIGTERM, exit 0; sets START, the seq of the run's server.start
stop() {
    START=0
    [ -n "$PID" ] || return 1
    kill -TERM "$PID"
    rc=0
    wait "$PID" || rc=$?
    PID=""
    [ "$rc" -eq 0 ] || fail "$1: xca-server exit $rc after SIGTERM: $(cat "$WORK/srv/$1.err")"
    START=$(sql "SELECT MAX(seq) FROM audit_log WHERE action = 'server.start'")
}
# refused_start <label> <client_ca> <client_crl> <text of the detail> [<pointer>]
refused_start() {
    config $((BASE + 9)) "$2" "$3" "$ALL" > "$WORK/$1.json"
    timeout 20 "$SERVER" --config "$WORK/$1.json" > "$WORK/srv/$1.out" 2> "$WORK/srv/$1.err"
    rc=$?
    if [ "$rc" = 2 ] && grep -q '"code": *"invalid_config"' "$WORK/srv/$1.err" &&
        grep -q "${5:-/tls/client_crl}" "$WORK/srv/$1.err" && grep -q "$4" "$WORK/srv/$1.err"; then
        ok "start refused: $1"
    else
        fail "$1: exit $rc, expected 2 with invalid_config ${5:-/tls/client_crl} ($4): $(cat "$WORK/srv/$1.err")"
    fi
}

# === H1, H2, H3: revocations by a reload ===============================================
PORT=$BASE
cp "$P/clients-crl.pem" "$P/h-crl.pem"
config "$PORT" clients h-crl "$ALL" > "$WORK/h.json"
if start h "$WORK/h.json"; then
    # H1: a session of each protocol before the revocation
    # session <out> <options>: one request that leaves the client time for
    # the session tickets; the full output of s_client
    session() {
        sout=$1
        shift
        { printf 'GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'; sleep 1; } |
            timeout 30 "$OPENSSL" s_client -ign_eof -connect "127.0.0.1:$PORT" \
                -CAfile "$P/root.pem" "$@" > "$sout" 2>&1
    }
    for v in tls1_2 tls1_3; do
        session "$R/h1-$v" "-$v" -cert "$P/resumed.pem" -key "$P/resumed.key" -sess_out "$P/$v.sess"
        grep -q 'HTTP/1.1 200' "$R/h1-$v" || fail "H1 $v: no answer before the revocation"
    done

    send "$R/h2-before" subclient GET /v1/status
    expect "H2 a certificate of the intermediate CA" "$R/h2-before" 200
    send "$R/h2-stray" strayclient GET /v1/status -cert_chain "$P/stray.pem"
    refused "H2 an intermediate CA without CRL" "$R/h2-stray"

    # H3: three requests that are not complete when the reload comes. The
    # first has sent a part of its header, the others wait with their body,
    # authenticated (auth.login is written)
    rm -f "$WORK/go"
    held() { until_true 120 test -e "$WORK/go"; }
    { printf 'GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nGET /v1/status HTTP/1.1\r\n'
        held
        printf 'Host: 127.0.0.1\r\n\r\n'; } | tls "$R/h3-header" header &
    H1PID=$!
    for n in body demoted; do
        { printf 'POST /v1/reload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n'
            held
            printf '{}'; } | tls "$R/h3-$n" "$n" &
        eval "PID_$n=\$!"
    done
    logins() {
        [ "$(sql "SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login' AND actor IN ('cert:$(fp header)', 'cert:$(fp body)', 'cert:$(fp demoted)')")" = 3 ]
    }
    until_true 30 logins || fail "H3: the open connections did not log in"

    for n in resumed header body sub; do
        xs_revoke "$P" root "$n" || fail "revoking $n failed"
    done
    crl root h-root2
    both h-root2 sub-crl h-crl
    config "$PORT" clients h-crl "$KEPT" > "$WORK/h.json"
    send "$R/h-reload" admin POST /v1/reload
    expect "reload with the revocations" "$R/h-reload" 200 crl_next_update
    : > "$WORK/go"
    wait "$H1PID" "$PID_body" "$PID_demoted"

    for v in tls1_2 tls1_3; do
        # no session at all is the best answer of the server
        if [ ! -s "$P/$v.sess" ]; then
            ok "H1 $v: no session was given"
            continue
        fi
        session "$R/h1-$v-again" "-$v" -sess_in "$P/$v.sess"
        grep -q '^Reused' "$R/h1-$v-again" && fail "H1 $v: the session was resumed"
        grep -q 'HTTP/1.1 [0-9]' "$R/h1-$v-again" &&
            fail "H1 $v: an answer after the revocation: $(grep -o 'HTTP/1.1 [0-9]*' "$R/h1-$v-again")"
    done
    ok "H1 no session resumption"

    send "$R/h2-after" subclient GET /v1/status
    refused "H2 a certificate of a revoked intermediate CA" "$R/h2-after" "certificate revoked"
    ok "H2 the whole chain counts"

    [ "$(grep -o 'HTTP/1.1 [0-9]*' "$R/h3-header" | tr '\n' ' ')" = "HTTP/1.1 200 HTTP/1.1 401 " ] ||
        fail "H3 open connection: expected 200, then 401: $(grep -o 'HTTP/1.1 [0-9]*' "$R/h3-header" | tr '\n' ' ')"
    expect "H3 revoked while the body was awaited" "$R/h3-body" 401 unauthenticated
    grep -qi '^connection: close' "$R/h3-body" || fail "H3: the connection of the revoked client stays open"
    expect "H3 the role was taken away while the body was awaited" "$R/h3-demoted" 403 forbidden
    ok "H3 open connections"
    stop h
    have "H2 revoked intermediate CA" +1 "action = 'auth.denied' AND $(pj reason) = 'revoked' AND error_code = 'tls_handshake_failed' AND $(pj subject) IN ('$SUB', 'CN=subclient')"
    have "H2 intermediate CA without CRL" 1 "action = 'auth.denied' AND $(pj reason) = 'crl_missing'"
    have "H3 refused requests" 2 "action = 'auth.denied' AND error_code = 'unauthenticated' AND $(pj reason) = 'revoked' AND $(pj subject) IN ('CN=header', 'CN=body')"
    have "H3 reloads" 1 "action = 'config.reload'"
    ok "H1-H3 audit entries"
fi

# === H4: CRLs no handshake could use =====================================================
for x in delta:"delta CRL" unknown:"critical extension" onlyuser:"only a part" \
    empty:"an empty issuing" onlyca:"only a part" reasons:"only a part" indirect:"only a part" uri:"cannot be used"; do
    n=${x%%:*}
    crl root "h4-$n-root" -crlexts "$n"
    both "h4-$n-root" sub-crl "h4-$n"
    refused_start "h4-$n" clients "h4-$n" "${x#*:}"
done
newca nosign "crl test nosign" -addext keyUsage=critical,keyCertSign
crl nosign nosign-crl
refused_start h4-nosign nosign nosign-crl "may not sign CRLs"

PORT=$((BASE + 1))
crl root h4-root
both h4-root sub-crl h4-crl
config "$PORT" clients h4-crl "$ALL" > "$WORK/h4.json"
# H1 to H3 revoked sub in the index of root: the certificates of sub need a
# sub that is not revoked here
if start h4 "$WORK/h4.json"; then
    cp "$P/h4-onlyuser.pem" "$P/h4-crl.pem"
    send "$R/h4-bad" admin POST /v1/reload
    expect "H4 reload of a limited CRL" "$R/h4-bad" 422 /tls/client_crl
    rm "$P/h4-crl.pem"
    send "$R/h4-absent" admin POST /v1/reload
    expect "H4 reload without the file" "$R/h4-absent" 422 /tls/client_crl
    send "$R/h4-kept" admin GET /v1/status
    expect "H4 the CRLs in use are kept" "$R/h4-kept" 200
    # a reload that revokes its caller applies
    xs_revoke "$P" root admin2
    crl root h4-root2
    both h4-root2 sub-crl h4-crl
    send "$R/h4-self" admin2 POST /v1/reload
    expect "H4 a reload that revokes its caller" "$R/h4-self" 200
    send "$R/h4-selfafter" admin2 GET /v1/status
    refused "H4 the caller after its revocation" "$R/h4-selfafter" "certificate revoked"
    # H5: another client CA at the same path
    cp "$P/clients.pem" "$P/clients-old.pem"
    newca new "crl test new"
    crl new new-crl
    cat "$P/new.pem" >> "$P/clients.pem"
    cat "$P/new-crl.pem" >> "$P/h4-crl.pem"
    send "$R/h5" admin POST /v1/reload
    expect "H5 another content of client_ca" "$R/h5" 422 /tls/client_ca
    cp "$P/clients-old.pem" "$P/clients.pem"
    send "$R/h5-kept" admin GET /v1/status
    expect "H5 the client CAs in use are kept" "$R/h5-kept" 200
    ok "H4, H5 reloads"
    stop h4
    have "H4, H5 failed reloads" 3 "action = 'config.reload' AND result = 'failure' AND error_code = 'invalid_config'"
fi

# a CRL of the intermediate CA with a distribution point: right for certificates
# that name it, so it loads; subclient does not name it
leaf sub3 "crl test sub" root ca
cat "$P/root.pem" "$P/sub3.pem" > "$P/clients3.pem"
for n in subclient subadmin; do leaf "$n" "$n" sub3 client; done
crlexts sub3
crl sub3 sub3-crl
crl sub3 sub3-uri -crlexts uri
both h4-root2 sub3-crl h4s-crl
PORT=$((BASE + 2))
config "$PORT" clients3 h4s-crl "$ALL" > "$WORK/h4s.json"
if start h4s "$WORK/h4s.json"; then
    both h4-root2 sub3-uri h4s-crl
    send "$R/h4s-self" subadmin POST /v1/reload
    expect "H4 a reload that locks out its caller" "$R/h4s-self" 422 /tls/client_crl
    send "$R/h4s-kept" subadmin GET /v1/status
    expect "H4 the caller is still served" "$R/h4s-kept" 200
    send "$R/h4s-other" admin POST /v1/reload
    expect "H4 a CRL with a distribution point" "$R/h4s-other" 200
    send "$R/h4s-out" subclient GET /v1/status
    refused "H4 a certificate without that distribution point" "$R/h4s-out"
    stop h4s
    have "H4 crl_invalid" 1 "action = 'auth.denied' AND $(pj reason) = 'crl_invalid'"
    grep -q 'distribution point' "$WORK/srv/h4s.err" || fail "H4: no log line about the distribution point"
    ok "H4 distribution point"
fi

# === H6: a renewed client CA ============================================================
# the same key: one CRL
o req -x509 -key "$P/root.key" -out "$P/root-renewed.pem" -subj "/CN=crl test root" -days 3
cat "$P/root.pem" "$P/root-renewed.pem" > "$P/h6-same.pem"
PORT=$((BASE + 3))
config "$PORT" h6-same h4-root2 "$ALL" > "$WORK/h6.json"
if start h6 "$WORK/h6.json"; then
    send "$R/h6-valid" admin GET /v1/status
    expect "H6 renewed with the same key" "$R/h6-valid" 200
    send "$R/h6-revoked" body GET /v1/status
    refused "H6 revoked, renewed with the same key" "$R/h6-revoked" "certificate revoked"
    stop h6
fi
cat "$P/h4-root2.pem" "$P/h4-root2.pem" > "$P/h6-twice.pem"
# a CRL that names the serial number of one of the two
crl root h6-serial -crlexts akiserial
refused_start h6-serial h6-same h6-serial "authority key identifier"
refused_start h6-twice h6-same h6-twice "two CRLs of"
# a new key: a CRL of each
newca rekeyed "crl test root"
crlexts rekeyed
leaf newadmin admin rekeyed client
leaf newrevoked body rekeyed client
xs_revoke "$P" rekeyed newrevoked
cat "$P/root.pem" "$P/rekeyed.pem" > "$P/h6-new.pem"
crl root h6-root-aki -crlexts aki
crl rekeyed h6-rekeyed-aki -crlexts aki
both h6-root-aki h6-rekeyed-aki h6-aki
crl rekeyed h6-rekeyed
both h4-root2 h6-rekeyed h6-noaki
refused_start h6-one h6-new h6-root-aki "no CRL of the client CA"
refused_start h6-noaki h6-new h6-noaki "authority key identifier"
PORT=$((BASE + 4))
config "$PORT" h6-new h6-aki "$ALL" > "$WORK/h6n.json"
if start h6n "$WORK/h6n.json"; then
    for n in admin newadmin; do
        send "$R/h6n-$n" "$n" GET /v1/status
        expect "H6 a new key: $n" "$R/h6n-$n" 200
    done
    for n in body newrevoked; do
        send "$R/h6n-$n" "$n" GET /v1/status
        refused "H6 a new key: $n" "$R/h6n-$n" "certificate revoked"
    done
    stop h6n
fi
ok "H6 a renewed client CA"

# === H8: a self-signed client certificate ================================================
newca selfsigned selfsigned -addext extendedKeyUsage=clientAuth
crl selfsigned selfsigned-crl
cat "$P/root.pem" "$P/selfsigned.pem" > "$P/h8.pem"
both h4-root2 selfsigned-crl h8-crl
PORT=$((BASE + 6))
config "$PORT" h8 h8-crl "$ALL, $(cc selfsigned CN=selfsigned)" > "$WORK/h8.json"
if start h8 "$WORK/h8.json"; then
    send "$R/h8" selfsigned GET /v1/status
    refused "H8 a self-signed client certificate" "$R/h8"
    stop h8
    have "H8 refusal" 1 "action = 'auth.denied' AND error_code = 'tls_handshake_failed' AND $(pj subject) = 'CN=selfsigned'"
    ok "H8 self-signed client certificate"
fi

# === H7: expiry while the server runs, and SIGHUP ========================================
PORT=$((BASE + 5))
cp "$P/h4-root2.pem" "$P/h7-crl.pem"
config "$PORT" root h7-crl "$ALL" > "$WORK/h7.json"
if start h7 "$WORK/h7.json"; then
    # the short CRL comes with a reload: its time does not depend on how
    # long the start takes
    crl root h7-crl -crlsec 15
    made=$(date +%s)
    send "$R/h7-short" admin POST /v1/reload
    expect "H7 reload of a CRL that expires soon" "$R/h7-short" 200
    left=$((made + 17 - $(date +%s)))
    [ "$left" -gt 0 ] && sleep "$left"
    send "$R/h7-expired" admin GET /v1/status
    refused "H7 after the CRL expired" "$R/h7-expired"
    n=$(grep -c '"client_crl_expired"' "$WORK/srv/h7.err")
    [ "$n" = 1 ] || fail "H7: $n log lines client_crl_expired, expected 1: $(cat "$WORK/srv/h7.err")"
    printf 'no CRL here\n' > "$P/h7-crl.pem"
    kill -HUP "$PID"
    until_true 30 logged h7 1 || fail "H7: no log line of the failed reload: $(cat "$WORK/srv/h7.err")"
    kill -0 "$PID" 2> /dev/null || fail "H7: SIGHUP ended the server"
    cp "$P/h4-root2.pem" "$P/h7-crl.pem"
    kill -HUP "$PID"
    until_true 30 logged h7 2 || fail "H7: no log line of the reload: $(cat "$WORK/srv/h7.err")"
    send "$R/h7-after" admin GET /v1/status
    expect "H7 after SIGHUP with a new CRL" "$R/h7-after" 200
    stop h7
    have "H7 crl_expired" +1 "action = 'auth.denied' AND $(pj reason) = 'crl_expired' AND $(pj subject) = 'CN=admin'"
    have "H7 failed reload" 1 "action = 'config.reload' AND result = 'failure' AND actor NOT LIKE 'cert:%'"
    have "H7 reload" 1 "action = 'config.reload' AND result = 'success' AND actor NOT LIKE 'cert:%' AND $(pj crl_next_update) LIKE '20%Z'"
    ok "H7 expiry and SIGHUP"
fi

# === H9: several client CAs, some with an expired CRL ======================================
# next has the name of root and a new key, certified with the key of root;
# unlisted is the same, but not in tls.client_ca
leaf next "crl test root" root ca
leaf unlisted "crl test root" root ca
crlexts next
for n in nextclient nextrevoked; do leaf "$n" "$n" next client; done
leaf unlistedclient unlistedclient unlisted client
xs_revoke "$P" next nextrevoked || fail "revoking nextrevoked failed"
cat "$P/root.pem" "$P/sub3.pem" "$P/next.pem" > "$P/h9.pem"
# h9crl <file>: tls.client_crl of the three CAs, from h9-root, h9-sub, h9-next
h9crl() { cat "$P/h9-root.pem" "$P/h9-sub.pem" "$P/h9-next.pem" > "$P/$1.pem"; }
crl root h9-root -crlexts aki
crl sub3 h9-sub
crl next h9-next -crlexts aki
h9crl h9-crl
XCA_TEST_CRL_KEY="crl-test-api-key-0123456789-0123456789"
export XCA_TEST_CRL_KEY
PORT=$((BASE + 7))
H9ADMIN=$(xs_role ca-admin "\"client_certs\": [ $ALL, $(cc nextclient "$ROOT"), $(cc nextrevoked "$ROOT"), $(cc unlistedclient "$ROOT") ]")
H9KEY=$(xs_role reader "\"api_keys\": [ { \"id\": \"leaked\", \"secret\": \"env:XCA_TEST_CRL_KEY\" } ]")
# h9config <roles>
h9config() {
    xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
        tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
        tls/client_ca "$(xs_str "$P/h9.pem")" tls/client_crl "$(xs_str "$P/h9-crl.pem")" \
        auth/api_keys true auth/denied_per_minute 1000 roles "[ $1 ]" \
        > "$WORK/h9.json" || die "xs_config failed"
}
# bykey <out>: a request with the API key and without a certificate
bykey() {
    printf 'GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nX-API-Key: %s\r\n\r\n' \
        "$XCA_TEST_CRL_KEY" | timeout 60 "$OPENSSL" s_client -quiet -connect "127.0.0.1:$PORT" \
        -CAfile "$P/root.pem" > "$1" 2> "$1.tls"
}
h9config "$H9ADMIN, $H9KEY"
if start h9 "$WORK/h9.json"; then
    for n in admin subclient nextclient demoted; do
        send "$R/h9-$n" "$n" GET /v1/status
        expect "H9 $n" "$R/h9-$n" 200
    done
    bykey "$R/h9-key"
    expect "H9 the API key" "$R/h9-key" 200
    send "$R/h9-nextrevoked" nextrevoked GET /v1/status
    refused "H9 revoked by the renewed CA" "$R/h9-nextrevoked" "certificate revoked"
    send "$R/h9-unlisted" unlistedclient GET /v1/status -cert_chain "$P/unlisted.pem"
    refused "H9 a renewed CA that only the client sends" "$R/h9-unlisted"

    crl sub3 h9-sub -crlsec 30
    crl next h9-next -crlexts aki -crlsec 30
    made=$(date +%s)
    h9crl h9-crl
    send "$R/h9-short" admin POST /v1/reload
    expect "H9 reload of CRLs that expire soon" "$R/h9-short" 200
    warned() { [ "$(grep '"client_crl_expired"' "$WORK/srv/h9.err" | grep -c "$SUB")" = "$1" ]; }
    left=$((made + 32 - $(date +%s)))
    [ "$left" -gt 0 ] && sleep "$left"
    for n in subclient nextclient nextrevoked; do
        send "$R/h9-exp-$n" "$n" GET /v1/status
        refused "H9 the CRL of the CA expired: $n" "$R/h9-exp-$n"
    done

    until_true 10 warned 1 || fail "H9: no log line client_crl_expired that names $SUB: $(cat "$WORK/srv/h9.err")"

    # beside the expired CRLs: a revocation of root, a role that is taken away
    xs_revoke "$P" root demoted || fail "revoking demoted failed"
    crl root h9-root -crlexts aki
    h9crl h9-crl
    h9config "$H9ADMIN"
    kill -HUP "$PID"
    until_true 30 logged h9 1 || fail "H9: no log line of the reload: $(cat "$WORK/srv/h9.err")"
    send "$R/h9-revoked" demoted GET /v1/status
    refused "H9 revoked beside an expired CRL" "$R/h9-revoked" "certificate revoked"
    bykey "$R/h9-nokey"
    expect "H9 the API key was taken away beside an expired CRL" "$R/h9-nokey" 401 unauthenticated
    send "$R/h9-admin2" admin GET /v1/status
    expect "H9 a CA with a CRL in force" "$R/h9-admin2" 200
    for n in subclient nextclient nextrevoked; do
        send "$R/h9-still-$n" "$n" GET /v1/status
        refused "H9 still expired: $n" "$R/h9-still-$n"
    done
    until_true 10 warned 2 || fail "H9: no warning about the expired CRL a reload has taken: $(cat "$WORK/srv/h9.err")"

    # new CRLs, then the expired ones again
    cp "$P/h9-crl.pem" "$P/h9-expired.pem"
    crl sub3 h9-sub
    crl next h9-next -crlexts aki
    h9crl h9-crl
    send "$R/h9-new" admin POST /v1/reload
    expect "H9 reload of new CRLs" "$R/h9-new" 200
    cp "$P/h9-expired.pem" "$P/h9-crl.pem"
    send "$R/h9-old" admin POST /v1/reload
    expect "H9 an expired CRL instead of one in force" "$R/h9-old" 422 "expired at"
    send "$R/h9-sub2" subclient GET /v1/status
    expect "H9 the CRLs in force are kept" "$R/h9-sub2" 200
    stop h9
    have "H9 crl_expired" +6 "action = 'auth.denied' AND $(pj reason) = 'crl_expired' AND $(pj subject) IN ('CN=subclient', 'CN=nextclient', 'CN=nextrevoked')"
    have "H9 crl_missing" 1 "action = 'auth.denied' AND $(pj reason) = 'crl_missing' AND $(pj subject) = 'CN=unlistedclient'"
    refused_start h9-expired h9 h9-expired "expired at"
    crl next h9-next -crlexts akiuri
    h9crl h9-uri
    refused_start h9-uri h9 h9-uri "distribution point"
    # as next, but without an authority key identifier: issuer and subject are
    # the same, so it looks self-signed and its revocation by root is not seen
    printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=none\n' > "$P/noaki.ext"
    leaf noaki "crl test root" root noaki
    crlexts noaki
    crl noaki noaki-crl -crlexts aki
    cat "$P/root.pem" "$P/noaki.pem" > "$P/h9-noaki.pem"
    both h9-root noaki-crl h9-noaki-crl
    refused_start h9-noaki h9-noaki h9-noaki-crl "not self-signed" /tls/client_ca
    ok "H9 several client CAs, some with an expired CRL"
fi

# === H10: SIGHUP while the server starts ===================================================
# the start waits for the password of the TLS key in a FIFO (the key is not
# encrypted, any password does)
PORT=$((BASE + 8))
mkfifo "$WORK/h10.fifo" || die "mkfifo failed"
xs_config listen/port "$PORT" database/path "$(xs_str "$DB")" \
    tls/cert "$(xs_str "$P/server.pem")" tls/key "$(xs_str "$P/server.key")" \
    tls/key_password "$(xs_str "file:$WORK/h10.fifo")" \
    tls/client_ca "$(xs_str "$P/root.pem")" tls/client_crl "$(xs_str "$P/h4-root2.pem")" \
    roles "$(roles "$ALL")" > "$WORK/h10.json" || die "xs_config failed"
"$SERVER" --config "$WORK/h10.json" > "$WORK/srv/h10.out" 2> "$WORK/srv/h10.err" &
PID=$!
# the shell opens the FIFO when the server reads it
timeout 30 sh -c 'exec 9> "$1"; kill -HUP "$2"; sleep 0.5; echo password >&9' sh \
    "$WORK/h10.fifo" "$PID" 2> /dev/null
if up h10; then
    until_true 30 logged h10 1 || fail "H10: no reload after the start: $(cat "$WORK/srv/h10.err")"
    stop h10
    have "H10 reload" 1 "action = 'config.reload' AND result = 'success'"
    ok "H10 SIGHUP while the server starts"
fi

[ "$fails" -eq 0 ] || { log "FAIL: $fails check(s)"; exit 1; }
log "ok: xca-server and the CRLs of the client CAs"
