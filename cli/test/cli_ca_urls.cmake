# bxc-pki ca-urls (BTD-354): the CRL, caIssuers and OCSP URLs of a CA in
# the certificates it issues. Setting one kind leaves the others, an empty
# value removes a kind, --clear all; init takes the same options; openssl
# reads the extensions and verifies the chain with the CRL; sign, renew
# and init warn (no_cdp, ca_url_replaced, csr_extensions_ignored,
# ca_urls_not_inherited), --plan says the same and writes nothing; a
# damaged row has a way out; every change is one audit entry ca.urls.

include("${LIB}")

set(U http://pki.lab)

# urls(<doc> <crl> <ca_issuers> <ocsp>): the ca_urls member; values with
# spaces between several URLs
function(urls label doc crl cer ocsp)
  foreach(p "crl_distribution_points|${crl}" "ca_issuers|${cer}" "ocsp|${ocsp}")
    string(REPLACE "|" ";" p "${p}")
    list(GET p 0 member)
    list(LENGTH p n)
    set(want "")
    if(n GREATER 1)
      list(GET p 1 want)
    endif()
    jlen(n "${doc}" ca_urls ${member})
    set(got "")
    if(n GREATER 0)
      math(EXPR last "${n} - 1")
      foreach(i RANGE ${last})
        jget(v "${doc}" ca_urls ${member} ${i})
        list(APPEND got "${v}")
      endforeach()
    endif()
    string(REPLACE ";" " " got "${got}")
    if(NOT got STREQUAL want)
      fail("${label}: ${member} '${got}', expected '${want}':\n${doc}")
    endif()
  endforeach()
endfunction()

# has_warning(<label> <doc> <code> [<regex>])
function(has_warning label doc code)
  warning_detail("${doc}" ${code} d)
  if(d STREQUAL "")
    fail("${label}: no warning ${code}:\n${doc}")
  endif()
  if(ARGC GREATER 3 AND NOT d MATCHES "${ARGV3}")
    fail("${label}: warning ${code} '${d}' does not match ${ARGV3}")
  endif()
endfunction()
function(no_warning label doc code)
  warning_codes("${doc}" codes)
  if("${code}" IN_LIST codes)
    fail("${label}: unexpected warning ${code}:\n${doc}")
  endif()
endfunction()

# url_entries(<var>): number of ca.urls entries
function(url_entries var)
  sql("ca.urls entries" "SELECT COUNT(*) FROM audit_log WHERE action='ca.urls'")
  string(STRIP "${out}" n)
  set(${var} "${n}" PARENT_SCOPE)
endfunction()

# --- init with the options ------------------------------------------------------
bxc("init bad url" 2 init --db "${DB}" ${PW} --cn Root --key ec-p256
    --crl-url https://pki.lab/root.crl)
expect_error("init bad url" invalid_ca_url)
if(NOT detail MATCHES "--crl-url.*http://host")
  fail("init bad url: '${detail}' does not say what is accepted")
endif()
bxc("init" 0 init --db "${DB}" ${PW} --cn Root --key ec-p256
    --crl-url ${U}/crl/root.crl --ca-issuers-url ${U}/aia/root.cer)
one_doc("init" "${out}" cli-result r)
no_warning("init of a root" "${r}" no_cdp)
object_doc("${r}" certificate root)
string(JSON root_id GET "${root}" id)
pem_file("${root}" "${WORK}/root.pem")
extension("${root}" crlDistributionPoints v)
if(NOT v STREQUAL "NOTFOUND")
  fail("the self-signed root has a CDP: ${v}")
endif()

# --- show: no transaction, no entry --------------------------------------------
url_entries(n1)
bxc("show" 0 ca-urls --db "${DB}" ${PW} --ca Root)
one_doc("show" "${out}" cli-result r)
urls("show" "${r}" ${U}/crl/root.crl ${U}/aia/root.cer "")
bxc("show text" 0 ca-urls --db "${DB}" ${PW} --ca Root --text)
if(NOT out MATCHES "crl_distribution_points: ${U}/crl/root.crl" OR
   NOT out MATCHES "ocsp: -" OR out MATCHES "nothing written")
  fail("show --text:\n${out}")
endif()
bxc("show without password" 0 ca-urls --db "${DB}" --ca Root)
url_entries(n2)
if(NOT n1 EQUAL 1 OR NOT n2 EQUAL 1)
  fail("${n1}, then ${n2} entries ca.urls, expected 1 of init")
endif()
bxc("show --plan" 2 ca-urls --db "${DB}" ${PW} --ca Root --plan)
expect_error("show --plan" conflicting_options)

# "--ocsp-url=": CMake drops an empty argument of its own
# --- one kind at a time ----------------------------------------------------------
bxc("plan ocsp" 0 ca-urls --db "${DB}" ${PW} --ca Root --ocsp-url ${U}/ocsp
    --plan)
one_doc("plan ocsp" "${out}" cli-result r)
urls("plan ocsp" "${r}" ${U}/crl/root.crl ${U}/aia/root.cer ${U}/ocsp)
jget(ch "${r}" ca_urls changed)
if(NOT ch)
  fail("plan ocsp: not reported as changed:\n${r}")
endif()
bxc("ocsp" 0 ca-urls --db "${DB}" ${PW} --ca Root --ocsp-url ${U}/ocsp)
one_doc("ocsp" "${out}" cli-result r)
urls("ocsp" "${r}" ${U}/crl/root.crl ${U}/aia/root.cer ${U}/ocsp)
url_entries(n)
if(NOT n EQUAL 2)
  fail("ocsp: ${n} entries ca.urls, expected 2 (--plan writes none)")
endif()
bxc("ocsp again" 0 ca-urls --db "${DB}" ${PW} --ca Root --ocsp-url ${U}/ocsp)
one_doc("ocsp again" "${out}" cli-result r)
jget(ch "${r}" ca_urls changed)
url_entries(n)
if(ch OR NOT n EQUAL 2)
  fail("ocsp again: changed '${ch}', ${n} entries")
endif()
bxc("empty beside a url" 2 ca-urls --db "${DB}" ${PW} --ca Root
    --ocsp-url= --ocsp-url ${U}/ocsp)
expect_error("empty beside a url" invalid_value)
bxc("clear and set" 2 ca-urls --db "${DB}" ${PW} --ca Root --clear
    --ocsp-url ${U}/ocsp)
expect_error("clear and set" conflicting_options)
bxc("ca empty" 2 ca-urls --db "${DB}" ${PW} --ca=)
expect_error("ca empty" invalid_value)
bxc("two" 0 ca-urls --db "${DB}" ${PW} --ca Root
    --crl-url ${U}/crl/root.crl --crl-url http://two.lab/root.crl)
one_doc("two" "${out}" cli-result r)
urls("two" "${r}" "${U}/crl/root.crl http://two.lab/root.crl"
    ${U}/aia/root.cer ${U}/ocsp)

# --- a sub CA and a leaf: openssl reads them, verifies with the CRL --------------
bxc("sub" 0 init --db "${DB}" ${PW} --cn Sub --key ec-p256 --parent Root)
one_doc("sub" "${out}" cli-result r)
no_warning("sub" "${r}" no_cdp)
object_doc("${r}" certificate sub)
pem_file("${sub}" "${WORK}/sub.pem")
openssl_run(t x509 -in "${WORK}/sub.pem" -noout -text)
foreach(line "URI:${U}/crl/root.crl" "URI:http://two.lab/root.crl"
    "OCSP - URI:${U}/ocsp" "CA Issuers - URI:${U}/aia/root.cer")
  string(FIND "${t}" "${line}" pos)
  if(pos LESS 0)
    fail("openssl x509 -text of the sub CA has no '${line}':\n${t}")
  endif()
endforeach()

file(WRITE "${WORK}/csr.cnf" "[req]\ndistinguished_name=dn\nreq_extensions=ext\nprompt=no\n[dn]\nCN=dev\n[ext]\nsubjectAltName=DNS:dev.lab\ncrlDistributionPoints=URI:http://evil.lab/e.crl\nauthorityInfoAccess=OCSP;URI:http://evil.lab/\n")
openssl_run(t req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes
    -keyout "${WORK}/dev.key" -config "${WORK}/csr.cnf" -out "${WORK}/dev.csr")
xca_run("import csr" 0 --database "${DB}" ${PW} --import "${WORK}/dev.csr")

# without URLs: no CDP, said by the plan and the run
bxc("plan no cdp" 0 sign dev --db "${DB}" ${PW} --ca Sub --plan)
one_doc("plan no cdp" "${out}" cli-result r)
has_warning("plan no cdp" "${r}" no_cdp)
no_warning("plan no cdp" "${r}" csr_extensions_ignored)
bxc("sign no cdp" 0 sign dev --db "${DB}" ${PW} --ca Sub --name dev0)
one_doc("sign no cdp" "${out}" cli-result r)
has_warning("sign no cdp" "${r}" no_cdp "ca-urls")
object_doc("${r}" certificate dev0)
string(JSON dev0_id GET "${dev0}" id)

bxc("sub urls" 0 ca-urls --db "${DB}" ${PW} --ca Sub --crl-url ${U}/crl/sub.crl)
bxc("plan sign" 0 sign dev --db "${DB}" ${PW} --ca Sub --plan)
one_doc("plan sign" "${out}" cli-result r)
has_warning("plan sign" "${r}" csr_extensions_ignored "authorityInfoAccess")
no_warning("plan sign" "${r}" no_cdp)
if(NOT out MATCHES "${U}/crl/sub.crl" OR out MATCHES "evil")
  fail("plan sign does not show the CDP of the CA:\n${out}")
endif()
bxc("sign" 0 sign dev --db "${DB}" ${PW} --ca Sub --name dev1)
one_doc("sign" "${out}" cli-result r)
has_warning("sign" "${r}" csr_extensions_ignored "crlDistributionPoints")
object_doc("${r}" certificate dev1)
string(JSON dev1_id GET "${dev1}" id)
pem_file("${dev1}" "${WORK}/dev1.pem")
openssl_run(t x509 -in "${WORK}/dev1.pem" -noout -text)
if(NOT t MATCHES "URI:${U}/crl/sub.crl" OR t MATCHES "evil")
  fail("the leaf has not the CDP of its CA:\n${t}")
endif()
set(crls "")
foreach(ca Root Sub)
  bxc("crl ${ca}" 0 crl --db "${DB}" ${PW} --ca ${ca})
  one_doc("crl ${ca}" "${out}" cli-result r)
  object_doc("${r}" crl c)
  string(JSON pem GET "${c}" pem)
  string(APPEND crls "${pem}")
endforeach()
file(WRITE "${WORK}/crls.pem" "${crls}")
openssl_run(v verify -x509_strict -crl_check_all -CAfile "${WORK}/root.pem"
    -untrusted "${WORK}/sub.pem" -CRLfile "${WORK}/crls.pem" "${WORK}/dev1.pem")
if(NOT v MATCHES "dev1.pem: OK")
  fail("openssl verify -crl_check_all: ${v}")
endif()

# --- renew: the values of the CA, both named ----------------------------------------
bxc("move" 0 ca-urls --db "${DB}" ${PW} --ca Sub --crl-url http://new.lab/sub.crl)
foreach(mode plan run)
  set(extra --name dev1-new)
  if(mode STREQUAL "plan")
    set(extra --plan)
  endif()
  bxc("renew ${mode}" 0 renew ${dev1_id} --db "${DB}" ${PW} ${extra})
  one_doc("renew ${mode}" "${out}" cli-result r)
  has_warning("renew ${mode}" "${r}" ca_url_replaced
      "http://new.lab/sub.crl.*before: ${U}/crl/sub.crl")
endforeach()
object_doc("${r}" certificate c)
extension("${c}" crlDistributionPoints v)
if(NOT v MATCHES "new.lab" OR v MATCHES "pki.lab")
  fail("renewed CDP '${v}'")
endif()
bxc("renew without cdp" 0 renew ${dev0_id} --db "${DB}" ${PW} --name dev0-new)
one_doc("renew without cdp" "${out}" cli-result r)
no_warning("renew without cdp" "${r}" ca_url_replaced)
no_warning("renew without cdp" "${r}" no_cdp)
no_warning("renew without cdp" "${r}" ca_url_kept)

# --- renew: a kind the CA has no value for is kept and named ------------------------
bxc("no crl url" 0 ca-urls --db "${DB}" ${PW} --ca Sub --crl-url=)
foreach(mode plan run)
  set(extra --name dev1-kept)
  if(mode STREQUAL "plan")
    set(extra --plan)
  endif()
  bxc("kept ${mode}" 0 renew ${dev1_id} --db "${DB}" ${PW} ${extra})
  one_doc("kept ${mode}" "${out}" cli-result r)
  has_warning("kept ${mode}" "${r}" ca_url_kept
      "crlDistributionPoints.*the CA has no value for this one: ${U}/crl/sub.crl")
  no_warning("kept ${mode}" "${r}" no_cdp)
endforeach()
sql("kept audit" "SELECT params FROM audit_log WHERE seq=(SELECT MAX(seq) FROM audit_log WHERE action='certificate.renew')")
if(NOT out MATCHES "\"kept_urls\":\"crlDistributionPoints=${U}/crl/sub.crl\"")
  fail("kept: audit entry ${out}")
endif()
bxc("crl url back" 0 ca-urls --db "${DB}" ${PW} --ca Sub --crl-url http://new.lab/sub.crl)

# --- a new key: not inherited, the file name is taken -------------------------------
bxc("rekey" 0 renew Sub --db "${DB}" ${PW} --rekey --name Sub2)
one_doc("rekey" "${out}" cli-result r)
has_warning("rekey" "${r}" ca_urls_not_inherited)
bxc("rekey urls" 0 ca-urls --db "${DB}" ${PW} --ca Sub2)
one_doc("rekey urls" "${out}" cli-result r)
urls("rekey urls" "${r}" "" "" "")
foreach(p "" --plan)
  bxc("name in use ${p}" 1 ca-urls --db "${DB}" ${PW} --ca Sub2
      --crl-url http://other.lab/SUB.crl ${p})
  expect_error("name in use ${p}" ca_url_in_use)
endforeach()
bxc("init name in use" 1 init --db "${DB}" ${PW} --cn Third --key ec-p256
    --crl-url http://other.lab/sub.crl)
expect_error("init name in use" ca_url_in_use)
count_items(key nk)

# --- another certificate of an existing issuer: its URLs, one kind changed ------------
sql("root key" "SELECT pkey FROM x509super WHERE item=${root_id}")
string(STRIP "${out}" root_key)
foreach(mode --plan "")
  bxc("same issuer ${mode}" 0 init --db "${DB}" ${PW} --cn Root --name RootB
      --use-key ${root_key} --crl-url ${U}/crl/root.crl ${mode})
endforeach()
bxc("same issuer urls" 0 ca-urls --db "${DB}" ${PW} --ca RootB)
one_doc("same issuer urls" "${out}" cli-result r)
urls("same issuer urls" "${r}" ${U}/crl/root.crl ${U}/aia/root.cer ${U}/ocsp)
bxc("two again" 0 ca-urls --db "${DB}" ${PW} --ca RootB
    --crl-url ${U}/crl/root.crl --crl-url http://two.lab/root.crl)

# --- refusals ---------------------------------------------------------------------------
bxc("no ca" 1 ca-urls --db "${DB}" ${PW} --ca dev0 --crl-url ${U}/x.crl)
expect_error("no ca" issuer_not_ca)

# --- a damaged row ------------------------------------------------------------------------
sql("damage" "UPDATE settings SET value='{' WHERE value LIKE '%new.lab/sub.crl%'")
bxc("damaged show" 1 ca-urls --db "${DB}" ${PW} --ca Sub)
expect_error("damaged show" ca_urls_invalid)
bxc("damaged sign" 1 sign dev --db "${DB}" ${PW} --ca Sub)
expect_error("damaged sign" ca_urls_invalid)
bxc("damaged set" 0 ca-urls --db "${DB}" ${PW} --ca Sub --crl-url ${U}/crl/sub.crl)
one_doc("damaged set" "${out}" cli-result r)
has_warning("damaged set" "${r}" ca_urls_invalid)
urls("damaged set" "${r}" ${U}/crl/sub.crl "" "")
sql("damage again" "UPDATE settings SET value='{' WHERE value LIKE '%crl/sub.crl%'")
bxc("damaged clear" 0 ca-urls --db "${DB}" ${PW} --ca Sub --clear)
sql("rows" "SELECT COUNT(*) FROM settings WHERE key_ LIKE 'caurl%'")
if(NOT out MATCHES "^1")
  fail("after --clear: ${out} rows, expected the one of Root")
endif()

# --- "" removes one kind -------------------------------------------------------------------
bxc("remove ocsp" 0 ca-urls --db "${DB}" ${PW} --ca Root --ocsp-url=)
one_doc("remove ocsp" "${out}" cli-result r)
urls("remove ocsp" "${r}" "${U}/crl/root.crl http://two.lab/root.crl"
    ${U}/aia/root.cer "")

audit_entries(a)
audit_has("${a}" "\"action\":\"ca\\.urls\".*\"old_cdp\":\"${U}/crl/sub.crl\"" "ca.urls with the old value")
audit_has("${a}" "\"merge\":\"[^\"]*crlDistributionPoints=csr_dropped" "merge names the dropped extension")
audit_has("${a}" "\"error_code\":\"ca_url_in_use\"|\"code\":\"ca_url_in_use\"|ca_url_in_use" "refusal")
