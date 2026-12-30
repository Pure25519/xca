# bxc-pki bootstrap, refused enrollment sections (BTD-356): each error names
# its JSON pointer and changes nothing, --plan says the same where it needs no
# secret. Elements for later versions are skipped with a reason.

include("${LIB}")
include("${CMAKE_CURRENT_LIST_DIR}/cli_bootstrap_lib.cmake")

set(ENV{GOOD} "Good-Secret-Of-0001")
set(ENV{OTHER} "Other-Secret-Of-0002")
set(ENV{SHORT15} "123456789012345")
set(ENV{SHORT12} "123456789012")
file(COPY "${CMAKE_CURRENT_LIST_DIR}/../../test/service/data/profiles"
    DESTINATION "${BS}/ot")
set(BASE [=[{"schema": "urn:bxc-pki:schema:bootstrap:v1",
 "database": {"type": "sqlite", "path": "x.xdb", "password": "env:BXC_DB_PW"},
 "profiles": ["ot/profiles/opcua-server.json", "ot/profiles/opcua-user.json", "ot/profiles/opcua-https.json",
   "ot/profiles/tls-server-web.json", "ot/profiles/tls-server-web-keygen.json", "ot/profiles/opcua-client.json"],
 "cas": [{"id": "one", "cn": "CA One", "key": "ec-p256", "validity": "P5Y",
   "profiles": ["opcua-server", "opcua-user", "opcua-https", "tls-server-web", "tls-server-web-keygen"]},
  {"id": "own", "cn": "CA Own", "key": "ec-p256", "validity": "P5Y", "key_password": "env:OTHER",
   "profiles": ["opcua-server"]},
  {"id": "ext", "parent": "external", "cn": "CA Ext", "key": "ec-p256", "validity": "P5Y"}],
 "enrollment": [{"protocol": "est", "label": "plc", "ca": "one",
   "profile": "opcua-server", "auth": "basic", "registrations": [
     {"name": "dev", "secret": "env:GOOD", "application_uri": "urn:bxc:lab:plc1"}]}]}]=])
bs_write(base.json "${BASE}")
bxc("base" 0 bootstrap --file "${file}" --db "${DB}")

set(E /enrollment/0)
set(R ${E}/registrations/0)

# plan_says(<label> <code> <pointer> [<exit code>]): --plan of refused.json: an error of the
# file ends it with code, one of an object is an entry with code
function(plan_says label code pointer)
  execute_process(COMMAND "${BXC_PKI}" bootstrap --file "${BS}/refused.json"
      --db "${DB}" --plan WORKING_DIRECTORY "${WORK}" INPUT_FILE /dev/null
      RESULT_VARIABLE r OUTPUT_VARIABLE o ERROR_VARIABLE e TIMEOUT ${T60})
  # a CA is looked up in the file, a profile in the database too
  set(want 0)
  if(code STREQUAL "invalid_bootstrap_file" OR (code STREQUAL "unknown_reference" AND
     NOT pointer MATCHES "/profile$"))
    set(want 1)
  endif()
  if(ARGN)
    set(want ${ARGN})
  endif()
  if(NOT r EQUAL want)
    fail("${label}, plan: exit ${r}, expected ${want}:\n${o}\n${e}")
  endif()
  if(r EQUAL 0)
    jget(n "${o}" bootstrap counts errors)
    if(n EQUAL 0 OR n STREQUAL "NOTFOUND")
      fail("${label}, plan: no error:\n${o}")
    endif()
    set(e "${o}")
  endif()
  if(NOT e MATCHES "\"code\": ?\"${code}\"")
    fail("${label}, plan: no ${code} (${r}):\n${e}")
  endif()
  if(NOT e MATCHES "\"detail\": ?\"${pointer}: ")
    fail("${label}, plan: the detail does not start with ${pointer}:\n${e}")
  endif()
endfunction()

# alias(<label> <code> <pointer below the entry> <member> <value>)
function(alias label code ptr member value)
  string(JSON j SET "${BASE}" enrollment 0 ${member} "${value}")
  refused("${label}" ${code} "${E}${ptr}" "${j}")
  plan_says("${label}" ${code} "${E}${ptr}")
endfunction()
# reg(<label> <code> <pointer below the registration> <member> <value>
#   [<exit code of --plan>])
function(reg label code ptr member value)
  string(JSON j SET "${BASE}" enrollment 0 registrations 0 ${member} "${value}")
  refused("${label}" ${code} "${R}${ptr}" "${j}")
  plan_says("${label}" ${code} "${R}${ptr}" ${ARGN})
endfunction()
# without(<label> <pointer> <path>...): a required member
function(without label ptr)
  string(JSON j REMOVE "${BASE}" ${ARGN})
  refused("${label}" invalid_bootstrap_file "${ptr}" "${j}")
endfunction()

# --- the alias -----------------------------------------------------------------
set(BAD invalid_bootstrap_file)
string(JSON j SET "${BASE}" enrollment "{}")
refused("no array" ${BAD} /enrollment "${j}")
foreach(m protocol label ca profile auth registrations)
  without("no ${m}" ${E}/${m} enrollment 0 ${m})
endforeach()
alias("protocol" ${BAD} /protocol protocol "\"scep\"")
alias("label" ${BAD} /label label "\"Plc\"")
string(REPEAT "x" 64 long)
alias("long label" ${BAD} /label label "\"${long}\"")
alias("enabled" ${BAD} /enabled enabled "\"yes\"")
alias("unknown member" ${BAD} /secret secret "\"env:GOOD\"")
alias("CMP member" ${BAD} /path_alias path_alias "\"/x\"")
alias("auth of CMP" ${BAD} /auth auth "\"pbm\"")
alias("approval" ${BAD} /approval approval "\"maybe\"")
alias("repeat window" ${BAD} /repeat_window repeat_window "\"ten minutes\"")
alias("minimum 11" ${BAD} /min_secret_length min_secret_length 11)
alias("minimum 1025" ${BAD} /min_secret_length min_secret_length 1025)
alias("empty CA map" ${BAD} /ca ca "{}")
alias("CA key type" ${BAD} /ca/dsa ca "{\"dsa\": \"one\"}")
alias("two CAs of a type" ${BAD} /ca/ec-p256 ca
    "{\"EccNistP256ApplicationCertificateType\": \"one\", \"ec-p256\": \"own\"}")
alias("unknown CA" unknown_reference /ca ca "\"none\"")
alias("unknown CA of a type" unknown_reference /ca/rsa ca "{\"rsa\": \"none\"}")
alias("unknown client CA" unknown_reference /trusted_client_cas/0
    trusted_client_cas "[\"none\"]")
alias("own key password" key_password_required /ca ca "\"own\"")
# the same for a CA this run would make, and a profile it takes from its CA
string(JSON c GET "${BASE}" cas 1)
string(JSON c SET "${c}" id "\"fresh\"")
string(JSON c SET "${c}" cn "\"CA Fresh\"")
string(JSON j SET "${BASE}" cas 3 "${c}")
string(JSON j SET "${j}" enrollment 0 ca "\"fresh\"")
refused("own key password, new CA" key_password_required ${E}/ca "${j}")
plan_says("own key password, new CA" key_password_required ${E}/ca)
string(JSON j SET "${BASE}" cas 0 profiles "[\"opcua-user\"]")
refused("profile taken away" profile_not_assigned ${E}/profile "${j}")
plan_says("profile taken away" profile_not_assigned ${E}/profile)
alias("unknown profile" unknown_reference /profile profile "\"none\"")
alias("profile not assigned" profile_not_assigned /profile profile "\"opcua-client\"")
alias("profile makes the key" profile_key_source /profile profile
    "\"tls-server-web-keygen\"")
string(JSON e GET "${BASE}" enrollment 0)
string(JSON j SET "${BASE}" enrollment 1 "${e}")
refused("two labels" ${BAD} /enrollment/1/label "${j}")

# --- CMP -------------------------------------------------------------------------
string(JSON cmp SET "${e}" protocol "\"cmp\"")
string(JSON cmp SET "${cmp}" auth "\"pbm\"")
# cmp(<label> <pointer> <member> <value>)
function(cmp label ptr member value)
  string(JSON c SET "${cmp}" ${member} "${value}")
  string(JSON j SET "${BASE}" enrollment 0 "${c}")
  refused("${label}" ${BAD} "${E}${ptr}" "${j}")
endfunction()
cmp("eku_default" /eku_default eku_default "[]")
foreach(p x / // /a//b /a/../b /./a /v1 /CRL/x /ca/ /ocsp /.well-known/cmp "/a b")
  cmp("path ${p}" /path_alias path_alias "\"${p}\"")
endforeach()
cmp("owf" /pbm/owf/0 pbm "{\"owf\": [\"md5\"]}")
cmp("owf twice" /pbm/owf pbm "{\"owf\": [\"sha1\", \"sha1\"]}")
cmp("mac" /pbm/mac/0 pbm "{\"mac\": [\"hmac-md5\"]}")
cmp("iterations 499" /pbm/iterations_min pbm "{\"iterations_min\": 499}")
cmp("iterations 100001" /pbm/iterations_max pbm "{\"iterations_max\": 100001}")
cmp("iterations swapped" /pbm pbm "{\"iterations_min\": 2000, \"iterations_max\": 1000}")
cmp("salt" /pbm/salt_min pbm "{\"salt_min\": 15}")
cmp("pbm member" /pbm/kdf pbm "{\"kdf\": 1}")
string(JSON c SET "${cmp}" path_alias "\"/pkix/\"")
string(JSON d SET "${cmp}" path_alias "\"/pkix\"")
string(JSON d SET "${d}" label "\"plc2\"")
string(JSON j SET "${BASE}" enrollment "[${c}, ${d}]")
refused("one path twice" ${BAD} /enrollment/1/path_alias "${j}")

# --- the registration --------------------------------------------------------------
without("no name" ${R}/name enrollment 0 registrations 0 name)
without("no secret" ${R}/secret enrollment 0 registrations 0 secret)
reg("empty name" ${BAD} /name name "\"\"")
string(REPEAT "ä" 128 long)
reg("256 bytes of name" ${BAD} /name name "\"${long}\"")
reg("colon in the name" ${BAD} /name name "\"plc:1\"")
reg("literal secret" ${BAD} /secret secret "\"Good-Secret-Of-0001\"")
if(detail MATCHES "Good-Secret")
  fail("the refused literal secret is in the message: ${detail}")
endif()
reg("unknown registration member" ${BAD} /password password "\"x\"")
reg("name pattern" ${BAD} /allowed_names/1 allowed_names "[\"plc1\", \"plc*\"]")
reg("address with zeros" ${BAD} /allowed_names/0 allowed_names "[\"010.0.0.1\"]")
reg("URI as regular expression" ${BAD} /application_uri/pattern application_uri
    "{\"pattern\": \"^urn:bxc:[a-z]+$\"}")
reg("URI pattern member" ${BAD} /application_uri/regex application_uri
    "{\"pattern\": \"urn:bxc:*\", \"regex\": \"x\"}")
reg("URI number" ${BAD} /application_uri application_uri 5)
reg("no URI" profile_registration_invalid /application_uri application_uri "\"plc 1\"" 1)
reg("no validity" ${BAD} /validity validity "\"PT0S\"")
reg("validity past 9999" ${BAD} /validity validity "\"P9000Y\"")
reg("reusable" ${BAD} /reusable reusable "\"no\"")
reg("other profile not assigned" profile_not_assigned /profile profile
    "\"opcua-client\"")
reg("URI under a profile without" profile_registration_invalid /application_uri
    profile "\"tls-server-web\"")
reg("no user" profile_registration_missing /user profile "\"opcua-user\"")
reg("no host" profile_registration_missing /https_host profile "\"opcua-https\"")
string(JSON j REMOVE "${BASE}" enrollment 0 registrations 0 application_uri)
refused("no URI for the server" profile_registration_uri ${R}/application_uri "${j}")
string(JSON j SET "${BASE}" enrollment 0 registrations 0 profile "\"opcua-user\"")
string(JSON j SET "${j}" enrollment 0 registrations 0 user "\"op\"")
refused("no organization" profile_registration_missing ${R}/organization "${j}")
string(JSON j SET "${j}" enrollment 0 registrations 0 organization "\"a  b\"")
refused("two spaces" profile_registration_invalid ${R}/organization "${j}")

# two lines
string(JSON r GET "${BASE}" enrollment 0 registrations 0)
string(JSON j SET "${BASE}" enrollment 0 registrations 1 "${r}")
refused("the same line twice" ${BAD} ${E}/registrations/1 "${j}")
# also when one of them writes the profile of the alias
string(JSON j SET "${j}" enrollment 0 registrations 1 profile "\"opcua-server\"")
refused("the same line with its profile" ${BAD} ${E}/registrations/1 "${j}")
string(JSON j SET "${j}" enrollment 0 registrations 1 application_uri "\"urn:bxc:lab:plc2\"")
string(JSON j SET "${j}" enrollment 0 registrations 1 secret "\"env:OTHER\"")
refused("two secrets for a name" ${BAD} ${E}/registrations/1/secret "${j}")
# one value for two names: the login tells them apart, no overlap
string(JSON j SET "${j}" enrollment 0 registrations 1 name "\"dev2\"")
string(JSON j SET "${j}" enrollment 0 registrations 1 application_uri "\"urn:bxc:lab:plc1\"")
bs_write(names.json "${j}")
bxc("two names" 0 bootstrap --file "${file}" --db "${DB}" --plan)
if(NOT out MATCHES "dev2" OR out MATCHES "registration_overlap")
  fail("two names: an overlap, or no second registration:\n${out}")
endif()

# --- secrets: read before the database, never shown -------------------------------
# secret(<label> <code> <value>): the real run only, --plan reads none
function(secret label code value)
  string(JSON j SET "${BASE}" enrollment 0 registrations 0 secret "\"${value}\"")
  refused("${label}" ${code} ${R}/secret "${j}")
  bxc("${label}, plan" 0 bootstrap --file "${BS}/refused.json" --db "${DB}" --plan)
endfunction()
secret("1Password reference" unresolved_secret_reference "op://Lab/est/password")
secret("15 characters" registration_secret_too_short env:SHORT15)
if(detail MATCHES "123456789012345")
  fail("the short secret is in the message: ${detail}")
endif()
set(LINES "${DB}")
set(DB "${WORK}/none.xdb")
bxc("short secret, no database" 1 bootstrap --file "${BS}/refused.json" --db "${DB}")
if(EXISTS "${DB}")
  fail("a short secret left a database")
endif()
set(DB "${LINES}")
string(JSON j SET "${BASE}" enrollment 0 min_secret_length 12)
string(JSON j SET "${j}" enrollment 0 registrations 0 secret "\"env:SHORT12\"")
bs_write(short.json "${j}")
bxc("12 characters, allowed" 0 bootstrap --file "${file}" --db "${DB}")
string(JSON j SET "${j}" enrollment 0 min_secret_length 13)
refused("12 characters, minimum 13" registration_secret_too_short ${R}/secret "${j}")

# --- later versions ------------------------------------------------------------------
# later(<label> <reason> <entry>)
function(later label reason entry)
  string(JSON j SET "${BASE}" enrollment 1 "${entry}")
  bs_write(later.json "${j}")
  bxc("${label}" 0 bootstrap --file "${file}" --db "${DB}")
  one_doc("${label}" "${out}" cli-result r)
  # after the CA /cas/2
  jget(p "${r}" bootstrap skipped 1 element)
  jget(why "${r}" bootstrap skipped 1 reason)
  bs_entry("${r}" enrollment cmp:late x)
  jget(a "${x}" action)
  if(NOT p STREQUAL "/enrollment/1" OR NOT why MATCHES "${reason}" OR
     NOT a STREQUAL "skip")
    fail("${label}: '${p}' '${why}' '${a}':\n${r}")
  endif()
endfunction()
string(JSON cmp SET "${cmp}" label "\"late\"")
string(JSON c SET "${cmp}" auth "\"pbmac1\"")
later("pbmac1" "pbmac1" "${c}")
string(JSON c SET "${cmp}" auth "\"signature\"")
string(JSON c SET "${c}" trusted_client_cas "[\"one\"]")
later("signature" "signature" "${c}")
string(JSON c SET "${cmp}" approval "\"manual\"")
# a secret nobody can resolve is not read for a skipped entry
string(JSON c SET "${c}" registrations 0 secret "\"op://Lab/x/password\"")
later("manual" "approval" "${c}")
string(JSON c SET "${cmp}" ca "\"ext\"")
later("skipped CA" "'ext'" "${c}")
sql("nothing stored" "SELECT COUNT(*) FROM enroll_aliases WHERE label='late'")
string(STRIP "${out}" out)
if(NOT out STREQUAL "0")
  fail("a skipped entry was stored")
endif()

# --- a CA key that got its own password after the bootstrap: --plan sees it too
fixture("own password" ownpass "CA One" env:OTHER)
refused("own password, later" key_password_required ${E}/ca "${BASE}")
plan_says("own password, later" key_password_required ${E}/ca)

# --- a CA whose private key is gone
sql("no private key" "DELETE FROM private_keys")
refused("no private key" no_private_key ${E}/ca "${BASE}")
plan_says("no private key" no_private_key ${E}/ca)
bxc("no private key, plan" 0 bootstrap --file "${BS}/refused.json" --db "${DB}" --plan)
if(NOT out MATCHES "its registrations" OR NOT out MATCHES "\"enrollment:est:plc\"")
  fail("--plan does not say that it left out the registrations:\n${out}")
endif()
