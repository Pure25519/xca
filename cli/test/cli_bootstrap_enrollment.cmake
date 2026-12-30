# bxc-pki bootstrap, section enrollment (BTD-356): the aliases and
# registrations of the lab file issue certificates for an RSA and a P-256
# request; every way a line of the file meets its stored row (kept, changed,
# new secret, removed, back again, changed by hand, expired, lost key), with
# its use count; what the file no longer has loses its access; very broad
# patterns are named in every run, with --plan and in the audit log; no
# secret is in any output or in the database.

include("${LIB}")
include("${CMAKE_CURRENT_LIST_DIR}/cli_bootstrap_lib.cmake")

set(SECRET_A "First-Secret-Of-Plc-0001")
set(SECRET_B "Other-Secret-Of-Plc-0002")
set(ENV{SECRET_A} "${SECRET_A}")
set(ENV{SECRET_B} "${SECRET_B}")
set(ENV{REG} "${SECRET_A}")

# --- helpers ---------------------------------------------------------------
# csr(<name> <key options> <subject> <san>): ${WORK}/<name>.csr
function(csr name key subject san)
  openssl_run(o req -new -nodes ${key} -keyout "${WORK}/${name}.key"
      -out "${WORK}/${name}.csr" -subj "${subject}"
      -addext "subjectAltName=${san}")
endfunction()

# enrolls(<label> <est label> <name> <secret source> <request> <CA name>):
# the certificate is from this CA
function(enrolls label alias name secret request ca)
  fixture("${label}" enroll ${alias} ${name} ${secret} "${WORK}/${request}.csr")
  file(WRITE "${WORK}/issued.pem"
      "-----BEGIN CERTIFICATE-----\n${out}-----END CERTIFICATE-----\n")
  openssl_run(o x509 -in "${WORK}/issued.pem" -noout -issuer)
  if(NOT o MATCHES "${ca}")
    fail("${label}: issued by '${o}', expected ${ca}")
  endif()
endfunction()

# not_enrolled(<label> <code> <est label> <name> <secret source> <request>)
function(not_enrolled label code alias name secret request)
  execute_process(COMMAND "${FIXTURE}" "${DB}" env:BXC_DB_PW enroll ${alias}
      ${name} ${secret} "${WORK}/${request}.csr" WORKING_DIRECTORY "${WORK}"
      INPUT_FILE /dev/null RESULT_VARIABLE r OUTPUT_VARIABLE o
      ERROR_VARIABLE e TIMEOUT ${T120})
  file(APPEND "${TRANSCRIPT}" "### ${label}\nexit ${r}\n${o}${e}\n")
  if(r EQUAL 0 OR NOT e MATCHES "(^|\n)${code}: ")
    fail("${label}: expected ${code}, got (${r}): ${o}${e}")
  endif()
endfunction()

# apply(<label> <json> <created> <kept> <updated> <removed> [--plan]): counts
# of aliases and registrations only; the result in ${r}, warning codes in ${w}
function(apply label json c k u d)
  bs_write(run.json "${json}")
  bxc("${label}" 0 bootstrap --file "${file}" --db "${DB}" ${ARGN})
  one_doc("${label}" "${out}" cli-result r)
  bs_actions("${r}" acts)
  list(FILTER acts INCLUDE REGEX "^(enrollment|registration):")
  foreach(p "create|${c}" "keep|${k}" "update|${u}" "remove|${d}")
    string(REPLACE "|" ";" p "${p}")
    list(GET p 0 action)
    list(GET p 1 want)
    set(l ${acts})
    list(FILTER l INCLUDE REGEX "=${action}$")
    list(LENGTH l n)
    if(NOT n EQUAL want)
      fail("${label}: ${n} ${action}, expected ${want}: ${acts}\n${r}")
    endif()
  endforeach()
  jget(n "${r}" bootstrap counts removed)
  if(NOT n EQUAL d)
    fail("${label}: counts.removed is '${n}', expected ${d}")
  endif()
  warning_codes("${r}" w)
  list(REMOVE_ITEM w no_cdp)
  set(r "${r}" PARENT_SCOPE)
  set(w "${w}" PARENT_SCOPE)
endfunction()

# entry_is(<label> <kind> <id> <member> <value>) of ${r}; a list as JSON text
# without blanks
function(entry_is label kind id member value)
  bs_entry("${r}" ${kind} "${id}" e)
  jget(v "${e}" ${member})
  string(REGEX REPLACE "[ \n]" "" v "${v}")
  if(NOT v STREQUAL value)
    fail("${label}: ${member} of ${id} is '${v}', expected '${value}':\n${r}")
  endif()
endfunction()

# has_warnings(<label> <code>...): exactly these codes in ${w}, those about
# the URLs of the CAs left out
function(has_warnings label)
  set(got ${w})
  set(want ${ARGN})
  list(SORT got)
  list(SORT want)
  if(NOT "${got}" STREQUAL "${want}")
    fail("${label}: warnings '${got}', expected '${want}':\n${r}")
  endif()
endfunction()

# value_is(<label> <statement> <value>)
function(value_is label statement value)
  sql("${label}" "${statement}")
  string(STRIP "${out}" out)
  if(NOT out STREQUAL value)
    fail("${label}: '${out}', expected '${value}'")
  endif()
endfunction()

# no_secrets(): neither in what the programs wrote nor in the database
function(no_secrets)
  foreach(s "${SECRET_A}" "${SECRET_B}" "$ENV{BXC_PKI_EST_IDIAL_SECRET}"
      "$ENV{BXC_PKI_CMP_IDIAL_SECRET}")
    execute_process(COMMAND grep -a -c -F -e "${s}" "${TRANSCRIPT}" "${DB}"
        RESULT_VARIABLE res OUTPUT_VARIABLE o)
    if(NOT res EQUAL 1)
      fail("a registration secret is in the output or the database: ${o}")
    endif()
  endforeach()
endfunction()

# --- the lab file ------------------------------------------------------------
apply("lab, plan" "${lab}" 4 0 0 0 --plan)
if(EXISTS "${DB}")
  fail("--plan made the database")
endif()
apply("lab" "${lab}" 4 0 0 0)
has_warnings("lab")
entry_is("lab" registration est:opcua-server/idial id 1)
entry_is("lab" registration est:opcua-server/idial alias opcua-server)
entry_is("lab" enrollment cmp:devices ca ot-rsa-issuing)
value_is("lab: enabled" "SELECT COUNT(*) FROM enroll_aliases WHERE enabled=1" 2)
value_is("lab: path" "SELECT COUNT(*) FROM enroll_aliases WHERE protocol='cmp' AND document LIKE '%\"path_alias\":\"/pkix\"%'" 1)
# the alias names its CAs by their certificates, not by the ids of the file
value_is("lab: CA ids" "SELECT COUNT(*) FROM enroll_aliases WHERE document LIKE '%ot-rsa%' OR document LIKE '%new CA%'" 0)
set(EC "-newkey;ec;-pkeyopt;ec_paramgen_curve:P-256")
csr(lab-rsa "-newkey;rsa:2048" "/CN=plc1.lab.example.org" "DNS:plc1.lab.example.org")
csr(lab-ec "${EC}" "/CN=plc2.lab.example.org" "DNS:plc2.lab.example.org,IP:192.0.2.7")
csr(lab-foreign "${EC}" "/CN=plc2.example.com" "DNS:plc2.example.com")
enrolls("lab RSA" opcua-server idial env:BXC_PKI_EST_IDIAL_SECRET lab-rsa "BxC OT RSA Issuing CA")
enrolls("lab P-256" opcua-server idial env:BXC_PKI_EST_IDIAL_SECRET lab-ec "BxC OT P-256 Issuing CA")
not_enrolled("lab, other name" san_not_registered opcua-server idial env:BXC_PKI_EST_IDIAL_SECRET lab-foreign)
not_enrolled("lab, other secret" registration_denied opcua-server idial env:SECRET_A lab-ec)
no_secrets()

# --- one alias, line by line ---------------------------------------------------
set(DB "${WORK}/lines.xdb")
file(COPY "${CMAKE_CURRENT_LIST_DIR}/../../test/service/data/profiles"
    DESTINATION "${BS}/ot")
set(BASE [=[{"schema": "urn:bxc-pki:schema:bootstrap:v1",
 "database": {"type": "sqlite", "path": "x.xdb", "password": "env:BXC_DB_PW"},
 "profiles": ["ot/profiles/opcua-server.json", "ot/profiles/opcua-user.json", "ot/profiles/tls-server-web.json"],
 "cas": [{"id": "one", "cn": "Line CA One", "key": "ec-p256", "validity": "P5Y",
   "profiles": ["opcua-server", "opcua-user", "tls-server-web"]},
  {"id": "two", "cn": "Line CA Two", "key": "ec-p256", "validity": "P5Y",
   "profiles": ["opcua-server"]}],
 "enrollment": [{"protocol": "est", "label": "plc", "ca": "one",
   "profile": "opcua-server", "auth": "basic", "registrations": [
     {"name": "dev", "secret": "env:REG",
      "application_uri": "urn:bxc:lab:plc1", "allowed_names": ["plc1"], "reusable": false}]}]}]=])
set(REG est:plc/dev)
csr(plc1 "${EC}" "/CN=plc1" "URI:urn:bxc:lab:plc1,DNS:plc1")

apply("first" "${BASE}" 2 0 0 0)
has_warnings("first")
apply("same" "${BASE}" 0 2 0 0)
enrolls("plc1" plc dev env:SECRET_A plc1 "Line CA One")
csr(plc1x "${EC}" "/CN=plc1" "URI:urn:bxc:lab:plc1,DNS:plc1")
not_enrolled("plc1 again, used" registration_used plc dev env:SECRET_A plc1x)

# a member that can change does so in place, with the use count
string(JSON j SET "${BASE}" enrollment 0 registrations 0 allowed_names [=[["plc1", "plc1.example.org"]]=])
apply("names" "${j}" 0 1 1 0)
entry_is("names" registration ${REG} changed "[\"allowed_names\"]")
entry_is("names" registration ${REG} uses 1)
entry_is("names" registration ${REG} id 1)
string(JSON j SET "${j}" enrollment 0 registrations 0 validity "\"P1Y\"")
apply("validity" "${j}" 0 1 1 0)
entry_is("validity" registration ${REG} changed "[\"validity\"]")
value_is("validity" "SELECT CAST(strftime('%Y', not_after) AS INTEGER) - CAST(strftime('%Y', created) AS INTEGER) FROM enroll_registrations" 1)
apply("validity again" "${j}" 0 2 0 0)
apply("no validity" "${BASE}" 0 1 1 0)
value_is("no validity" "SELECT not_after IS NULL FROM enroll_registrations" 1)

# another CA is a change of the alias
string(JSON j SET "${BASE}" enrollment 0 ca "\"two\"")
apply("other CA" "${j}" 0 1 1 0)
entry_is("other CA" enrollment est:plc changed "[\"ca\"]")
apply("first CA" "${BASE}" 0 1 1 0)
string(JSON j SET "${BASE}" enrollment 0 enabled "false")
apply("disabled" "${j}" 0 1 1 0)
entry_is("disabled" enrollment est:plc enabled OFF)
apply("enabled" "${BASE}" 0 1 1 0)

# --plan reads no secret, so it cannot see that one changed
set(ENV{REG} "${SECRET_B}")
apply("plan, new secret" "${BASE}" 0 2 0 0 --plan)
string(JSON uc GET "${r}" bootstrap unchecked)
if(NOT uc MATCHES "registration:est:plc/dev")
  fail("--plan does not say that it left the secret unchecked:\n${r}")
endif()

# a new secret is a new registration, and the old one ends
apply("new secret" "${BASE}" 1 1 0 1)
not_enrolled("old secret" registration_denied plc dev env:SECRET_A plc1)
enrolls("new secret" plc dev env:SECRET_B plc1 "Line CA One")
# the old secret again: its row, already used
set(ENV{REG} "${SECRET_A}")
apply("old secret back" "${BASE}" 0 1 1 1)
has_warnings("old secret back" registration_used)
entry_is("old secret back" registration ${REG} id 1)
entry_is("old secret back" registration ${REG} uses 1)
apply("old secret kept" "${BASE}" 0 2 0 0)

# a line taken out ends the access; put back it is no new registration
string(JSON j SET "${BASE}" enrollment 0 registrations "[]")
apply("line out, plan" "${j}" 0 1 0 1 --plan)
apply("line out" "${j}" 0 1 0 1)
not_enrolled("line out" registration_denied plc dev env:SECRET_A plc1)
apply("line out again" "${j}" 0 1 0 0)
apply("line back" "${BASE}" 0 1 1 0)
has_warnings("line back" registration_used)
entry_is("line back" registration ${REG} changed "[\"retired\"]")
value_is("line back" "SELECT COUNT(*) FROM enroll_registrations" 2)

# a row whose identity was changed by hand is another registration: a new one is
# made. With other changes it gets the values and the secret of the file, and
# its use count stays
sql("by hand" "UPDATE enroll_registrations SET document='{}' WHERE id=1")
apply("by hand" "${BASE}" 1 1 0 1)
enrolls("by hand" plc dev env:SECRET_A plc1x "Line CA One")
sql("notAfter by hand" "UPDATE enroll_registrations SET not_after='2001-01-01T00:00:00Z' WHERE id=3")
apply("end by hand" "${BASE}" 0 1 1 0)
has_warnings("end by hand" registration_used)
entry_is("end by hand" registration ${REG} changed "[\"secret_unreadable\",\"validity\"]")
value_is("end by hand" "SELECT not_after IS NULL FROM enroll_registrations WHERE id=3" 1)

# the end counts from the creation: a line put back does not start again
string(JSON j SET "${BASE}" enrollment 0 registrations 0 name "\"short\"")
string(JSON j SET "${j}" enrollment 0 registrations 0 validity "\"PT1S\"")
apply("short" "${j}" 1 1 0 1)
apply("short out" "${BASE}" 0 1 1 1)
execute_process(COMMAND "${CMAKE_COMMAND}" -E sleep 2)
apply("short back" "${j}" 0 1 1 1)
has_warnings("short back" registration_expired)

# the key is lost: what the file has works again, the rest is gone
apply("before the loss" "${BASE}" 0 1 1 1)
sql("key lost" "DELETE FROM enroll_keys")
apply("key lost" "${BASE}" 0 1 1 0)
has_warnings("key lost" enrollment_key_replaced registration_used)
entry_is("key lost" registration ${REG} id 3)
apply("key lost, again" "${BASE}" 0 2 0 0)
# a retired row nobody can read may have had this secret
set(ENV{REG} "${SECRET_B}")
string(JSON j SET "${BASE}" enrollment 0 registrations "[]")
apply("out" "${j}" 0 1 0 1)
sql("key lost" "DELETE FROM enroll_keys")
apply("unknown secret back" "${BASE}" 0 1 1 0)
list(REMOVE_DUPLICATES w)
has_warnings("unknown secret back" enrollment_key_replaced
    registration_secret_unknown registration_used)
set(ENV{REG} "${SECRET_A}")
# a removed row that was used and that nobody can read may have had this secret
sql("used" "UPDATE enroll_registrations SET uses=1 WHERE id=2")
apply("first secret" "${BASE}" 1 1 0 1)
has_warnings("first secret" registration_secret_unknown)

# two rows nobody can read: the one that was used comes back
apply("both out" "${j}" 0 1 0 1)
sql("uses" "UPDATE enroll_registrations SET uses=0, retired=1")
sql("used" "UPDATE enroll_registrations SET uses=1 WHERE id=3")
sql("key lost" "DELETE FROM enroll_keys")
apply("used one back" "${BASE}" 0 1 1 0)
entry_is("used one back" registration ${REG} id 3)
# in use, not used, but a used one nobody can read: it is said
sql("swap" "UPDATE enroll_registrations SET retired=1-retired WHERE id IN (3, 5)")
sql("key lost" "DELETE FROM enroll_keys")
apply("used one stays out" "${BASE}" 0 1 1 0)
entry_is("used one stays out" registration ${REG} id 5)
has_warnings("used one stays out" enrollment_key_replaced
    registration_secret_unknown)

# an error in the middle of the writing leaves nothing behind
string(JSON j SET "${BASE}" enrollment 0 repeat_window "\"PT5M\"")
string(JSON j SET "${j}" enrollment 0 registrations 0 organization "\"BxC\"")
sql("trigger" "CREATE TRIGGER no_rows BEFORE UPDATE ON enroll_registrations BEGIN SELECT RAISE(ABORT, 'refused'); END")
db_state(before)
bs_write(middle.json "${j}")
bxc("error in the middle" 1 bootstrap --file "${file}" --db "${DB}")
if(NOT err MATCHES "refused")
  fail("error in the middle: not that of the trigger:\n${err}")
endif()
db_state(after)
if(NOT before STREQUAL after)
  fail("error in the middle: the database changed:\n${before}\n---\n${after}")
endif()
sql("no trigger" "DROP TRIGGER no_rows")

# what another program stored can be removed
sql("no name" "INSERT INTO enroll_registrations (id, protocol, label, name, document, uses, created, retired) SELECT 99, protocol, label, '', '{}', 0, created, 0 FROM enroll_registrations WHERE id=1")
sql("no protocol" "INSERT INTO enroll_aliases (protocol, label, document, enabled, created) SELECT 'scep', 'x', '{', 1, created FROM enroll_aliases WHERE label='plc'")
apply("odd rows" "${BASE}" 0 2 0 2)
apply("odd rows again" "${BASE}" 0 2 0 0)

# what this version cannot do disables the alias it had
string(JSON j SET "${BASE}" enrollment 0 approval "\"manual\"")
apply("manual, plan" "${j}" 0 0 1 0 --plan)
apply("manual" "${j}" 0 0 1 0)
entry_is("manual" enrollment est:plc enabled OFF)
bs_skipped("${r}" skipped)
if(NOT skipped STREQUAL "/enrollment/0")
  fail("manual: skipped is '${skipped}'")
endif()
not_enrolled("manual" enrollment_alias_unknown plc dev env:SECRET_A plc1)
apply("manual again" "${j}" 0 0 0 0)
entry_is("manual again" enrollment est:plc action skip)
apply("auto" "${BASE}" 0 1 1 0)

# no section: nothing is touched; an empty one takes all access away
string(JSON j REMOVE "${BASE}" enrollment)
db_state(before)
apply("no section" "${j}" 0 0 0 0)
db_state(after)
if(NOT before STREQUAL after)
  fail("no section: the database changed:\n${before}\n---\n${after}")
endif()
string(JSON j SET "${BASE}" enrollment "[]")
apply("empty section" "${j}" 0 0 0 2)
apply("empty section again" "${j}" 0 0 0 0)
value_is("empty section" "SELECT COUNT(*) FROM enroll_aliases WHERE enabled=1" 0)
apply("section back" "${BASE}" 0 0 2 0)

# --- broad patterns, and lines one request can fit -----------------------------
string(JSON j SET "${BASE}" enrollment 0 registrations [=[[
  {"name": "any", "secret": "env:SECRET_B", "application_uri": {"pattern": "urn:bxc:lab:*"},
   "allowed_names": ["*", "0.0.0.0/0", "::/0", "*.lab.example.org"]},
  {"name": "any", "secret": "env:SECRET_B", "application_uri": "urn:bxc:lab:plc9"},
  {"name": "any", "secret": "env:SECRET_B", "profile": "opcua-user", "user": "op",
   "organization": "BxC"}]]=])
foreach(run "--plan;3;1;0;1" "real;3;1;0;1" "real;0;4;0;0")
  list(POP_FRONT run how)
  string(REPLACE "real" "" plan "${how}")
  apply("broad ${plan}" "${j}" ${run} ${plan})
  has_warnings("broad ${plan}" registration_overlap registration_pattern_broad
      registration_pattern_broad registration_pattern_broad)
  string(JSON ws GET "${r}" warnings)
  foreach(p "'\\*'" "'0\\.0\\.0\\.0/0'" "'::/0'")
    if(NOT ws MATCHES "/enrollment/0/registrations/0/allowed_names: [^\n]*${p}[^\n]*'any'[^\n]*est:plc")
      fail("broad ${plan}: no warning with pattern ${p}, registration and alias:\n${ws}")
    endif()
  endforeach()
endforeach()
string(JSON j SET "${BASE}" enrollment 0 registrations 0 organization "\"BxC\"")
string(JSON j SET "${j}" enrollment 0 trusted_client_cas "[\"two\"]")
string(JSON j SET "${j}" enrollment 0 auth "\"tls-client-cert\"")
apply("other warnings" "${j}" 0 0 2 3)
has_warnings("other warnings" no_first_certificate profile_option_unused
    trusted_client_cas_unused)

audit_entries(a)
audit_has("${a}" "\"action\":\"enrollment\\.registration_create\".*\"broad_patterns\":\"\\* 0\\.0\\.0\\.0/0 ::/0\".*registration_pattern_broad" "broad patterns")
audit_has("${a}" "\"action\":\"enrollment\\.alias_remove\"" "alias removed")
audit_has("${a}" "\"action\":\"enrollment\\.key_replace\"" "key replaced")
audit_has("${a}" "\"action\":\"bootstrap\\.apply\".*\"removed\":2" "removed in bootstrap.apply")

# --- text ------------------------------------------------------------------
bs_write(run.json "${BASE}")
bxc("text" 0 bootstrap --file "${file}" --db "${DB}" --text)
foreach(line "removed 0, skipped 0" "enrollment est:plc: update"
    "registration est:plc/dev: update, id ")
  string(FIND "${out}" "${line}" pos)
  if(pos LESS 0)
    fail("text: no '${line}':\n${out}")
  endif()
endforeach()
no_secrets()
