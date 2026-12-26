# The URLs of the CAs in bxc-pki bootstrap (BTD-354): crl.distribution_points
# and aia are stored for the CA and appear in its sub CA and leaves. A change
# is an update; a sub CA whose certificate has the old URLs is named by a
# warning on every run until it is renewed (keep, exit code 0). A database set
# up by the build before (no stored URLs, the parent's CDP in the definition
# of the sub CA) gets its values. A kind the file does not name stays, []
# removes it.

include("${LIB}")

set(BS "${WORK}/bs")
file(MAKE_DIRECTORY "${BS}")
set(U http://pki.lab)
set(FILE1 "{\"schema\": \"urn:bxc-pki:schema:bootstrap:v1\",
 \"database\": {\"type\": \"sqlite\", \"path\": \"${DB}\", \"password\": \"env:BXC_DB_PW\"},
 \"cas\": [
  {\"id\": \"root\", \"cn\": \"URL Root\", \"key\": \"ec-p256\", \"validity\": \"P20Y\",
   \"crl\": {\"distribution_points\": [\"${U}/crl/root.crl\"]},
   \"aia\": {\"ca_issuers\": [\"${U}/aia/root.cer\"]}},
  {\"id\": \"sub\", \"parent\": \"root\", \"cn\": \"URL Sub\", \"key\": \"ec-p256\", \"validity\": \"P5Y\",
   \"crl\": {\"distribution_points\": [\"${U}/crl/sub.crl\"]}}]}")

# run(<label> <json> <sub action> <root action> [--plan]): ${r}, ${codes}
function(run label json root sub)
  file(WRITE "${BS}/file.json" "${json}\n")
  bxc("${label}" 0 bootstrap --file "${BS}/file.json" ${ARGN})
  one_doc("${label}" "${out}" cli-result r)
  foreach(i 0 1)
    jget(id "${r}" bootstrap entries ${i} bootstrap_id)
    jget(act "${r}" bootstrap entries ${i} action)
    if(NOT act STREQUAL "${${id}}")
      fail("${label}: ${id} is '${act}', expected '${${id}}':\n${r}")
    endif()
  endforeach()
  warning_codes("${r}" codes)
  set(r "${r}" PARENT_SCOPE)
  set(codes "${codes}" PARENT_SCOPE)
endfunction()

function(refused label json pointer regex)
  file(WRITE "${BS}/bad.json" "${json}\n")
  bxc("${label}" 1 bootstrap --file "${BS}/bad.json")
  expect_error("${label}" invalid_bootstrap_file)
  string(FIND "${detail}" "${pointer}: " pos)
  if(NOT pos EQUAL 0 OR NOT detail MATCHES "${regex}")
    fail("${label}: detail '${detail}'")
  endif()
endfunction()

# --- refused before a database exists --------------------------------------------
string(JSON j SET "${FILE1}" cas 0 crl distribution_points "[\"https://pki.lab/root.crl\"]")
refused("https" "${j}" /cas/0/crl/distribution_points/0 "http://host")
string(JSON j SET "${FILE1}" cas 0 aia ca_issuers "[\"${U}/root.der\"]")
refused("der" "${j}" /cas/0/aia/ca_issuers/0 "http://host")
string(JSON j SET "${FILE1}" cas 0 aia "{\"crl\": []}")
refused("unknown member" "${j}" /cas/0/aia/crl "ca_issuers, ocsp")
string(JSON j SET "${FILE1}" cas 1 crl distribution_points "[\"http://b.lab/ROOT.crl\"]")
file(WRITE "${BS}/bad.json" "${j}\n")
bxc("same file name" 1 bootstrap --file "${BS}/bad.json")
expect_error("same file name" ca_url_in_use)
if(NOT detail MATCHES "^/cas/1: .*'root'")
  fail("same file name: detail '${detail}'")
endif()
if(EXISTS "${DB}")
  fail("a refused file created the database")
endif()

# --- set up ---------------------------------------------------------------------------
run("plan" "${FILE1}" create create --plan)
run("apply" "${FILE1}" create create)
if(codes)
  fail("apply: warnings ${codes}")
endif()
jget(sub_id "${r}" bootstrap entries 1 id)
bxc("show sub" 0 show ${sub_id} --type certificate --db "${DB}" ${PW})
string(STRIP "${out}" d)
extension("${d}" crlDistributionPoints cdp)
extension("${d}" authorityInfoAccess aia)
if(NOT cdp MATCHES "${U}/crl/root.crl" OR NOT aia MATCHES "${U}/aia/root.cer")
  fail("sub CA: CDP '${cdp}', AIA '${aia}'")
endif()
bxc("request" 0 request-cert --db "${DB}" ${PW} --cn leaf --dns leaf.lab --key ec-p256)
bxc("sign" 0 sign leaf --db "${DB}" ${PW} --ca "URL Sub")
one_doc("sign" "${out}" cli-result r)
object_doc("${r}" certificate leaf)
extension("${leaf}" crlDistributionPoints cdp)
if(NOT cdp MATCHES "${U}/crl/sub.crl")
  fail("leaf of a bootstrap CA: CDP '${cdp}'")
endif()
run("again" "${FILE1}" keep keep)
if(codes)
  fail("again: warnings ${codes}")
endif()

# --- a database of the build before ----------------------------------------------------
sql("no rows" "DELETE FROM settings WHERE key_ LIKE 'caurl%'")
sql("cdp in the definition" "UPDATE settings SET value=REPLACE(value, '\"definition\":{', '\"definition\":{\"cdp\":[\"${U}/crl/root.crl\"],') WHERE key_ LIKE 'bootstrap%' AND value LIKE '%URL Sub%'")
run("earlier build" "${FILE1}" update update)
sql("rows" "SELECT COUNT(*) FROM settings WHERE key_ LIKE 'caurl%'")
if(NOT out MATCHES "^2")
  fail("earlier build: ${out} rows of URLs, expected 2")
endif()
run("earlier build again" "${FILE1}" keep keep)

# --- another URL of the parent: update and a warning until the sub CA is renewed ----------
string(JSON FILE2 SET "${FILE1}" cas 0 crl distribution_points "[\"http://new.lab/root.crl\"]")
run("moved, plan" "${FILE2}" update keep --plan)
if(NOT codes STREQUAL "ca_url_outdated")
  fail("moved, plan: warnings '${codes}'")
endif()
run("moved" "${FILE2}" update keep)
jget(ch "${r}" bootstrap entries 0 changed)
if(NOT ch MATCHES "distribution_points" OR ch MATCHES "crl\"|aia")
  fail("moved: changed ${ch}")
endif()
foreach(label "moved" "moved again" "moved again 2")
  if(NOT label STREQUAL "moved")
    run("${label}" "${FILE2}" keep keep)
  endif()
  warning_detail("${r}" ca_url_outdated w)
  if(NOT codes STREQUAL "ca_url_outdated" OR NOT w MATCHES "'sub'" OR
     NOT w MATCHES "${U}/crl/root.crl.*http://new.lab/root.crl" OR
     NOT w MATCHES "renew ${sub_id}'")
    fail("${label}: warnings '${codes}', '${w}'")
  endif()
endforeach()
bxc("renew sub" 0 renew ${sub_id} --db "${DB}" ${PW})
run("after the renewal" "${FILE2}" keep keep)
if(codes)
  fail("after the renewal: warnings ${codes}")
endif()

# --- a kind that is not named stays, [] removes it -------------------------------------------
string(JSON j REMOVE "${FILE2}" cas 0 aia)
run("aia not named" "${j}" keep keep)
string(JSON j SET "${j}" cas 1 crl distribution_points "[]")
run("no distribution points" "${j}" keep update)
if(NOT "no_cdp" IN_LIST codes)
  fail("no distribution points: warnings '${codes}'")
endif()

# the parent without a URL: a renewal of the sub CA keeps its copy, so
# nothing asks for one, but every run names it
string(JSON j SET "${FILE2}" cas 0 crl distribution_points "[]")
foreach(actions "update;update" "keep;keep")
  run("parent without distribution points" "${j}" ${actions})
  warning_detail("${r}" ca_url_kept w)
  if("ca_url_outdated" IN_LIST codes OR NOT w MATCHES "'sub'" OR
     NOT w MATCHES "http://new.lab/root.crl")
    fail("parent without distribution points: warnings '${codes}', '${w}'")
  endif()
endforeach()

# --- a damaged row: replaced by the values of the file, else an error --------------------------
run("all URLs again" "${FILE2}" update keep)
sql("damage one" "UPDATE settings SET value='{' WHERE value LIKE '%new.lab/root.crl%' AND key_ LIKE 'caurl%'")
# a change that is none of the URLs does not look at the row of the other CA
string(JSON j SET "${FILE2}" cas 1 crl validity "\"P9D\"")
run("damaged" "${j}" update update)
if(NOT "ca_urls_invalid" IN_LIST codes)
  fail("damaged: warnings '${codes}'")
endif()
# two at once: the file has values for both
sql("damage both" "UPDATE settings SET value='{' WHERE key_ LIKE 'caurl%'")
run("both damaged" "${j}" update update)

# --- a file name moves from one CA to the other ----------------------------------------------
string(JSON j SET "${FILE2}" cas 0 crl distribution_points "[\"${U}/crl/sub.crl\"]")
string(JSON j SET "${j}" cas 1 crl distribution_points "[\"http://new.lab/root.crl\"]")
run("swap, plan" "${j}" update update --plan)
run("swap" "${j}" update update)
run("swap back" "${FILE2}" update update)

# --- a cross certificate of the sub CA has the URLs of another CA: no warning about it ---------
bxc("other root" 0 init --db "${DB}" ${PW} --cn "Other Root" --key ec-p256
    --crl-url ${U}/crl/other.crl)
sql("sub key" "SELECT pkey FROM x509super WHERE item=${sub_id}")
string(STRIP "${out}" sub_key)
bxc("cross" 0 init --db "${DB}" ${PW} --cn "URL Sub" --name "Cross Sub"
    --parent "Other Root" --use-key ${sub_key})
run("cross certificate" "${FILE2}" keep keep)
if(codes)
  fail("cross certificate: warnings ${codes}")
endif()

# --- the file name of a CA that is not in the file: --plan has an error entry -------------------
string(JSON j SET "${FILE2}" cas 0 crl distribution_points "[\"http://new.lab/other.crl\"]")
run("name of another CA" "${j}" error keep --plan)
jget(ch "${r}" bootstrap entries 0 error code)
string(JSON kind ERROR_VARIABLE none GET "${r}" bootstrap entries 0 changed)
if(NOT ch STREQUAL "ca_url_in_use" OR NOT none)
  fail("name of another CA: ${ch}, changed ${kind}")
endif()
sql("damage again" "UPDATE settings SET value='{' WHERE value LIKE '%new.lab/root.crl%' AND key_ LIKE 'caurl%'")
string(JSON j REMOVE "${FILE2}" cas 0 aia)
string(JSON j REMOVE "${j}" cas 0 crl)
file(WRITE "${BS}/none.json" "${j}\n")
bxc("damaged, not named" 1 bootstrap --file "${BS}/none.json")
expect_error("damaged, not named" ca_urls_invalid)

audit_entries(a)
audit_has("${a}" "\"action\":\"ca\\.urls\".*\"cdp\":\"http://new.lab/root.crl\".*\"old_cdp\":\"${U}/crl/root.crl\"" "ca.urls")
