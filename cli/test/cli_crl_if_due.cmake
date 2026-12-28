# bxc-pki crl --if-due (BTD-355): every CA whose CRL is due gets a new one,
# each in a transaction of its own; crl_checks names every CA. Exit code 0
# when nothing was due or all were issued, 1 when a CA got none; a CA that
# never had a CRL is a warning, with --ca exit code 1. --plan says the same
# and writes nothing. Two runs at a time issue one CRL. Revocations a
# faulty version lost are restored before the check. With a damaged row of
# the revocations no CA is "not due", with items that do not load the
# command refuses (BTD-371). The CRL settings of a
# database of an older build are taken over at the first command.

include("${LIB}")

time_ago(OLD 205200)    # 57 h, past a third of P7D

# checks(<label> <doc> <"name|result|reason|code">...): crl_checks, in any
# order, and nothing else
function(checks label doc)
  jlen(n "${doc}" crl_checks)
  set(got "")
  if(n GREATER 0)
    math(EXPR last "${n} - 1")
    foreach(i RANGE ${last})
      set(l "")
      foreach(m ca_name result reason code)
        jget(v "${doc}" crl_checks ${i} ${m})
        if(v STREQUAL "NOTFOUND")
          set(v "")
        endif()
        string(APPEND l "|${v}")
      endforeach()
      string(SUBSTRING "${l}" 1 -1 l)
      list(APPEND got "${l}")
    endforeach()
  endif()
  set(want "${ARGN}")
  list(SORT got)
  list(SORT want)
  if(NOT got STREQUAL want)
    fail("${label}: crl_checks\n  ${got}\nexpected\n  ${want}")
  endif()
endfunction()

# state(<var>): what a run may change: CRLs, numbers and audit entries
function(state var)
  sql("state" "SELECT (SELECT COUNT(*) FROM crls), (SELECT SUM(crlNo) FROM authority), (SELECT COUNT(*) FROM audit_log), (SELECT COUNT(*) FROM settings)")
  set(${var} "${out}" PARENT_SCOPE)
endfunction()

# number(<ca> <var>): the stored CRL number
function(number ca var)
  sql("number of ${ca}" "SELECT crlNo FROM authority JOIN items ON items.id=item WHERE name='${ca}'")
  string(STRIP "${out}" v)
  set(${var} "${v}" PARENT_SCOPE)
endfunction()

# check_new_crls(<condition>): a new row of crls has to meet it, those that are
# there pass the check of the opening. Empty: no condition again. No trigger:
# with one in the file nothing is signed (BTD-372)
set(CRLS_CHECK "")
function(check_new_crls condition)
  set(change "replace(sql, '${CRLS_CHECK}', ')')")
  if(condition)
    sql("newest item" "SELECT MAX(id) FROM items")
    string(STRIP "${out}" newest)
    set(CRLS_CHECK ", CHECK (item<=${newest} OR ${condition}))")
    set(change "substr(sql, 1, length(sql)-1) || '${CRLS_CHECK}'")
  else()
    set(CRLS_CHECK "")
  endif()
  execute_process(COMMAND "${SQL_EXEC}" "${DB}" -c "PRAGMA writable_schema=ON"
    -c "UPDATE sqlite_master SET sql=${change} WHERE type='table' AND name='crls'"
    RESULT_VARIABLE rc ERROR_VARIABLE e TIMEOUT ${T60})
  if(NOT rc EQUAL 0)
    fail("condition '${condition}': sql_exec failed (${rc}): ${e}")
  endif()
  set(CRLS_CHECK "${CRLS_CHECK}" PARENT_SCOPE)
endfunction()

foreach(ca Fresh Due First)
  bxc("init ${ca}" 0 init --db "${DB}" ${PW} --cn "${ca}" --key ec-p256)
endforeach()
bxc("due" 0 crl --ca Due --db "${DB}" ${PW} --this-update ${OLD}
    --allow-stale-crl)
# a CA without CRL, as after an import
sql("no crl" "DELETE FROM crls WHERE issuer IN (SELECT id FROM items WHERE name='First')")

# --- options -----------------------------------------------------------------
bxc("neither --ca nor --if-due" 2 crl --db "${DB}" ${PW})
expect_error("neither --ca nor --if-due" missing_option)
foreach(o "--this-update;2026-01-01T00:00:00Z" "--crl-validity;P7D" "--out;."
        "--hash;SHA256" "--allow-stale-crl")
  bxc("--if-due ${o}" 2 crl --if-due --db "${DB}" ${PW} ${o})
  expect_error("--if-due ${o}" conflicting_options)
endforeach()

# --- --plan --------------------------------------------------------------------
state(before)
bxc("plan" 0 crl --if-due --plan --db "${DB}" ${PW})
one_doc("plan" "${out}" cli-result r)
checks("plan" "${r}" "Fresh|not_due||" "Due|would_issue|reissue_due|"
       "First|skipped|missing|crl_missing")
result_objects("${r}" objs)
warning_codes("${r}" w)
if(NOT objs STREQUAL "crl:Due" OR NOT w STREQUAL "crl_missing")
  fail("plan: objects '${objs}', warnings '${w}'")
endif()
state(after)
if(NOT before STREQUAL after)
  fail("plan wrote something: ${before} -> ${after}")
endif()

# --- all CAs -------------------------------------------------------------------
number(Due n1)
bxc("if-due" 0 crl --if-due --db "${DB}" ${PW})
one_doc("if-due" "${out}" cli-result r)
checks("if-due" "${r}" "Fresh|not_due||" "Due|issued|reissue_due|"
       "First|skipped|missing|crl_missing")
result_objects("${r}" objs)
crl_entry("${r}" 0 c)
jget(trig "${c}" trigger)
number(Due n2)
math(EXPR want "${n1} + 1")
if(NOT objs STREQUAL "crl:Due" OR NOT trig STREQUAL "reissue_due" OR
   NOT n2 EQUAL want)
  fail("if-due: objects '${objs}', trigger ${trig}, number ${n1} -> ${n2}")
endif()
number(First n)
if(NOT n EQUAL 1)
  fail("the first CRL of a CA was issued automatically (number ${n})")
endif()
# nothing due: nothing written, exit code 0
state(before)
bxc("again" 0 crl --if-due --db "${DB}" ${PW})
one_doc("again" "${out}" cli-result r)
checks("again" "${r}" "Fresh|not_due||" "Due|not_due||"
       "First|skipped|missing|crl_missing")
bxc("text" 0 crl --if-due --db "${DB}" ${PW} --text)
if(NOT out MATCHES "CA [0-9]+ 'Due': not_due, re-issue at" OR
   NOT out MATCHES "CA [0-9]+ 'First': skipped \\(missing, crl_missing\\)")
  fail("text output:\n${out}")
endif()
state(after)
if(NOT before STREQUAL after)
  fail("nothing was due, but something was written: ${before} -> ${after}")
endif()

# --- one CA ----------------------------------------------------------------------
bxc("--ca not due" 0 crl --if-due --ca Due --db "${DB}" ${PW})
one_doc("--ca not due" "${out}" cli-result r)
checks("--ca not due" "${r}" "Due|not_due||")
bxc("--ca without a CRL" 1 crl --if-due --ca First --db "${DB}" ${PW})
one_doc("--ca without a CRL" "${out}" cli-result r)
checks("--ca without a CRL" "${r}" "First|skipped|missing|crl_missing")
bxc("--ca unknown" 1 crl --if-due --ca Nobody --db "${DB}" ${PW})
expect_error("--ca unknown" unknown_reference)
# the first CRL by hand, then it is one of the others
bxc("first crl" 0 crl --ca First --db "${DB}" ${PW})

# --- a revocation the CRL lacks -----------------------------------------------------
fixture("revocations" revocations Fresh 2)
bxc("incomplete" 0 crl --if-due --db "${DB}" ${PW})
one_doc("incomplete" "${out}" cli-result r)
checks("incomplete" "${r}" "Fresh|issued|incomplete|" "Due|not_due||"
       "First|not_due||")
crl_entry("${r}" 0 c)
jget(cnt "${c}" revoked_count)
if(NOT cnt EQUAL 2)
  fail("incomplete: the new CRL has ${cnt} entries, expected 2")
endif()

# --- one CA fails, the others go on ---------------------------------------------------
foreach(ca Due First)
  bxc("${ca} due" 0 crl --ca ${ca} --db "${DB}" ${PW} --this-update ${OLD}
      --allow-stale-crl)
endforeach()
crl_settings_key(Due key)
sql("damaged settings" "INSERT INTO settings (key_, value) VALUES ('${key}', '[]')")
bxc("one failure plan" 1 crl --if-due --plan --db "${DB}" ${PW})
one_doc("one failure plan" "${out}" cli-result r)
checks("one failure plan" "${r}" "Fresh|not_due||" "Due|failed||crl_settings_invalid"
       "First|would_issue|reissue_due|")
bxc("one failure" 1 crl --if-due --db "${DB}" ${PW})
one_doc("one failure" "${out}" cli-result r)
checks("one failure" "${r}" "Fresh|not_due||" "Due|failed||crl_settings_invalid"
       "First|issued|reissue_due|")
warning_codes("${r}" w)
if(NOT w STREQUAL "crl_not_issued")
  fail("one failure: warnings '${w}'")
endif()
sql("repair" "DELETE FROM settings WHERE key_='${key}'")
# a failure while the CRL is written: rolled back and not reported as written
bxc("First due" 0 crl --ca First --db "${DB}" ${PW} --this-update ${OLD}
    --allow-stale-crl)
number(First n1)
sql("id of Due" "SELECT id FROM items JOIN authority ON id=item WHERE name='Due'")
string(STRIP "${out}" due)
check_new_crls("issuer<>${due}")
number(Due n0)
bxc("write failure" 1 crl --if-due --db "${DB}" ${PW})
one_doc("write failure" "${out}" cli-result r)
checks("write failure" "${r}" "Fresh|not_due||" "Due|failed|reissue_due|database_error"
       "First|issued|reissue_due|")
result_objects("${r}" objs)
number(Due n)
number(First n2)
math(EXPR want "${n1} + 1")
if(NOT objs STREQUAL "crl:First" OR NOT n EQUAL n0 OR NOT n2 EQUAL want)
  fail("write failure: objects '${objs}', Due ${n0} -> ${n}, First ${n1} -> ${n2}")
endif()
check_new_crls("")

# --- killed between the signature and the commit ------------------------------------------
# the condition takes hours, so the run stands in the INSERT of the signed CRL, with the journal of its open transaction beside the database
state(before)
number(Due n1)
check_new_crls("instr(zeroblob(50000000 + item*0), CAST(zeroblob(1000000) || char(1) AS BLOB))=0")
execute_process(COMMAND sh -c "'${BXC_PKI}' crl --if-due --db '${DB}' --password env:BXC_DB_PW >k.out 2>k.err & p=$!; i=0; while [ ! -e '${DB}-journal' ] && [ $i -lt ${T60} ]; do sleep 1; i=$((i+1)); done; sleep 2; [ -e '${DB}-journal' ] && echo in_transaction; kill -9 $p; wait $p; echo exit=$?"
  WORKING_DIRECTORY "${WORK}" OUTPUT_VARIABLE codes ERROR_VARIABLE e
  TIMEOUT ${T120})
file(READ "${WORK}/k.out" o)
file(APPEND "${TRANSCRIPT}" "### killed (${codes})\n${o}${e}\n")
if(NOT codes MATCHES "in_transaction" OR NOT codes MATCHES "exit=137" OR
   NOT o STREQUAL "")
  fail("the run was not killed in its transaction: ${codes} ${e}\n${o}")
endif()
check_new_crls("")
state(after)
if(NOT before STREQUAL after)
  fail("a killed run left something: ${before} -> ${after}")
endif()
bxc("after the kill" 0 crl --if-due --db "${DB}" ${PW})
one_doc("after the kill" "${out}" cli-result r)
checks("after the kill" "${r}" "Fresh|not_due||" "Due|issued|reissue_due|"
       "First|not_due||")
number(Due n2)
math(EXPR want "${n1} + 1")
if(NOT n2 EQUAL want)
  fail("after the kill: number ${n1} -> ${n2}")
endif()
bxc("Due again" 0 crl --ca Due --db "${DB}" ${PW} --this-update ${OLD}
    --allow-stale-crl)

# --- the commit fails ----------------------------------------------------------------------
# a reader that comes after the check keeps its lock longer than the busy
# timeout: the entry still describes the CRL that is there, not the one that was rolled back
number(Due n1)
sql("latest" "SELECT MAX(crls.item) FROM crls JOIN items ON items.id=crls.issuer WHERE items.name='Due'")
string(STRIP "${out}" latest)
execute_process(COMMAND sh -c "BXC_PKI_DUE_WAIT='${WORK}/wait' '${BXC_PKI_FAULTS}' crl --if-due --db '${DB}' --password env:BXC_DB_PW >c.out 2>c.err & p=$!; i=0; while [ ! -e wait ] && [ $i -lt ${T60} ]; do sleep 1; i=$((i+1)); done; '${SQL_EXEC}' '${DB}' -c BEGIN -c 'SELECT COUNT(*) FROM items' --sleep ${T120} >/dev/null & r=$!; sleep 1; rm wait; wait $p; echo exit=$?; kill $r; wait"
  WORKING_DIRECTORY "${WORK}" OUTPUT_VARIABLE codes ERROR_VARIABLE e
  TIMEOUT ${T120})
file(READ "${WORK}/c.out" o)
file(READ "${WORK}/c.err" e)
file(APPEND "${TRANSCRIPT}" "### failed commit (${codes})\n${o}${e}\n")
one_doc("failed commit" "${o}" cli-result r)
set(entry "")
jlen(k "${r}" crl_checks)
math(EXPR last "${k} - 1")
foreach(i RANGE ${last})
  jget(name "${r}" crl_checks ${i} ca_name)
  if(name STREQUAL "Due")
    jget(res "${r}" crl_checks ${i} result)
    jget(cid "${r}" crl_checks ${i} crl_id)
    jget(next "${r}" crl_checks ${i} next_update)
    set(entry "${res}|${cid}")
  endif()
endforeach()
number(Due n)
time_ago(limit 432000 +)    # the CRL of 57 h ago ends before, a new one after
if(NOT codes MATCHES "exit=1[^0-9]" OR NOT entry STREQUAL "failed|${latest}" OR
   NOT next STRLESS limit OR NOT n EQUAL n1)
  fail("failed commit: ${codes} '${entry}' (latest ${latest}), next_update ${next}, number ${n1} -> ${n}")
endif()

# --- another process issues one after the check ------------------------------------------------
# the first run has found Due due and stands before its transaction
number(Due n1)
execute_process(COMMAND sh -c "BXC_PKI_DUE_WAIT='${WORK}/wait' '${BXC_PKI_FAULTS}' crl --if-due --db '${DB}' --password env:BXC_DB_PW >a.out 2>a.err & p=$!; i=0; while [ ! -e wait ] && [ $i -lt ${T60} ]; do sleep 1; i=$((i+1)); done; '${BXC_PKI}' crl --if-due --db '${DB}' --password env:BXC_DB_PW >b.out 2>b.err; echo b=$?; rm wait; wait $p; echo a=$?"
  WORKING_DIRECTORY "${WORK}" OUTPUT_VARIABLE codes ERROR_VARIABLE e
  TIMEOUT ${T120})
foreach(side a b)
  file(READ "${WORK}/${side}.out" o${side})
  file(READ "${WORK}/${side}.err" e)
  file(APPEND "${TRANSCRIPT}" "### parallel ${side} (${codes})\n${o${side}}${e}\n")
endforeach()
one_doc("the second run" "${ob}" cli-result r)
checks("the second run" "${r}" "Fresh|not_due||" "Due|issued|reissue_due|"
       "First|not_due||")
one_doc("the first run" "${oa}" cli-result r)
checks("the first run" "${r}" "Fresh|not_due||"
       "Due|already_issued|reissue_due|" "First|not_due||")
number(Due n2)
math(EXPR want "${n1} + 1")
if(NOT codes MATCHES "a=0" OR NOT codes MATCHES "b=0" OR NOT n2 EQUAL want)
  fail("two runs: ${codes}, number ${n1} -> ${n2}")
endif()

# --- the settings are damaged after the check ----------------------------------------------------
bxc("Due for the settings" 0 crl --ca Due --db "${DB}" ${PW} --this-update ${OLD}
    --allow-stale-crl)
number(Due n1)
crl_settings_key(Due key)
execute_process(COMMAND sh -c "BXC_PKI_DUE_WAIT='${WORK}/wait' '${BXC_PKI_FAULTS}' crl --if-due --db '${DB}' --password env:BXC_DB_PW >s.out 2>s.err & p=$!; i=0; while [ ! -e wait ] && [ $i -lt ${T60} ]; do sleep 1; i=$((i+1)); done; '${SQL_EXEC}' '${DB}' -c \"INSERT INTO settings (key_, value) VALUES ('${key}', '[]')\"; echo sql=$?; rm wait; wait $p; echo exit=$?"
  WORKING_DIRECTORY "${WORK}" OUTPUT_VARIABLE codes ERROR_VARIABLE e
  TIMEOUT ${T120})
file(READ "${WORK}/s.out" o)
file(READ "${WORK}/s.err" e)
file(APPEND "${TRANSCRIPT}" "### settings damaged (${codes})\n${o}${e}\n")
one_doc("settings damaged" "${o}" cli-result r)
checks("settings damaged" "${r}" "Fresh|not_due||"
       "Due|failed|reissue_due|crl_settings_invalid" "First|not_due||")
number(Due n2)
if(NOT codes MATCHES "sql=0" OR NOT codes MATCHES "exit=1[^0-9]" OR
   NOT n1 EQUAL n2)
  fail("settings damaged: ${codes}, number ${n1} -> ${n2}")
endif()
sql("its entry" "SELECT params FROM audit_log WHERE error_code='crl_settings_invalid' ORDER BY seq DESC LIMIT 1")
if(NOT out MATCHES "\"ca_id\"" OR NOT out MATCHES "reissue_due")
  fail("settings damaged: audit entry ${out}")
endif()
sql("settings again" "DELETE FROM settings WHERE key_='${key}'")
bxc("Due of now" 0 crl --ca Due --db "${DB}" ${PW})

# --- a CRL of the future -------------------------------------------------------------------------
fixture("an hour ahead" guicrl First 3600)
bxc("clock behind" 1 crl --if-due --db "${DB}" ${PW})
one_doc("clock behind" "${out}" cli-result r)
checks("clock behind" "${r}" "Fresh|not_due||" "Due|not_due||"
       "First|failed||clock_behind")
# the way out
bxc("one of now" 0 crl --ca First --db "${DB}" ${PW})
bxc("clock right" 0 crl --if-due --ca First --db "${DB}" ${PW})
one_doc("clock right" "${out}" cli-result r)
checks("clock right" "${r}" "First|not_due||")

# --- an expired CA ---------------------------------------------------------------------------------
time_ago(ENDED 3600)
bxc("init Ended" 0 init --db "${DB}" ${PW} --cn Ended --key ec-p256
    --not-before ${OLD} --not-after ${ENDED})
bxc("expired, all" 0 crl --if-due --db "${DB}" ${PW})
one_doc("expired, all" "${out}" cli-result r)
checks("expired, all" "${r}" "Fresh|not_due||" "Due|not_due||"
       "First|not_due||" "Ended|skipped||issuer_expired")
bxc("expired, named" 1 crl --if-due --ca Ended --db "${DB}" ${PW})
one_doc("expired, named" "${out}" cli-result r)
checks("expired, named" "${r}" "Ended|skipped||issuer_expired")

# --- revocations that only an old CRL has ------------------------------------------------------------
# they are restored before the check, else the CRL looks complete (BTD-342)
bxc("init Heal" 0 init --db "${DB}" ${PW} --cn Heal --key ec-p256)
fixture("two revoked" revocations Heal 2)
bxc("crl with both" 0 crl --ca Heal --db "${DB}" ${PW})
sql("Heal" "SELECT id FROM items JOIN certs ON id=item WHERE name='Heal'")
string(STRIP "${out}" hid)
sql("lost" "DELETE FROM revocations WHERE caId=${hid}")
bxc("crl without" 0 crl --ca Heal --db "${DB}" ${PW})
one_doc("crl without" "${out}" cli-result r)
crl_entry("${r}" 0 c)
jget(cnt "${c}" revoked_count)
if(NOT cnt EQUAL 0)
  fail("crl without: ${cnt} entries, the test needs none")
endif()
# an older build that deletes a generation leaves its CRLs without a CA
sql("of a deleted generation" "UPDATE crls SET issuer=NULL WHERE item=(SELECT MAX(item) FROM crls WHERE issuer=${hid} AND item<(SELECT MAX(item) FROM crls))")
sql("not healed yet" "DELETE FROM settings WHERE key_='bxc_issuer_heal'")
# only an old CRL has them: neither --plan nor a run that cannot write calls that complete
state(before)
bxc("plan before the heal" 0 crl --if-due --plan --ca Heal --db "${DB}" ${PW})
one_doc("plan before the heal" "${out}" cli-result r)
warning_codes("${r}" w)
if(NOT w MATCHES "revocations_incomplete")
  fail("plan before the heal: warnings '${w}'")
endif()
foreach(plan "" --plan)
  bxc("no password before the heal ${plan}" 1 crl --if-due ${plan} --ca Heal --db "${DB}")
  one_doc("no password before the heal ${plan}" "${out}" cli-result r)
  warning_codes("${r}" w)
  if(NOT w MATCHES "revocations_incomplete")
    fail("no password before the heal ${plan}: warnings '${w}'")
  endif()
endforeach()
execute_process(COMMAND id -u OUTPUT_VARIABLE uid OUTPUT_STRIP_TRAILING_WHITESPACE)
file(COPY_FILE "${DB}" "${WORK}/ro.xdb")
set(as_user "")
if(uid STREQUAL "0" AND SETPRIV)
  # root ignores file modes: run as nobody, database owned by root
  set(as_user "${SETPRIV}" --reuid=65534 --regid=65534 --clear-groups)
  file(MAKE_DIRECTORY "${WORK}/nobody")
  file(CHMOD "${WORK}/nobody" DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE
    OWNER_EXECUTE WORLD_READ WORLD_WRITE WORLD_EXECUTE)
endif()
if(uid STREQUAL "0" AND NOT as_user)
  message(STATUS "root without setpriv: read-only database not tested")
else()
  file(CHMOD "${WORK}/ro.xdb" PERMISSIONS OWNER_READ GROUP_READ WORLD_READ)
  execute_process(COMMAND ${as_user} env HOME=${WORK}/nobody
      XDG_CONFIG_HOME=${WORK}/nobody XDG_DATA_HOME=${WORK}/nobody
      "${BXC_PKI}" crl --if-due --ca Heal --db "${WORK}/ro.xdb" ${PW}
    WORKING_DIRECTORY "${WORK}" INPUT_FILE /dev/null
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err TIMEOUT 60)
  file(APPEND "${TRANSCRIPT}" "### read-only\nexit ${rc}\n${out}${err}\n")
  one_doc("read-only" "${out}" cli-result r)
  warning_codes("${r}" w)
  if(NOT rc EQUAL 1 OR NOT w MATCHES "revocations_incomplete")
    fail("read-only: exit ${rc}, warnings '${w}'")
  endif()
endif()
state(after)
if(NOT before STREQUAL after)
  fail("before the heal: ${before} -> ${after}")
endif()
bxc("healed" 0 crl --if-due --ca Heal --db "${DB}" ${PW})
one_doc("healed" "${out}" cli-result r)
checks("healed" "${r}" "Heal|issued|incomplete|")
warning_codes("${r}" w)
crl_entry("${r}" 0 c)
jget(cnt "${c}" revoked_count)
if(NOT w MATCHES "revocations_restored" OR NOT cnt EQUAL 2)
  fail("healed: warnings '${w}', ${cnt} entries, expected 2")
endif()
# complete now: a run without the password has nothing to complain of
bxc("no password, complete" 0 crl --if-due --ca Heal --db "${DB}")
one_doc("no password, complete" "${out}" cli-result r)
checks("no password, complete" "${r}" "Heal|not_due||")
# the import of a CA completes it, too, and is no reason to doubt
openssl_run(v req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes
            -subj "/CN=Foreign" -keyout "${WORK}/foreign.key" -out "${WORK}/foreign.crt")
file(COPY_FILE "${DB}" "${WORK}/import.xdb")
xca_run("import a CA" 0 --database "${WORK}/import.xdb" ${PW}
        --import "${WORK}/foreign.crt")
bxc("no password, imported" 0 crl --if-due --db "${WORK}/import.xdb")
if(NOT out MATCHES "\"ca_name\":\"Foreign\"" OR out MATCHES "revocations_incomplete")
  fail("no password, imported: ${out}")
endif()
# --plan cannot restore them, it says so
bxc("renew Heal" 0 renew ${hid} --db "${DB}" ${PW})
sql("one generation" "DELETE FROM revocations WHERE caId=${hid}")
state(before)
bxc("plan, incomplete" 0 crl --if-due --plan --ca ${hid} --db "${DB}" ${PW})
one_doc("plan, incomplete" "${out}" cli-result r)
warning_codes("${r}" w)
state(after)
if(NOT w MATCHES "revocations_incomplete" OR NOT before STREQUAL after)
  fail("plan, incomplete: warnings '${w}', ${before} -> ${after}")
endif()

# neither can a run without the password of the database: "not due" is not all
state(before)
bxc("no password, incomplete" 1 crl --if-due --ca ${hid} --db "${DB}")
one_doc("no password, incomplete" "${out}" cli-result r)
warning_codes("${r}" w)
state(after)
if(NOT w MATCHES "revocations_incomplete" OR NOT before STREQUAL after)
  fail("no password, incomplete: warnings '${w}', ${before} -> ${after}")
endif()

# --- a damaged revocation -----------------------------------------------------------------------------
# no CRL can be issued then; "not due" would hide a revocation (BTD-371)
file(COPY_FILE "${DB}" "${WORK}/good.xdb")
bxc("Due before the damage" 0 crl --ca Due --db "${DB}" ${PW}
    --this-update ${OLD} --allow-stale-crl)
sql("damage" "UPDATE revocations SET serial = serial || 'Z' WHERE rowid=(SELECT MIN(rowid) FROM revocations)")
sql("crls" "SELECT COUNT(*), MAX(item) FROM crls")
set(before "${out}")
set(failures "SELECT COUNT(*) FROM audit_log WHERE action='crl.generate' AND error_code='database_damaged'")
foreach(plan "" "--plan")
  bxc("damaged row ${plan}" 1 crl --if-due ${plan} --db "${DB}" ${PW})
  one_doc("damaged row ${plan}" "${out}" cli-result r)
  checks("damaged row ${plan}" "${r}" "Fresh|failed||database_damaged"
         "Due|failed||database_damaged" "First|failed||database_damaged"
         "Heal|failed||database_damaged" "Ended|skipped||issuer_expired")
endforeach()
sql("crls" "SELECT COUNT(*), MAX(item) FROM crls")
if(NOT out STREQUAL before)
  fail("damaged row: a CRL was stored: ${before} -> ${out}")
endif()
# one row, one entry: not one for every CA, and none with --plan
sql("failure entries" "${failures}")
if(NOT out MATCHES "^1[^0-9]*$")
  fail("damaged row: ${out} failure entries, expected 1")
endif()

# --- rows that do not decode ------------------------------------------------------------------------------
# they are left out on loading: a CA without its certificate, key or CRL
# must not look like one that needs no CRL
set(rest "Fresh|not_due||" "First|not_due||" "Heal|not_due||"
    "Ended|skipped||issuer_expired")
foreach(what "key;public_keys SET public='/////w==' WHERE item=(SELECT pkey FROM x509super WHERE item=ID)"
        "CRL;crls SET crl='/////w==' WHERE issuer=ID"
        "certificate;certs SET cert='/////w==' WHERE item=ID")
  list(GET what 0 label)
  list(GET what 1 update)
  file(COPY_FILE "${WORK}/good.xdb" "${DB}")
  sql("Due" "SELECT id FROM items JOIN authority ON id=item WHERE name='Due'")
  string(STRIP "${out}" did)
  string(REPLACE "ID" "${did}" update "${update}")
  sql("damage the ${label}" "UPDATE ${update}")
  bxc("damaged ${label}" 1 crl --if-due --db "${DB}" ${PW})
  one_doc("damaged ${label}" "${out}" cli-result r)
  checks("damaged ${label}" "${r}" "Due|failed||database_damaged" ${rest})
  state(before)
  bxc("damaged ${label}, plan" 1 crl --if-due --plan --db "${DB}" ${PW})
  one_doc("damaged ${label}, plan" "${out}" cli-result r)
  checks("damaged ${label}, plan" "${r}" "Due|failed||database_damaged"
         ${rest})
  state(after)
  if(NOT before STREQUAL after)
    fail("damaged ${label}, plan: ${before} -> ${after}")
  endif()
endforeach()

# --- certificates that do not load completely -----------------------------------------------------------
# neither a check nor the settings of an older build from a part of the CAs
file(COPY_FILE "${WORK}/good.xdb" "${DB}")
sql("Fresh" "SELECT id FROM items JOIN authority ON id=item WHERE name='Fresh'")
string(STRIP "${out}" fid)
sql("last" "SELECT MAX(item) FROM certs")
string(STRIP "${out}" last)
sql("old setting" "UPDATE authority SET crlDays=30 WHERE item=${fid}")
# the column cert of the last one fails
execute_process(COMMAND "${SQL_EXEC}" "${DB}" -c "PRAGMA writable_schema=ON"
  -c "UPDATE sqlite_master SET sql=replace(sql, 'cert TEXT', 'cert_raw TEXT, cert TEXT AS (CASE WHEN item=${last} THEN abs(-9223372036854775808) ELSE cert_raw END)') WHERE type='table' AND name='certs'"
  RESULT_VARIABLE rc ERROR_VARIABLE e TIMEOUT ${T60})
if(NOT rc EQUAL 0)
  fail("failing column: sql_exec failed (${rc}): ${e}")
endif()
foreach(plan "" "--plan")
  bxc("half loaded ${plan}" 1 crl --if-due ${plan} --db "${DB}" ${PW})
  expect_error("half loaded ${plan}" database_damaged)
endforeach()
crl_settings_key(Fresh key)
sql("not taken over" "SELECT COUNT(*) FROM settings WHERE key_='${key}'")
if(NOT out MATCHES "^0")
  fail("half loaded: the CRL settings were taken over")
endif()
file(COPY_FILE "${WORK}/good.xdb" "${DB}")

# --- a key that --password does not unlock --------------------------------------------------------------
bxc("Due once more" 0 crl --ca Due --db "${DB}" ${PW} --this-update ${OLD}
    --allow-stale-crl)
set(ENV{OTHER_KEY_PW} "Other-Key-Pw-42")
fixture("own password" ownpass Due env:OTHER_KEY_PW)
number(Due n1)
bxc("wrong key password" 1 crl --if-due --ca Due --db "${DB}" ${PW})
one_doc("wrong key password" "${out}" cli-result r)
checks("wrong key password" "${r}" "Due|failed|reissue_due|password_rejected")
number(Due n2)
if(NOT n1 EQUAL n2)
  fail("wrong key password: number ${n1} -> ${n2}")
endif()

# --- the settings of an older build ---------------------------------------------------
bxc("settings" 0 crl --ca Fresh --db "${DB}" ${PW} --crl-validity P30D
    --crl-reissue-fraction 1/4 --crl-size-budget 8192)
crl_settings_key(Fresh key)
sql("id" "SELECT id FROM items JOIN authority ON id=item WHERE name='Fresh'")
string(STRIP "${out}" fid)
sql("as before" "UPDATE settings SET key_='crlpolicy_${fid}', value='{\"reissue_fraction\":0.25,\"size_budget\":8192,\"validity\":\"P30D\"}' WHERE key_='${key}'")
bxc("first command" 0 list --db "${DB}" ${PW} --type certificate)
sql("taken over" "SELECT key_ FROM settings WHERE key_ LIKE 'crlset%' OR key_ LIKE 'crlpolicy%'")
string(STRIP "${out}" keys)
if(NOT keys STREQUAL key)
  fail("after the first command: rows '${keys}', expected ${key}")
endif()
state(before)
bxc("second command" 0 list --db "${DB}" ${PW} --type certificate)
state(after)
if(NOT before STREQUAL after)
  fail("the second command wrote something: ${before} -> ${after}")
endif()
# a renewed CA has them
bxc("renew" 0 renew ${fid} --db "${DB}" ${PW})
one_doc("renew" "${out}" cli-result r)
jget(nid "${r}" renewal successor id)
bxc("crl of the renewed CA" 0 crl --ca ${nid} --db "${DB}" ${PW})
one_doc("crl of the renewed CA" "${out}" cli-result r)
crl_entry("${r}" 0 c)
jget(secs "${c}" remaining_seconds)
jget(sb "${c}" size_budget)
if(secs GREATER 2592000 OR secs LESS 2591000 OR NOT sb EQUAL 8192)
  fail("renewed CA: ${secs} s left, budget ${sb}; expected P30D and 8192")
endif()

# --- audit --------------------------------------------------------------------------------
audit_entries(a)
audit_has("${a}" "\"action\":\"crl\\.generate\".*\"trigger\":\"incomplete\"" "incomplete")
audit_has("${a}" "\"action\":\"crl\\.generate\".*\"error_code\":\"crl_settings_invalid\".*\"result\":\"failure\"" "refused")
audit_has("${a}" "\"action\":\"ca\\.crl_settings\".*\"settings_from\":${fid}" "taken over")
