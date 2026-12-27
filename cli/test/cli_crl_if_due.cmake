# bxc-pki crl --if-due (BTD-355): every CA whose CRL is due gets a new one,
# each in a transaction of its own; crl_checks names every CA. Exit code 0
# when nothing was due or all were issued, 1 when a CA got none; a CA that
# never had a CRL is a warning, with --ca exit code 1. --plan says the same
# and writes nothing. Two runs at a time issue one CRL. The CRL settings of
# a database of an older build are taken over at the first command.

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
sql("fault" "CREATE TRIGGER fault BEFORE INSERT ON crls WHEN NEW.issuer=(SELECT id FROM items JOIN authority ON id=item WHERE name='Due') BEGIN SELECT RAISE(ABORT, 'fault'); END")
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
sql("no fault" "DROP TRIGGER fault")

# --- killed between the signature and the commit ------------------------------------------
# the trigger never ends, so the run stands behind the INSERT of the signed
# CRL, with the journal of its open transaction beside the database
state(before)
number(Due n1)
sql("endless" "CREATE VIEW endless AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT 1 FROM n) SELECT MAX(i) AS m FROM n")
sql("stop there" "CREATE TRIGGER stand AFTER INSERT ON crls BEGIN SELECT m FROM endless; END")
execute_process(COMMAND sh -c "'${BXC_PKI}' crl --if-due --db '${DB}' --password env:BXC_DB_PW >k.out 2>k.err & p=$!; i=0; while [ ! -e '${DB}-journal' ] && [ $i -lt ${T60} ]; do sleep 1; i=$((i+1)); done; sleep 2; [ -e '${DB}-journal' ] && echo in_transaction; kill -9 $p; wait $p; echo exit=$?"
  WORKING_DIRECTORY "${WORK}" OUTPUT_VARIABLE codes ERROR_VARIABLE e
  TIMEOUT ${T120})
file(READ "${WORK}/k.out" o)
file(APPEND "${TRANSCRIPT}" "### killed (${codes})\n${o}${e}\n")
if(NOT codes MATCHES "in_transaction" OR NOT codes MATCHES "exit=137" OR
   NOT o STREQUAL "")
  fail("the run was not killed in its transaction: ${codes} ${e}\n${o}")
endif()
sql("go on" "DROP TRIGGER stand")
sql("no view" "DROP VIEW endless")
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

# --- two runs at a time ----------------------------------------------------------------
# both load the database, then wait for the write lock of a third process. On
# a busy host one may load it only after the other has written: not_due.
number(Due n1)
set(cmd "'${BXC_PKI}' crl --if-due --db '${DB}' --password env:BXC_DB_PW")
execute_process(COMMAND sh -c "'${SQL_EXEC}' '${DB}' -c 'BEGIN IMMEDIATE' --sleep 5 & sleep 1; ${cmd} >a.out 2>a.err & pa=$!; ${cmd} >b.out 2>b.err & pb=$!; wait $pa; echo a=$?; wait $pb; echo b=$?; wait"
  WORKING_DIRECTORY "${WORK}" OUTPUT_VARIABLE codes ERROR_VARIABLE e
  TIMEOUT ${T120})
set(results "")
foreach(side a b)
  file(READ "${WORK}/${side}.out" o)
  file(READ "${WORK}/${side}.err" e)
  file(APPEND "${TRANSCRIPT}" "### parallel ${side} (${codes})\n${o}${e}\n")
  one_doc("parallel ${side}" "${o}" cli-result r)
  jlen(k "${r}" crl_checks)
  math(EXPR last "${k} - 1")
  foreach(i RANGE ${last})
    jget(name "${r}" crl_checks ${i} ca_name)
    if(name STREQUAL "Due")
      jget(v "${r}" crl_checks ${i} result)
      list(APPEND results "${v}")
    endif()
  endforeach()
endforeach()
list(SORT results)
number(Due n2)
math(EXPR want "${n1} + 1")
if(NOT codes MATCHES "a=0" OR NOT codes MATCHES "b=0" OR
   NOT results MATCHES "^(already_issued;issued|issued;not_due)$" OR
   NOT n2 EQUAL want)
  fail("two runs: ${codes} results '${results}', number ${n1} -> ${n2}")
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
