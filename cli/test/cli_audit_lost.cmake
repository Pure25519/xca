# A failure entry that cannot be written (BTD-274): a constraint of audit_log
# refuses every failure entry. A refused issuance (bxc-pki sign by a CA
# that is no CA) and a refused key generation (xca --keygen with an
# unknown curve) then fail with audit_entry_lost, exit code 1, and
# the detail still names the original error. While the database has a trigger
# on audit_log nothing is signed (BTD-351, BTD-372).

include("${LIB}")

bxc("root" 0 init --db "${DB}" ${PW} --cn "Lost Root" --key ec-p256)
bxc("leaf request" 0 request-cert --db "${DB}" ${PW} --cn not-a-ca --key ec-p256)
bxc("leaf sign" 0 sign not-a-ca --db "${DB}" ${PW} --ca "Lost Root")
bxc("victim" 0 request-cert --db "${DB}" ${PW} --cn victim --key ec-p256)

# a constraint in the text of the table; the stored entries meet it
function(edit_log expression)
  execute_process(COMMAND "${SQL_EXEC}" "${DB}"
    -c "PRAGMA writable_schema=ON"
    -c "UPDATE sqlite_master SET sql=${expression} WHERE name='audit_log'"
    RESULT_VARIABLE rc ERROR_VARIABLE e TIMEOUT ${T60})
  if(NOT rc EQUAL 0)
    fail("edit audit_log: sql_exec failed (${rc}): ${e}")
  endif()
endfunction()
set(constraint ", CONSTRAINT refuse_failures CHECK (result <> ''failure''))")
edit_log("substr(sql, 1, length(sql) - 1) || '${constraint}'")

# lost(<label> <original code>): the error object of ${err} is
# audit_entry_lost and its detail names the original code
function(lost label original)
  string(REGEX MATCH "{\"code\"[^\n]*}" obj "${err}")
  string(JSON code ERROR_VARIABLE jerr GET "${obj}" code)
  if(jerr OR NOT code STREQUAL "audit_entry_lost")
    fail("${label}: error code '${code}', expected audit_entry_lost:\n${err}")
  endif()
  string(JSON detail GET "${obj}" detail)
  if(NOT detail MATCHES "${original}")
    fail("${label}: the detail does not name ${original}: ${detail}")
  endif()
  message(STATUS "${label}: audit_entry_lost (${original})")
endfunction()

bxc("sign by a non-CA" 1 sign victim --db "${DB}" ${PW} --ca not-a-ca)
lost("sign by a non-CA" issuer_not_ca)

xca_run("keygen unknown curve" 1 --database "${DB}" ${PW} --json
    --keygen EC:nocurve --name no-curve)
lost("keygen unknown curve" invalid_curve)

edit_log("replace(sql, '${constraint}', ')')")
# a trigger on audit_log: nothing is signed, and the failure entry is lost
# with it (BTD-351, BTD-372)
sql("trigger" "CREATE TRIGGER refuse_failures BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'entries refused'); END")
bxc("sign by the root" 1 sign victim --db "${DB}" ${PW} --ca "Lost Root")
lost("sign by the root" database_index_damaged)

sql("no trigger" "DROP TRIGGER refuse_failures")
bxc("sign without the trigger" 0 sign victim --db "${DB}" ${PW} --ca "Lost Root")
