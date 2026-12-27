# The gate before a signature (BTD-372), with the command line: a damaged
# index that no opening can repair stops certificates and CRLs, also of a
# --plan and of the CRL that revoke signs; lists and requests go on.

include("${LIB}")

bxc("init" 0 init --db "${DB}" ${PW} --cn "Root" --key ec-p256)
bxc("request" 0 request-cert --db "${DB}" ${PW} --cn alice)
bxc("sign" 0 sign alice --db "${DB}" ${PW} --ca "Root")
bxc("request bob" 0 request-cert --db "${DB}" ${PW} --cn bob)
file(COPY_FILE "${DB}" "${WORK}/good.xdb")

set(STORED "SELECT (SELECT COUNT(*) FROM certs) || ' ' || (SELECT COUNT(*) FROM crls) || ' ' || (SELECT COUNT(*) FROM revocations)")

function(refused label)
  bxc("${label}" 1 ${ARGN} --db "${DB}" ${PW})
  if(NOT err MATCHES "\"code\":\"database_index_damaged\"")
    fail("${label}: ${err}")
  endif()
  set(err "${err}" PARENT_SCOPE)
endfunction()

# two equal rows that the index of revocations calls unique
execute_process(COMMAND "${SQL_EXEC}" "${DB}"
  -c "INSERT INTO revocations (caId, serial) VALUES (99, '0A')"
  -c "INSERT INTO revocations (caId, serial) VALUES (99, '0A')"
  -c "PRAGMA writable_schema=ON"
  -c "UPDATE sqlite_master SET sql='CREATE UNIQUE INDEX i_revocations_caId_serial ON revocations (caId, serial)' WHERE name='i_revocations_caId_serial'"
  RESULT_VARIABLE rc ERROR_VARIABLE e TIMEOUT ${T60})
if(NOT rc EQUAL 0)
  fail("duplicates: sql_exec failed (${rc}): ${e}")
endif()
sql("stored before" "${STORED}")
set(before "${out}")
refused("sign" sign bob --ca "Root")
refused("sign plan" sign bob --ca "Root" --plan)
refused("crl" crl --ca "Root")
refused("crl plan" crl --ca "Root" --plan)
refused("renew" renew alice)
refused("renew plan" renew alice --plan)
refused("revoke" revoke alice --reason superseded)
if(NOT err MATCHES "revocation of .alice. was not written")
  fail("revoke: the message does not say that nothing was stored: ${err}")
endif()
sql("stored after" "${STORED}")
if(NOT out STREQUAL before)
  fail("something was stored: ${before} -> ${out}")
endif()
# crl --if-due and xca --crlgen (BTD-355): what is due is read from the tables,
# and no CRL is signed
bxc("if-due, not due" 0 crl --if-due --db "${DB}" ${PW})
if(NOT out MATCHES "\"result\":\"not_due\"")
  fail("if-due, not due: ${out}")
endif()
sql("missing revocation" "INSERT INTO revocations (caId, serial, date, invaldate, reasonBit) SELECT item, '0B', '20260101000000Z', '', 0 FROM certs NOT INDEXED WHERE ca=1")
sql("stored before" "${STORED}")
set(before "${out}")
foreach(plan "" --plan)
  bxc("if-due, due ${plan}" 1 crl --if-due ${plan} --db "${DB}" ${PW})
  if(NOT out MATCHES "\"code\":\"database_index_damaged\"" OR
     NOT out MATCHES "\"result\":\"failed\"" OR
     NOT out MATCHES "\"reason\":\"incomplete\"")
    fail("if-due, due ${plan}: ${out}")
  endif()
endforeach()
set(failures "SELECT COUNT(*) FROM audit_log NOT INDEXED WHERE action='crl.generate' AND result='failure' AND error_code=")
# crlgen_refused(<code> <text>): exit code 1, one failure entry more
function(crlgen_refused code text)
  sql("failures" "${failures}'${code}'")
  string(STRIP "${out}" n1)
  xca_run("crlgen, ${code}" 1 --database "${DB}" ${PW} --crlgen "Root")
  if(NOT err MATCHES "${text}")
    fail("crlgen, ${code}: ${err}")
  endif()
  sql("failures" "${failures}'${code}'")
  string(STRIP "${out}" n2)
  math(EXPR n1 "${n1} + 1")
  if(NOT n1 EQUAL n2)
    fail("crlgen, ${code}: ${n2} failure entries, expected ${n1}")
  endif()
endfunction()
crlgen_refused("database_index_damaged" "revocations of the database is damaged")
# damaged settings of the CA in the damaged database
sql("damaged settings" "UPDATE authority SET crlDays='abc'")
crlgen_refused("crl_settings_invalid" "Root.*invalid")
sql("stored after" "${STORED}")
if(NOT out STREQUAL before)
  fail("something was stored: ${before} -> ${out}")
endif()
bxc("list" 0 list --db "${DB}" ${PW} --type certificate)
if(NOT out MATCHES "alice")
  fail("list: ${out}")
endif()
bxc("request with damage elsewhere" 0 request-cert --db "${DB}" ${PW} --cn carol)

# a trigger on the settings that deletes revocations
file(COPY_FILE "${WORK}/good.xdb" "${DB}")
sql("trigger" "CREATE TRIGGER zz AFTER INSERT ON settings BEGIN DELETE FROM revocations; END")
refused("crl with a trigger" crl --ca "Root")
refused("sign with a trigger" sign bob --ca "Root")
refused("request plan with a trigger" request-cert --cn dave --key ec-p256
  --plan)
bxc("list with a trigger" 0 list --db "${DB}" ${PW} --type certificate)

# --audit-verify reports a lying index and writes nothing
file(COPY_FILE "${WORK}/good.xdb" "${DB}")
execute_process(COMMAND "${SQL_EXEC}" "${DB}"
  -c "INSERT INTO revocations (caId, serial, reasonBit) VALUES (99, '0A', 0)"
  -c "DROP INDEX i_revocations_caId_serial"
  -c "CREATE INDEX i_revocations_caId_serial ON revocations (caId, reasonBit)"
  -c "PRAGMA writable_schema=ON"
  -c "UPDATE sqlite_master SET sql='CREATE INDEX i_revocations_caId_serial ON revocations (caId, serial)' WHERE name='i_revocations_caId_serial'"
  RESULT_VARIABLE rc ERROR_VARIABLE e TIMEOUT ${T60})
if(NOT rc EQUAL 0)
  fail("lying index: sql_exec failed (${rc}): ${e}")
endif()
file(SHA256 "${DB}" hash_before)
xca_run("audit verify" 1 --database "${DB}" ${PW} --audit-verify)
if(NOT out MATCHES "\"reason\":\"database_index\"" OR
   NOT out MATCHES "\"index_findings_total\":1" OR
   NOT out MATCHES "\"ok\":false")
  fail("audit verify: ${out}")
endif()
file(SHA256 "${DB}" hash_after)
if(NOT hash_before STREQUAL hash_after)
  fail("audit verify changed the database")
endif()
