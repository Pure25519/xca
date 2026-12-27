# The CRL comes from the revocations table itself (BTD-371), with the real
# program: an index that lacks a row does not hide it; a damaged row
# refuses every CRL (database_damaged, naming the row), is reported by
# xca --audit-verify and leaves a refused revocation unstored; reading and
# exporting stay possible; certificates that do not load completely stop
# every signature, while keys stay exportable.

include("${LIB}")

bxc("init" 0 init --db "${DB}" ${PW} --cn "Root" --key ec-p256)
bxc("other ca" 0 init --db "${DB}" ${PW} --cn "Other Root" --key ec-p256)
foreach(n alice bob)
  bxc("request ${n}" 0 request-cert --db "${DB}" ${PW} --cn ${n})
  bxc("sign ${n}" 0 sign ${n} --db "${DB}" ${PW} --ca "Root")
endforeach()
bxc("request carol" 0 request-cert --db "${DB}" ${PW} --cn carol)
bxc("revoke alice" 0 revoke alice --db "${DB}" ${PW}
    --reason keyCompromise)

function(revoked_in_new_crl label ca want)
  bxc("${label}" 0 crl --ca "${ca}" --db "${DB}" ${PW})
  one_doc("${label}" "${out}" cli-result r)
  crl_entry("${r}" 0 c)
  string(JSON n GET "${c}" revoked_count)
  if(NOT n EQUAL want)
    fail("${label}: the CRL has ${n} entries, expected ${want}")
  endif()
endfunction()

# --- an index that lacks the row --------------------------------------------
file(COPY_FILE "${DB}" "${WORK}/good.xdb")
sql("declared index" "SELECT sql FROM sqlite_master WHERE name='i_revocations_caId_serial'")
string(STRIP "${out}" declared)
string(REPLACE "'" "''" quoted "${declared}")
execute_process(COMMAND "${SQL_EXEC}" "${DB}"
  -c "DROP INDEX i_revocations_caId_serial"
  -c "${declared} WHERE caId IS NULL"
  -c "PRAGMA writable_schema=ON"
  -c "UPDATE sqlite_master SET sql='${quoted}' WHERE name='i_revocations_caId_serial'"
  RESULT_VARIABLE r ERROR_VARIABLE e)
if(NOT r EQUAL 0)
  fail("preparing the index failed: ${e}")
endif()
sql("index lacks the row" "SELECT COUNT(*) FROM revocations INDEXED BY i_revocations_caId_serial")
if(NOT out MATCHES "^0")
  fail("the index was not damaged: ${out}")
endif()
revoked_in_new_crl("crl with the damaged index" "Root" 1)

# --- damaged rows ------------------------------------------------------------
foreach(damage "caId = caId + 0.25" "caId = CAST(caId AS BLOB)"
        "serial = serial || 'Z'")
  file(COPY_FILE "${WORK}/good.xdb" "${DB}")
  sql("damage: ${damage}" "UPDATE revocations SET ${damage}")
  xca_run("audit verify: ${damage}" any --database "${DB}" ${PW}
          --audit-verify)
  if(NOT out MATCHES "\"ok\":[ ]*false")
    fail("${damage}: --audit-verify does not report it:\n${out}")
  endif()
  foreach(ca "Root" "Other Root")
    bxc("crl ${ca}: ${damage}" 1 crl --ca "${ca}" --db "${DB}" ${PW})
    expect_error("crl ${ca}: ${damage}" database_damaged)
    if(NOT err MATCHES "revocations")
      fail("${damage}: the message does not name the table:\n${err}")
    endif()
  endforeach()
  # the refused revocation is not stored, and the message says so
  bxc("revoke bob: ${damage}" 1 revoke bob --db "${DB}" ${PW}
      --reason superseded)
  expect_error("revoke bob: ${damage}" database_damaged)
  if(NOT err MATCHES "revocation of 'bob' was not written")
    fail("${damage}: the message leaves the revocation open:\n${err}")
  endif()
  sql("rows after revoke" "SELECT COUNT(*) FROM revocations")
  if(NOT out MATCHES "^1")
    fail("${damage}: expected the one row, got ${out}")
  endif()
  # a stored CRL that may lack entries is not handed out as complete
  file(REMOVE_RECURSE "${WORK}/trust")
  file(MAKE_DIRECTORY "${WORK}/trust")
  bxc("trust list: ${damage}" 1 export --db "${DB}" ${PW}
      --format trustlist "Root" --no-reissue --out trust)
  expect_error("trust list: ${damage}" crl_incomplete)
  bxc("show: ${damage}" 0 show alice --db "${DB}" ${PW} --type certificate)
  bxc("export key: ${damage}" 0 export "Root" --db "${DB}" ${PW}
      --type key --format pem --export-pass env:BXC_DB_PW
      --out "${WORK}" --force)
  bxc("crl --plan: ${damage}" 1 crl --ca "Root" --db "${DB}" ${PW} --plan)
  expect_error("crl --plan: ${damage}" database_damaged)
  bxc("init --plan: ${damage}" 1 init --db "${DB}" ${PW} --cn "New Root"
      --key ec-p256 --plan)
  expect_error("init --plan: ${damage}" database_damaged)
  # a damaged row refuses CRLs, never a new certificate: the stored CRL of
  # the CA is not due
  bxc("sign: ${damage}" 0 sign carol --db "${DB}" ${PW} --ca "Root")
  # the damaged row may revoke their keys (BTD-372): only a new key
  foreach(n alice bob)
    bxc("renew ${n}: ${damage}" 1 renew ${n} --db "${DB}" ${PW})
    expect_error("renew ${n}: ${damage}" database_damaged)
  endforeach()
  bxc("rekey: ${damage}" 0 renew bob --db "${DB}" ${PW} --rekey)
  sql("certificates" "SELECT COUNT(*) FROM certs")
  if(NOT out MATCHES "^6")
    fail("${damage}: sign and renew stored ${out} certificates, expected 6")
  endif()
endforeach()

# --- certificates that do not load completely --------------------------------
file(COPY_FILE "${WORK}/good.xdb" "${DB}")
sql("bob" "SELECT id FROM items WHERE name='bob' AND type=3")
string(STRIP "${out}" bob)
# the column cert of bob fails
execute_process(COMMAND "${SQL_EXEC}" "${DB}" -c "PRAGMA writable_schema=ON"
  -c "UPDATE sqlite_master SET sql=replace(sql, 'cert TEXT', 'cert_raw TEXT, cert TEXT AS (CASE WHEN item=${bob} THEN abs(-9223372036854775808) ELSE cert_raw END)') WHERE type='table' AND name='certs'"
  RESULT_VARIABLE rc ERROR_VARIABLE e TIMEOUT ${T60})
if(NOT rc EQUAL 0)
  fail("failing column: sql_exec failed (${rc}): ${e}")
endif()
bxc("crl, half loaded" 1 crl --ca "Root" --db "${DB}" ${PW})
expect_error("crl, half loaded" database_damaged)
bxc("sign, half loaded" 1 init --db "${DB}" ${PW} --cn "New Root"
    --key ec-p256)
expect_error("sign, half loaded" database_damaged)
bxc("sign --plan, half loaded" 1 sign carol --db "${DB}" ${PW} --ca "Root"
    --plan)
expect_error("sign --plan, half loaded" database_damaged)
bxc("export key, half loaded" 0 export "Root" --db "${DB}" ${PW}
    --type key --format pem --export-pass env:BXC_DB_PW
    --out "${WORK}" --force)
