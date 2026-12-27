# bxc-pki list with the inventory filters (BTD-162): the options of the
# filter model (lib/inventory_filter.h) on a database with two CAs, a
# revoked and a valid leaf, SANs and an RSA key: each option, AND of
# options, the canonical spelling of subject and san (any spelling finds the
# same certificate), keys and CRLs; the refusals are usage errors (exit 2,
# invalid_filter, missing_option).

include("${LIB}")

# ids(<label> <var> <args>...): the item ids bxc-pki list prints, sorted
function(ids label var)
  bxc("${label}" 0 list --db "${DB}" ${PW} ${ARGN})
  one_doc("${label}" "${out}" list l)
  string(JSON n LENGTH "${l}" items)
  set(got "")
  if(n GREATER 0)
    math(EXPR last "${n} - 1")
    foreach(i RANGE ${last})
      string(JSON id GET "${l}" items ${i} id)
      list(APPEND got ${id})
    endforeach()
  endif()
  list(SORT got COMPARE NATURAL)
  set(${var} "${got}" PARENT_SCOPE)
endfunction()

function(expect_ids label expected)
  ids("${label}" got ${ARGN})
  list(SORT expected COMPARE NATURAL)
  if(NOT got STREQUAL expected)
    fail("${label}: ids '${got}', expected '${expected}'")
  endif()
endfunction()

# named(<type> <name> <var>): the ids of every object of the type with the
# name (revoke issues a new CRL, so a CA has several)
function(named type name var)
  bxc("list ${type}" 0 list --db "${DB}" ${PW} --type ${type})
  one_doc("list ${type}" "${out}" list l)
  string(JSON n LENGTH "${l}" items)
  math(EXPR last "${n} - 1")
  set(got "")
  foreach(i RANGE ${last})
    string(JSON nm GET "${l}" items ${i} name)
    if(nm STREQUAL "${name}")
      string(JSON id GET "${l}" items ${i} id)
      list(APPEND got ${id})
    endif()
  endforeach()
  set(${var} "${got}" PARENT_SCOPE)
endfunction()

function(id_of kind name var)
  bxc("show ${name}" 0 show "${name}" --db "${DB}" ${PW} --type ${kind})
  string(STRIP "${out}" d)
  string(JSON id GET "${d}" id)
  set(${var} ${id} PARENT_SCOPE)
endfunction()

# --- fixture ----------------------------------------------------------------
bxc("root A" 0 init --db "${DB}" ${PW} --cn "Filter Root A" --key ec-p256)
bxc("root B" 0 init --db "${DB}" ${PW} --cn "Filter Root B" --key rsa-2048)
bxc("request a1" 0 request-cert --db "${DB}" ${PW} --cn a1 --dns a1.example)
bxc("sign a1" 0 sign a1 --db "${DB}" ${PW} --ca "Filter Root A")
bxc("request a2" 0 request-cert --db "${DB}" ${PW} --cn a2 --dns a2.example)
bxc("sign a2" 0 sign a2 --db "${DB}" ${PW} --ca "Filter Root A")
bxc("request b1" 0 request-cert --db "${DB}" ${PW} --cn b1 --ip 10.0.0.7
    --key rsa-2048)
bxc("sign b1" 0 sign b1 --db "${DB}" ${PW} --ca "Filter Root B")
bxc("revoke a2" 0 revoke a2 --db "${DB}" ${PW} --reason keyCompromise)
id_of(certificate "Filter Root A" rootA)
id_of(certificate "Filter Root B" rootB)
id_of(certificate a1 a1)
id_of(certificate a2 a2)
id_of(certificate b1 b1)

# --- certificates -----------------------------------------------------------
expect_ids("no filter" "${rootA};${rootB};${a1};${a2};${b1}"
    --type certificate)
expect_ids("revoked" "${a2}" --type certificate --status revoked)
expect_ids("valid" "${rootA};${rootB};${a1};${b1}"
    --type certificate --status valid)
expect_ids("valid or revoked" "${rootA};${rootB};${a1};${a2};${b1}"
    --type certificate --status revoked,valid)
expect_ids("ca and status" "${rootA};${a1}"
    --type certificate --ca "Filter Root A" --status valid)
expect_ids("ca by id" "${rootB};${b1}" --type certificate --ca ${rootB})
expect_ids("key type" "${rootB};${b1}" --type certificate --key-type RSA)
expect_ids("key bits" "${rootB};${b1}" --type certificate --key-bits-min 2048)
expect_ids("subject canonical" "${a1}" --type certificate --subject "CN=a1")
expect_ids("subject any spelling" "${a1}" --type certificate --subject "cn = a1")
expect_ids("subject contains" "${a1};${a2}" --type certificate
    --subject-contains cn=a)
expect_ids("san dns any case" "${a1}" --type certificate --san A1.Example)
expect_ids("san ip" "${b1}" --type certificate --san 10.0.0.7)
expect_ids("expires before" "" --type certificate
    --expires-before 2000-01-01T00:00:00Z)
expect_ids("expires after" "${rootA};${rootB};${a1};${a2};${b1}"
    --type certificate --expires-after 2000-01-01T00:00:00Z)

# --- keys and CRLs ------------------------------------------------------------
id_of(key "Filter Root B" keyB)
id_of(key b1 keyb1)
expect_ids("RSA keys" "${keyB};${keyb1}" --type key --key-type RSA)
expect_ids("unused keys" "" --type key --used false)
named(crl "Filter Root A" crlsA)
list(LENGTH crlsA ncrl)
if(NOT ncrl EQUAL 2)
  fail("root A has ${ncrl} CRLs, expected 2 (init and revoke)")
endif()
expect_ids("CRLs of root A" "${crlsA}" --type crl --ca "Filter Root A")

# --- refusals -----------------------------------------------------------------
bxc("filter without --type" 2 list --db "${DB}" ${PW} --status valid)
expect_error("filter without --type" missing_option)
bxc("unknown status" 2 list --db "${DB}" ${PW} --type certificate --status lost)
expect_error("unknown status" invalid_filter)
bxc("field of keys on certificates" 2 list --db "${DB}" ${PW}
    --type certificate --used true)
expect_error("field of keys on certificates" invalid_filter)
bxc("templates have no filters" 2 list --db "${DB}" ${PW} --type template
    --status valid)
expect_error("templates have no filters" invalid_filter)
bxc("subject no DN" 2 list --db "${DB}" ${PW} --type certificate --subject CN)
expect_error("subject no DN" invalid_filter)
bxc("used not a boolean" 2 list --db "${DB}" ${PW} --type key --used maybe)
expect_error("used not a boolean" invalid_filter)
bxc("time without zone" 2 list --db "${DB}" ${PW} --type certificate
    --expires-before 2027-01-01T00:00:00)
expect_error("time without zone" invalid_filter)
bxc("unknown ca" 1 list --db "${DB}" ${PW} --type certificate --ca "No Such CA")
expect_error("unknown ca" unknown_reference)
bxc("key type as --key spells it" 2 list --db "${DB}" ${PW} --type certificate
    --key-type rsa-2048)
expect_error("key type as --key spells it" invalid_filter)
expect_ids("key type in any case" "${rootB};${b1}" --type certificate
    --key-type rsa)

# --- certificates without filter columns -----------------------------------------
# an older build or upstream XCA stored a1: a command that writes nothing
# says that a filtered list may lack certificates (review of xca#220, DATA-3)
bxc("complete" 0 list --db "${DB}" --type certificate --status valid)
if(err MATCHES "filter_index_incomplete")
  fail("a warning without a missing row: ${err}")
endif()
sql("a1 without a row" "DELETE FROM cert_index WHERE item=${a1}")
bxc("incomplete" 0 list --db "${DB}" --type certificate --status valid)
if(NOT err MATCHES "warning filter_index_incomplete: 1 ")
  fail("no warning filter_index_incomplete: ${err}")
endif()
bxc("incomplete, keys" 0 list --db "${DB}" --type key --key-type RSA)
if(err MATCHES "filter_index_incomplete")
  fail("the warning on a list of keys: ${err}")
endif()
bxc("incomplete, no filter" 0 list --db "${DB}" --type certificate)
if(err MATCHES "filter_index_incomplete")
  fail("the warning without a filter: ${err}")
endif()
# with the password the open writes the row
expect_ids("completed" "${rootA};${rootB};${a1};${b1}"
    --type certificate --status valid)

# a row the database refuses: this command had the password, the advice to
# run one with it would be wrong (R3)
sql("a1 without a row again" "DELETE FROM cert_index WHERE item=${a1}")
execute_process(COMMAND "${SQL_EXEC}" "${DB}"
  -c "PRAGMA writable_schema=ON"
  -c "UPDATE sqlite_master SET sql=substr(sql, 1, length(sql) - 1) || ', CONSTRAINT refused CHECK (item <> ${a1}))' WHERE name='cert_index'"
  RESULT_VARIABLE rc ERROR_VARIABLE e TIMEOUT ${T60})
if(NOT rc EQUAL 0)
  fail("a1 refused: sql_exec failed (${rc}): ${e}")
endif()
bxc("refused" 0 list --db "${DB}" ${PW} --type certificate --status valid)
if(NOT err MATCHES "warning filter_index_incomplete: 1 [^\n]*\\(${a1}\\)")
  fail("no warning about the refused row: ${err}")
endif()
if(err MATCHES "a command with the database password")
  fail("advice that does not help: ${err}")
endif()
# with a finding nothing is written, and the warning says so
sql("a finding" "CREATE TRIGGER zz AFTER INSERT ON settings BEGIN SELECT 1; END")
bxc("finding" 0 list --db "${DB}" ${PW} --type certificate --status valid)
if(NOT err MATCHES "warning filter_index_incomplete: [^\n]*not written while the database has a problem")
  fail("no word about the problem: ${err}")
endif()
sql("finding gone" "DROP TRIGGER zz")
# a certificate that does not load is in no list, nothing is missing here
execute_process(COMMAND "${SQL_EXEC}" "${DB}"
  -c "PRAGMA writable_schema=ON"
  -c "UPDATE sqlite_master SET sql=replace(sql, ', CONSTRAINT refused CHECK (item <> ${a1})', '') WHERE name='cert_index'"
  RESULT_VARIABLE rc ERROR_VARIABLE e TIMEOUT ${T60})
if(NOT rc EQUAL 0)
  fail("a1 accepted: sql_exec failed (${rc}): ${e}")
endif()
sql("a1 damaged" "UPDATE certs SET cert='AAAA' WHERE item=${a1}")
bxc("damaged" 0 list --db "${DB}" ${PW} --type certificate --status valid)
if(err MATCHES "filter_index_incomplete")
  fail("a warning about a certificate no list shows: ${err}")
endif()

# --- a name outside the BMP (R2) ---------------------------------------------------
bxc("issue" 0 init --db "${DB}" ${PW} --subject "CN=𠮷田,O=x" --key ec-p256)
bxc("show" 0 show "𠮷田" --db "${DB}" ${PW} --type certificate)
if(NOT out MATCHES "CN=𠮷田,O=x")
  fail("the issued name: ${out}")
endif()
