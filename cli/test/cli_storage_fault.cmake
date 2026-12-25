# BTD-350: a CA whose rows are not all stored is a failed command. The
# error of the insert into certs was lost: init --parent ended with exit 0
# and wrote its files, the certificate was missing. RAISE(ROLLBACK) does
# what SQLite does by itself on a full disk (GSQLFAULT-1): the transaction
# is gone, and what follows would be committed statement by statement.
#
# Each way to a CA (init, init --parent, sign, import, bootstrap) runs with
# a fault at the certificate and at the authority row: exit code not 0, a
# typed error, no file, nothing but failure entries in the database, and
# the same command succeeds afterwards on that database.
include("${LIB}")
include("${CMAKE_CURRENT_LIST_DIR}/cli_bootstrap_lib.cmake")

bxc("root" 0 init --db "${DB}" ${PW} --cn Root --name Root)
bxc("request" 0 request-cert --db "${DB}" ${PW} --cn Signed --name Signed)
openssl_run(o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1
  -nodes -keyout foreign.key -subj /CN=Foreign -days 200 -out foreign.pem)
fixture("template" transform CaTemplate foreign.pem)
file(RENAME "${DB}" "${WORK}/base.xdb")
set(BASE "${WORK}/base.xdb")

set(counts "")
foreach(t items x509super certs authority cert_index cert_san public_keys
    private_keys crls revocations)
  string(APPEND counts "(SELECT COUNT(*) FROM ${t}) || ',' || ")
endforeach()
string(APPEND counts "(SELECT COUNT(*) FROM audit_log WHERE result='success')")

set(init init --cn New --name New)
set(parent init --cn New --name New --parent Root --validity P100D)
set(sign sign Signed --ca Root --template CaTemplate --validity P100D)
set(bootstrap bootstrap --file "${LAB}")

# way(<way> <expected exit code>): runs it on ${DB}
function(way w code)
  if(w STREQUAL "import")
    xca_run("${w} (${code})" ${code} --database "${DB}" ${PW}
      --import foreign.pem)
  else()
    bxc("${w} (${code})" ${code} ${${w}} --db "${DB}" ${PW})
  endif()
  set(err "${err}" PARENT_SCOPE)
endfunction()

foreach(w init parent sign import bootstrap)
  foreach(table certs authority)
    foreach(kind ABORT ROLLBACK)
      set(l "${w} ${table} ${kind}")
      file(COPY_FILE "${BASE}" "${DB}")
      sql("before ${l}" "SELECT ${counts}")
      set(before "${out}")
      sql("fault ${l}" "CREATE TRIGGER btd350 BEFORE INSERT ON ${table} BEGIN SELECT RAISE(${kind}, 'btd350 injected'); END")
      way(${w} 1)
      if(NOT err MATCHES "btd350 injected")
        fail("${l}: the error does not name the fault:\n${err}")
      endif()
      if(NOT w STREQUAL "import" AND NOT err MATCHES "\"code\":\"database_error\"")
        fail("${l}: no database_error:\n${err}")
      endif()
      sql("drop ${l}" "DROP TRIGGER btd350")
      sql("after ${l}" "SELECT ${counts}")
      if(NOT out STREQUAL before)
        fail("${l}: rows changed from ${before} to ${out}")
      endif()
      way(${w} 0)
      bxc("list ${l}" 0 list --db "${DB}" ${PW})
      xca_run("audit ${l}" 0 --database "${DB}" ${PW} --audit-verify)
    endforeach()
  endforeach()
endforeach()

# The last statement of the transaction, the stamp of the new items, fails:
# the error names the reason, too. Its code and text were replaced by a
# fixed "Failed to commit".
file(COPY_FILE "${BASE}" "${DB}")
sql("before stamp" "SELECT ${counts}")
set(before "${out}")
sql("fault stamp" "CREATE TRIGGER btd350 BEFORE UPDATE OF stamp ON items WHEN old.stamp=0 BEGIN SELECT RAISE(ABORT, 'btd350 injected'); END")
way(parent 1)
if(NOT err MATCHES "\"detail\":\"[^\"]*btd350 injected")
  fail("stamp: the error does not name the fault:\n${err}")
endif()
sql("drop stamp" "DROP TRIGGER btd350")
sql("after stamp" "SELECT ${counts}")
if(NOT out STREQUAL before)
  fail("stamp: rows changed from ${before} to ${out}")
endif()

message(STATUS "bxc-pki storage faults ok")
