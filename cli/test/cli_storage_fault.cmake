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

# The faults are constraints in the text of a table: a trigger in the file
# is a finding and would refuse the command before it writes (BTD-372)
function(edit_table table expression)
  execute_process(COMMAND "${SQL_EXEC}" "${DB}"
    -c "PRAGMA writable_schema=ON"
    -c "UPDATE sqlite_master SET sql=${expression} WHERE name='${table}'"
    RESULT_VARIABLE rc ERROR_VARIABLE e TIMEOUT ${T60})
  if(NOT rc EQUAL 0)
    fail("edit ${table}: sql_exec failed (${rc}): ${e}")
  endif()
endfunction()
file(COPY_FILE "${BASE}" "${DB}")
sql("newest item" "SELECT MAX(id) || ';' || MAX(stamp) FROM items")
string(STRIP "${out}" newest)
list(GET newest 0 last_item)
list(GET newest 1 last_stamp)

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
      # no row of a new item; ON CONFLICT ${kind} as RAISE(${kind})
      set(column "btd350 AS (CASE WHEN item <= ${last_item} THEN 1 END) NOT NULL ON CONFLICT ${kind}, ")
      string(REPLACE "'" "''" quoted "${column}")
      edit_table(${table} "replace(sql, 'FOREIGN KEY (item)', '${quoted}FOREIGN KEY (item)')")
      way(${w} 1)
      if(NOT err MATCHES "btd350")
        fail("${l}: the error does not name the fault:\n${err}")
      endif()
      if(NOT w STREQUAL "import" AND NOT err MATCHES "\"code\":\"database_error\"")
        fail("${l}: no database_error:\n${err}")
      endif()
      edit_table(${table} "replace(sql, '${quoted}', '')")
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
# new rows have the stamp 0 until then
set(constraint ", CONSTRAINT btd350 CHECK (stamp <= ${last_stamp}))")
edit_table(items "substr(sql, 1, length(sql) - 1) || '${constraint}'")
way(parent 1)
if(NOT err MATCHES "\"detail\":\"[^\"]*btd350")
  fail("stamp: the error does not name the fault:\n${err}")
endif()
edit_table(items "replace(sql, '${constraint}', ')')")
sql("after stamp" "SELECT ${counts}")
if(NOT out STREQUAL before)
  fail("stamp: rows changed from ${before} to ${out}")
endif()

message(STATUS "bxc-pki storage faults ok")
