# Parallel opens of an old database (BTD-346): several processes start on
# a database that has to be migrated (after an update of the program). One
# migrates it, the others wait for its write lock. Every process succeeds,
# every request is stored, the database is intact, there is one copy of
# the old file, and the audit log verifies.
# The settings of the dump hold the old PKCS#12 default, which the first
# process migrates as well: the others read the settings again under the lock.
# Two init at once on one new file with different passwords: one creates
# the database, the other one fails.
# Before, the copy of the old file dropped the write lock in the middle of
# the migration: with two processes nearly every round damaged an index or
# ended with exit 1 for a stored request.
# On a loaded host a process may not get the write lock within the 10 s of
# DbTransaction::busyTimeoutMs. It ends with exactly that error then
# (internal_error if it waited for the migration), and has to have run that
# long. It must have stored nothing, and the same command succeeds afterwards,
# or fails as it should (BTD-376).

include("${LIB}")

get_filename_component(data "${LIB}/../../../test/service/data" ABSOLUTE)
set(ENV{BXC_OLD_PW} service-test-db-pass)
set(old_pw --password env:BXC_OLD_PW)

# start(<var> <name> <args>...): appends to the shell command <var> a process
# bxc-pki <args> in the background: stderr in <name>.err, the exit code and
# the seconds it ran in <name>.rc. ${program} is the binary
function(start var name)
  file(REMOVE "${WORK}/${name}.rc")
  list(JOIN ARGN "' '" args)
  set(${var} "${${var}}{ s=$(date +%s); '${program}' '${args}' </dev/null >'${WORK}/${name}.out' 2>'${WORK}/${name}.err'; r=$?; echo \"$r $(($(date +%s) - s))\" >'${WORK}/${name}.rc'; } & " PARENT_SCOPE)
endfunction()

# finished(<name>): its exit code in ${rc}, stderr in ${err_text}, and in
# ${gave_up} whether it ended because it did not get the lock in 10 s. One
# that ends earlier with that error is a failure like any other; the seconds
# are those of the whole process. One that does not get the lock for its
# failure entry either (audit_entry_lost, 20 s after the opening) still fails
# the test, and so do two init that both end without success
function(finished name)
  file(READ "${WORK}/${name}.err" e)
  set(line "")
  if(EXISTS "${WORK}/${name}.rc")
    file(STRINGS "${WORK}/${name}.rc" line)
  endif()
  if(NOT line MATCHES "^([0-9]+) ([0-9]+)$")
    fail("${name} did not end: '${line}' ${e}")
  endif()
  set(rc "${CMAKE_MATCH_1}")
  set(seconds "${CMAKE_MATCH_2}")
  set(gave_up FALSE)
  if(rc EQUAL 1 AND seconds GREATER_EQUAL 10 AND
     (e MATCHES "\"code\":\"database_error\",\"detail\":\"[^\n]*database is locked" OR
      e MATCHES "\"code\":\"internal_error\",\"detail\":\"Failed to update the database schema: database is locked"))
    set(gave_up TRUE)
    message(STATUS "${name} did not get the lock, ended after ${seconds} s")
  endif()
  set(rc "${rc}" PARENT_SCOPE)
  set(err_text "exit ${rc} after ${seconds} s: ${e}" PARENT_SCOPE)
  set(gave_up "${gave_up}" PARENT_SCOPE)
endfunction()

# round(<dump> <processes>): five processes run with a migration that stands
# still for half a second (bxc-pki-faults), several times the pause between
# two tries of SQLite to get the lock: without it a lock dropped in the
# migration was found in two of eight runs only
function(round dump count)
  set(label "${dump}, ${count} processes")
  file(GLOB rest "${DB}*")
  if(rest)
    file(REMOVE ${rest})
  endif()
  execute_process(COMMAND "${SQL_EXEC}" "${DB}" "${data}/${dump}"
    RESULT_VARIABLE r ERROR_VARIABLE e)
  if(NOT r EQUAL 0)
    fail("${label}: loading the dump: ${e}")
  endif()
  sql("${label}: old default" "INSERT INTO settings (key_, value) VALUES ('pkcs12_enc_algo', 'PBE-SHA1-3DES')")
  set(program "${BXC_PKI}")
  if(count GREATER 2)
    set(program "${BXC_PKI_FAULTS}")
    set(ENV{BXC_PKI_MIGRATION_PAUSE} 500)
  endif()
  set(run "")
  foreach(i RANGE 1 ${count})
    start(run ${i} request-cert --db "${DB}" ${old_pw} --cn par-${i} --key ec-p256)
  endforeach()
  execute_process(COMMAND sh -c "${run} wait" WORKING_DIRECTORY "${WORK}"
    ERROR_VARIABLE e TIMEOUT ${T120})
  unset(ENV{BXC_PKI_MIGRATION_PAUSE})
  set(bad "")
  set(again "")
  set(succeeded "")
  foreach(i RANGE 1 ${count})
    finished(${i})
    if(rc EQUAL 0)
      string(APPEND succeeded "par-${i}\n")
    elseif(gave_up)
      list(APPEND again ${i})
    else()
      string(APPEND bad "process ${i}: ${err_text}\n")
    endif()
    if(err_text MATCHES "not stored|rolled back")
      string(APPEND bad "process ${i} used old settings: ${err_text}\n")
    endif()
    if(err_text MATCHES "Audit entry lost")
      string(APPEND bad "process ${i} lost an audit entry: ${err_text}\n")
    endif()
  endforeach()
  if(succeeded STREQUAL "")
    string(APPEND bad "no process got the lock\n")
  endif()
  sql("stored" "SELECT name FROM items WHERE type=2 AND del=0 AND name LIKE 'par-%' ORDER BY name")
  if(NOT out STREQUAL "${succeeded}")
    string(APPEND bad "requests stored:\n${out}processes that succeeded:\n${succeeded}")
  endif()
  if(bad)
    fail("${label}: ${bad}")
  endif()
  foreach(i IN LISTS again)
    bxc("${label}: process ${i} again" 0 request-cert --db "${DB}" ${old_pw}
      --cn par-${i} --key ec-p256)
  endforeach()
  sql("all stored" "SELECT count(*) FROM items WHERE type=2 AND del=0 AND name LIKE 'par-%'")
  if(NOT out STREQUAL "${count}\n")
    string(APPEND bad "requests stored at the end: ${out}")
  endif()
  sql("integrity" "PRAGMA integrity_check")
  if(NOT out STREQUAL "ok\n")
    string(APPEND bad "integrity_check: ${out}")
  endif()
  sql("audit seq" "SELECT COUNT(*) FROM (SELECT seq FROM audit_log GROUP BY seq HAVING COUNT(*) > 1)")
  if(NOT out STREQUAL "0\n")
    string(APPEND bad "audit sequence numbers used twice: ${out}")
  endif()
  sql("filter columns" "SELECT count(*) FROM certs c LEFT JOIN cert_index x ON x.item=c.item WHERE x.item IS NULL")
  if(NOT out STREQUAL "0\n")
    string(APPEND bad "certificates without filter columns: ${out}")
  endif()
  file(GLOB copies "${DB}.bak-*")
  list(LENGTH copies n)
  if(NOT n EQUAL 1)
    string(APPEND bad "copies of the old file: ${copies}\n")
  endif()
  if(bad)
    fail("${label}: ${bad}")
  endif()
  xca_run("${label}: audit verify" 0 --database "${DB}" ${old_pw} --audit-verify)
  if(NOT out MATCHES "\"chain_ok\":true")
    fail("${label}: the audit chain is broken:\n${out}")
  endif()
  message(STATUS "${label}: all stored")
endfunction()

foreach(dump schema8-fork.sql schema8-bxc3.sql schema8-legacy-keys.sql)
  round(${dump} 2)
  round(${dump} 5)
endforeach()

# two init with different passwords
set(program "${BXC_PKI}")
set(ENV{BXC_PW_1} first-password)
set(ENV{BXC_PW_2} second-password)
foreach(r RANGE 1 6)
  file(GLOB rest "${DB}*")
  if(rest)
    file(REMOVE ${rest})
  endif()
  set(run "")
  foreach(i 1 2)
    start(run i${i} init --db "${DB}" --password env:BXC_PW_${i} --cn init-${i} --validity P1Y)
  endforeach()
  execute_process(COMMAND sh -c "${run} wait" WORKING_DIRECTORY "${WORK}"
    TIMEOUT ${T120})
  finished(i1)
  set(rc_1 ${rc})
  set(all_err "${err_text}")
  finished(i2)
  if(rc_1 EQUAL 0 AND rc EQUAL 0)
    fail("two init with different passwords, both succeed (round ${r})")
  elseif(rc_1 EQUAL 0)
    set(won 1)
    set(lost 2)
  elseif(rc EQUAL 0)
    set(won 2)
    set(lost 1)
  else()
    fail("two init, none succeeds (round ${r}): ${all_err}\n${err_text}")
  endif()
  finished(i${lost})
  if(gave_up)
    bxc("init again with the other password (round ${r})" any init --db "${DB}"
      --password env:BXC_PW_${lost} --cn init-${lost} --validity P1Y)
    set(err_text "exit ${rc}: ${err}")
  endif()
  if(rc EQUAL 0 OR NOT err_text MATCHES "\"code\":\"password_rejected\"")
    fail("the second init (round ${r}): ${err_text}")
  endif()
  bxc("list, password of the first init (round ${r})" 0 list --db "${DB}" --password env:BXC_PW_${won})
  if(NOT out MATCHES "init-${won}" OR out MATCHES "init-${lost}")
    fail("the database of init ${won} (round ${r}):\n${out}")
  endif()
endforeach()
message(STATUS "two init with different passwords: one fails")
