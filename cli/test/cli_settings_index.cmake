# A settings index that lacks every row (BTD-372). The opening repairs it; if
# it cannot, because a table of another program is damaged too, revoke is
# refused and nothing is written to the issuer state, and a database that waits for an upgrade
# is refused instead of being upgraded.

include("${LIB}")

bxc("init" 0 init --db "${DB}" ${PW} --cn "Root" --key ec-p256)
bxc("request" 0 request-cert --db "${DB}" ${PW} --cn alice)
bxc("sign" 0 sign alice --db "${DB}" ${PW} --ca "Root")

# every index of the settings changes places with one of an empty table
function(empty_indexes)
  execute_process(COMMAND "${SQL_EXEC}" "${DB}"
    -c "CREATE TABLE zz1 (a, b, UNIQUE (a, b))"
    -c "CREATE TABLE zz2 (a, b, UNIQUE (a, b))"
    -c "CREATE TEMP TABLE swap (name, page)"
    -c "INSERT INTO swap SELECT CASE name WHEN 'sqlite_autoindex_settings_1' THEN 'sqlite_autoindex_zz1_1' WHEN 'sqlite_autoindex_zz1_1' THEN 'sqlite_autoindex_settings_1' WHEN 'i_settings_key_' THEN 'sqlite_autoindex_zz2_1' ELSE 'i_settings_key_' END, rootpage FROM sqlite_master WHERE name IN ('sqlite_autoindex_settings_1', 'sqlite_autoindex_zz1_1', 'i_settings_key_', 'sqlite_autoindex_zz2_1')"
    -c "PRAGMA writable_schema=ON"
    -c "UPDATE sqlite_master SET rootpage=(SELECT page FROM swap WHERE swap.name=sqlite_master.name) WHERE name IN (SELECT name FROM swap)"
    RESULT_VARIABLE rc ERROR_VARIABLE e TIMEOUT ${T60})
  if(NOT rc EQUAL 0)
    fail("empty indexes: sql_exec failed (${rc}): ${e}")
  endif()
endfunction()

set(MARKERS "SELECT COUNT(*) FROM settings NOT INDEXED WHERE key_ LIKE 'bxc_issuer%' AND value<>''")

file(COPY_FILE "${DB}" "${WORK}/good.xdb")

# the tables that took the pages of the indexes are gone: repaired
sql("changed CA set" "UPDATE settings SET value='' WHERE key_ LIKE 'bxc_issuer%'")
empty_indexes()
sql("tables gone" "DROP TABLE zz1")
sql("tables gone" "DROP TABLE zz2")
bxc("repaired" 0 revoke alice --db "${DB}" ${PW} --reason superseded)
if(NOT err MATCHES "warning database_reindexed: [^\n]*settings")
  fail("repaired: no warning:\n${err}")
endif()
sql("one marker" "${MARKERS}")
if(NOT out MATCHES "^1")
  fail("the marker row: ${out}")
endif()

# they stay, damaged: no repair, and nothing is written to the issuer state
file(COPY_FILE "${WORK}/good.xdb" "${DB}")
sql("changed CA set" "UPDATE settings SET value='' WHERE key_ LIKE 'bxc_issuer%'")
empty_indexes()
# settings decide what a CRL lists: the revocation and its CRL are refused
bxc("revoke" 1 revoke alice --db "${DB}" ${PW} --reason superseded)
if(NOT err MATCHES "warning database_index_damaged: [^\n]*settings" OR
   NOT err MATCHES "\"code\":\"database_index_damaged\"")
  fail("revoke: no warning or no refusal:\n${err}")
endif()
sql("no marker" "${MARKERS}")
if(NOT out MATCHES "^0")
  fail("a marker was written: ${out}")
endif()

# a read-only database is not repaired: it opens with the warning, unchanged
file(COPY_FILE "${WORK}/good.xdb" "${DB}")
empty_indexes()
file(SHA256 "${DB}" before)
# root ignores file modes: then run as nobody on a database owned by root
execute_process(COMMAND id -u OUTPUT_VARIABLE uid)
string(STRIP "${uid}" uid)
set(as_user "")
if(uid STREQUAL "0")
  if(SETPRIV AND EXISTS "${SETPRIV}")
    set(as_user "${SETPRIV}" --reuid=65534 --regid=65534 --clear-groups)
    file(CHMOD "${WORK}" DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE
      OWNER_EXECUTE WORLD_READ WORLD_WRITE WORLD_EXECUTE
      GROUP_READ GROUP_WRITE GROUP_EXECUTE)
    file(CHMOD "${DB}" PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ
      WORLD_READ)
  endif()
else()
  file(CHMOD "${DB}" PERMISSIONS OWNER_READ GROUP_READ WORLD_READ)
endif()
if(as_user OR NOT uid STREQUAL "0")
  execute_process(COMMAND ${as_user} "${BXC_PKI}" list --db "${DB}" ${PW}
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err
    TIMEOUT ${T60})
  if(NOT rc EQUAL 0 OR NOT err MATCHES "database_index_damaged" OR
     err MATCHES "database_reindexed")
    fail("read-only: exit ${rc}:\n${err}")
  endif()
  file(SHA256 "${DB}" after)
  if(NOT before STREQUAL after)
    fail("read-only: the database changed")
  endif()
endif()
file(CHMOD "${DB}" PERMISSIONS OWNER_READ OWNER_WRITE)

file(COPY_FILE "${WORK}/good.xdb" "${DB}")
sql("old schema" "UPDATE settings SET value='5' WHERE key_='bxc_schema'")
empty_indexes()
file(SHA256 "${DB}" before)
bxc("upgrade" 1 crl --ca "Root" --db "${DB}" ${PW})
if(NOT err MATCHES "database_index_damaged" OR NOT err MATCHES "settings")
  fail("upgrade: the message does not name the table:\n${err}")
endif()
file(SHA256 "${DB}" after)
file(GLOB copies "${DB}.bak-*")
if(NOT before STREQUAL after OR copies)
  fail("upgrade: the database changed, or a copy is left: ${copies}")
endif()

# the version row cannot be written and the check says "ok": the upgrade ends
# instead of looping
file(COPY_FILE "${WORK}/good.xdb" "${DB}")
execute_process(COMMAND "${SQL_EXEC}" "${DB}"
  -c "CREATE TABLE s2 (key_ CHAR(20) UNIQUE, value TEXT, tag TEXT AS (CASE WHEN value='6' THEN '' ELSE key_ END), UNIQUE (value, tag) ON CONFLICT IGNORE)"
  -c "INSERT INTO s2 (key_, value) SELECT key_, value FROM settings"
  -c "DROP TABLE settings"
  -c "ALTER TABLE s2 RENAME TO settings"
  -c "UPDATE settings SET value='5' WHERE key_='bxc_schema'"
  -c "INSERT INTO settings (key_, value) VALUES ('zz', '6')"
  RESULT_VARIABLE rc ERROR_VARIABLE e TIMEOUT ${T60})
if(NOT rc EQUAL 0)
  fail("settings that ignore the version: sql_exec failed (${rc}): ${e}")
endif()
file(SHA256 "${DB}" before)
bxc("version loop" 1 crl --ca "Root" --db "${DB}" ${PW})
if(NOT err MATCHES "database schema to the current version")
  fail("version loop: the message:\n${err}")
endif()
file(SHA256 "${DB}" after)
file(GLOB copies "${DB}.bak-*")
if(NOT before STREQUAL after OR copies)
  fail("version loop: the database changed, or a copy is left: ${copies}")
endif()
