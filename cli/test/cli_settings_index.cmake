# A settings index that lacks every row (BTD-372): a changed set of CAs is
# still noted, so revoke works, and a database that waits for an upgrade is
# refused instead of being upgraded for ever.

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

file(COPY_FILE "${DB}" "${WORK}/good.xdb")
sql("changed CA set" "UPDATE settings SET value='' WHERE key_ LIKE 'bxc_issuer%'")
empty_indexes()
bxc("revoke" 0 revoke alice --db "${DB}" ${PW} --reason superseded)
sql("one marker" "SELECT COUNT(*) FROM settings NOT INDEXED WHERE key_ LIKE 'bxc_issuer%' AND value<>''")
if(NOT out MATCHES "^1")
  fail("the marker row: ${out}")
endif()

file(COPY_FILE "${WORK}/good.xdb" "${DB}")
sql("old schema" "UPDATE settings SET value='5' WHERE key_='bxc_schema'")
empty_indexes()
file(SHA256 "${DB}" before)
bxc("upgrade" 1 crl --ca "Root" --db "${DB}" ${PW})
if(NOT err MATCHES "database schema to the current version")
  fail("upgrade: the message does not name the schema:\n${err}")
endif()
file(SHA256 "${DB}" after)
file(GLOB copies "${DB}.bak-*")
if(NOT before STREQUAL after OR copies)
  fail("upgrade: the database changed, or a copy is left: ${copies}")
endif()
