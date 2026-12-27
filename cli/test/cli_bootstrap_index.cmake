# bxc-pki bootstrap looks its rows up without index (BTD-372): with an index
# of the settings that lacks every row, a second run finds the CAs of the
# first one and changes nothing.

include("${LIB}")

set(BS "${WORK}/bs")
file(MAKE_DIRECTORY "${BS}")
set(FILE1 "{\"schema\": \"urn:bxc-pki:schema:bootstrap:v1\",
 \"database\": {\"type\": \"sqlite\", \"path\": \"${DB}\", \"password\": \"env:BXC_DB_PW\"},
 \"cas\": [
  {\"id\": \"root\", \"cn\": \"Index Root\", \"key\": \"ec-p256\", \"validity\": \"P20Y\"}]}")
file(WRITE "${BS}/file.json" "${FILE1}\n")
bxc("first run" 0 bootstrap --file "${BS}/file.json")

# every index of the settings changes places with one of an empty table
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

bxc("second run" 0 bootstrap --file "${BS}/file.json")
one_doc("second run" "${out}" cli-result r)
jget(action "${r}" bootstrap entries 0 action)
if(NOT action STREQUAL "keep")
  fail("second run: the CA is '${action}', expected 'keep':\n${r}")
endif()
