# One encoding for passwords (BTD-348), also the reproduction of the
# defect: the same database password from pass:, env:, file:, fd: and stdin
# is the same password, another one of the same length is refused, and a
# database of the version before the fix (test/service/data/legacy-password)
# opens with its password from every source. The file with an export
# password outside ASCII opens with its UTF-8 bytes in the openssl program.
#
# Before the fix: pass: stored '??????-????' for the Cyrillic password, so
# env: was refused and any other Cyrillic password of that shape was not.

include("${LIB}")

set(umlaut "Müller-Grün")
set(cyrillic "пароль-базы")
set(other "секрет-иной")
get_filename_component(cli_test "${LIB}" DIRECTORY)
set(old "${cli_test}/../../test/service/data/legacy-password")

# opens(<label> <code> <db> <password>): list with the password from every
# source gives the exit code
function(opens label code db password)
  set(ENV{BXC_ENC_PW} "${password}")
  file(WRITE "${WORK}/enc.txt" "${password}\n")
  foreach(src "pass:${password}" env:BXC_ENC_PW "file:${WORK}/enc.txt")
    bxc("${label}, ${src}" ${code} list --db "${db}" --password "${src}")
    if(code)
      expect_error("${label}, ${src}" password_rejected)
    endif()
  endforeach()
  foreach(src fd:0 stdin)
    execute_process(COMMAND "${BXC_PKI}" list --db "${db}" --password ${src}
      INPUT_FILE "${WORK}/enc.txt" WORKING_DIRECTORY "${WORK}"
      RESULT_VARIABLE r OUTPUT_VARIABLE o ERROR_VARIABLE e TIMEOUT ${T60})
    file(APPEND "${TRANSCRIPT}" "### ${label}, ${src}\nexit ${r}\n${o}${e}\n")
    if(NOT r STREQUAL "${code}")
      fail("${label}, ${src}: expected exit code ${code}, got ${r}: ${e}")
    endif()
  endforeach()
endfunction()

foreach(name umlaut cyrillic)
  # a new database, made with pass:
  bxc("new ${name}" 0 init --db "${WORK}/new-${name}.xdb"
      --password "pass:${${name}}" --cn "New CA")
  opens("new ${name}" 0 "${WORK}/new-${name}.xdb" "${${name}}")
  # and one of the old version
  execute_process(COMMAND "${SQL_EXEC}" "${WORK}/old-${name}.xdb"
      "${old}/${name}.sql" RESULT_VARIABLE r ERROR_VARIABLE e)
  if(NOT r EQUAL 0)
    fail("loading ${name}.sql: ${e}")
  endif()
  opens("old ${name}" 0 "${WORK}/old-${name}.xdb" "${${name}}")
endforeach()
opens("another password" 1 "${WORK}/new-cyrillic.xdb" "${other}")
opens("question marks" 1 "${WORK}/new-cyrillic.xdb" "??????-????")
opens("another password" 1 "${WORK}/old-umlaut.xdb" "Möller-Grün")

# the old database is used, not only opened: the CA key signs a CRL
set(ENV{BXC_ENC_PW} "${umlaut}")
bxc("CRL with the old key" 0 crl --ca 2 --db "${WORK}/old-umlaut.xdb"
    --password env:BXC_ENC_PW)

# an export has the UTF-8 bytes of the password, whatever the source
set(ENV{BXC_ENC_PW} "${cyrillic}")
foreach(src "pass:${cyrillic}" env:BXC_ENC_PW)
  string(REGEX REPLACE ":.*" "" dir "${src}")
  file(MAKE_DIRECTORY "${WORK}/${dir}")
  bxc("export ${dir}" 0 export 1 --format pkcs8 --out "${WORK}/${dir}"
      --db "${WORK}/new-cyrillic.xdb" --password env:BXC_ENC_PW
      --export-pass "${src}")
  file(GLOB key "${WORK}/${dir}/*.key")
  execute_process(COMMAND "${OPENSSL}" pkey -in "${key}" -noout
      -passin env:BXC_ENC_PW RESULT_VARIABLE r ERROR_VARIABLE e)
  if(NOT r EQUAL 0)
    fail("openssl does not open the export (${dir}): ${e}")
  endif()
endforeach()
