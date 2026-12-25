# BTD-370: a PKCS#11 library named in the settings of a database is not
# loaded by bxc-pki and xca --no-gui. MARKER_LIB creates the file
# XCA_TEST_LIBRARY_MARKER when it is loaded.
include("${LIB}")

set(marker "${WORK}/marker")
set(ENV{XCA_TEST_LIBRARY_MARKER} "${marker}")

bxc("init" 0 init --db "${DB}" ${PW} --cn Root --name Root)

# names(<libraries>): the settings row of the database
function(names value)
  sql("name ${value}" "DELETE FROM settings WHERE key_ LIKE 'pkcs11path%'")
  sql("name ${value}"
    "INSERT INTO settings (key_, value) VALUES ('pkcs11path', '${value}')")
endfunction()

# loaded(<label> <ON|OFF>): the library was loaded since the last call
function(loaded label want)
  if(EXISTS "${marker}")
    set(is ON)
  else()
    set(is OFF)
  endif()
  file(REMOVE "${marker}")
  if(NOT is STREQUAL want)
    fail("${label}: library loaded: ${is}, expected ${want}")
  endif()
endfunction()

# both(<label> <ON|OFF> [<regex of stderr>]): both command lines open the
# database; no question, also not one that --yes answers
function(both label want)
  bxc("${label}, bxc-pki" 0 list --db "${DB}" ${PW})
  loaded("${label}, bxc-pki" ${want})
  if(ARGN AND NOT err MATCHES "${ARGN}")
    fail("${label}, bxc-pki: stderr does not match '${ARGN}':\n${err}")
  endif()
  xca_run("${label}, xca" 0 --yes --database "${DB}" ${PW} --list-items)
  loaded("${label}, xca" ${want})
  if(ARGN AND NOT err MATCHES "${ARGN}")
    fail("${label}, xca: stderr does not match '${ARGN}':\n${err}")
  endif()
endfunction()

names("1:${MARKER_LIB}")
both("absolute name" OFF)

# a name without a directory, found in the current directory before
file(COPY_FILE "${MARKER_LIB}" "${WORK}/local.so")
names("1:local.so")
both("relative name" OFF)
names("./local.so")
both("relative path" OFF)

message(STATUS "libraries named in a database ok")
