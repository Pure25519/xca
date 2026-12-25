# BTD-370: a PKCS#11 library named in the settings of a database is not
# loaded by bxc-pki and xca --no-gui before the user accepted it with
# bxc-pki token-library-accept. MARKER_LIB creates the file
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

function(warned label want)
  if(want STREQUAL "silent")
    if(err MATCHES "warning token_library")
      fail("${label}: a warning about a library:\n${err}")
    endif()
  elseif(want AND NOT err MATCHES "${want}")
    fail("${label}: stderr does not match '${want}':\n${err}")
  endif()
endfunction()

# both(<label> <ON|OFF> [<regex of stderr>|silent]): silent: no warning
# about a library. Both command lines open the
# database; no question, also not one that --yes answers
function(both label want)
  bxc("${label}, bxc-pki" 0 list --db "${DB}" ${PW})
  loaded("${label}, bxc-pki" ${want})
  warned("${label}, bxc-pki" "${ARGN}")
  xca_run("${label}, xca" 0 --yes --database "${DB}" ${PW} --list-items)
  loaded("${label}, xca" ${want})
  warned("${label}, xca" "${ARGN}")
endfunction()

names("1:${MARKER_LIB}")
set(refused "warning token_library_not_accepted: [^\n]*token-library-accept")
both("absolute name" OFF "${refused}")

# a name without a directory, found in the current directory before
file(COPY_FILE "${MARKER_LIB}" "${WORK}/local.so")
names("1:local.so")
set(relative "warning token_library_refused: [^\n]*absolute")
both("relative name" OFF "${relative}")
names("./local.so")
both("relative path" OFF "${relative}")
# a Qt resource name counts as absolute in Qt
names(":/local.so")
both("resource name" OFF "${relative}")
# a disabled library is no warning
names("0:${MARKER_LIB}")
both("disabled" OFF silent)
# neither is one that does not exist
names("${WORK}/none.so")
both("missing" OFF silent)

# --- the user accepts it ------------------------------------------------
bxc("accept without a path" 2 token-library-accept)
foreach(name local.so ./local.so)
  bxc("accept '${name}'" 2 token-library-accept "${name}")
endforeach()
bxc("accept relative" 2 token-library-accept local.so)
expect_error("accept relative" token_library_refused)
bxc("accept missing" 2 token-library-accept "${WORK}/none.so")
expect_error("accept missing" token_library_missing)
bxc("accept a directory" 2 token-library-accept "${WORK}")
expect_error("accept a directory" token_library_missing)

set(list "${WORK}/home/.local/share/de.hohnstaedt.xca/pkcs11-libraries.json")
if(EXISTS "${list}")
  fail("a refused library made a list")
endif()
file(REAL_PATH "${MARKER_LIB}" real)
bxc("accept" 0 token-library-accept "${MARKER_LIB}")
if(NOT out STREQUAL "" OR NOT err MATCHES "${real}")
  fail("accept: stdout '${out}', stderr '${err}'")
endif()
loaded("accept loads nothing" OFF)
file_mode("${list}" mode)
file(READ "${list}" doc)
jget(first "${doc}" libraries 0)
# no secret: it has the mode of a plain file, because a file system with
# fixed modes refuses a secret one; the group never writes it
file(WRITE "${WORK}/plain" "")
file_mode("${WORK}/plain" plain)
string(REPLACE 6 4 plain_read "${plain}")
string(REGEX REPLACE "^." 6 plain_read "${plain_read}")
if(NOT mode STREQUAL plain_read OR NOT first STREQUAL real)
  fail("the list: mode ${mode}, content ${doc}")
endif()

names("1:${MARKER_LIB}")
both("accepted" ON silent)

# --- what is compared is the file that would be loaded --------------------
file(MAKE_DIRECTORY "${WORK}/sub")
file(COPY_FILE "${MARKER_LIB}" "${WORK}/other.so")
file(CREATE_LINK "${MARKER_LIB}" "${WORK}/sub/link.so" SYMBOLIC)
names("${WORK}/sub/../sub/link.so")
both("link to the accepted library" ON)
file(REMOVE "${WORK}/sub/link.so")
file(CREATE_LINK "${WORK}/other.so" "${WORK}/sub/link.so" SYMBOLIC)
both("the link changed" OFF "${refused}")
bxc("accept the link" 0 token-library-accept "${WORK}/sub/link.so")
both("link accepted" ON)
file(REMOVE "${WORK}/sub/link.so")
file(CREATE_LINK "${WORK}/local.so" "${WORK}/sub/link.so" SYMBOLIC)
both("the accepted link changed" OFF "${refused}")

# only the accepted file is loaded, not a variant of it that a loader
# would prefer on a processor with AVX2
file(MAKE_DIRECTORY "${WORK}/lib/glibc-hwcaps/x86-64-v3")
file(COPY_FILE "${MARKER_LIB}" "${WORK}/lib/token.so")
file(COPY_FILE "${MARKER_LIB}" "${WORK}/lib/glibc-hwcaps/x86-64-v3/token.so")
bxc("accept token.so" 0 token-library-accept "${WORK}/lib/token.so")
names("${WORK}/lib/token.so")
bxc("variant" 0 list --db "${DB}" ${PW})
file(READ "${marker}" files)
if(files MATCHES "hwcaps" OR NOT files MATCHES "/lib/token.so\n")
  fail("another file than the accepted one was loaded:\n${files}")
endif()
file(REMOVE "${marker}")

# the file name of a warning cannot change the terminal
string(ASCII 27 esc)
file(COPY_FILE "${MARKER_LIB}" "${WORK}/a${esc}[2J.so")
names("${WORK}/a${esc}[2J.so")
both("control character" OFF "a.u001b.2J")

# the loader would replace this directory name
file(COPY_FILE "${MARKER_LIB}" "${WORK}/$LIB.so")
names("${WORK}/$LIB.so")
both("dollar sign" OFF "warning token_library_refused")
bxc("accept a dollar sign" 2 token-library-accept "${WORK}/$LIB.so")
expect_error("accept a dollar sign" token_library_refused)

# --- a list that others can write, or that is damaged, accepts nothing ----
names("1:${MARKER_LIB}")
file(CHMOD "${list}" PERMISSIONS OWNER_READ OWNER_WRITE GROUP_WRITE)
both("list writable by the group" OFF "${refused}")
file(WRITE "${list}" "{ damaged")
file(CHMOD "${list}" PERMISSIONS OWNER_READ OWNER_WRITE)
both("damaged list" OFF "${refused}")
# it is not overwritten: the user may have edited it
bxc("accept with a damaged list" 1 token-library-accept "${MARKER_LIB}")
expect_error("accept with a damaged list" write_failed)
file(REMOVE "${list}")
bxc("accept again" 0 token-library-accept "${MARKER_LIB}")
both("accepted again" ON)

message(STATUS "libraries named in a database ok")
