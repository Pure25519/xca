
# Service-layer tests, ctest label "service". How to add one: README.md here.
#
# Registration is by file name (BTD-256), so that branches that add tests
# do not edit the same lines:
#  - test_service_<name>.cpp is one service test of that name;
#  - cli_<name>.cmake is one CMake script test test_cli_<name>;
# both found with file(GLOB). Only a test that needs more than the common
# settings has lines of its own below, kept in alphabetical order.

set(SERVICE_TEST_DIR ${PROJECT_SOURCE_DIR}/test/service)

add_library(xcaservicetest STATIC
	${SERVICE_TEST_DIR}/ServiceTestCase.cpp
	${SERVICE_TEST_DIR}/ServiceTestCase.h
	${PROJECT_SOURCE_DIR}/test/TestEnv.cpp
	${PROJECT_SOURCE_DIR}/test/SoftHsmToken.cpp
	${PROJECT_SOURCE_DIR}/test/SoftHsmToken.h
	${PROJECT_BINARY_DIR}/local.h)
target_link_libraries(xcaservicetest PUBLIC ${ASAN_LIB} ${QT}::Test xcacore)

# The service tests link xcacore, which has no Qt Gui (BTD-36): they run
# without a platform plugin, so the QT_QPA_PLATFORM of the environment
# (offscreen in the build image) is removed for them
macro(Headless test)
  set_property(TEST ${test} APPEND PROPERTY
	ENVIRONMENT_MODIFICATION QT_QPA_PLATFORM=unset:)
endmacro()

find_program(OPENSSL_PROGRAM openssl HINTS ${OPENSSL_ROOT_DIR}/bin)
find_program(SERVICE_SETPRIV setpriv)

# ServiceTest(<name>) builds test/service/<name>.cpp into one ctest. Every
# test gets the same settings; a test that does not use one ignores it:
# SERVICE_TEST_DATA (test/service/data), XCA_SOURCE_DIR (the source tree)
# and, if the program was found, OPENSSL_PROGRAM (checks with openssl).
macro(ServiceTest name)
  add_executable(${name} ${SERVICE_TEST_DIR}/${name}.cpp)
  target_link_libraries(${name} xcaservicetest)
  target_link_libraries(${name} Threads::Threads)
  target_compile_definitions(${name} PRIVATE
	SERVICE_TEST_DATA="${SERVICE_TEST_DIR}/data"
	XCA_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
  if(OPENSSL_PROGRAM)
    target_compile_definitions(${name} PRIVATE
	OPENSSL_PROGRAM="${OPENSSL_PROGRAM}")
  endif()
  add_test(NAME ${name} COMMAND ${name})
  set_tests_properties(${name} PROPERTIES LABELS service)
  Headless(${name})
  add_dependencies(tests ${name})
  list(APPEND CORE_BINARIES ${name})
endmacro()

# A library that leaves a marker file when it is loaded: the tests of the
# accepted PKCS#11 libraries name it in a database (BTD-370)
add_library(pkcs11_marker MODULE
	${PROJECT_SOURCE_DIR}/test/pkcs11marker/pkcs11_marker.cpp)
target_link_libraries(pkcs11_marker ${ASAN_LIB} ${CMAKE_DL_LIBS})
add_dependencies(tests pkcs11_marker)

file(GLOB service_tests CONFIGURE_DEPENDS
	${SERVICE_TEST_DIR}/test_service_*.cpp)
list(SORT service_tests)
foreach(src ${service_tests})
  get_filename_component(t ${src} NAME_WE)
  ServiceTest(${t})
endforeach()

# sqlite3 for the CLI tests: prepares databases the CLI cannot create
add_executable(sql_exec ${SERVICE_TEST_DIR}/sql_exec.cpp)
target_link_libraries(sql_exec ${QT}::Sql ${ASAN_LIB})
add_dependencies(tests sql_exec)

# db_hold for the database lock tests: opens a database like the CLI and
# keeps it open (BTD-302, BTD-303)
add_executable(db_hold ${SERVICE_TEST_DIR}/db_hold.cpp
	${PROJECT_BINARY_DIR}/local.h)
target_link_libraries(db_hold xcacore ${ASAN_LIB})
add_dependencies(tests db_hold)
add_dependencies(tests ${CMAKE_PROJECT_NAME})

# CliScriptTest(<name>) runs test/service/cli_<name>.cmake as the ctest
# test_cli_<name>. Every script gets the same variables; its header names
# the ones it uses: XCA, SQL_EXEC, OPENSSL (empty without the program),
# SETPRIV, DATA (test/service/data), SOURCE (the source tree) and WORK (its
# own scratch directory).
macro(CliScriptTest name)
  add_test(NAME test_cli_${name}
	COMMAND ${CMAKE_COMMAND} -DXCA=$<TARGET_FILE:${CMAKE_PROJECT_NAME}>
		-DSQL_EXEC=$<TARGET_FILE:sql_exec>
		-DOPENSSL=${OPENSSL_PROGRAM}
		-DSETPRIV=${SERVICE_SETPRIV}
		-DDATA=${SERVICE_TEST_DIR}/data
		-DSOURCE=${PROJECT_SOURCE_DIR}
		-DWORK=${CMAKE_CURRENT_BINARY_DIR}/cli_${name}
		-P ${SERVICE_TEST_DIR}/cli_${name}.cmake)
  set_tests_properties(test_cli_${name} PROPERTIES LABELS service)
endmacro()

# Scripts that need the openssl program; without it they are skipped
set(cli_needs_openssl password_purpose_hint password_sources json_output)

file(GLOB cli_scripts CONFIGURE_DEPENDS ${SERVICE_TEST_DIR}/cli_*.cmake)
list(SORT cli_scripts)
foreach(script ${cli_scripts})
  get_filename_component(name ${script} NAME_WE)
  string(REGEX REPLACE "^cli_" "" name ${name})
  if(NOT OPENSSL_PROGRAM AND name IN_LIST cli_needs_openssl)
    message(STATUS "openssl program not found: test_cli_${name} skipped")
    continue()
  endif()
  CliScriptTest(${name})
endforeach()

# --- Tests with settings of their own, in alphabetical order ---

# xcacore without Qt Widgets, Gui and Help (BTD-36). test_core_sources
# greps its sources for GUI code; test_core_link links every object of
# the archive into xcacore_linkcheck (whole archive: a GUI symbol in an
# object no test uses fails too) and checks with readelf that it and the
# binaries linking xcacore need no Qt Gui, Widgets or Help.
get_target_property(CORE_SOURCES xcacore SOURCES)
# The bxc-pki command line is headless too (BTD-41)
get_target_property(CLI_SOURCES bxc-pki SOURCES)
list(APPEND CORE_SOURCES ${CLI_SOURCES})
list(JOIN CORE_SOURCES "|" CORE_SOURCES)
add_test(NAME test_core_sources
	COMMAND ${CMAKE_COMMAND} "-DSOURCES=${CORE_SOURCES}"
		-P ${SERVICE_TEST_DIR}/core_sources.cmake)
set_tests_properties(test_core_sources PROPERTIES LABELS service)

# A skipped test_core_link is a warning, not a STATUS line that nobody
# reads: without it ctest is all green and the main guarantee of BTD-36
# is not checked. XCA_REQUIRE_CORE_LINK makes the skip an error; the
# bxc-pki build image and its ASan build set it (BTD-178). Windows has
# no readelf: the skip stays visible there until BTD-13 decides on an
# equivalent check (dumpbin /dependents).
option(XCA_REQUIRE_CORE_LINK
	"Fail the configure if test_core_link cannot be registered" OFF)
find_program(READELF_PROGRAM NAMES readelf ${CMAKE_READELF})
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND READELF_PROGRAM)
  add_executable(xcacore_linkcheck ${SERVICE_TEST_DIR}/xcacore_linkcheck.cpp)
  target_link_libraries(xcacore_linkcheck
	"$<LINK_LIBRARY:WHOLE_ARCHIVE,xcacore>")
  add_dependencies(tests xcacore_linkcheck)
  set(core_files "")
  foreach(bin xcacore_linkcheck test_x509rev test_takey test_x509v3ext test_dn_text
		bxc-pki cli_fixture ${CORE_BINARIES})
    list(APPEND core_files "$<TARGET_FILE:${bin}>")
  endforeach()
  list(JOIN core_files "|" core_files)
  add_test(NAME test_core_link
	COMMAND ${CMAKE_COMMAND} -DREADELF=${READELF_PROGRAM}
		"-DBINARIES=${core_files}"
		-DGUI_BINARY=$<TARGET_FILE:${CMAKE_PROJECT_NAME}>
		-P ${SERVICE_TEST_DIR}/core_link.cmake)
  set_tests_properties(test_core_link PROPERTIES LABELS service)
else()
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(core_link_missing "the system is ${CMAKE_SYSTEM_NAME}, not Linux")
  else()
    set(core_link_missing "readelf was not found")
  endif()
  if(XCA_REQUIRE_CORE_LINK)
    message(FATAL_ERROR "test_core_link cannot be registered: "
	"${core_link_missing} (XCA_REQUIRE_CORE_LINK is ON)")
  endif()
  message(WARNING "test_core_link skipped: ${core_link_missing}; "
	"nothing checks that xcacore links no Qt Gui, Widgets or Help")
endif()

# The test seams of xcacore are compiled only into test builds (BTD-271).
# The xcacore sources with seams (the known ones and every one that uses
# BXC_PKI_TEST_SEAMS) are compiled once more without the definition, as
# a build with BUILD_TESTING=OFF compiles them, into the object library
# xcacore_release_seams; test_release_no_seams checks them with nm.
if(CMAKE_NM)
  set(seam_sources
	${PROJECT_SOURCE_DIR}/lib/sql.cpp
	${PROJECT_SOURCE_DIR}/lib/db_base.cpp
	${PROJECT_SOURCE_DIR}/lib/db_token.cpp
	${PROJECT_SOURCE_DIR}/lib/staged_file.cpp
	${PROJECT_SOURCE_DIR}/lib/test_seams.cpp)
  if(NOT WIN32)
    # the seams of xca-server (BTD-163)
    list(APPEND seam_sources ${PROJECT_SOURCE_DIR}/server/test_seams.cpp)
  endif()
  get_target_property(core_all xcacore SOURCES)
  foreach(src IN LISTS core_all)
    if(src MATCHES "\\.cpp$" AND EXISTS "${src}")
      file(STRINGS "${src}" uses REGEX "BXC_PKI_TEST_SEAMS")
      if(uses)
        list(APPEND seam_sources "${src}")
      endif()
    endif()
  endforeach()
  list(REMOVE_DUPLICATES seam_sources)
  add_library(xcacore_release_seams OBJECT ${seam_sources})
  target_link_libraries(xcacore_release_seams PRIVATE
	OpenSSL::Crypto ${QT}::Core ${QT}::Sql)
  add_dependencies(tests xcacore_release_seams)
  # xca-server and its seams (server/test_seams.*, BTD-163), where it
  # is built (XCA_BUILD_SERVER)
  set(release_server "")
  if(XCA_BUILD_SERVER)
    set(release_server -DSERVER=${PROJECT_BINARY_DIR}/xca-server)
  endif()
  add_test(NAME test_release_no_seams
	COMMAND ${CMAKE_COMMAND} -DNM=${CMAKE_NM}
		"-DOBJECTS=$<JOIN:$<TARGET_OBJECTS:xcacore_release_seams>,|>"
		-DCORE=$<TARGET_FILE:xcacore> ${release_server}
		-P ${SERVICE_TEST_DIR}/release_no_seams.cmake)
  set_tests_properties(test_release_no_seams PROPERTIES LABELS service)
else()
  message(STATUS "nm missing: test_release_no_seams skipped")
endif()

# configuring against OpenSSL 3 stops with the version message (BTD-253);
# the stand-in prefix uses the Unix library names
if(UNIX)
  add_test(NAME test_openssl_minimum
	COMMAND ${CMAKE_COMMAND} -DSRC=${PROJECT_SOURCE_DIR}
		"-DGENERATOR=${CMAKE_GENERATOR}"
		-DWORK=${CMAKE_CURRENT_BINARY_DIR}/openssl_minimum
		-P ${SERVICE_TEST_DIR}/openssl_minimum.cmake)
  set_tests_properties(test_openssl_minimum PROPERTIES LABELS service)
endif()

# the legacy-key fixture is what its generator makes (BTD-269)
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND AND OPENSSL_PROGRAM)
  add_test(NAME test_legacy_key_fixture
	COMMAND ${CMAKE_COMMAND} -DPYTHON=${Python3_EXECUTABLE}
		-DOPENSSL=${OPENSSL_PROGRAM} -DDATA=${SERVICE_TEST_DIR}/data
		-DWORK=${CMAKE_CURRENT_BINARY_DIR}/legacy_key_fixture
		-P ${SERVICE_TEST_DIR}/legacy_key_fixture.cmake)
  set_tests_properties(test_legacy_key_fixture PROPERTIES LABELS service)
endif()

# no internal references in the public fork (BTD-236)
add_test(NAME test_private_refs
	COMMAND ${CMAKE_COMMAND} -DSRC=${PROJECT_SOURCE_DIR}
		-P ${SERVICE_TEST_DIR}/private_refs.cmake)
set_tests_properties(test_private_refs PROPERTIES LABELS service)

# The harness must fail a test on an unexpected prompt
add_test(NAME test_service_harness_selfcheck
	COMMAND test_service_harness selfcheckUnexpectedPrompt)
set_tests_properties(test_service_harness_selfcheck PROPERTIES LABELS service
	ENVIRONMENT XCA_SERVICE_SELFCHECK=1
	PASS_REGULAR_EXPRESSION "FAIL!  : test_service_harness::selfcheckUnexpectedPrompt\\(\\)[^\n]*unexpected password prompt")
Headless(test_service_harness_selfcheck)

# The empty-DER check of cleanup() must fail when its query cannot run
# (BTD-181), not pass silently
add_test(NAME test_service_harness_selfcheck_der
	COMMAND test_service_harness selfcheckEmptyDerQuery)
set_tests_properties(test_service_harness_selfcheck_der PROPERTIES
	LABELS service ENVIRONMENT XCA_SERVICE_SELFCHECK=1
	PASS_REGULAR_EXPRESSION "FAIL!  : test_service_harness::selfcheckEmptyDerQuery\\(\\)[^\n]*empty DER check failed[^\n]*cert")
Headless(test_service_harness_selfcheck_der)

# ML-DSA keys under an openssl.cnf that changes the default provider
# (BTD-16): the same test functions with data/mldsa-<mode>.cnf; prefer_seed
# also in the other spellings OpenSSL reads as false (BTD-194). Each run
# checks first that OpenSSL loaded the cnf (checkOpensslConf)
foreach(mode output retain prefer prefer-false prefer-0 prefer-off)
  add_test(NAME test_service_importexport_cnf_${mode}
	COMMAND test_service_importexport mlDsaUnderOpensslConf
		mlDsaSeedlessPasswordChange)
  set_tests_properties(test_service_importexport_cnf_${mode} PROPERTIES
	LABELS service
	ENVIRONMENT "OPENSSL_CONF=${SERVICE_TEST_DIR}/data/mldsa-${mode}.cnf;XCA_TEST_MLDSA_CNF=${mode}")
  Headless(test_service_importexport_cnf_${mode})
endforeach()

# With SOFTHSM2_MODULE set, a SoftHSM token that cannot be set up is a
# broken fixture: the token tests fail instead of skipping (BTD-298)
add_test(NAME test_service_softhsm_broken COMMAND test_service_softhsm)
set_tests_properties(test_service_softhsm_broken PROPERTIES LABELS service
	ENVIRONMENT SOFTHSM2_MODULE=/nonexistent/libsofthsm2.so
	PASS_REGULAR_EXPRESSION "FAIL!  : test_service_softhsm::initTestCase\\(\\)[^\n]*SOFTHSM2_MODULE[^\n]*does not exist")
Headless(test_service_softhsm_broken)

# The Windows packaging follows MSVC and OpenSSL 4 (BTD-252), checked on
# every platform
add_test(NAME test_windows_packaging
	COMMAND ${CMAKE_COMMAND} -DSRC=${PROJECT_SOURCE_DIR}
		-DWORK=${CMAKE_CURRENT_BINARY_DIR}/windows_packaging
		-P ${SERVICE_TEST_DIR}/windows_packaging.cmake)
set_tests_properties(test_windows_packaging PROPERTIES LABELS service)
