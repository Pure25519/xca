# bxc-pki: the headless command line of the fork (BTD-41, cli/README.md).
# Links xcacore only: no Qt Gui, Widgets or Help (test_core_link).

set(CLI_DIR ${PROJECT_SOURCE_DIR}/cli)

set(CLI_SOURCES
	${CLI_DIR}/main.cpp
	${CLI_DIR}/cli.h
	${CLI_DIR}/options.cpp
	${CLI_DIR}/framework.cpp
	${CLI_DIR}/input.cpp
	${CLI_DIR}/commands.cpp
	${CLI_DIR}/lifecycle.cpp
	${CLI_DIR}/export.cpp
	${CLI_DIR}/mtc.cpp
	${CLI_DIR}/profiles.cpp
	${CLI_DIR}/output.cpp
	${CLI_DIR}/bootstrap.h
	${CLI_DIR}/bootstrap.cpp
	${CLI_DIR}/bootstrap_reader.cpp
	${PROJECT_BINARY_DIR}/local.h)
add_executable(bxc-pki ${CLI_SOURCES})
target_link_libraries(bxc-pki xcacore ${ASAN_LIB})
set_target_properties(bxc-pki PROPERTIES MACOSX_BUNDLE FALSE)
install(TARGETS bxc-pki RUNTIME DESTINATION ${RUNTIME_DEST})

if(BUILD_TESTING)
  # Test helper: what part 1 of the CLI cannot create (templates)
  add_executable(cli_fixture ${CLI_DIR}/test/cli_fixture.cpp
	${PROJECT_BINARY_DIR}/local.h)
  target_link_libraries(cli_fixture xcacore ${ASAN_LIB})
  set_target_properties(cli_fixture PROPERTIES MACOSX_BUNDLE FALSE)
  # The same command line with file fault injection (BXC_PKI_FAULT,
  # cli/main.cpp); never installed
  add_executable(bxc-pki-faults ${CLI_SOURCES})
  target_compile_definitions(bxc-pki-faults PRIVATE BXC_PKI_FAULTS)
  target_link_libraries(bxc-pki-faults xcacore ${ASAN_LIB})
  set_target_properties(bxc-pki-faults PROPERTIES MACOSX_BUNDLE FALSE)
  add_dependencies(tests bxc-pki cli_fixture bxc-pki-faults)

  find_program(CLI_OPENSSL openssl HINTS ${OPENSSL_ROOT_DIR}/bin)
  find_program(CLI_SCRIPT script)
  find_program(CLI_SETPRIV setpriv)
  find_program(CLI_LDD ldd)

  # CliTest(<name>): cli/test/<name>.cmake as ctest test_<name>, label cli
  macro(CliTest name)
    add_test(NAME test_${name}
	COMMAND ${CMAKE_COMMAND}
		-DBXC_PKI=$<TARGET_FILE:bxc-pki>
		-DBXC_PKI_FAULTS=$<TARGET_FILE:bxc-pki-faults>
		-DXCA=$<TARGET_FILE:${CMAKE_PROJECT_NAME}>
		-DFIXTURE=$<TARGET_FILE:cli_fixture>
		-DSQL_EXEC=$<TARGET_FILE:sql_exec>
		-DOPENSSL=${CLI_OPENSSL}
		-DSCRIPT=${CLI_SCRIPT}
		-DSETPRIV=${CLI_SETPRIV}
		-DLDD=${CLI_LDD}
		-DMARKER_LIB=$<TARGET_FILE:pkcs11_marker>
		-DLIB=${CLI_DIR}/test/cli_lib.cmake
		-DWORK=${CMAKE_CURRENT_BINARY_DIR}/cli_${name}
		-P ${CLI_DIR}/test/${name}.cmake)
    set_tests_properties(test_${name} PROPERTIES LABELS cli)
    set_property(TEST test_${name} APPEND PROPERTY
	ENVIRONMENT_MODIFICATION QT_QPA_PLATFORM=unset:)
  endmacro()

  CliTest(cli_flow)
  # several processes open an old database at once (BTD-346)
  CliTest(cli_parallel_migration)
  CliTest(cli_options)
  # one encoding of passwords, databases of older versions (BTD-348)
  CliTest(cli_password_encoding)
  CliTest(cli_secrets)
  CliTest(cli_input)
  CliTest(cli_validity)
  CliTest(cli_errors)
  # a write refused before its service function is audited (BTD-106)
  CliTest(cli_refusal_audit)
  CliTest(cli_json_forms)
  CliTest(cli_keytypes)
  CliTest(cli_plan)
  # revocations of an issuer over all CA generations (BTD-342)
  CliTest(cli_issuer)
  # rules 1 and 5 through the checks of BTD-55
  CliTest(cli_sign_checks)
  # values of foreign certificates through a template (BTD-369)
  CliTest(cli_foreign_values)
  # damaged extensions (BTD-345), rows that are not stored (BTD-350)
  CliTest(cli_damaged_cert)
  CliTest(cli_storage_fault)
  # rule 3, key usage by key type for templates (BTD-195)
  CliTest(cli_sign_checks_pending)
  # part 2 (BTD-42): revoke, crl, export, --out, trust lists, files
  CliTest(cli_revoke)
  CliTest(cli_crl)
  CliTest(cli_crl_if_due)
  # revocations read from the table itself (BTD-371)
  CliTest(cli_revocation_table)
  CliTest(cli_ca_urls)
  CliTest(cli_export)
  CliTest(cli_out)
  CliTest(cli_trustlist)
  CliTest(cli_files)
  # hardening of lib/staged_file (BTD-210): publish without hard links,
  # temporary files left behind, directory swaps, long names
  CliTest(cli_files_noreplace)
  CliTest(cli_files_tempfiles)
  CliTest(cli_files_dirswap)
  CliTest(cli_files_longname)
  # the clean-up warning also in the error result (BTD-213)
  CliTest(cli_files_stale_warning)
  CliTest(cli_files_subdir_link)
  # subdirectory modes and the owner check of the clean-up (BTD-280)
  CliTest(cli_files_subdir_mode)
  CliTest(cli_files_stale_owner)
  # the default templates of misc/ by key type (BTD-195)
  CliTest(cli_default_templates)
  # RFC 5280 upper bounds of DN values (BTD-202)
  CliTest(cli_dn_bounds)
  # renewal and re-key (BTD-56)
  CliTest(cli_renew)
  # list with the inventory filters (BTD-162)
  CliTest(cli_list_filters)
  CliTest(cli_saved_queries)
  # bootstrap (BTD-166): CAs, profiles and policies from one file
  CliTest(cli_bootstrap)
  CliTest(cli_bootstrap_errors)
  CliTest(cli_bootstrap_urls)
  # its section enrollment (BTD-356): aliases, registrations, secrets
  CliTest(cli_bootstrap_enrollment)
  CliTest(cli_bootstrap_enrollment_errors)
  # the bootstrap rows are looked up without index (BTD-372)
  CliTest(cli_bootstrap_index)
  CliTest(cli_settings_index)
  # the gate before a signature (BTD-372)
  CliTest(cli_index_gate)
  # name policies: faulty documents, spellings of a name (BTD-347)
  CliTest(cli_policy_names)
  # sign --profile, profiles and policies listed and shown (BTD-353)
  CliTest(cli_profiles)
  # a read-only command leaves the database file byte-identical (BTD-225)
  CliTest(cli_readonly)
  # uniqueness under two parallel issuing processes (BTD-201)
  CliTest(cli_unique_parallel)
  # parallel writers and lost failure entries (BTD-274)
  CliTest(cli_parallel_writes)
  CliTest(cli_audit_lost)
  # libraries named in a database (BTD-370)
  # Linux: elsewhere the list is not below the HOME of the test
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    CliTest(cli_token_library)
  endif()
  # the offline verifier of Merkle Tree Certificates (BTD-337)
  CliTest(cli_mtc_verify)
endif()
