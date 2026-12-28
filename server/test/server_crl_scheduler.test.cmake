# the CRL scheduler (BTD-355): its checks with a clock of the test, and with a
# running server
if(NOT WIN32)
  add_executable(test_server_crl_scheduler
	${SERVER_DIR}/test/test_crl_scheduler.cpp
	${SERVER_DIR}/config.cpp ${SERVER_DIR}/config.h
	${SERVER_DIR}/crl_scheduler.cpp ${SERVER_DIR}/crl_scheduler.h
	${SERVER_DIR}/enrollment_start.cpp ${SERVER_DIR}/enrollment_start.h
	${SERVER_DIR}/session.cpp ${SERVER_DIR}/session.h
	${SERVER_DIR}/tls.cpp ${SERVER_DIR}/tls.h
	${SERVER_DIR}/worker.cpp ${SERVER_DIR}/worker.h)
  target_include_directories(test_server_crl_scheduler PRIVATE ${SERVER_DIR}
	${PROJECT_SOURCE_DIR}/test/service)
  target_compile_definitions(test_server_crl_scheduler PRIVATE
	$<TARGET_PROPERTY:xca-server,COMPILE_DEFINITIONS>
	BXC_PKI="$<TARGET_FILE:bxc-pki>")
  target_link_libraries(test_server_crl_scheduler PRIVATE xcaservicetest
	OpenSSL::SSL Threads::Threads)
  set_target_properties(test_server_crl_scheduler PROPERTIES
	MACOSX_BUNDLE FALSE)
  add_dependencies(test_server_crl_scheduler bxc-pki)
  add_dependencies(tests test_server_crl_scheduler)
  add_test(NAME test_server_crl_scheduler COMMAND test_server_crl_scheduler)
  ServerTest(test_server_crl_scheduler)
endif()
find_program(SERVER_CURL curl)
ServerShellTest(test_server_crl_scheduler_run server_crl_scheduler.sh
	BXC_PKI=$<TARGET_FILE:bxc-pki>
	XCA=$<TARGET_FILE:${CMAKE_PROJECT_NAME}>
	SQL_EXEC=$<TARGET_FILE:sql_exec>
	CURL=${SERVER_CURL})
