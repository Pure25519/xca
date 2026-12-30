# the DB worker and the audit writer while a job is slow or the server stops
# (BTD-156)
if(NOT WIN32)
  add_executable(test_server_worker
	${SERVER_DIR}/test/test_worker.cpp
	${SERVER_DIR}/auth.cpp ${SERVER_DIR}/auth.h
	${SERVER_DIR}/config.cpp ${SERVER_DIR}/config.h
	${SERVER_DIR}/denied_limit.cpp ${SERVER_DIR}/denied_limit.h
	${SERVER_DIR}/enrollment_start.cpp ${SERVER_DIR}/enrollment_start.h
	${SERVER_DIR}/session.cpp ${SERVER_DIR}/session.h
	${SERVER_DIR}/tls.cpp ${SERVER_DIR}/tls.h
	${SERVER_DIR}/worker.cpp ${SERVER_DIR}/worker.h
	${PROJECT_BINARY_DIR}/xca_server_roles.cpp)
  target_include_directories(test_server_worker PRIVATE ${SERVER_DIR})
  target_compile_definitions(test_server_worker PRIVATE
	$<TARGET_PROPERTY:xca-server,COMPILE_DEFINITIONS>)
  target_link_libraries(test_server_worker PRIVATE xcacore ${QT}::Test
	OpenSSL::SSL Threads::Threads ${ASAN_LIB})
  set_target_properties(test_server_worker PROPERTIES MACOSX_BUNDLE FALSE)
  add_dependencies(tests test_server_worker)
  add_test(NAME test_server_worker COMMAND test_server_worker)
  ServerTest(test_server_worker)
endif()
