# the connections of the EST and the HTTP listener (BTD-357): no worker waits
# for a request, any client certificate, a new TLS context while clients
# connect
# Linux only: the clients connect from 127.0.0.2 and up, which macOS does not
# have on its loopback
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(test_server_listeners
	${SERVER_DIR}/test/test_listeners.cpp
	${SERVER_DIR}/config.cpp ${SERVER_DIR}/config.h
	${SERVER_DIR}/connections.cpp ${SERVER_DIR}/connections.h
	${SERVER_DIR}/public_paths.cpp ${SERVER_DIR}/public_paths.h
	${SERVER_DIR}/server_certificate.cpp ${SERVER_DIR}/server_certificate.h
	${SERVER_DIR}/tls.cpp ${SERVER_DIR}/tls.h
	${PROJECT_BINARY_DIR}/xca_server_roles.cpp)
  target_include_directories(test_server_listeners PRIVATE ${SERVER_DIR})
  target_include_directories(test_server_listeners SYSTEM PRIVATE
	${SERVER_DIR}/third_party)
  target_compile_definitions(test_server_listeners PRIVATE
	$<TARGET_PROPERTY:xca-server,COMPILE_DEFINITIONS>)
  target_link_libraries(test_server_listeners PRIVATE xcacore ${QT}::Test
	OpenSSL::SSL Threads::Threads ${ASAN_LIB})
  add_dependencies(tests test_server_listeners)
  add_test(NAME test_server_listeners COMMAND test_server_listeners)
  ServerTest(test_server_listeners)
endif()
