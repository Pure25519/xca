# the EST and the HTTP listener beside REST in the running server (BTD-357)
# Linux only: some clients connect from 127.0.0.2, which macOS does not have on
# its loopback
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  find_program(SERVER_PYTHON python3)
  find_program(SERVER_CURL curl)
  ServerShellTest(test_server_public server_public.sh
	BXC_PKI=$<TARGET_FILE:bxc-pki> PYTHON=${SERVER_PYTHON}
	SQL_EXEC=$<TARGET_FILE:sql_exec> CURL=${SERVER_CURL}
	ROLES=${SERVER_DIR}/roles.json)
endif()
