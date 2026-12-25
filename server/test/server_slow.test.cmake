# silent and dripping clients hold neither a thread nor the server: total
# deadlines, the limit per peer, stop (BTD-304)
# Linux only: the clients connect from 127.0.0.2 and up, which macOS does not
# have on its loopback, and the checks read /proc
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  find_program(SERVER_PYTHON python3)
  ServerShellTest(test_server_slow server_slow.sh
	BXC_PKI=$<TARGET_FILE:bxc-pki> PYTHON=${SERVER_PYTHON}
	SQL_EXEC=$<TARGET_FILE:sql_exec>)
endif()
