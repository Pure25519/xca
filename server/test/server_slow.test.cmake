# silent and dripping clients hold neither a thread nor the server: total
# deadlines, the limit per peer, stop (BTD-304)
find_program(SERVER_PYTHON python3)
ServerShellTest(test_server_slow server_slow.sh
	BXC_PKI=$<TARGET_FILE:bxc-pki> PYTHON=${SERVER_PYTHON}
	SQL_EXEC=$<TARGET_FILE:sql_exec>)
