# the checks for the enrollment at the start and at a reload (BTD-356)
find_program(SERVER_CURL curl)
ServerShellTest(test_server_enrollment server_enrollment.sh
	BXC_PKI=$<TARGET_FILE:bxc-pki>
	XCA=$<TARGET_FILE:${CMAKE_PROJECT_NAME}>
	SQL_EXEC=$<TARGET_FILE:sql_exec>
	CURL=${SERVER_CURL})
