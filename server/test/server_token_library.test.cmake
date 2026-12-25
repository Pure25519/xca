# xca-server loads no PKCS#11 library that its database names (BTD-370)
ServerShellTest(test_server_token_library server_token_library.sh
	BXC_PKI=$<TARGET_FILE:bxc-pki>
	SQL_EXEC=$<TARGET_FILE:sql_exec>
	MARKER_LIB=$<TARGET_FILE:pkcs11_marker>)
