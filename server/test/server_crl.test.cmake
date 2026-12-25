# the CRLs of the client CAs: resumption, chain, open connections, unusable
# CRLs, a renewed CA, expiry and SIGHUP (BTD-313)
ServerShellTest(test_server_crl server_crl.sh
	BXC_PKI=$<TARGET_FILE:bxc-pki>
	SQL_EXEC=$<TARGET_FILE:sql_exec>)
