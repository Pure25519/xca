# The inventory filters (BTD-162): the same ids through REST as through
# bxc-pki list, any spelling of subject and san, the filter with keyset
# paging, the CA scope, 400 invalid_filter
ServerShellTest(test_server_filter server_filter.sh
	BXC_PKI=$<TARGET_FILE:bxc-pki>
	SQL_EXEC=$<TARGET_FILE:sql_exec>)
