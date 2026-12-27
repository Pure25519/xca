# The inventory filters and saved queries (BTD-162): the same ids through REST
# as through bxc-pki list, spellings, generations, the filter with keyset
# paging, the CA scope, 400 invalid_filter, /v1/queries, an incomplete index
ServerShellTest(test_server_filter server_filter.sh
	BXC_PKI=$<TARGET_FILE:bxc-pki>
	SQL_EXEC=$<TARGET_FILE:sql_exec>)
