# Saved queries on the command line (BTD-162): query-save with the filter
# options of list, query-list, query-show, list --query (the same ids as the
# options themselves), query-delete; the refusals (invalid_query_name,
# query_exists, unknown_query, --query with filter options or another
# --type) and the audit entries query.save and query.delete.

include("${LIB}")

function(list_ids label var)
  bxc("${label}" 0 list --db "${DB}" ${PW} ${ARGN})
  one_doc("${label}" "${out}" list l)
  string(JSON n LENGTH "${l}" items)
  set(got "")
  if(n GREATER 0)
    math(EXPR last "${n} - 1")
    foreach(i RANGE ${last})
      string(JSON id GET "${l}" items ${i} id)
      list(APPEND got ${id})
    endforeach()
  endif()
  set(${var} "${got}" PARENT_SCOPE)
endfunction()

bxc("root" 0 init --db "${DB}" ${PW} --cn "Query Root" --key ec-p256)
bxc("request q1" 0 request-cert --db "${DB}" ${PW} --cn q1 --key rsa-2048)
bxc("sign q1" 0 sign q1 --db "${DB}" ${PW} --ca "Query Root")

# --- save, show, list, run ---------------------------------------------------
bxc("save" 0 query-save rsa-certs --db "${DB}" ${PW} --type certificate
    --key-type RSA --status valid)
one_doc("save" "${out}" cli-result r)
string(JSON qname GET "${r}" query name)
string(JSON qcoll GET "${r}" query collection)
if(NOT qname STREQUAL "rsa-certs" OR NOT qcoll STREQUAL "certificates")
  fail("query-save result: ${r}")
endif()
bxc("show" 0 query-show rsa-certs --db "${DB}" ${PW})
one_doc("show" "${out}" saved-query q)
string(JSON f GET "${q}" filter)
string(JSON kt GET "${f}" key_type 0)
string(JSON st GET "${f}" status 0)
if(NOT kt STREQUAL "RSA" OR NOT st STREQUAL "valid")
  fail("query-show filter: ${f}")
endif()
bxc("save keys" 0 query-save unused-keys --db "${DB}" ${PW} --type key
    --used false)
bxc("query-list" 0 query-list --db "${DB}" ${PW})
one_doc("query-list" "${out}" list l)
string(JSON n LENGTH "${l}" items)
string(JSON first GET "${l}" items 0 name)
if(NOT n EQUAL 2 OR NOT first STREQUAL "rsa-certs")
  fail("query-list: ${l}")
endif()
list_ids("list --query" by_query --query rsa-certs)
list_ids("list options" by_options --type certificate --key-type RSA
    --status valid)
if(NOT by_query STREQUAL by_options OR by_query STREQUAL "")
  fail("list --query gave '${by_query}', the options '${by_options}'")
endif()
list_ids("list --query with its --type" by_type --query rsa-certs
    --type certificate)
if(NOT by_type STREQUAL by_options)
  fail("list --query --type certificate gave '${by_type}'")
endif()

# --- refusals ----------------------------------------------------------------
bxc("bad name" 2 query-save "Bad Name" --db "${DB}" ${PW} --type key)
expect_error("bad name" invalid_query_name)
bxc("exists" 1 query-save rsa-certs --db "${DB}" ${PW} --type key)
expect_error("exists" query_exists)
bxc("save without --type" 2 query-save x --db "${DB}" ${PW})
expect_error("save without --type" missing_option)
bxc("bad filter" 2 query-save x --db "${DB}" ${PW} --type key --status valid)
expect_error("bad filter" invalid_filter)
bxc("show unknown" 1 query-show none --db "${DB}" ${PW})
expect_error("show unknown" unknown_query)
bxc("query and filter" 2 list --db "${DB}" ${PW} --query rsa-certs
    --status revoked)
expect_error("query and filter" conflicting_options)
bxc("query and other type" 2 list --db "${DB}" ${PW} --query rsa-certs
    --type key)
expect_error("query and other type" conflicting_options)
bxc("list unknown query" 1 list --db "${DB}" ${PW} --query none)
expect_error("list unknown query" unknown_query)

# --- delete --------------------------------------------------------------------
bxc("delete" 0 query-delete unused-keys --db "${DB}" ${PW})
bxc("delete again" 1 query-delete unused-keys --db "${DB}" ${PW})
expect_error("delete again" unknown_query)
bxc("query-list after delete" 0 query-list --db "${DB}" ${PW})
one_doc("query-list after delete" "${out}" list l)
string(JSON n LENGTH "${l}" items)
if(NOT n EQUAL 1)
  fail("after the delete: ${l}")
endif()

# --- audit -----------------------------------------------------------------------
execute_process(COMMAND "${SQL_EXEC}" "${DB}" -c
    "SELECT action || ' ' || object_id || ' ' || result || ' ' || coalesce(error_code, '') FROM audit_log WHERE action LIKE 'query.%' AND object_id IN ('rsa-certs', 'unused-keys') ORDER BY seq"
    OUTPUT_VARIABLE audit RESULT_VARIABLE rc)
string(STRIP "${audit}" audit)
string(REPLACE "\n" ";" audit "${audit}")
set(want "query.save rsa-certs success ;query.save unused-keys success ;query.save rsa-certs failure query_exists;query.delete unused-keys success ;query.delete unused-keys failure unknown_query")
list(TRANSFORM audit STRIP)
set(want_list "${want}")
list(TRANSFORM want_list STRIP)
if(NOT audit STREQUAL want_list)
  fail("audit entries of the queries:\n${audit}\nexpected:\n${want_list}")
endif()

# --- --text and --plan (review of xca#220, M7) ---------------------------------
bxc("save --text" 0 query-save as-text --db "${DB}" ${PW} --type key --text)
if(NOT out MATCHES "written query 'as-text'" OR out MATCHES "nothing written")
  fail("query-save --text: ${out}")
endif()
bxc("save --plan --text" 0 query-save planned --db "${DB}" ${PW} --type key
    --text --plan)
if(NOT out MATCHES "would write query 'planned'")
  fail("query-save --plan --text: ${out}")
endif()
sql("plan entry" "SELECT params FROM audit_log WHERE action='cli.plan' ORDER BY seq DESC LIMIT 1")
if(NOT out MATCHES "query:planned" OR NOT out MATCHES "\"count\":1")
  fail("cli.plan names no query: ${out}")
endif()
bxc("delete --text" 0 query-delete as-text --db "${DB}" ${PW} --text)
if(NOT out MATCHES "deleted query 'as-text'" OR out MATCHES "nothing written")
  fail("query-delete --text: ${out}")
endif()

# --- a query this build cannot read --------------------------------------------
sql("newer query" "UPDATE saved_queries SET filter='{\"colour\":1}' WHERE name='rsa-certs'")
bxc("save good" 0 query-save good --db "${DB}" ${PW} --type key)
bxc("query-list around it" 0 query-list --db "${DB}" ${PW})
one_doc("query-list around it" "${out}" list l)
string(JSON n LENGTH "${l}" items)
string(JSON first GET "${l}" items 0 name)
if(NOT n EQUAL 1 OR NOT first STREQUAL "good")
  fail("query-list around an unreadable query: ${l}")
endif()
if(NOT err MATCHES "warning query_unreadable: rsa-certs: ")
  fail("no warning query_unreadable: ${err}")
endif()
bxc("delete it" 0 query-delete rsa-certs --db "${DB}" ${PW})
