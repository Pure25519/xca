
list(APPEND xcadoc_sources arguments.cpp arguments.h Passwd.cpp Passwd.h xcadoc.cpp)
list(APPEND xcaexport_sources pki_export.cpp pki_export.h xcaexport.cpp)

list(APPEND xcacore_sources
BioByteArray.cpp	dbhistory.cpp		pki_key.cpp
BioByteArray.h		dbhistory.h		pki_key.h
Passwd.cpp		entropy.cpp		pki_lookup.h
Passwd.h		entropy.h		pki_multi.cpp
arguments.cpp		exception.h		pki_multi.h
arguments.h		func.cpp		pki_pkcs12.cpp
asn1int.cpp		func.h			pki_pkcs12.h
asn1int.h		headerlist.h		pki_pkcs7.cpp
asn1time.cpp		pki_pkcs7.h
asn1time.h		load_obj.cpp		pki_scard.cpp
base.h			load_obj.h		pki_scard.h
builtin_curves.cpp	pki_temp.cpp
builtin_curves.h	pki_temp.h
database_model.cpp	oid.cpp			pki_x509.cpp
database_model.h	oid.h			pki_x509.h
db_base.cpp		opensc-pkcs11.h		pki_x509req.cpp
db_base.h		pki_x509req.h
db_crl.cpp		pass_info.cpp		pki_x509super.cpp
db_crl.h		pass_info.h		pki_x509super.h
db_key.cpp		pk11_attribute.cpp	settings.cpp
db_key.h		pk11_attribute.h	settings.h
db_temp.cpp		pkcs11.cpp		sql.cpp
db_temp.h		pkcs11.h		sql.h
db_token.cpp		pkcs11_lib.cpp		version.cpp
db_token.h		pkcs11_lib.h		x509name.cpp
db_x509.cpp		pki_base.cpp		x509name.h
db_x509.h		pki_base.h		x509rev.cpp
db_x509req.cpp		pki_crl.cpp		x509rev.h
db_x509req.h		pki_crl.h		x509v3ext.cpp
db_x509super.cpp	pki_evp.cpp		x509v3ext.h
db_x509super.h		pki_evp.h		xfile.h
dhgen.cpp		dhgen.h			XcaProgress.cpp
XcaProgress.h		XcaWarningCore.cpp	XcaWarningCore.h
PwDialogCore.cpp	PwDialogCore.h		digest.h
digest.cpp		pki_export.cpp		debug_info.h
key_context.h
func_base.cpp		func_base.h		debug_info.cpp
cmdline.cpp   pkcs11_provider.cpp
audit.cpp	audit.h	audit_key.cpp	audit_key.h
issuance.cpp	issuance.h
issuance_checks.cpp	issuance_checks.h
key_types.cpp	key_types.h
name_form.cpp	name_form.h
name_pattern.cpp	name_pattern.h
document_reader.cpp	document_reader.h
policy.cpp	policy.h
profile.cpp	profile.h
profile_store.cpp	profile_store.h
request.cpp	request.h
importexport.cpp	importexport.h
issuer_state.cpp	issuer_state.h
device_certificate.cpp	device_certificate.h
index_check.cpp	index_check.h
cert_index.cpp	cert_index.h
inventory_filter.cpp	inventory_filter.h
dn_text.cpp	dn_text.h
saved_queries.cpp	saved_queries.h
enrollment.cpp	enrollment.h
enrollment_rules.cpp	enrollment_rules.h
enrollment_issue.cpp
template.cpp	template.h
XcaPresentation.cpp	XcaPresentation.h
json_report.cpp	json_report.h
staged_file.cpp	staged_file.h
test_seams.cpp	test_seams.h
ca_urls.cpp	ca_urls.h
crl_policy.cpp	crl_policy.h
pkcs11_accept.cpp	pkcs11_accept.h
database_lock.cpp	database_lock.h
mtc_format.cpp	mtc_format.h	mtc_tree.cpp	mtc_tree.h
mtc_verify.cpp	mtc_verify.h	mtc_der.h
)
macro(ExpandSources target)
  list(TRANSFORM ${target}_sources PREPEND ${PROJECT_SOURCE_DIR}/lib/)
  list(APPEND ${target} ${PROJECT_BINARY_DIR}/local.h)
  target_sources(${target} PRIVATE ${${target}_sources})
endmacro()

ExpandSources(xcacore)
ExpandSources(xcadoc)
ExpandSources(xcaexport)

macro(Test name)
  set(${name}_sources ${ARGN})
  add_executable(${name} ${name}.cpp)
  ExpandSources(${name})
  target_link_libraries(${name} PRIVATE
    OpenSSL::Crypto ${QT}::Core ${QT}::Test ${QT}::Sql ${ASAN_LIB}
  )
  add_test(NAME ${name} COMMAND ${name})
  set_target_properties(${name} PROPERTIES MACOSX_BUNDLE FALSE)
  add_dependencies(tests ${name})
  set_tests_properties(${name} PROPERTIES LABELS "console;lib")
endmacro()

if(BUILD_TESTING)
  add_executable(test_x509rev
    ${PROJECT_SOURCE_DIR}/lib/test_x509rev.cpp
    ${PROJECT_BINARY_DIR}/local.h
  )
  target_link_libraries(test_x509rev PRIVATE xcacore ${QT}::Test ${ASAN_LIB})
  set_target_properties(test_x509rev PROPERTIES MACOSX_BUNDLE FALSE)
  add_test(NAME test_x509rev COMMAND test_x509rev)
  add_dependencies(tests test_x509rev)
  set_tests_properties(test_x509rev PROPERTIES LABELS "console;lib")

  Test(test_biobytearray BioByteArray.cpp BioByteArray.h
                                    func_base.cpp func_base.h)
  Test(test_asn1int asn1int.cpp asn1int.h func_base.h func_base.cpp)

  add_executable(test_takey
    ${PROJECT_SOURCE_DIR}/lib/test_takey.cpp
    ${PROJECT_BINARY_DIR}/local.h
  )
  target_link_libraries(test_takey PRIVATE xcacore ${QT}::Test ${ASAN_LIB})
  set_target_properties(test_takey PROPERTIES MACOSX_BUNDLE FALSE)
  add_test(NAME test_takey COMMAND test_takey)
  add_dependencies(tests test_takey)
  set_tests_properties(test_takey PROPERTIES LABELS "console;lib")

  Test(test_asn1time asn1time.cpp asn1time.h func_base.h func_base.cpp)
  Test(test_entropy entropy.cpp entropy.h func.h func_base.cpp xfile.h
	staged_file.cpp staged_file.h)
  Test(test_x509name x509name.cpp x509name.h func_base.h func_base.cpp
                                    BioByteArray.h BioByteArray.cpp )
  Test(test_digest digest.cpp digest.h func_base.cpp func_base.h)

  add_executable(test_dn_text
    ${PROJECT_SOURCE_DIR}/lib/test_dn_text.cpp
    ${PROJECT_BINARY_DIR}/local.h
  )
  target_link_libraries(test_dn_text PRIVATE xcacore ${QT}::Test ${ASAN_LIB})
  set_target_properties(test_dn_text PROPERTIES MACOSX_BUNDLE FALSE)
  add_test(NAME test_dn_text COMMAND test_dn_text)
  add_dependencies(tests test_dn_text)
  set_tests_properties(test_dn_text PROPERTIES LABELS "console;lib")

  add_executable(test_x509v3ext
    ${PROJECT_SOURCE_DIR}/lib/test_x509v3ext.cpp
    ${PROJECT_BINARY_DIR}/local.h
  )
  target_link_libraries(test_x509v3ext PRIVATE xcacore ${QT}::Test ${ASAN_LIB})
  set_target_properties(test_x509v3ext PROPERTIES MACOSX_BUNDLE FALSE)
  add_test(NAME test_x509v3ext COMMAND test_x509v3ext)
  add_dependencies(tests test_x509v3ext)
  set_tests_properties(test_x509v3ext PROPERTIES LABELS "console;lib")
endif()
