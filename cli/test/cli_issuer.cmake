# Revocations and CRL number belong to the issuer (BTD-342): a database
# whose CA certificates of one name and key differ is completed by the
# first command that writes; a command that only reads writes nothing and
# says so. A revocation beside a running renewal ends up in every
# generation.

include("${LIB}")

bxc("init" 0 init --db "${DB}" ${PW} --cn "Issuer Root" --key ec-p256)
sql("root id" "SELECT item FROM certs WHERE ca=1")
string(STRIP "${out}" root)
foreach(n 1 2 3 4)
  bxc("request ${n}" 0 request-cert --db "${DB}" ${PW} --cn dev${n}
      --dns dev${n}.example --key ec-p256)
  bxc("sign ${n}" 0 sign dev${n} --db "${DB}" ${PW} --ca "${root}"
      --validity P90D)
endforeach()
bxc("revoke 1" 0 revoke dev1 --db "${DB}" ${PW} --reason keyCompromise)
bxc("renew root" 0 renew "${root}" --db "${DB}" ${PW} --validity P20Y)
sql("new root" "SELECT MAX(item) FROM certs WHERE ca=1")
string(STRIP "${out}" new)

# as the faulty version left it
sql("damage" "DELETE FROM revocations WHERE caId=${new}")

file(SHA256 "${DB}" before)
bxc("list" 0 list --db "${DB}" ${PW})
if(NOT err MATCHES "revocations_incomplete")
  fail("list: no warning revocations_incomplete:\n${err}")
endif()
# the filters see the revocation in whichever generation it stands, and --ca
# is the issuer, not one of its certificates (BTD-162)
foreach(ca "${root}" "${new}")
  bxc("revoked of ${ca}" 0 list --db "${DB}" ${PW} --type certificate
      --ca ${ca} --status revoked)
  one_doc("revoked of ${ca}" "${out}" list l)
  string(JSON n LENGTH "${l}" items)
  if(NOT n EQUAL 1)
    fail("--ca ${ca} --status revoked lists ${n} certificates, not dev1")
  endif()
  bxc("valid of ${ca}" 0 list --db "${DB}" ${PW} --type certificate
      --ca ${ca} --status valid)
  one_doc("valid of ${ca}" "${out}" list l)
  # dev2, dev3, dev4 and both generations of the root
  string(JSON n LENGTH "${l}" items)
  if(NOT n EQUAL 5)
    fail("--ca ${ca} --status valid lists ${n} certificates, expected 5")
  endif()
endforeach()
file(SHA256 "${DB}" after)
if(NOT before STREQUAL after)
  fail("list wrote the database")
endif()

bxc("crl" 0 crl --db "${DB}" ${PW} --ca "${new}")
one_doc("crl" "${out}" cli-result r)
warning_codes("${r}" codes)
if(NOT codes MATCHES "revocations_restored")
  fail("crl: no warning revocations_restored: ${codes}")
endif()
sql("rows" "SELECT COUNT(*) FROM revocations")
if(NOT out MATCHES "^2")
  fail("expected the revocation in both generations, got '${out}'")
endif()
bxc("list again" 0 list --db "${DB}" ${PW})
if(err MATCHES "revocations_incomplete")
  fail("list: still incomplete:\n${err}")
endif()

# revoke while the CA is renewed, in two processes
foreach(n 2 3 4)
  sql("newest" "SELECT MAX(item) FROM certs WHERE ca=1")
  string(STRIP "${out}" ca)
  execute_process(COMMAND sh -c "'${BXC_PKI}' renew ${ca} --db '${DB}' --password env:BXC_DB_PW --validity P20Y </dev/null >a.out 2>a.err & a=$!; '${BXC_PKI}' revoke dev${n} --db '${DB}' --password env:BXC_DB_PW --reason superseded </dev/null >b.out 2>b.err & b=$!; wait $a; x=$?; wait $b; y=$?; echo $x$y"
    WORKING_DIRECTORY "${WORK}" OUTPUT_VARIABLE codes TIMEOUT ${T120})
  if(NOT codes MATCHES "^00")
    file(READ "${WORK}/a.err" a)
    file(READ "${WORK}/b.err" b)
    fail("parallel renew and revoke: ${codes}\n${a}\n${b}")
  endif()
  sql("uneven" "SELECT COUNT(*) FROM (SELECT serial FROM revocations GROUP BY serial HAVING COUNT(*) <> (SELECT COUNT(*) FROM certs WHERE ca=1))")
  if(NOT out MATCHES "^0")
    fail("dev${n}: '${out}' revocations are not in every generation")
  endif()
endforeach()
sql("all" "SELECT COUNT(DISTINCT serial) FROM revocations")
if(NOT out MATCHES "^4")
  fail("expected 4 revoked serials, got '${out}'")
endif()
xca_run("audit verify" 0 --database "${DB}" ${PW} --audit-verify)
if(NOT out MATCHES "\"ok\":true")
  fail("audit verify:\n${out}")
endif()

# trust list: the CRL of an issuer that lacks a revocation is signed anew
sql("first" "SELECT MIN(item) FROM certs WHERE ca=1")
string(STRIP "${out}" first)
bxc("request 5" 0 request-cert --db "${DB}" ${PW} --cn dev5
    --dns dev5.example --key ec-p256)
bxc("sign 5" 0 sign dev5 --db "${DB}" ${PW} --ca "${first}" --validity P90D)
bxc("crl before" 0 crl --db "${DB}" ${PW} --ca "${first}")
bxc("revoke 5" 0 revoke dev5 --db "${DB}" ${PW} --reason superseded)
sql("serial 5" "SELECT MAX(serial) FROM revocations WHERE serial NOT IN (SELECT serial FROM revocations WHERE crlNo IS NOT NULL)")
string(STRIP "${out}" serial)
file(MAKE_DIRECTORY "${WORK}/tl")
bxc("trust list" 0 export --db "${DB}" ${PW} --format trustlist --out tl
    "${first}")
file(GLOB_RECURSE crls "${WORK}/tl/*.crl")
list(GET crls 0 crl)
openssl_run(text crl -inform DER -in "${crl}" -noout -text)
if(NOT text MATCHES "${serial}")
  fail("trust list: the CRL lacks ${serial}:\n${text}")
endif()

# an opening without the database password writes nothing
sql("newest" "SELECT MAX(item) FROM certs WHERE ca=1")
string(STRIP "${out}" new)
sql("damage again" "DELETE FROM revocations WHERE caId=${new}")
file(SHA256 "${DB}" before)
execute_process(COMMAND "${XCA}" --no-gui --database "${DB}" --list-items
  WORKING_DIRECTORY "${WORK}" INPUT_FILE /dev/null RESULT_VARIABLE r
  OUTPUT_VARIABLE o ERROR_VARIABLE e TIMEOUT ${T60})
file(SHA256 "${DB}" after)
if(NOT before STREQUAL after)
  fail("opening without password wrote the database (exit ${r}):\n${e}")
endif()
