# BTD-369: text of a foreign certificate stays text when the certificate
# becomes a template and bxc-pki sign --template issues with it. A line
# break in a directory name added CA:TRUE, and $ENV::NAME in a CPS URI
# copied the database password into the certificate.
include("${LIB}")

bxc("root" 0 init --db "${DB}" ${PW} --cn Root --name Root)
openssl_run(o ecparam -genkey -name prime256v1 -noout -out k.pem)

# foreign(<name> <extension file lines>)
function(foreign name ext)
  file(WRITE "${WORK}/${name}.cnf" "${ext}")
  openssl_run(o x509 -new -force_pubkey k.pem -key k.pem
    -subj /CN=foreign.example -days 200 -extfile "${name}.cnf"
    -out "${name}.pem")
  fixture("transform ${name}" transform ${name} "${name}.pem")
endfunction()

foreign(newline [=[
subjectAltName=DNS:foreign.example,dirName:d
[d]
description=x\n[default]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n[z]
]=])
foreign(env [=[
certificatePolicies=@p
[p]
policyIdentifier=1.3.6.1.4.1.99999.1
CPS.1=http://x.example/\$ENV::BXC_DB_PW
]=])

foreach(name newline env)
  bxc("request ${name}" 0 request-cert --db "${DB}" ${PW} --cn plc-${name}
      --name plc-${name})
  # --plan names the extensions of the real run
  bxc("plan ${name}" 0 sign plc-${name} --db "${DB}" ${PW} --ca Root
      --template ${name} --plan)
  string(JSON count LENGTH "${out}" objects 0 extensions)
  if(count EQUAL 0 OR out MATCHES "\"name\":\"basicConstraints\"" OR out MATCHES "${DB_PW}")
    fail("plan ${name}: ${out}")
  endif()
  file(MAKE_DIRECTORY "${WORK}/o-${name}")
  bxc("sign ${name}" 0 sign plc-${name} --db "${DB}" ${PW} --ca Root
      --template ${name} --out "o-${name}")
  file(GLOB_RECURSE crt "${WORK}/o-${name}/*.crt")
  list(GET crt 0 crt)
  openssl_run(text x509 -in "${crt}" -noout -text)
  # the directory name itself contains "CA:TRUE": only the extension counts
  if(text MATCHES "\n +CA:TRUE" OR text MATCHES "Certificate Sign")
    fail("${name}: a CA certificate:\n${text}")
  endif()
  if(text MATCHES "${DB_PW}")
    fail("${name}: the database password is in the certificate:\n${text}")
  endif()
endforeach()
# the last one, env: the reference arrived as the text it is
if(NOT text MATCHES "ENV::BXC_DB_PW")
  fail("env: the CPS URI changed:\n${text}")
endif()

message(STATUS "bxc-pki foreign values ok")
