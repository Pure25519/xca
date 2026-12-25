# BTD-345: a certificate whose basicConstraints does not decode is shown,
# imported, listed and exported; bxc-pki show ended with SIGSEGV. An OID
# longer than 511 characters is complete in the report, without the bytes
# behind the buffer.
include("${LIB}")

openssl_run(o ecparam -genkey -name prime256v1 -noout -out k.pem)
bxc("init" 0 init --db "${DB}" ${PW} --cn Root --name Root)

# damaged(<name> <OID> <bytes>): <name>.pem with this extension value
function(damaged name oid value)
  file(WRITE "${WORK}/${name}.cnf" "${oid}=DER:${value}\n")
  openssl_run(o x509 -new -force_pubkey k.pem -key k.pem -subj /CN=${name}
    -days 200 -extfile "${name}.cnf" -out "${name}.pem")
endfunction()

string(REPEAT ".127" 500 arcs)
set(long "1.2${arcs}")
damaged(null 2.5.29.19 05:00)
damaged(bool 2.5.29.19 01:01:ff)
damaged(cut 2.5.29.19 30:05:01)
damaged(longoid "${long}" 05:00)

foreach(name null bool cut longoid)
  bxc("show ${name}" 0 show --file "${name}.pem")
  one_doc("show ${name}" "${out}" certificate doc)
  jget(ca "${doc}" ca)
  jget(oid "${doc}" extensions 0 oid)
  if(name STREQUAL "longoid")
    set(want "${long}")
  else()
    set(want 2.5.29.19)
  endif()
  if(ca OR NOT oid STREQUAL want)
    fail("show ${name}: ca '${ca}', extension '${oid}'")
  endif()
  xca_run("import ${name}" 0 --database "${DB}" ${PW} --import "${name}.pem")
  bxc("show stored ${name}" 0 show ${name} --db "${DB}" ${PW})
  file(MAKE_DIRECTORY "${WORK}/o-${name}")
  bxc("export ${name}" 0 export ${name} --type certificate --format pem
      --db "${DB}" ${PW} --out "o-${name}")
  bxc("text ${name}" 0 show ${name} --db "${DB}" ${PW} --text)
endforeach()
bxc("list" 0 list --db "${DB}" ${PW})
bxc("list text" 0 list --db "${DB}" ${PW} --text)

message(STATUS "bxc-pki damaged certificates ok")
