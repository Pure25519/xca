# Name policies through bxc-pki bootstrap and bxc-pki sign with crafted
# requests (BTD-347, audit findings D1MERGE-1 and D1MERGE-2): a policy that
# does not fit the schema is refused when it is stored and when a stored one
# would decide; no spelling of a denied name is issued and no allow rule
# admits more than it names. Every case is checked, the run ends with the
# list of the wrong ones.

include("${LIB}")

set(BS "${WORK}/bs")
file(MAKE_DIRECTORY "${BS}")
set(wrong "")
set(cases 0)
openssl_run(o ecparam -genkey -name prime256v1 -noout -out k.pem)

# policy(<id> <members>): ${BS}/<id>.json with these members
function(policy id members)
  file(WRITE "${BS}/${id}.json" "{\"schema\": \"urn:bxc-pki:schema:policy:v1\",
 \"id\": \"${id}\", \"description\": \"BTD-347\", ${members}}\n")
endfunction()

# boot(<file name> <CA ids>...): a bootstrap file with a root CA per id; the
# CA has the policy of its id
function(boot name)
  set(cas "")
  set(docs "")
  foreach(id IN LISTS ARGN)
    list(APPEND cas "{\"id\": \"${id}\", \"cn\": \"Root ${id}\", \"key\": \"ec-p256\", \"validity\": \"P5Y\", \"policies\": [\"${id}\"]}")
    list(APPEND docs "\"${id}.json\"")
  endforeach()
  list(JOIN cas ", " cas)
  list(JOIN docs ", " docs)
  file(WRITE "${BS}/${name}" "{\"schema\": \"urn:bxc-pki:schema:bootstrap:v1\",
 \"database\": {\"type\": \"sqlite\", \"path\": \"x.xdb\", \"password\": \"env:BXC_DB_PW\"},
 \"policies\": [${docs}], \"cas\": [${cas}]}\n")
endfunction()

# judge(<label> <code>): the last bxc() ended with this error code, or with
# success for ""
function(judge label code)
  math(EXPR n "${cases} + 1")
  set(cases ${n} PARENT_SCOPE)
  set(got "")
  if(NOT rc STREQUAL "0")
    string(REGEX MATCH "\"code\":\"([a-z_]+)\"" m "${err}")
    set(got "${CMAKE_MATCH_1}")
    if(got STREQUAL "")
      set(got "exit ${rc} without code")
    endif()
  endif()
  if(NOT got STREQUAL code)
    set(wrong "${wrong}\n  ${label}: '${got}', expected '${code}'" PARENT_SCOPE)
  endif()
endfunction()

# issue(<label> <CA id> <code> <CN> [<SAN tag> <value>|HEX:<octets>]): signs
# a request with this CN (escapes of openssl.cnf) and one SAN; tag 1
# rfc822Name, 2 dNSName, 6 URI. The value goes into the request as it is.
function(issue label ca code cn)
  set(ext "")
  if(ARGC GREATER 4)
    set(value "${ARGV5}")
    if(value MATCHES "^HEX:(.*)$")
      set(hex "${CMAKE_MATCH_1}")
    else()
      string(HEX "${value}" hex)
    endif()
    set(ext "[ext]\nsubjectAltName=ASN1:SEQUENCE:san\n[san]\nn=IMPLICIT:${ARGV4},FORMAT:HEX,OCTETSTRING:${hex}\n")
  endif()
  file(WRITE "${WORK}/r.cnf" "[req]\nprompt=no\ndistinguished_name=dn\nstring_mask=utf8only\nutf8=yes\n[dn]\nCN=${cn}\n${ext}")
  set(args req -new -key k.pem -config r.cnf -out r.csr)
  if(ext)
    list(APPEND args -reqexts ext)
  endif()
  openssl_run(o ${args})
  xca_run("import ${label}" 0 --database "${DB}" ${PW} --import "${WORK}/r.csr")
  sql("request" "SELECT MAX(item) FROM requests")
  string(STRIP "${out}" req)
  bxc("${label}" any sign ${req} --db "${DB}" ${PW} --ca "Root ${ca}" --name "leaf ${cases}")
  judge("${label}" "${code}")
  set(err "${err}" PARENT_SCOPE)
  set(cases ${cases} PARENT_SCOPE)
  set(wrong "${wrong}" PARENT_SCOPE)
endfunction()

policy(deny-names [=["names": {
 "uri": {"deny": [{"type": "host-subtree", "value": "evil.com"},
                  {"type": "prefix", "value": "https://bad.example.com"},
                  {"type": "prefix", "value": "urn:bxc:secret:"}]},
 "email": {"deny": [{"type": "host", "value": "evil.com"}]},
 "dn": {"CN": {"deny": [{"type": "pattern", "pattern": ".*evil.*"}]}}}]=])
policy(allow-names [=["names": {
 "uri": {"allow": [{"type": "host", "value": "plant.example.com"},
                   {"type": "prefix", "value": "urn:bxc:lab:"},
                   {"type": "prefix", "value": "https://plc.example.com"}]},
 "email": {"allow": [{"type": "host", "value": "plant.example.com"}]},
 "dn": {"CN": {"allow": [{"type": "pattern", "pattern": "plc[^x]*"}]}}}]=])
# muenchen with u-umlaut, as A-label
policy(idn-deny [=["names": {
 "uri": {"deny": [{"type": "host", "value": "xn--mnchen-3ya.org"},
                  {"type": "host-subtree", "value": "xn--mnchen-3ya.com"}]},
 "email": {"deny": [{"type": "host", "value": "xn--mnchen-3ya.org"}]}}]=])
policy(idn-allow [=["names": {
 "uri": {"allow": [{"type": "host", "value": "xn--mnchen-3ya.org"},
                   {"type": "host-subtree", "value": "xn--mnchen-3ya.com"}]},
 "email": {"allow": [{"type": "host", "value": "xn--mnchen-3ya.org"}]}}]=])
boot(good.json deny-names allow-names idn-deny idn-allow)
bxc("bootstrap" 0 bootstrap --file "${BS}/good.json" --db "${DB}")

set(DENIED policy_name_denied)
set(REFUSED policy_name_not_allowed)
set(URI 6)
set(MAIL 1)

# --- deny rules ---------------------------------------------------------------
issue("deny: another host" deny-names "" plc1 ${URI} "https://good.org/x")
issue("deny: the host" deny-names ${DENIED} plc1 ${URI} "https://evil.com/x")
issue("deny: host in capitals" deny-names ${DENIED} plc1 ${URI} "HTTPS://EVIL.COM/x")
issue("deny: trailing dot" deny-names ${REFUSED} plc1 ${URI} "https://evil.com./x")
issue("deny: %2e" deny-names ${REFUSED} plc1 ${URI} "https://evil%2ecom/x")
issue("deny: %2e before a prefix" deny-names ${REFUSED} plc1 ${URI}
    "https://bad%2eexample.com/x")
issue("deny: space in the host" deny-names ${REFUSED} plc1 ${URI} "https://evil.com /x")
issue("deny: urn" deny-names ${DENIED} plc1 ${URI} "urn:bxc:secret:1")
issue("deny: URN in capitals" deny-names ${DENIED} plc1 ${URI} "URN:bxc:secret:1")
issue("deny: urn namespace in capitals" deny-names ${DENIED} plc1 ${URI} "urn:BXC:secret:1")
issue("deny: CN" deny-names ${DENIED} "an evil host")
issue("deny: CN with a line break" deny-names ${REFUSED} "an\\nevil host")
issue("deny: CN in capitals" deny-names ${DENIED} "an EVIL host")
issue("deny: mail host with trailing dot" deny-names ${REFUSED} plc1 ${MAIL} "a@evil.com.")

# --- allow rules --------------------------------------------------------------
issue("allow: the host" allow-names "" plc1 ${URI} "https://plant.example.com/x")
issue("allow: the prefix" allow-names "" plc1 ${URI} "urn:bxc:lab:1")
issue("allow: the mailbox host" allow-names "" plc1 ${MAIL} "a@plant.example.com")
issue("allow: another host" allow-names ${REFUSED} plc1 ${URI} "https://evil.org/")
# NUL
issue("allow: NUL after the prefix" allow-names ${REFUSED} plc1 ${URI}
    HEX:75726e3a6278633a6c61623a31002e6576696c)
issue("allow: NUL in the mailbox" allow-names ${REFUSED} plc1 ${MAIL}
    HEX:6576696c4061004070)
issue("allow: NUL before the mail host" allow-names ${REFUSED} plc1 ${MAIL}
    HEX:6576696c0040706c616e742e6578616d706c652e636f6d)
# line break
issue("allow: line break in the CN" allow-names ${REFUSED} "plc1\\nevil")
issue("allow: line break after the prefix" allow-names ${REFUSED} plc1 ${URI}
    "urn:bxc:lab:1\nurn:evil")
issue("allow: line break before the mail host" allow-names ${REFUSED} plc1
    ${MAIL} "evil@evil.org\n@plant.example.com")
issue("allow: line break in the mailbox" allow-names ${REFUSED} plc1 ${MAIL}
    "evil\nx@plant.example.com")
# backslash: a browser takes it for a slash
issue("allow: backslash after the host" allow-names ${REFUSED} plc1 ${URI}
    "https://plc.example.com/\\..\\evil")
issue("allow: backslash before the user part" allow-names ${REFUSED} plc1 ${URI}
    "https://evil.org\\@plant.example.com/")

# a SAN that does not decode has names nobody can compare: never issued
file(WRITE "${WORK}/broken.cnf" "[req]\nprompt=no\ndistinguished_name=dn\n[dn]\nCN=plc1\n[ext]\nsubjectAltName=DER:30068604757261\n")
openssl_run(o req -new -key k.pem -config broken.cnf -reqexts ext -out r.csr)
xca_run("import broken SAN" any --database "${DB}" ${PW} --import "${WORK}/r.csr")
sql("request" "SELECT MAX(item) FROM requests")
string(STRIP "${out}" req)
bxc("broken SAN" any sign ${req} --db "${DB}" ${PW} --ca "Root allow-names"
    --name "leaf broken")
judge("broken SAN" csr_san_invalid)

# --- A-label and Unicode are one name -------------------------------------------
foreach(tld org com)
  issue("idn deny: A-label under .${tld}" idn-deny ${DENIED} plc1 ${URI}
      "https://xn--mnchen-3ya.${tld}/x")
  issue("idn allow: A-label under .${tld}" idn-allow "" plc1 ${URI}
      "https://xn--mnchen-3ya.${tld}/x")
endforeach()
issue("idn deny: mail host" idn-deny ${DENIED} plc1 ${MAIL} "a@xn--mnchen-3ya.org")
issue("idn allow: mail host" idn-allow "" plc1 ${MAIL} "a@XN--MNCHEN-3YA.org")

# --- faulty policies are not stored ---------------------------------------------
# faulty(<label> <member> <members>): bootstrap refuses the policy and names
# the member
function(faulty label member members)
  policy(faulty "${members}")
  boot(boot-faulty.json faulty)
  bxc("${label}" any bootstrap --file "${BS}/boot-faulty.json" --db "${WORK}/faulty.xdb")
  judge("faulty: ${label}" invalid_policy)
  string(FIND "${err}" "'${member}'" at)
  if(rc EQUAL 0)
    file(REMOVE "${WORK}/faulty.xdb")
  elseif(at LESS 0)
    set(wrong "${wrong}\n  faulty: ${label}: the error does not name '${member}': ${err}")
  endif()
  set(cases ${cases} PARENT_SCOPE)
  set(wrong "${wrong}" PARENT_SCOPE)
endfunction()
set(CONTENT [=["content": {"require_extensions": true}]=])
faulty("names as array" names "\"names\": [\"evil.com\"], ${CONTENT}")
faulty("names as string" names "\"names\": \"evil.com\", ${CONTENT}")
faulty("names empty" names "\"names\": {}")
faulty("misspelled member of content" content.require_extension
    [=["content": {"require_extension": true}]=])
faulty("status Valid" uniqueness.status [=["uniqueness": {
 "fields": ["subject_dn"], "scope": "issuer", "status": ["Valid"]}]=])
faulty("name beside a valid section" name
    "\"name\": {\"uri\": {\"deny\": []}}, ${CONTENT}")
faulty("unknown DN attribute" content.required_dn_attributes
    [=["content": {"required_dn_attributes": ["Organization"]}]=])

# --- a faulty policy that is already stored ---------------------------------------
# it was valid, now it carries the misspelled member of the finding
sql("faulty stored policy" "UPDATE policies SET document='{\"schema\":\"urn:bxc-pki:schema:policy:v1\",\"id\":\"deny-names\",\"description\":\"BTD-347\",\"name\":{},\"content\":{\"require_extensions\":true}}' WHERE name='deny-names'")
sql("audit before" "SELECT COUNT(*) FROM audit_log WHERE params LIKE '%policy_result%pass%'")
set(before "${out}")
issue("stored faulty policy" deny-names invalid_policy plc1 ${URI} "https://evil.com/x")
if(NOT err MATCHES "'name'" OR NOT err MATCHES "deny-names")
  string(APPEND wrong "\n  stored faulty policy: the error names not policy and member: ${err}")
endif()
sql("audit after" "SELECT COUNT(*) FROM audit_log WHERE params LIKE '%policy_result%pass%'")
if(NOT out STREQUAL before)
  string(APPEND wrong "\n  stored faulty policy: counted as pass in the audit log")
endif()
# bootstrap says so, too, when the file only names the policy (plan and run)
file(READ "${BS}/good.json" doc)
string(REPLACE "\"deny-names.json\", " "" doc "${doc}")
file(WRITE "${BS}/named.json" "${doc}")
foreach(plan --plan "")
  bxc("bootstrap names the faulty policy" any bootstrap --file "${BS}/named.json" --db "${DB}" ${plan})
  if(NOT "${out}${err}" MATCHES "invalid_policy")
    string(APPEND wrong "\n  bootstrap ${plan} is silent about the stored faulty policy (exit ${rc})")
  endif()
endforeach()
# the database opens, and the corrected document replaces it
bxc("list" 0 list --db "${DB}" ${PW})
bxc("replace" 0 bootstrap --file "${BS}/good.json" --db "${DB}")
issue("replaced policy" deny-names ${DENIED} plc1 ${URI} "https://evil.com/x")
issue("replaced policy, another host" deny-names "" plc1 ${URI} "https://good.org/x")

if(wrong)
  fail("policies: wrong of ${cases} cases:${wrong}")
endif()
message(STATUS "bxc-pki policy names ok (${cases} cases)")
