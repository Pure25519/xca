# Service test data

## `schema8-fork.sql`

SQL dump (Python `sqlite3.iterdump()`) of a database created by the unmodified fork, bxc-main
`119d539`, database schema 8. `test_service_audit::upgradeForkDatabase` loads it and checks that
the fork migration `bxc_schema` 1 (table `audit_log`, BTD-29) keeps every row, leaves upstream's
`schema` at 8 and writes the revocation baseline. `test_service_audit::upgradeWaitsForPassword`
and `cli_password_empty_db.cmake` (with the stored hash of the empty password) check that a
rejected password leaves it unchanged (BTD-117).

Content: an imported EC CA key and self-signed CA certificate (`fixture-ca-key`, `fixture-ca`), a
generated RSA key (`fixture-rsa`) and a CRL of the CA (`fixture-crl`). All private keys are throwaway
test keys, encrypted with `ServiceTestCase::dbPassword`. The CLI has no revoke command, so the one
row in `revocations` (CA item 2, serial `01A2B3`, reason bit 1) was inserted with sqlite in XCA's
column format before the dump.

Created in the build container (`bxc-pki-btd12-build`) with the bxc-main build:

```
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.crt -days 3650 -subj "/CN=Fixture CA" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
xca --no-gui --database fixture.xdb --password pass:service-test-db-pass --import ca.key ca.crt --import-names "fixture-ca-key;fixture-ca"
xca --no-gui --database fixture.xdb --password pass:service-test-db-pass --keygen RSA:2048 --name fixture-rsa
xca --no-gui --database fixture.xdb --password pass:service-test-db-pass --crlgen fixture-ca --name fixture-crl
```

Regenerate it only with a build of the schema it stands for; a dump made by a newer schema no
longer tests the upgrade.

## `schema8-legacy-keys.sql`

`schema8-fork.sql` with both private keys (items 1 and 3) in the legacy encryption of XCA 1.x and
without the settings row `legacy-keys-updated`: a database whose keys were never converted.
`test_service_legacy_keys` checks with it that the open converts every legacy key to PKCS#8 with
the same key, that a failed COMMIT of the conversion changes no row and leaves the marker unset,
and that the fixture is what `pki_evp::legacyDecryptKey()` reads (BTD-269).

It is synthesised, not made by an upstream build: the fork cannot convert an XCA 1.x database any
more (upstream `57802580`), and the last upstream SQL build before PKCS#8 (`d50dbbd7`) wrote keys
with SHA-256 and 8000 rounds, which `legacyDecryptKey()` does not read. The legacy blob, as
`legacyDecryptKey()` and upstream `d32ab2e0` read it, is
`iv || 3DES-EDE-CBC(EVP_BytesToKey(SHA-1, salt = iv, database password, 1 round), iv)` over the
type-specific DER of the key, with a fixed 8-byte iv per item, so the file is byte-reproducible.
`test_legacy_key_fixture` makes it again in ctest and compares it byte by byte.

Made from `schema8-fork.sql` with the openssl program (OpenSSL 3) and Python 3:

```
python3 -I make_legacy_key_fixture.py schema8-fork.sql schema8-legacy-keys.sql
```

## `schema8-bxc2.sql`

SQL dump (Python `sqlite3.iterdump()`) of a database created by bxc-main `2700efa7`, database schema
8 with fork migration `bxc_schema` 2 (`audit_log`, `audit_keys`). `test_service_audit::upgradeKeyTypeColumn`
loads it and checks that `bxc_schema` 3 (BTD-16) widens `public_keys.type` from `CHAR(4)` to
`VARCHAR(32)`, turns the cut-off `ED25` into `ED25519`, keeps every other row and writes no audit
entry; `test_service_audit::upgradeWaitsForPassword` checks that a rejected password leaves it
unchanged (BTD-117).

Content: three generated keys, `fixture-ed25519` (stored type `ED25`), `fixture-rsa` (RSA 2048) and
`fixture-ec` (EC prime256v1), and their three `key.generate` audit entries. The private keys are
throwaway test keys, encrypted with `ServiceTestCase::dbPassword`.

Created in the dev container (`deploy/build/linux/dev.py`) with the bxc-main `2700efa7` build:

```
xca --no-gui --database fixture.xdb --password pass:service-test-db-pass --keygen ED25519 --name fixture-ed25519
xca --no-gui --database fixture.xdb --password pass:service-test-db-pass --keygen RSA:2048 --name fixture-rsa
xca --no-gui --database fixture.xdb --password pass:service-test-db-pass --keygen EC:prime256v1 --name fixture-ec
python3 -c "import sqlite3; open('schema8-bxc2.sql','w').write('\n'.join(sqlite3.connect('fixture.xdb').iterdump())+'\n')"
```

## `schema8-bxc3.sql`

SQL dump of a database with fork migration `bxc_schema` 3 (BTD-16), made with the BTD-167 branch
before it added `bxc_schema` 4 (schema identical to bxc-main `53f2df01`).
`test_service_audit::upgradeProfileTables` checks that `bxc_schema` 4 (BTD-167) adds the empty
tables `profiles`, `policies`, `assignments` and `issued_profiles`, keeps every row and writes no
audit entry; `test_service_audit::upgradeWaitsForPassword` checks that a rejected password leaves
it unchanged.

Content: an imported EC CA key and self-signed CA certificate (`fixture-ca-key`, `fixture-ca`) and a
generated EC key (`fixture-ec`), with their audit entries. The private keys are throwaway test
keys, encrypted with `ServiceTestCase::dbPassword`. Created in the dev container:

```
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.crt -days 3650 -subj "/CN=Fixture CA" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
xca --no-gui --database fixture.xdb --password pass:service-test-db-pass --import ca.key ca.crt --import-names "fixture-ca-key;fixture-ca"
xca --no-gui --database fixture.xdb --password pass:service-test-db-pass --keygen EC:prime256v1 --name fixture-ec
python3 -c "import sqlite3; open('schema8-bxc3.sql','w').write('
'.join(sqlite3.connect('fixture.xdb').iterdump())+'
')"
```

## `schema8-bxc5.sql`, `schema8-bxc6.sql`

SQL dumps of databases with fork migration `bxc_schema` 5 (xca `23fcf104`) and 6 (xca `57c77fd9`), each
made by the unmodified `bxc-pki` of that commit.
`test_service_enrollment::migration` checks that `bxc_schema` 7 (BTD-356) adds the empty `enroll_*`
tables after a copy of the file and keeps every row.

Content: the CA `Fixture CA` with its key and CRL, and `fixture-leaf` with key, request and a revoked
certificate. The private keys are throwaway test keys, encrypted with `ServiceTestCase::dbPassword`.

```
export PW=service-test-db-pass DB="--db fixture.xdb --password env:PW"
bxc-pki init $DB --cn "Fixture CA" --key ec-p256 --validity P20Y
bxc-pki request-cert $DB --cn fixture-leaf --dns leaf.example
bxc-pki sign fixture-leaf $DB --ca "Fixture CA"
bxc-pki revoke fixture-leaf $DB --reason superseded
python3 -c "import sqlite3; print('\\n'.join(sqlite3.connect('fixture.xdb').iterdump()))"
```

## `json/`

Fixtures of the JSON documents (BTD-39), made once with OpenSSL 4.1 in the dev container by
`json/gen.sh` (fixed serials and dates, so the documents do not change):

| File | Content |
|---|---|
| `ca.crt`, `ca.key` | EC P-256 CA "O=BxC Lab, CN=JSON Test CA", serial `4D2E8B19…`, 2026-10-01 to 2036-10-01 |
| `device.csr` | request "O=BxC Lab, OU=Prüfstand, CN=plc11" (UTF-8) with SAN, EKU and key usage as extension request, `unstructuredName` and the challenge password `Chall-Secret-42` |
| `device.crt`, `device.pub` | the device certificate issued by the CA (serial `A1B2C3D4…`) and its public key |
| `ca.crl` | CRL number 1 of the CA, the device certificate revoked with reason keyCompromise |
| `rsa-enc.key` | RSA 2048 as encrypted PKCS#8, password `Import-Secret-11` |
| `ec.key`, `own.key` | EC P-384 and Ed25519 keys; `own.key` gets the password `Own-Secret-77` of its own in the tests |

The `*.json` files are the expected documents of `test_service_json.cpp`: `<fixture>.json` for
each object, `stored.xca.json` and `predefined.xca.json` for the templates the test makes, and
`items.json`, `issuers.json`, `index.json`, `hierarchy.json` for the lists. Ids are those of a fresh
database in the import order of the test; the test checks the creation date against the item and
compares the rest unchanged. All keys are throwaway test keys.

## `mldsa-output.cnf`, `mldsa-retain.cnf`, `mldsa-prefer.cnf`

OpenSSL configurations for `test_service_importexport::mlDsaUnderOpensslConf` (BTD-16): each
activates the default provider with one ML-DSA setting (`ml-dsa.output_formats = priv-only`,
`ml-dsa.retain_seed = no`, `ml-dsa.prefer_seed = no`). ctest runs the function once per file as
`test_service_importexport_cnf_<mode>` with `OPENSSL_CONF` pointing to it.

## `idial-csr/`

The four certificate signing requests recorded from S7-1500 lab units (OPC UA server and web
server, SHA-1 signatures, keyCertSign with CA:FALSE, CA:TRUE, unusual RDN orders), byte for byte.
`test_service_csr_acceptance` (BTD-65) issues them under the profiles; licence (BxC-owned, released
under the XCA licence), SHA-256, device and firmware per file are in `idial-csr/PROVENANCE.json`.
Never edit them: their value is that the devices made them.

## `profiles/`

The golden expectation files of the bxc-pki profiles (BTD-64), copied unchanged from the commit
named in `profiles/PROVENANCE.json`. Regenerate them in bxc-pki and copy them again.

## `schema8-bxc3-mldsa.sql`

SQL dump (Python `sqlite3.iterdump()`) of a database at `bxc_schema` 3 made by the BTD-16 build
(xca#52): `fixture-mldsa-seed` (ML-DSA-65 generated by xca, stored with seed and expanded key) and
`fixture-mldsa-expanded` (ML-DSA-65 imported from an `openssl pkey -provparam
ml-dsa.output_formats=priv-only` file, stored without seed), encrypted with
`ServiceTestCase::dbPassword`. `test_service_importexport::mlDsaSeedlessPasswordChange` changes the
database password with it, also in the cnf runs of ctest (BTD-16).

The certificate profiles of bxc-pki (`<id>.json`) and their golden expectation files
(`golden/`, BTD-64), copied unchanged from the commit named in `profiles/PROVENANCE.json`.
`test_service_profiles` (BTD-54) applies every profile and compares with the golden files,
`test_service_csr_acceptance` (BTD-65) uses the golden files. Regenerate them in bxc-pki and copy
them again.

`profiles/generic/` holds the generic profiles of profile schema v1.1 (BTD-167: the XCA default
templates CA, TLS_server, TLS_client, a sub-CA with pathLen 0, code signing, e-mail), copied
unchanged from the bxc-pki schema examples at the commit named in `generic/PROVENANCE.json`;
`test_service_profiles` issues one certificate per profile and checks its extensions.

## `policies/`

The name policies of bxc-pki (`schemas/policy.schema.json`, BTD-167), copied unchanged from the
schema examples at the commit named in `policies/PROVENANCE.json`. `test_service_names` checks
issued names against them (allow and deny rules per name form, minimum content, strict issuer
key usage, uniqueness with a status filter).

## `templates/CA-v2.xca`, `templates/CA-v6.xca`

Binary XCA template exports from the fork's git history: `misc/CA.xca` at upstream commits
`aa4df24a` (2007-02-07, template version 2) and `e293eb1f` (2009-12-06, version 6), written with
`git show <commit>:misc/CA.xca`. `test_service_loaders::templatesImport` checks that old exports
still import once the template loader accepts only well-formed exports (BTD-88): both have a size
field equal to the remaining length, like every export since.

## `audit-legacy-spelling.sql`

SQL dump (Python `sqlite3.iterdump()`) of a database whose audit log was written before BTD-97
unified the spelling of audit values: the revocation baseline has `object_type` `cert` and the
audit key announcement (`audit.key_create`) has `key_type` `ed25519`.
`test_service_audit::legacySpellingVerifies` checks that this log still verifies, also after new
entries and a key rotation in the new spelling (`certificate`, `ED25519`).

Content: `schema8-fork.sql` upgraded by the fork (revocation baseline of the one revocation,
`audit.init`), a generated Ed25519 key (`fixture-ed25519`) and the first audit key with its signed
checkpoint, written by the audit export with the password. The private keys are throwaway test
keys, encrypted with `ServiceTestCase::dbPassword`.

Created in the dev container with a build of bxc-main `172003a6` (before BTD-97):

```
python3 -c "import sqlite3; sqlite3.connect('fixture.xdb').executescript(open('schema8-fork.sql').read())"
xca --no-gui --database fixture.xdb --password pass:service-test-db-pass --keygen ED25519 --name fixture-ed25519
xca --no-gui --database fixture.xdb --password pass:service-test-db-pass --audit-export export.jsonl
python3 -c "import sqlite3; open('audit-legacy-spelling.sql','w').write('\n'.join(sqlite3.connect('fixture.xdb').iterdump())+'\n')"
```

Regenerate it only with a build before BTD-97; a newer build writes the new spelling.

## `legacy-password/`

Databases and exported files whose passwords are not ASCII, written before BTD-348 by a build of
bxc-main `f643e9cc`: the passwords came from `pass:`, which stored Latin-1 with `?` for every other
character. `test_service_password_encoding` and `test_cli_password_encoding` check that they open
with the same passwords. All keys are throwaway test keys. Do not make them again with a newer
build: it writes UTF-8.

| | `umlaut` | `cyrillic` |
|---|---|---|
| database password | `Müller-Grün` | `пароль-базы` (stored as `??????-????`) |
| own password of the key `own.example` | `Schlüssel` | `ключ` (`????`) |
| password of the exported files | `Prüfung` | `экспорт` (`???????`) |

`<name>.sql` is a dump (Python `sqlite3.iterdump()`) with a CA, its CRL, a leaf certificate with a
key of its own password, a template and an audit key; `<name>.key` is the CA key as encrypted
PKCS#8, `<name>.p12` and `<name>-pbmac1.p12` the leaf with its chain. For `umlaut`, with `$DBPW`,
`$KEYPW` and `$FILEPW` from the table:

```
mkdir p12 pbmac1 key
bxc-pki init --cn "Fixture CA" --key ec-p256 --validity P20Y --db umlaut.xdb --password "pass:$DBPW"
bxc-pki request-cert --cn own.example --dns own.example --key ec-p256 --db umlaut.xdb --password "pass:$DBPW"
cli_fixture umlaut.xdb "pass:$DBPW" template Leaf serverAuth digitalSignature
bxc-pki sign own.example --ca "Fixture CA" --template Leaf --validity P19Y --db umlaut.xdb --password "pass:$DBPW"
bxc-pki export own.example --type certificate --format p12 --out p12 --db umlaut.xdb --password "pass:$DBPW" --export-pass "pass:$FILEPW"
bxc-pki export own.example --type certificate --format p12 --pkcs12-mac pbmac1 --out pbmac1 --db umlaut.xdb --password "pass:$DBPW" --export-pass "pass:$FILEPW"
bxc-pki export "Fixture CA" --type key --format pkcs8 --out key --db umlaut.xdb --password "pass:$DBPW" --export-pass "pass:$FILEPW"
cli_fixture umlaut.xdb "pass:$DBPW" ownpass own.example "pass:$KEYPW"
xca --no-gui --database umlaut.xdb --password "pass:$DBPW" --audit-rotate-key
```
