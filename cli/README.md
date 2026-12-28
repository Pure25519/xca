# bxc-pki command line

`bxc-pki` is the headless command line of the bxc-pki fork (BTD-41 part 1, BTD-42 part 2;
bxc-pki `docs/PLAN.md` 8.1). It works directly on an XCA database (default `./bxc-pki.xdb`),
links only `xcacore` (no Qt Gui, Widgets or Help; `test_core_link` checks the binary) and never
prompts unless `--interactive` is given.

```
bxc-pki init --cn "BxC Lab Root" --key rsa-4096 --validity P20Y --password env:PKI_PW
bxc-pki init --cn "BxC OT Issuing" --parent "BxC Lab Root" --path-len 0 --key rsa-3072 --password env:PKI_PW
bxc-pki request-cert --cn plc10 --ip 192.0.2.10 --dns plc10.lab --key ec-p256 --password env:PKI_PW
bxc-pki sign plc10 --ca "BxC OT Issuing" --template TLS_server_EC --validity P1Y --password env:PKI_PW
bxc-pki list --password env:PKI_PW
bxc-pki show plc10 --type certificate
bxc-pki revoke plc10 --reason keyCompromise --ca "BxC OT Issuing" --password env:PKI_PW
bxc-pki renew plc10 --rekey --password env:PKI_PW
bxc-pki crl --ca "BxC OT Issuing" --out ./pki --layout certstrap --password env:PKI_PW
bxc-pki export plc10 --type certificate --format p12 --out ./out --password env:PKI_PW --export-pass env:P12_PW
bxc-pki export "BxC OT Issuing" --format trustlist --target-format opcua-dir --out ./tl --password env:PKI_PW
```

`bxc-pki --help` documents every command and option; the option names are a stable interface
(bootstrap and scripts build on them).

## Contract

- stdout carries only results: JSON Lines (one document per line) by default, `--text` for
  people. Write commands print one result document (below), `list` a list document, `show` the
  object documents of `lib/json_report.h` (bxc-pki `schemas/`).
- stderr carries messages, warnings, prompts and errors. An error is one error object
  (`urn:bxc-pki:schema:error:v1`) with a typed `code`; with `--text` a line `Error: <detail> [<code>]`.
- Exit code 0 ok, 1 failure, 2 usage error (unknown option, wrong value, conflicting options).
  `mtc-verify` is the exception: it prints its result document also with exit code 1, and its
  `--ca` is a certificate file, not a database reference (section "mtc-verify").
- Secrets only as `pass:`, `env:`, `file:`, `fd:` or `stdin`; an unprefixed value is rejected
  (`invalid_secret_source`), `pass:` warns. One option per purpose: `--password` (database and
  key passwords), `--sqlpass`, `--import-pass`, `--export-pass`; `--pin`, `--so-pin`, `--new-pin`,
  `--new-so-pin` are reserved for BTD-17. A missing source is `missing_password` naming the option.
- A password is UTF-8, whatever source it comes from (BTD-348): `pass:` and the GUI dialogs give the
  same bytes as `env:`, `file:`, `fd:` and `stdin`, whose bytes are passed on as they are. Older
  versions turned what came from `pass:` and the GUI into Latin-1, with `?` for every other
  character. What they encrypted still opens with the same password: if the UTF-8 bytes do not fit
  a database, a private key or an imported file, their Latin-1 form is tried. A database keeps the
  old form until its password is changed, so one whose password had `?` in place of other characters
  opens with any password of the same shape until then: change the password (GUI, Extra > Change
  DataBase password). The same holds for a key with a password of its own, which the change of the
  database password does not touch: reset its password and set it again. A real `?` in a password
  also accepts one character outside Latin-1 there, in new databases too. On Windows `env:` is UTF-8 as well;
  what older versions made of it, the ANSI code page, is tried as a third form. A token PIN from
  `pass:` or the GUI stays Latin-1, because a wrong second try would cost a retry of the token.
- Keys: `--key <type>` generates a new key; the type names are exactly those of the bootstrap
  file (bxc-pki `schemas/bootstrap.schema.json` `$defs/keyType`: `rsa-2048`, `rsa-3072`,
  `rsa-4096`, `ec-p256`, `ec-p384`, `ec-p521`, `ec-brainpoolp256r1/384r1/512r1`, `ed25519`,
  `ed448`, `ml-dsa-44/65/87`, `slh-dsa-sha2-*`, `slh-dsa-shake-*`), mapped onto the service's
  keyjob in one table (`input.cpp`). An unknown name is `invalid_key_type`, a name this build
  cannot generate is `not_supported`; `--help` lists the available ones. `--use-key <id|name>`
  takes a key of the database, `--key-file <file>` a key file (not stored). Size and curve follow
  from the name, so bxc-pki cannot pass a wrong size; the key generation service still rejects
  one (`invalid_key_size`, audited), reachable through `xca --keygen` (BTD-16).
- A failing OID initialisation stops every command before the database is opened
  (`oid_init_failed`).
- Every write goes through the service layer, which writes the audit entries (channel `cli`,
  actor `os:<login>`). `list` and `show` only read and write no audit entry (PLAN.md 6.1).
- A write command that fails after the database is open but before any service call wrote a failure entry (for example on an option value, an unknown reference or a key it cannot unlock) writes one: result `failure`, the command's action (`Command::auditAction`: `init` and `sign` `certificate.issue`, `request-cert` `request.create`, `renew` `certificate.renew`, `revoke` `certificate.revoke`, `crl` `crl.generate`, `export` `object.export`), the error code and the parameter `command` (BTD-106, `doc/service-pattern.md`). Errors while parsing options and opening the database write none.

Result document of `init`, `request-cert`, `sign`, `revoke`, `crl`, `export` and `renew` (schema
`urn:bxc-pki:schema:cli-result:v1`):

```json
{"schema": "urn:bxc-pki:schema:cli-result:v1", "command": "sign", "plan": false,
 "objects": [{"type": "certificate", "id": 7, "name": "plc10", "validity_capped": false,
              "document": {"schema": "urn:bxc-pki:schema:certificate:v1", "...": "..."}}]}
```

`objects` lists only what was actually written, after the commit. A certificate entry carries
`validity_capped` and, when capped at the issuer chain (BTD-51) or by `validity.max` of its
profile, `requested_not_after`; under a stored profile also `profile` and `profile_version`, and
with `--plan` the `subject` the certificate would get, which a profile may change (BTD-353).

Members of part 2 (BTD-42), present only when a command sets them:

| Member | Set by | Content |
|---|---|---|
| `files` | every command with `--out`, `export` | one entry per file: `path`, `kind` (key, csr, crt, crl, der, chain, p12, public_key, pem_bundle, manifest), `secret`, `written`, `size` and `sha256` (not with `--plan`), `object_type`/`object_id`/`object_name` of the object in it; `export` adds `format`, `encrypted`, `pkcs12_algorithm` (p12) and `ml_dsa_encoding` (ML-DSA key) |
| `crls` | init, revoke, crl, sign (re-issue), export trustlist | one entry per CRL: `ca_id`, `ca_name`, `crl_id`, `crl_name`, `crl_number`, `revoked_count`, `this_update`, `next_update`, `reissue_fraction`, `reissue_at`, `remaining_seconds`, `remaining_validity` (ISO 8601), `reissue_due`, `expired`, `der_size`, `size_budget`, `within_budget`, `trigger` (init, revoke, command, reissue_due, incomplete, missing); trustlist also `role` (trusted, issuer) and `reissued`. With `--plan` a CRL to be issued has `crl_id` null and only the times and settings |
| `revocation` | revoke | `certificate_id`, `certificate_name`, `serial`, `reason` (RFC 5280 name), `ca_id`, `ca_name`, `revocation_date` (not with `--plan`) |
| `renewal` | renew (BTD-56) | `predecessor` and `successor` (each `id`, `name`, `serial`; `successor` null with `--plan`), `rekey` |
| `ca_urls` | ca-urls (BTD-354) | `ca_id`, `ca_name`, `issuer_id`, the lists `crl_distribution_points`, `ca_issuers` and `ocsp` after the command (with `--plan`: as they would be), `changed` |
| `crl_checks` | crl --if-due (BTD-355) | one entry per CA: `ca_id`, `ca_name`, `result`, `reason`, `crl_id`, `reissue_at`, `next_update`, `code`, `detail`; see crl --if-due |
| `trust_list` | export trustlist | `target_format`, `size` (DER bytes of the CA certificates, CRLs and leaves), `budget`, `within_budget`, `on_budget_exceeded`, `ca_count`, `leaf_count` |
| `warnings` | any | `code` and `detail` of what was accepted but must be seen: `budget_exceeded`, `crl_expired`, `crl_reissue_due`, `crl_missing` (trustlist with `--allow-stale-crl`, crl --if-due), `cleanup_incomplete` (trustlist), `crl_not_issued` (init of a CA not valid now, a CA that failed in crl --if-due), `predecessor_key_compromised` (renew --rekey of a certificate revoked for keyCompromise, cACompromise or aACompromise), `no_cdp`, `ca_url_replaced`, `ca_url_kept`, `csr_extensions_ignored`, `ca_urls_not_inherited`, `crl_settings_not_inherited`, `ca_urls_invalid` (see URLs of a CA), `crl_settings_invalid` (bootstrap), `profile_not_used`, `profile_warning`, `profile_version_faulty` (see Profiles and policies), `revocations_restored` and `revocations_incomplete` (see Revocations of an issuer); also printed on stderr |

`--plan` (writing commands): nothing is generated, signed or stored. The handlers run the checks
that need no signature — key type, inputs, `IssuanceChecks::preflight()` (spec, issuer chain,
CSR signature), the signer's private key and its unlock (the key is decrypted, nothing is
signed), the validity cap — and list the objects that would be written with `"id": null` and
`"document": null` (no PEM, serial, signature or fingerprint), certificates with
`validity_capped`/`requested_not_after`. The extension checks of a real issue (duplicate
extensions, CSR merge rules, OPC UA chain rules) run only when the certificate is built. One
audit entry `cli.plan` (object type `object`) records the run with the parameters `command`,
`planned` (`type:name,...`) and `count`; a failed plan writes it with result `failure` and the
error code, after the failure entries of service calls.

## PKCS#11 libraries (BTD-370)

A database names the PKCS#11 libraries of its tokens. bxc-pki and XCA load one only if this user
accepted it on this computer; the content of a database never decides that.

- `bxc-pki token-library-accept <absolute path>` accepts a library. It opens no database, loads
  nothing and prints no result document. The options dialog and the question of XCA write the same
  list: `pkcs11-libraries.json` in the data directory of the user (Linux:
  `~/.local/share/de.hohnstaedt.xca/`). It is no secret, but only the owner may write it. To withdraw a
  library, remove its path there. A damaged list, and on Linux and macOS one that somebody else can write,
  accepts nothing and is not overwritten (`write_failed`): correct or remove it. The portable
  Windows application keeps the list in its own `settings` directory, so there it belongs to the
  medium and not to the computer.
- What is accepted and loaded is the canonical path: a link is followed first, so a link that leads
  to another file needs a new yes. Not on Windows for a directory junction, or for any link on a
  network share: there the path as written is accepted, wherever it leads later.
- Token users do this once per computer, and again when an update of the library changes the file
  that the path leads to. No command asks, and no option answers for the user.

| Code | Where | Meaning |
|---|---|---|
| `token_library_not_accepted` | warning on stderr, `xca --no-gui` too | the database names a library that is not accepted; the command goes on without it |
| `token_library_refused` | warning on stderr; error of `token-library-accept` (exit code 2) | the name is not an absolute path, or contains a NUL character or (not on Windows) a `$` |
| `token_library_missing` | error of `token-library-accept` (exit code 2) | there is no such file |

xca-server loads no library that its database names, accepted or not.

## Design (prepared for `bootstrap`, BTD-166)

| Piece | File | What it does |
|---|---|---|
| `OptionSpec`, `parseOptions()` | `options.cpp` | one strict parser for every command: global options (`Registry::globalOptions()`) plus the command's; typed values (flag, string, integer, ISO 8601 duration, RFC 3339 date-time, secret source, reference), required options, conflicting pairs, positional limits, reserved options (`not_supported`) |
| `Command`, `Registry` | `cli.h`, `commands.cpp` | name, summary, options, conflicts, `writes`, handler; `registerCommands()` adds them; the help is generated from the registry |
| `CommandContext` | `cli.h` | what a handler gets: parsed options, the `ServiceContext` (channel `cli`), `plan`, `text`, the result collector, the current step (for "object X was not written" errors) |
| handlers | `commands.cpp` | functions over the service layer (`db_key::newKey`, `db_x509req::newRequest`, `db_x509::newCert`); they neither open nor commit a transaction and record each written object in the collector |
| `ResultCollector` | `framework.cpp` | takes the JSON document of each written object at once (an object of a rolled back transaction is gone afterwards) and becomes one result document per command |
| `runInTransaction()` | `framework.cpp` | runs a list of handlers in ONE transaction it owns and commits. On failure everything is rolled back and the failure audit entries of the service calls are written again after the rollback (`AuditFailureCapture`, `lib/audit.h`). With `--plan` the handlers write and sign nothing (see below) |
| references | `framework.cpp` | `--ca`, `--parent`, `--use-key`, `--template` and `show` take a database id or a unique name; an ambiguous name is `ambiguous_reference` with the candidates |
| input checks | `input.cpp` | RFC 4514 subjects (order kept, multi-valued RDNs, DC, UTF8String), strict IP/URI/DNS/e-mail SANs, RFC 3339, ISO 8601 durations (`IsoDuration`, `lib/issuance.h`), key types |
| CRL lifecycle | `lifecycle.cpp` | `revoke`, `crl`, `ca-urls`; `issueCrl()`, `reissueIfDue()`, `crlReport()` shared by init, sign and export; CRL settings per CA (`lib/crl_policy.h`) |
| export | `export.cpp` | single objects through `db_base::exportItems()` (BTD-34), the trust list and its format registry |
| files | `output.cpp` | `OutputFiles`: staged before the commit, published by the runner after it (`lib/staged_file.h`); `--out`, `--layout`, the certstrap file names |

`bootstrap` (BTD-166, section Bootstrap below) is one more command: it reads its file, opens
the database itself (`Command::ownTransaction`, `createsDatabase`), builds init's options per
CA and calls `createCa()`, the code path of init, inside one `runInTransaction()`, so the whole
PKI is written in one transaction (all or nothing). Its `--plan` evaluates without a
transaction and writes nothing.

Only `init`, `bootstrap` without `--plan` and the GUI create a database. That includes the tables
in an empty remote one: any other command, every `--plan` and `xca --no-gui` end with
`no_database` before the first statement that writes, so a mistyped name or prefix is reported and
not filled with tables (BTD-346).

Design ideas (job validation, staged atomic output with owner-only key files, name-constraint check over the issuer chain) follow jstillwa/xca --certgen by John Stillwagen (https://github.com/jstillwa/xca, evaluated in bxc-pki docs/findings/BTD-53-certgen-evaluation.md). No code was copied.

## Rules (bxc-pki PLAN.md 8.4) in part 1

- Rule 1: `--path-len` only when given; absent means no constraint, never 0.
- Rule 2: serials come from `db_x509::getUniqueSerial()` (CSPRNG, positive, 9..20 octets).
- Rule 3: `sign` takes keyUsage and extended key usage only from `--template` (with the
  template's merge settings of BTD-54); without one: CA:FALSE, keyUsage digitalSignature (plus
  keyEncipherment for RSA), no EKU. From the request only the subjectAltName is taken
  (`ExtensionSpec::sanMerge` request, `copyRequestExtensions` off).
- Rule 4: `--dns`, `--ip`, `--uri`, `--email`, strictly checked; a request with a URI only is
  allowed (then the SAN is critical); the CN never comes from an IP address or URI.
- Rule 6: `--validity <ISO 8601 duration>` (`IssuanceSpec::validity`), `--not-before`,
  `--not-after` (RFC 3339), `--backdate`; the end is capped at the issuer chain
  (`IssuanceSpec::effectiveNotAfter()`) and the cap is reported.
- Rule 11: no prompt without `--interactive`; every failure exits non-zero with an error object
  naming the object and the cause; the result lists only written objects.
- Rule 12: see input checks; no template object is shared between calls.
- Rules 1 and 5: the checks of the service layer before every signature (BTD-55,
  `lib/issuance_checks.h`) end to end in `cli/test/cli_sign_checks.cmake`. Rule 3 by key type
  for templates in `cli/test/cli_sign_checks_pending.cmake`: the service checks key usage by
  the type of the subject key on every issuance (BTD-195), so an EC, EdDSA, ML-DSA or SLH-DSA
  key with a template that names keyEncipherment or dataEncipherment is refused with
  `key_usage_not_for_key_type`; the detail names every such bit. The default templates
  `TLS_server` and `TLS_client` are for RSA keys, `TLS_server_EC` and `TLS_client_EC` (signing
  bits only) for EC, EdDSA, ML-DSA and SLH-DSA keys (`cli/test/cli_default_templates.cmake`).
  With `--profile` the profile decides them (see Profiles and policies).

## Part 2 (BTD-42): revoke, crl, export, files

### Commands

- `revoke [<certificate>] --reason <reason>`: the certificate is a database id or a unique name
  (an ambiguous name is `ambiguous_reference` with the candidates), or `--serial <serial> --ca
  <ca>` (hex as XCA shows it, with or without `0x` and colons, digits only too; decimal only as
  `dec:<digits>`; normalised by `db_x509::certBySerial()`: `unknown_serial`), or
  `--fingerprint <sha256>`. A refusal before the revocation (unknown or ambiguous reference,
  serial or fingerprint, `wrong_issuer`) gets a `certificate.revoke` failure entry as well.
  `--reason` is required and takes the RFC 5280 names (`removeFromCRL` is refused: delta CRLs
  only). With `--ca` the issuer must be that CA (`wrong_issuer`). `--invalidity-date` must not
  be after the revocation date, which is now: a later one, also within a clock skew, is
  `invalid_invalidity_date` (exit code 2, audited like the refusals above; BTD-211); the
  service refuses it with the same code for every front end (BTD-206). Without
  `--invalidity-date` the CRL entry has no Invalidity Date (BTD-206). The
  revocation and the new CRL
  of the issuing CA are written in one transaction; sign, revoke and crl unlock the CA key the
  same way (`--password`, also for a key with a password of its own).
- `crl --ca <ca> [--this-update <date-time>]`: the next CRL of the CA. Given `--crl-*` options
  become the CA's stored settings. Publishing to targets is Phase 4. `--this-update` more than
  5 minutes (clock skew) in the future, before the thisUpdate of the CA's latest CRL, or giving
  a CRL whose nextUpdate is already past is `invalid_this_update` (exit code 2, also with
  `--plan`; BTD-211). `--allow-stale-crl` (only with `--this-update`) issues the last two
  anyway, for lab and test CRLs; a thisUpdate in the future is never accepted.
- `crl --if-due [--ca <ca>]`: a new CRL for every CA whose CRL is due, see crl --if-due.
- `ca-urls --ca <ca> [--crl-url ..] [--ca-issuers-url ..] [--ocsp-url ..] [--clear]`: see URLs of
  a CA.
- `export <object>... --format pem|der|pkcs8|p12|chain|trustlist --out <dir>`: see Export.
- `--out <dir>` on init, request-cert, sign, crl and revoke: see Files.

### Revocations of an issuer (BTD-342)

CA certificates with the same subject name and key are one issuer. All of them hold the same
revocations and CRL number, and each of their CRLs lists every revocation of the issuer. A CRL
that lacks one is signed anew (`trigger` `incomplete`); if that is not possible, a trust list
export fails with `crl_incomplete` unless `--allow-stale-crl` is given.

A database in which these certificates differ (renewed by an older build, or written by another
program) is completed by the first command that writes: from the other certificates, stored CRLs
with a valid signature and the audit log. It reports `revocations_restored`; `restored_revocations`
lists "CA name: serial". Publish new CRLs afterwards. In a database without an audit log a
released certificateHold may come back. Commands that only read write nothing and warn
`revocations_incomplete`.

### Filters of list and saved queries (BTD-162)

`list --type <type>` takes filters; an object has to match all of them:

| Options | Types |
|---|---|
| `--expires-before`, `--expires-after` (RFC 3339 with a zone), `--status` (`valid`, `expired`, `revoked`, `not_yet_valid`), `--profile`, `--san` | certificate |
| `--ca` | certificate, crl |
| `--subject` (RFC 4514 DN), `--subject-contains` | certificate, request |
| `--key-type`, `--key-bits-min` | certificate, request, key |
| `--used <true\|false>` | key |
| `--next-update-before` | crl |

- `--status` and `--key-type` take a comma-separated list, any of which matches. A revoked
  certificate has only the status `revoked`.
- `--ca` means the issuer, not one of its certificates: with the id or name of any generation of
  a renewed CA (same subject name and key, see Revocations of an issuer) it lists what every
  generation issued. A CA with the same name and another key is another issuer.
- Times are kept in UTC and whole seconds, a fraction rounds up. A certificate without a
  well-defined expiry (`99991231235959Z`) ends at the last second of 9999, so it is `valid` and
  never `expired`. One with a time that cannot be read matches no time filter and no status but
  `revoked`. A CRL without nextUpdate never matches `--next-update-before`.
- `--key-type` takes the names `list` and `show` print (`RSA`, `EC`, `ED25519`, `ML-DSA-65`,
  `RSA-PSS`, `DH`, ...) in any case, and `unknown` for a certificate whose key OpenSSL cannot
  read; not the size (`rsa-2048` is `invalid_filter`; use `--key-bits-min`).
- `--subject` and `--san` find certificates of other PKIs too, whose names `request-cert` would
  refuse; `--subject` also takes the form `show` prints, with `#<hex>` for an attribute without
  a name. `--subject-contains` ignores the case of all letters, not only of ASCII. It compares
  the OID of an attribute whose name comes from `oids.txt`, not that name. A NUL in a name is
  written `\00`.
- The filters of certificates read columns that are written with the certificate. For
  certificates of an older build or upstream XCA the next command with the database password
  writes them, unless the database has a problem (BTD-372); until then `list` warns `filter_index_incomplete` with their ids on stderr.
- `--status` counts a revocation that stands under any generation of the issuer, also while the
  command warns `revocations_incomplete`.
- A wrong value, or a filter that does not apply to the type, is `invalid_filter` (exit code 2);
  a filter without `--type` is `missing_option`.
- `query-save <name> --type <type> <filters>` stores the filters under a name, `query-list`,
  `query-show <name>` and `query-delete <name>` manage them, `list --query <name>` runs one.
  Codes: `invalid_query_name`, `query_exists`, `unknown_query`. A query with `--ca` follows the
  issuer when the certificate it was saved with is deleted; without any generation left it is
  `unknown_reference`. A query this build cannot run is left out of `query-list` with the
  warning `query_unreadable` on stderr and can still be deleted.

### Profiles and policies (BTD-353)

`sign <request> --ca <ca> --profile <name>` issues under a stored profile that is assigned to the CA
(`bootstrap` stores and assigns them). The profile sets extensions, validity, backdating and
digest; `--template`, `--not-before`, `--not-after`, `--backdate` and `--hash` exclude it. Key,
subject and SAN come from the request, and these options say what is registered for the device or
user. Without `--profile` they are `conflicting_options`:

| Option | Profiles with | The request |
|---|---|---|
| `--application-uri <uri>` | one URI in the SAN (opcua-client, -server, -server-only) | has this URI or none; a missing one is added. Else `csr_uri_mismatch`, `csr_uri_duplicate` |
| `--https-host <name>` | `cn_source` https-host (opcua-https) | has it as every CN (`csr_cn_mismatch`) and among its DNS names (`csr_host_mismatch`, case ignored). It is compared, never written |
| `--user <name>` | `cn_source` user (opcua-user) | its CN is replaced by this name |
| `--organization <name>` | `add_missing_o` (opcua-https, opcua-user) | every O is this one (`csr_o_mismatch`); a missing one is added |

- A value the profile needs and nobody gave is `profile_registration_missing` or
  `profile_registration_uri`, one it has no use for `profile_option_unused`, a user or O with an
  invisible character or surplus spaces `profile_registration_invalid`; `field` names the
  option. opcua-https and opcua-user need `--organization` also when the request has an O. CN and O are compared in the normal form of the name policies; the case counts.
- `--validity` is the requested validity; above `validity.max` of the profile it is capped, and an
  end after 9999 is `invalid_validity`.
- The SAN of the request is copied as it is, so it must be DER: other bytes are
  `csr_san_invalid`.
- A profile that is not assigned to the CA (any generation of it counts) or retired is
  `profile_not_assigned`. A `-keygen` profile signs only keys bxc-pki generated:
  `profile_key_source`.
- `profile_warning` shows each device warning of the profile. `sign` without `--profile` under a CA
  that has profiles for requests warns `profile_not_used`.
- A refusal is exit code 1 and one `certificate.issue` failure entry with `profile`, `ca_id`,
  `name` and `subject`; `--plan` runs the same checks and writes only its `cli.plan` entry.

`profile-list` and `policy-list` print a list document (kind `profiles`, `policies`) with `name`,
`version`, `created`, `retired` and `cas`: `id` and `name` of every CA certificate the assignment
counts for, all generations. A policy also has `profiles`, those it is assigned to.
`profile-show <name>` and `policy-show <name>` print the stored document of the newest version as it
is; one stored with a mistake is shown with the warning `invalid_policy` or `invalid_profile` on
stderr. The lists take `--text`. An unknown name is `document_not_found`.

### CRL lifecycle (rule 7, PLAN.md 14.6)

- `init` issues the empty CRL of the new CA at once (a CA not valid now, e.g. `--not-before` in
  the future, gets the warning `crl_not_issued` instead). CRL numbers come from the database
  and only grow (`db_crl::newCrl()`, `crl_number_not_increasing`).
- nextUpdate = thisUpdate + the CRL validity of the CA. Defaults (user decision 2026-10-27,
  bootstrap schema `$defs/crlSettings`): validity `P7D`, re-issue fraction 1/3, CRL size budget
  4096 bytes; trust-list budget 65535 bytes.
- Re-issue point: thisUpdate + fraction x validity (P7D: 56 hours, before IDIAL's CrlRefreshScheduler
  replaces a CRL at half of its lifetime). A command that finds a CRL of the CA it works with
  past that point issues a new one: `sign` (for `--ca`) and `export --format trustlist` (for
  every CA of the list); `revoke` and `crl` always issue one. The new CRL has `trigger`
  `reissue_due` in the result and in its `crl.generate` audit entry.
- Settings per CA: `--crl-validity <duration>`, `--crl-reissue-fraction <1/3|0.25>` (strictly
  between 0 and 1/2), `--crl-size-budget <bytes>` (at least 512) on `init` and `crl`. The
  validity is a whole number of days, at least `P1D` (`P7D`, `P1W`, also `PT48H`; no years,
  months or parts of a day, else `invalid_validity`), because the dialogs of the GUI count in days;
  both paths give the same validity (BTD-211). Writing them is audited (`ca.crl_settings`).
  `init --use-key` for a CA the database already has (same name and key) keeps its settings and
  changes only the given ones (BTD-355).
- A published CRL keeps its nextUpdate: a shortened validity takes effect with the next CRL, which
  may be due only at the re-issue point of the old validity. `crl --ca <ca>` issues one at once.
- Storage (BTD-355, `lib/crl_policy.h`; no schema change): the settings belong to the issuer, i.e.
  name and key, like its URLs. A renewed CA has them, a new key gets a copy (`ca.crl_settings` with
  `predecessor_id`), and they go with the last generation (`object.delete` names them). One row of the
  `settings` table, key `crlset_` and the first 13 hex digits of the issuer id, value
  `{"issuer_id":"..","reissue_fraction":0.333...,"size_budget":4096,"validity":"P7D"}`. The validity in
  days is copied to `crlDays` of every generation (`authority` table), for older builds only; the GUI
  shows and uses the settings.
- Settings of an older build (one row `crlpolicy_<CA item id>` per certificate, or only `crlDays`) are
  taken over once, by the first program that opens the database with its password and may write:
  all or none, one `ca.crl_settings` entry per CA with `settings_from` (the item) and
  `discarded_settings`. Of several generations the newest one with a row wins, without a row the newest
  one whose `crlDays` is not 7; a `crlDays` that differs from the row of the same certificate (the
  dialogs used it) is named in `discarded_settings`, too. If it fails, or while the
  database is damaged (`database_index_damaged`), the old settings stay and are read by the same rule. A
  damaged row of the newest one holds, too: nothing is taken over for that CA, every command that reads
  its settings ends with `crl_settings_invalid`, and an older generation's row is not used instead.
  Giving all three options replaces them; the entry names all of them in `discarded_settings`. An older
  build that opens the database afterwards finds the validity in `crlDays` and the default fraction
  and size budget; what it changes there is not used by this version and goes without a trace
  with the next change of the settings or with that certificate. A `crlDays` that is no number, or too large a
  one, counts as damaged, like a row.
- The issuer id does not use the names of `oids.txt` (BTD-355). For a CA whose name has an attribute type that
  only `oids.txt` names, the id is another one than in earlier builds: set its URLs again with `ca-urls` (until
  then `sign` warns with `no_cdp`) and save saved queries with that CA again.
  Generations that an earlier build deleted are then found through the renewals of the audit log only.
- `bootstrap` replaces an invalid setting only with a file that names all of `validity`, `reissue_fraction` and
  `size_budget` for that CA (warning `crl_settings_invalid`); any other file is refused. Valid settings become
  those of the file, and the defaults for what it does not name (see bootstrap).
- The row is read fail-closed
  (BTD-211): broken JSON, no object, an unknown or missing member, another issuer, a validity that the option
  would refuse, a fraction outside (0, 1/2) or a size budget below 512 or not whole is
  `crl_settings_invalid` (exit code 1), naming the CA, the row and the member, on every command
  that reads the setting (`crl`, `revoke`, `sign`, the trust list). Giving all three `--crl-*`
  options does not read the row, so `crl` with all three replaces an invalid one
  (`discarded_settings` is `invalid` then). `xca --crlgen` refuses such a CA, too; the dialogs of the GUI
  show the error before they open with a fallback for the days, and "CA Properties" stores nothing
  then, not even another template. A re-key is not
  stopped: the new CA has the defaults, warning `crl_settings_not_inherited`. A CA without
  the row has the defaults. Per export target the same
  options plus `--trust-list-budget` and `--on-budget-exceeded` override them for one export
  and are not stored.

### crl --if-due (BTD-355)

For a scheduled job (cron, systemd timer) while xca-server does not run; the server holds the
database, so the command then ends with `database_in_use`.

- `crl --if-due` looks at every CA, `--ca` at one. A CRL is due when it lacks a revocation
  (`incomplete`) or is past its re-issue point (`reissue_due`), the same rule as for `sign`. Of
  several certificates of one CA the one that ends last and may sign CRLs signs. Not together with
  `--this-update`, `--allow-stale-crl`, `--hash`, `--out` or the `--crl-*` settings.
- Revocations that a faulty version lost are restored before the check, as by every command that writes
  (see Revocations of an issuer); `--plan` warns with `revocations_incomplete` instead. Without the password
  of the database, without write access, or while it is damaged, they cannot be restored. When generations
  differ, or no full check has seen the CA certificates of the database as they are now (another build added or
  removed one, or none has run yet), the command then
  gives the same warning and exit code 1, because a CA shown as `not_due` may lack a revocation. This looks at
  every CA, also with `--ca`, and writes no audit entry. Give a scheduled job the password. `database_index_unchecked`
  may only mean that another program held the database: run the command again.
- Each CA has a transaction of its own: one that fails leaves the others alone.
- `crl_checks` of the result has one entry per CA: `ca_id`, `ca_name`, `result`, `reason`, for a CA with a
  CRL `crl_id`, `next_update` and `reissue_at` (of the new one, if issued), and `code` and `detail` where
  something is wrong. `already_issued` has none of the three, and `reissue_at` is only there when the check got as
  far as comparing it (only with `issued`, `would_issue`, `not_due` and a due CRL that `failed` while it was issued). `crls` and `objects` list the new CRLs as usual.

| `result` | Meaning |
|---|---|
| `issued` | a new CRL is stored (`would_issue` with `--plan`) |
| `not_due` | nothing to do, nothing written |
| `already_issued` | another process issued one after this one read the database |
| `skipped` | `no_private_signing_key`, `issuer_expired`, or `crl_missing`: a CA without any CRL never gets its first one automatically, because an imported CA may have CRLs with higher numbers elsewhere. `crl --ca` issues it |
| `failed` | `code` says why, e.g. `clock_behind`, `crl_settings_invalid`, `database_damaged`, `database_index_damaged` or a wrong key password; warning `crl_not_issued` and a failure entry `crl.generate` (one for all CAs when a damaged row of the revocations or a damaged index is the reason, none for a certificate that does not decode when no other one of the CA can be read: the opening writes `database.rows_skipped`) |

- A damaged row in the table of revocations (`database_damaged`), a trigger or an index that the opening could
  not repair (`database_index_damaged`, `database_index_unchecked`; the tables that refuse a CRL, see
  `doc/audit-checkpoints.md`, "Damaged indexes and triggers") fails every CA that has a CRL and a key,
  due or not: no CRL can be issued, and the row may be the revocation that the latest one lacks. A CA whose
  key, only CRL or only certificate is in the database but does not decode fails with the same code. (One
  whose readable certificates are all expired counts as such a CA while another one of it does not decode; an
  expired one, or one without a private key, whose CRL does not decode stays `skipped`.) When reading the items stopped with an error of the database the command ends with that error
  before it looks at any CA. Repair the database or restore a backup.
- Exit code 0: nothing was due, or every due CRL was issued. 1: at least one CA `failed`, or the revocations
  may be incomplete and cannot be restored; with `--ca`
  also when that CA was `skipped`. The result document is printed in both cases.
- `clock_behind`: the latest CRL is dated more than 5 minutes after the clock of this computer. Correct the
  clock. If the CRL was issued while the clock was ahead, `crl --ca <ca>` issues one of now; it has the
  higher number and counts from then on.
- `--plan` shows the same list and writes nothing, not even the entry `cli.plan`. It asks for the
  password of a key it would use. Only the first opening of a database of an older build writes, as with
  every command: it takes over the CRL settings.

### URLs of a CA (BTD-354)

The CRL distribution point, the caIssuers and the OCSP URL that a CA puts into every certificate
it issues (`lib/ca_urls.h`; `db_x509::issue()` does it, so it holds for every channel).

- `ca-urls --ca <ca>` shows them, without a transaction. `--crl-url`, `--ca-issuers-url` and
  `--ocsp-url` (repeatable, at most 4 of a kind) replace the URLs of their kind and leave the
  others alone; an empty value (`--ocsp-url=`) removes that kind, `--clear` all. `init` takes the same three
  options; for another certificate of an existing CA (`--use-key`, same name) a kind not given stays.
  A change is one audit entry `ca.urls` with the old and the new values; the same values
  again write nothing. Issued certificates keep theirs until they are renewed.
- Only `http://`: `http://host[:port]/path/<name>.crl` for a CRL, `.cer` or `.crt` for the
  certificate of the CA, `http://host[:port][/path]` for OCSP; no user, password, query, fragment
  or `..`, at most 512 characters, else `invalid_ca_url`. The last part of the URL is the name of
  the published file: at most 100 letters, digits, `.`, `_`, `-`, no device name of Windows.
  Two CAs with the same file name (case ignored) are refused (`ca_url_in_use`): one file would
  overwrite the other. Two hosts of one CA may serve the same name.
- They belong to the issuer, i.e. name and key: every renewed or imported generation has them, and
  they go with the last one (`object.delete` names them). A new key is a new issuer: it has none
  (warning `ca_urls_not_inherited`), because the old URL serves the CRL of the old key.
- Who wins: an extension of the template or the dialog, for that extension. A renewal takes the
  CA's in place of the predecessor's, also where that one came from a template (warning
  `ca_url_replaced` with the old and the new value); an extension the CA has no URL
  for stays as the predecessor has it, also after the URL was removed from the CA (warning
  `ca_url_kept` with the URL, and `kept_urls` of the audit entry); the AIA is one
  extension and replaced as a whole. A request never: as soon as the CA has any URL,
  CDP, authorityInfoAccess, noRevAvail, freshestCRL and the Netscape URLs of the CSR are not taken (warning
  `csr_extensions_ignored`; `merge` of the audit entry). Without URLs everything is as before.
- A certificate with noRevAvail gets neither CDP nor OCSP (RFC 9608), a self-signed one nothing.
  `sign`, `renew` and `init --parent` warn with `no_cdp` when the certificate has no CDP.
- Storage: one row of `settings`, key `caurl_` and the first 14 hex digits of the issuer id, value
  `{"issuer_id", "crl", "ca_issuers", "ocsp"}`, read from the database for every certificate. A
  damaged row is `ca_urls_invalid`, never "no URLs", and stops the issuance; `ca-urls` with new
  values or `--clear` replaces it. As long as it is there, no other CA gets new file names (the
  name check cannot read it); with several damaged rows clear them first, or run `bootstrap` with
  a file that has the URLs of all of them. A build before BTD-354 that deletes a CA leaves the row; it
  is ignored until the CA is imported again. Like the other settings the row is not signed: who can write
  the database file can change it.

### Files (rules 7, 10, 11)

Every file goes through one helper, `lib/staged_file.h` (`StagedFile`): a temporary file
`.<name>.bxc-tmp-<random>` is created in the target directory with `O_EXCL`, mode 0600 from its
creation for private keys (Windows: a protected DACL with OWNER RIGHTS only; written for
BTD-13, not yet compiled or tested), checked to be owner-only (a file system that ignores the
mode, such as WSL drvfs or vfat, is refused here with `permission_check_failed`, before
anything is stored), written, `fsync`ed; only after the database commit it is
published: without `--force` with `renameat2(RENAME_NOREPLACE)`, or with `link()` and `unlink()`
where the file system rejects that flag (an existing file, also one that appeared meanwhile, is
never replaced: `file_exists`), with `--force` with `rename()`; then the directory is
`fsync`ed and the mode of a key file is checked again: a key file that fails is removed again
and listed as not written (`permission_check_failed` in `publish_failed`). Everything
that can fail before (key unlock, encoding, export password, directory and collision checks,
writing the temporary file) runs before the commit, so a refused file leaves the database
unchanged. A failure of the publish step is `publish_failed`: its detail names the objects that
are stored (id and name) and the files that are missing, and a failure entry `object.export`
follows; export the objects again instead of issuing them twice. A run killed at any point
leaves the target absent or complete (an old file unchanged); at most the hidden temporary file
stays. Public files are not refused for their mode. A file that is not a key file never
holds a PEM private key: it is refused with `write_failed` before anything is stored. The
GUI clipboard format of the database has no influence on any file.

Hardening (BTD-210; POSIX, the Windows branch is BTD-13):

- Publish without `--force` on any file system: before the commit the temporary file is
  renamed to a second temporary name with `RENAME_NOREPLACE` (or, where the flag is rejected,
  linked to one that is removed again). A directory where neither works (vfat or exFAT without
  `RENAME_NOREPLACE`, SMB, FUSE) is refused with `target_filesystem_unsupported`, naming the
  directory, before anything is stored, instead of a stored object without its file.
- The target directory is resolved once (`realpath`) and opened from `/` one component at a
  time with `O_NOFOLLOW`; every later step (create, check, publish, removal, `fsync`) is
  relative to that descriptor. Right before the publish the path must still lead to the same
  directory; one that was renamed or replaced by another directory or a symbolic link meanwhile
  gets nothing: `target_directory_changed` (inside `publish_failed` after the commit). A
  symbolic link in the given path (e.g. a home directory that is a link) is resolved once and is
  fine. The trust-list directory (`StagedDirectory`) likewise works relative to the directory
  above it: the check of the old content, the swap and every removal never follow a link, and the
  target must still be the directory of the check.
- Temporary files are named `.<name>.bxc-tmp-<16 hex>`; a name for which that would exceed 255
  bytes gets `.<prefix of name>-<16 hex of the SHA-256 of name>.bxc-tmp-<16 hex>`. A later run
  removes temporary files of killed runs from its directory: names matching
  `^\..+\.bxc-tmp-[0-9a-f]{16}$`, regular files only, owned by the user of the run and older
  than 10 minutes (a younger one may belong to a run that is still going); the result names
  them in the warning `stale_temp_removed`. A temporary file that cannot be removed after the
  `link()` publish is the warning `temp_file_left` with its path (it holds the file's content,
  for a key file the private key).

Names under `--out`:

- `--layout id` (default, rule 10): `<name>-<id>.<ext>`, the internal name and the database id
  of the object in the file, so two objects with the same CN never meet in one file.
- `--layout certstrap`: `<name>.<ext>` as certstrap writes them, i.e. `<CN>.key`, `<CN>.csr`,
  `<CN>.crt`, `<CN>.crl` (the CRL is named after its CA). An existing file is refused
  (`file_exists`) unless `--force`.
- `<name>`: the internal name (by default the CN); like certstrap, spaces become `_`; any other
  character outside `[A-Za-z0-9._+@-]` and a leading `.` become `_` as well.
- Files: init `key`, `crt`, `crl`; request-cert `key`, `csr`; sign `crt`; crl and revoke the
  CRL. Certificates, requests and CRLs are PEM. The key file is encrypted PKCS#8 (PBES2) with
  `--export-pass`; `--key-unencrypted` writes unencrypted PKCS#8 (as certstrap without a
  passphrase), `--no-key-file` none; without one of the three a command that writes a key
  stops before generating anything (`missing_password` naming `--export-pass`).
- certstrap compatibility is the file names and the PEM content only, not certstrap's CA
  directory structure or its depot; `cli/test/cli_out.cmake` runs a script written for
  certstrap's output unchanged against the files (`certstrap-script.log` in its work directory).

### Export (rule 9)

| `--format` | certificate | key | request | crl |
|---|---|---|---|---|
| `pem` | `.crt` | public key `.pub.pem` | `.csr` | `.crl` |
| `der` | `.der` | public key `.pub.der` | `.csr.der` | `.crl.der` |
| `chain` | `.chain.pem`, the chain up to the root | - | - | - |
| `p12` | `.p12`: certificate, key and chain, AES-256-CBC with PBKDF2 and an SHA-256 MAC (BTD-52) | - | - | - |
| `pkcs8` | its private key | `.key`, encrypted PKCS#8 with PBES2 | - | - |

Encrypted formats take their password from `--export-pass` only; without it the export fails
with `missing_password` and writes no file. Legacy only on request: `--pkcs12-algorithm
<name>` (e.g. `PBE-SHA1-3DES`, audited with `legacy`), `--key-unencrypted` (unencrypted
PKCS#8), `--legacy-key-pem` (OpenSSL traditional PEM with RFC 1423 encryption, PKCS#1 for RSA).
`--pkcs12-mac hmac-sha256|pbmac1` selects the PKCS#12 MAC (PBMAC1, RFC 9579, is read by
OpenSSL 3.4 and newer, not by Windows, Java, older OpenSSL and many devices) and
`--pkcs12-iterations <n>` the PBKDF2 count of encryption and MAC, 2048 to 10000000 (default: the
setting `pkcs12_iterations`, 2048); both only with `--format p12` (`conflicting_options`) and not
with a legacy algorithm (`invalid_pkcs12_mac`, `invalid_pkcs12_iterations`). The result names
`pkcs12_algorithm`, `pkcs12_mac` and `pkcs12_iterations` as written, like the audit entry.
`--mldsa-key-format both|seed|expanded` selects the RFC 9881 encoding of an ML-DSA private key
(`ExportSpec::privateKeyFormat`); the result (`files[].ml_dsa_encoding`) and the audit entry
`key.export_private` name it; on another key it is `format_not_applicable`. To check the stored
encoding, read the first byte of the RFC 9881 `ML-DSA-PrivateKey` inside the decrypted PKCS#8:
`0x80` seed, `0x04` expanded, `0x30` both. `openssl pkcs8` and `openssl pkey` are no proof:
they decode the key and encode it again, so a seed-only key comes back as both.
`misc/mldsa-key-encoding.sh <file> [<password variable>]` decrypts PBES2 without decoding the
key and prints the encoding as JSON (password from `EXPORT_PASS` by default). `--plan` runs the
option checks of the export service (`db_base::checkExportSpec()`: format, PKCS#12 algorithm,
ML-DSA key format) and reports the error of the real run (BTD-211). Every export writes
`object.export`, a private key also `key.export_private`. `--type` selects the object kind when
a name is used by more than one.

### Trust lists

Decision (user, 2026-10-27; recorded in BTD-42): the OPC UA directory layout is the trust list
format for OT devices, but targets are not only OPC UA devices, so the format is selected per
target: `--target-format opcua-dir` (default), `pem-bundle`, `der-files`. SCALANCE XB208 has no
trust-list management (IDIAL research), device leaf packages are BTD-66.

- Content: the given CAs are trusted; their chains up to the root and `--issuer-ca` are issuers
  (only for chain building, OPC 10000-12 7.8.2). Every CA comes with its latest CRL. `--leaf`
  adds trusted leaf certificates (peers) after them, role `trusted` in the manifest. One export is meant for one hierarchy; CAs of several roots
  share the same `trusted/` and `issuer/` directories.
- The trust list owns `--out`: it must be empty or hold exactly an earlier trust list, i.e. a
  `manifest.json` with the schema `urn:bxc-pki:schema:trust-list-manifest:v1` and nothing but
  the files it lists and their directories (replaced only with `--force`, else `file_exists`).
  Anything else, e.g. a web app with its own `manifest.json` or an extra file in `trusted/`, is
  refused (`invalid_output`) and not touched, and so is a mount point. The files are staged in
  a hidden sibling `.<dir>.bxc-tmp-<random>`; after the database commit the target is checked
  again and swapped in as a whole (`renameat2` `RENAME_EXCHANGE`; without it two renames). Of
  the old content only the entries found by that check are removed; files that appeared later
  stay in the old directory, which keeps its temporary name (warning `cleanup_incomplete`). A
  device sees the old or the new list, never a mix, and no file of an earlier export stays.
- `opcua-dir`: `trusted/certs/<name>-<id>.der`, `trusted/crl/<CA>-<CA id>.crl` (DER; named after
  the CA, so a new CRL replaces the old one),
  `issuer/certs/`, `issuer/crl/`, leaves in `trusted/certs/` as trusted peers (BTD-211; they
  were in `own/certs/` before, which OPC 10000-12 7.8.2 keeps for the application's own
  certificate; no device used that layout yet, and no option writes `own/`). `pem-bundle`: `trustlist.pem` with
  all CA certificates, then all CRLs (leaves in `leaves.pem`). `der-files`: one DER file per
  certificate (`.der`) and CRL (`.crl`).
- `manifest.json` (`urn:bxc-pki:schema:trust-list-manifest:v1`) lists every entry with
  `position`, `kind`, `role`, `path`, `name`, `object_id`, `der_size`, `sha256` and for CRLs
  number and times: CA certificates first, then CRLs, then leaves (OPC UA push order: the trust
  list before CreateSigningRequest and UpdateCertificate).
- CRL freshness: a missing CRL or one past its re-issue point is renewed with the CA key; with
  `--no-reissue` (or a CA without private key) an expired CRL is `crl_expired`, one past its
  re-issue point `crl_reissue_due`, a missing one `crl_missing`; `--allow-stale-crl` exports
  them with a warning (an S7 refuses the whole trust list for one expired CRL).
  `--force` only replaces the files; a routine re-export needs it and keeps the CRL check.
- Budgets: per CRL (`--crl-size-budget`, else the CA's setting, default 4096) and for the whole
  list (`--trust-list-budget`, default 65535; the size is the sum of the DER sizes of the CA
  certificates, CRLs and leaves, in every target format; BTD-211). `--on-budget-exceeded warning` (default) exports and warns,
  `error` refuses (`budget_exceeded`) and writes nothing. The result reports every size and the
  remaining validity of every CRL.
- One audit entry `trustlist.export` (object type `object`) with `format`, `file` (the
  directory), `count`, `der_size`, `trust_list_budget`, `name` (the trusted CAs) and `warning`;
  a refusal is the same action with result `failure`.

Extension point: a device-specific layout is one more `TrustListFormat` in
`trustListFormats()` (`export.cpp`): a name, a description, its default budget action and a
`layout()` function that maps the content (CA certificates, CRLs and leaves in manifest order,
each with DER and PEM) to files. Content, CRL checks, budgets, manifest and audit stay the same
for every format, so the existing formats do not change.

### Audit (part 2)

New actions: `ca.crl_settings`, `trustlist.export`. New parameters (allow-list in
`lib/audit.cpp`): `crl_validity`, `reissue_fraction`, `size_budget`, `settings_from`, `discarded_settings` (ca.crl_settings),
`trigger` (crl.generate), `trust_list_budget` (trustlist.export). The other entries are those
of the services (`certificate.revoke`, `crl.generate`, `object.export`, `key.export_private`).

### Error codes (part 2)

`invalid_reason`, `invalid_fingerprint`, `wrong_issuer` (revoke); `file_exists`,
`invalid_output`, `write_failed`, `permission_check_failed`, `publish_failed` (files);
`format_not_applicable` (export format for the object), `crl_missing`, `crl_expired`,
`crl_reissue_due`, `budget_exceeded` (trust lists); from the services `unknown_serial`,
`already_revoked`, `self_signed`, `unknown_issuer`, `missing_password` (also for an empty
export password, PKCS#12 included; `--interactive` asks for a new password twice,
`wrong_password` for an export when the entries differ).

## Renewal (BTD-56)

- `renew [<certificate>]`: the certificate is chosen as by `revoke` (a reference, `--serial`
  with `--ca`, `--fingerprint`; the same usage errors). Subject, every extension and the issuer
  are the predecessor's (`db_x509::renew()`, the service function the renewal dialog uses too);
  the serial is new (rule 2). The validity options are those of `sign`; without them the new
  certificate has the period of the predecessor, from now, capped at the issuer chain (rule 6).
- `--rekey` makes a new key of the predecessor's key type, or of `--key`; `--use-key` takes a key
  of the database. A new key gets its own subject key identifier (and, self-signed, authority
  key identifier); all other extensions are copied as they are.
- A predecessor revoked for keyCompromise, cACompromise or aACompromise is never renewed with its
  own key (`key_compromised`);
  with a new key the result carries the warning `predecessor_key_compromised`. While a row of the
  revocations table cannot be read no certificate is renewed with its own key (`database_damaged`,
  see `doc/audit-checkpoints.md`).
- A command that signs is refused while a table it signs from is damaged or the database has a
  trigger (`database_index_damaged`, `database_index_unchecked`, BTD-372); the opening repairs a
  damaged index where it can and warns `database_reindexed`. See `doc/audit-checkpoints.md`.
- Only a certificate whose signature verifies with the key of its issuer is renewed or re-keyed
  (`signature_not_verified`, BTD-344). One that cannot be checked (signature that is no valid
  encoding, algorithm this build has disabled or cannot compute) stays listed under the issuer it
  names but is never renewed. With a signature OID that OpenSSL does not know at all it gets no
  issuer (`unknown_issuer`). The same holds for the renewal dialog.
- The profiles and policies assigned to a CA are the issuer's: every CA certificate with its name
  and key has all of them, so a renewed or imported generation keeps them; where generations
  differ, all assignments count (every policy applies). Unassigning removes them from all. A
  re-key of a CA copies them to the new CA (`profile.assign`, `policy.assign`). The uniqueness
  rule of scope `issuer` counts the certificates of all generations, too. A new key is a new
  issuer: the rule does not count what the old key signed. A profile assigned to any generation
  is allowed on all of them; `unassign` takes it from all. A re-key leaves a profile without a
  signature for the new key type behind (warning `profile_not_inherited`, a failed
  `profile.assign` in the audit log); policies are always copied.
- A policy document has the members and values of `schemas/policy.schema.json` of bxc-pki, no others:
  a misspelled member, a wrong type or a value without a normal form is refused with `invalid_policy`,
  which names the member (BTD-347). A stored policy with such a mistake (an earlier build took it)
  blocks every issuance it applies to, also when only the `description` is missing. The database
  opens as before; `bootstrap` reports the mistake of a policy its file names (also
  with `--plan`), `bootstrap` with the corrected document (same id) replaces the policy, without the
  id in `policies` of the CA it takes back an assignment it made.
- A profile document has the members, values and combinations of `schemas/profile.schema.json` of
  bxc-pki, no others: a mistake is refused with `invalid_profile`, which names the path of the member
  (`san.uri.count`), also as `rule` (BTD-374). A profile stored with such a mistake (an earlier build
  took it) issues nothing until it is corrected: `sign --profile`, `renew` of a certificate issued
  under it and the assignment to a CA are refused. The way out is `bootstrap` with the corrected
  document (same id); it is stored as a new version, also for a retired profile, which is in use
  again then. A certificate issued under the faulty version is renewed after that with the warning
  `profile_version_faulty` (audit: `warning`, `profile_fault`), because its names and extensions are
  copied from a certificate issued without the rule. `bootstrap` only warns (`invalid_profile`) when
  `issued_with` names such a stored profile.
- Name rules compare the normal form of a name, the same for `deny` and `allow` (`lib/name_form.h`):
  hosts as lower-case A-labels, URIs without the default port, IPv4-mapped addresses as IPv4. A name
  with rules but no normal form (line break, NUL, backslash, space in a host, encoded letters, slash,
  colon, `?` or `#`) is refused with `policy_name_not_allowed`. `deny` ignores the case and compatibility
  characters (full-width letters) of DN values, mailboxes and URIs, `allow` takes them as written:
  the `pattern` of an `allow` rule lists the wanted characters (`[0-9]+`, not `[^x]+`). A
  `prefix` of `deny` matches every continuation, one of `allow` ends at a boundary; one that names a
  port ends with this port. With a `deny` rule for hosts a URI other than a URN that shows no
  host (`sip:`, `mailto:`, `tag:`) is refused. Names of a type the policy has no rules for are not judged: `dns` rules do not
  look at the CN.
- A `pattern` is a regular expression that ECMA-262 and PCRE2 read alike: no inline option (`(?i)`),
  Unicode or POSIX class (`\p{L}`, `[[:alpha:]]`), back reference, look-behind or possessive quantifier.
- The issuer of a renewal is the newest CA certificate with the issuer's name and key that is
  valid now, also when the certificate names an older or a deleted generation. A certificate
  that names itself and verifies with its own key is renewed as self-signed.
- An authority key identifier with issuer and serial names the certificate that signs now, for a
  self-signed certificate the new one. The digest is the default of the signing key or `--hash`
  (dialog: the digest box); the digest of the old certificate is not taken over.
- The issuer checks, the profile and the policies of `sign` apply: a predecessor issued under a
  stored profile is renewed under that profile version again (OPC UA chain rules included).
- The predecessor stays; revoking it is `bxc-pki revoke`. The audit entry is `certificate.renew`
  (the parameters of `certificate.issue` plus `predecessor_id`, `predecessor_serial`, `rekey`);
  the link is kept in the table `renewals` (`bxc_schema` 5). The CRL of the CA is re-issued when
  it is due (rule 7), as by `sign`.
## Bootstrap (BTD-166, Phase 2)

```
bxc-pki bootstrap --file lab.json [--db <db>] [--password <source>] [--plan]
```

One JSON file (bxc-pki `schemas/bootstrap.schema.json`, `urn:bxc-pki:schema:bootstrap:v1`)
describes the PKI; `bootstrap` sets up its `database`, `cas`, `profiles`, `policies` and
`enrollment` in ONE transaction (all or nothing) and is idempotent (bxc-pki PLAN.md 8.2).

- **Reader** (`bootstrap_reader.cpp`): a strict typed reader, no schema library. The members
  of this phase are checked as the schema checks them (types, enums, patterns, required and
  unknown members, `additionalProperties`/`unevaluatedProperties` false, the two `oneOf` of a
  CA: `cn` or `dn`, `validity` or `not_after`); the patterns are the schema's, written for PCRE
  (`$` as `\z`). Every error is `invalid_bootstrap_file` with the JSON pointer in front of the
  detail (`/cas/2/key: 'rsa-1024' is not one of ...`; `/` is the whole file). Values the schema
  takes but the fork refuses get their own code at the pointer: a CRL validity that is no whole
  number of days of at least P1D (`invalid_validity`, `CrlPolicy::validityError()`, BTD-211), a
  fraction of a second in a timestamp (`invalid_value`), a CRL distribution point that is no
  strict URI (`invalid_uri`). Bootstrap checks of the file: CA ids unique, every `parent` a CA
  of the file, no cycle; CAs are set up parents first. `server` and `roles` (Phase 3, BTD-160),
  `ocsp`, `publishers`, `rollover` and `"parent": "external"` (with every CA
  below it) are Phase 4 or later: they are checked for their type only and listed in
  `bootstrap.skipped`, never an error, so one `lab.json` works across phases. The bxc-pki side
  cross-checks the reader against the real schema (`bootstrap --plan` against check-jsonschema);
  the invalid samples of later-phase elements pass the reader by design.
- **Profiles and policies**: an entry is a path relative to the bootstrap file (a `.json` file,
  or a directory ending in `/` whose `*.json` files are taken in name order) or an inline object
  with `id`; a missing file is `invalid_bootstrap_file` at the entry. They are stored through
  the profile store of BTD-167 (`ProfileStore::create`; a stored document that differs, or is
  retired, becomes a new version with `ProfileStore::update`; an equal one is kept).
- **Profiles and policies of a CA**: `profiles` and `policies` (arrays of unique ids) are
  assigned to the CA (`ProfileStore::assign` of BTD-167: the profiles the CA may issue with,
  the name policies every issuance under the CA is checked against); the assignment of a
  profile refuses one without a signature for the CA's key (`profile_signature_mismatch`).
  `issued_with` (one id) names the profile the CA's own certificate is issued with. Every id
  must name a profile (`issued_with`, `profiles`) or a policy (`policies`) of the file or of the
  database; otherwise `unknown_reference` at the pointer of the id (`/cas/1/profiles/0: there
  is no profile 'x' in the file or the database`). A profile or policy in `profiles` or
  `policies` that exists only in the database and is retired is refused with
  `document_retired`, the code of `ProfileStore::assign` (BTD-232): a retired document never
  takes effect. A retired document that the file defines is stored as a new version first and
  stays assignable; `issued_with` may name a retired profile, since it only records how the
  CA was issued. `issued_with` is recorded and compared, not
  applied: the certificate is made from the CA's own members (key, subject, validity,
  `path_len`, `name_constraints`, `key_usage`, the parent's CDP), and bootstrap does not run
  the profile over it, because a CA profile cannot carry name constraints or a CDP, caps the
  validity (`validity.max`) and wants a CSR or a server key of its own, so applying it would
  override or refuse the values of the file. What it does: the id must exist, it is stored in
  the definition of the CA (mapping row, `definition_sha256`) and shown in the result
  (`issued_with`), and a different `issued_with` for an existing CA is `bootstrap_conflict`,
  like every member the certificate was made from. It is also compared with the CA definition
  (BTD-233; `Profile::caMismatches()`): a profile with `basic_constraints.ca` false, a fixed
  `basic_constraints.path_len` other than the CA's `path_len`, `key_types` without the CA's
  `key`, or a `validity.max` shorter than the CA's validity (from `not_before` or now to
  `not_after` or `validity`, default P10Y for a root and P5Y below) gives one warning
  `issued_with_mismatch` per member at the pointer
  (`/cas/1/issued_with: the profile 'tls-server' issues no CA certificates (basic_constraints.ca
  false) (basic_constraints.ca)`), in the real run and in `--plan`. A warning, not an error:
  the profile is not applied, so the certificate is the same either way. What it does not do:
  it does not check the issued certificate against the profile, it records no profile version for the CA certificate
  (`issued_profiles`) and it does not assign the profile to the CA or its parent.
- **CAs**: init's code path (`createCa()` in `commands.cpp`) with the file's values: key type
  (the vocabulary of `--key`), subject from `cn` plus `subject` (order C, ST, L, O, OU, CN) or
  `dn` (RFC 4514 string or RDN list, order and multi-valued RDNs kept), `parent`, `hash`,
  `validity`/`not_before`/`not_after`, `path_len` (only when given, rule 1), `name_constraints`
  (critical by default; CIDR becomes address/mask), `key_usage` (`contentCommitment` is
  `nonRepudiation`; default keyCertSign and cRLSign). `crl.distribution_points`, `aia.ca_issuers`
  and `aia.ocsp` are stored as the URLs of the CA (URLs of a CA above, the same rules; BTD-354; the names are checked for the state after the run, so
  a file name can move from one CA of the file to another), so
  its sub CAs and every later certificate have them; a kind the file does not name stays as it
  is, `[]` removes it. The CRL settings (`crl`, with the defaults of
  `CrlPolicy` for missing values) are always stored through `CrlPolicy::store()` (settings
  row, crlDays, `ca.crl_settings`), and every CA issues its empty CRL (rule 7). `key_password`
  gives the CA key a password of its own (XCA "own password"); it also unlocks the key when the
  CA signs a child. `rsa_padding: pss` is valid in the schema but `not_supported` for every CA
  in this build (the signing service has no RSASSA-PSS; BTD-234). A CA
  whose parent (or a CA above) forbids it by `path_len` is `path_length_exceeded`.
- **Idempotency**: the settings row `bootstrap_<10 hex digits>` maps a bootstrap id to its
  object (`settings.key_` is CHAR(20), so the key is the first 10 hex digits of
  SHA-256(`<kind>:<id>`); the value names kind and id, a collision is `bootstrap_conflict`).
  The row of a CA holds the item id, its name, the definition it was made from and the SHA-256
  of that definition; the row of a profile or policy its name and version. A second run keeps
  every object and writes only `bootstrap.apply`. A CA whose definition differs in `key`, `cn`,
  `subject`, `dn`, `parent`, `path_len`, `name_constraints`, `key_usage`, `hash`, `rsa_padding`,
  `validity`, `not_before`, `not_after`, `key_password` or
  `issued_with` is `bootstrap_conflict` naming the pointer, the bootstrap id and the member, and
  nothing of the run is written; changed CRL settings (`CrlPolicy::store`), changed URLs and
  changed `profiles` or `policies` are updates. A sub CA whose newest certificate has other URLs
  than its parent gives now is kept and named by the warning `ca_url_outdated`, on every run until
  it is renewed; one with a URL its parent has no value for by `ca_url_kept`, on every run, because a
  renewal keeps it. The row of a CA also lists the profiles and policies
  the file assigns: an update assigns the ids the CA lacks and takes back (`unassign`) the ids
  an earlier run assigned and the file no longer lists; an assignment made outside bootstrap
  stays. A row whose CA is gone is `bootstrap_conflict` too.
- **Secrets**: every secret field of the file is a reference (`env:`, `file:` or `op://`); a
  literal is `invalid_bootstrap_file` at its pointer and never shown, also in elements of later
  phases. Before the database is opened the real run reads every reference it uses (the
  database password, `key_password` of the CAs and the secrets of the registrations it sets up) through the BTD-30 sources: an
  unreadable one is `missing_password` at its pointer, an `op://` reference
  `unresolved_secret_reference` naming the field and the route (`op run` or `op inject` into
  an `env:` reference); the fork contains no 1Password code (`cli_bootstrap_errors` checks the
  link dependencies). SQLite: `database.password` is the database password; PostgreSQL and
  MariaDB: `password` is the server's (`--sqlpass` replaces it), `key_password` the database
  password (not tested: no database server in the build container). `--db` replaces the
  file's database, `--password` its password.
- **--plan**: reads no secret, opens an existing database without its password (public
  objects and settings rows; a missing database is not created) and writes nothing, not even
  `cli.plan`; closing it runs no `VACUUM`, because XCA vacuums only after a run that
  committed a write (BTD-225): the file stays byte-identical. This differs on purpose from the
  `--plan` of the other commands, which add one `cli.plan` entry: BTD-166 asks for a plan
  that leaves the file hash unchanged and needs no password source, and a missing database
  is not created. An entry written without the password would be unsigned, and repeated
  plans would grow the unsigned tail past the checkpoint interval (BTD-110), so that the next
  writer fails with `audit_checkpoint_missing`. It lists every object as create, keep, update, remove, skip
  or error (an error of one object, e.g. `bootstrap_conflict` or `not_supported`, is an entry
  with `error`, exit code 0; an error of the file ends the plan as in the real run) and under
  `unchecked` every check it could not do: the secret references, the private keys and
  passwords of existing CAs, key generation, signatures, the issuance checks of new CAs and the
  secrets of the registrations.
- **Audit**: `bootstrap.apply` (object type `database`) is the first entry of the run's
  transaction, on an empty database seq 1 (a new database writes no entry before it), with
  `file_sha256`, `schema`, `created`, `kept`, `updated`, `removed`, `skipped`; the entries of every object
  follow (`profile.create`, `policy.create`, `key.generate`, `certificate.issue`,
  `ca.crl_settings`, `crl.generate`, `profile.assign`, ...). Any error rolls the run back; the
  failure entries of the service calls are written again after the rollback, followed by
  `bootstrap.apply` with result `failure` and the error code (not for an error of the file or
  of a secret, which comes before the database is opened).
- **Result**: the cli-result with `command` `bootstrap`, `objects` (key, certificate and CRL
  of every new CA), `crls` (the empty CRLs) and the member `bootstrap`:

```json
{"file": "lab.json", "file_sha256": "<hex>", "schema": "urn:bxc-pki:schema:bootstrap:v1",
 "database": "/data/bxc-pki.xdb",
 "counts": {"created": 14, "kept": 0, "updated": 0, "removed": 0, "skipped": 5, "errors": 0},
 "entries": [
  {"kind": "profile", "bootstrap_id": "root-ca", "pointer": "/profiles/0", "action": "create",
   "type": "profile", "name": "root-ca", "source": "profiles/root-ca.json", "version": 1},
  {"kind": "ca", "bootstrap_id": "ot-rsa-root", "pointer": "/cas/0", "action": "create",
   "type": "certificate", "id": 3, "name": "BxC OT RSA Root CA", "key_type": "rsa-4096",
   "serial": "...", "fingerprint": "AB:...", "issuer": "CN=BxC OT RSA Root CA,...",
   "subject": "CN=...", "issuer_bootstrap_id": null, "issued_with": "root-ca",
   "profiles": ["issuing-ca"], "policies": [],
   "not_before": "...", "not_after": "...", "crl_id": 4, "crl_number": 1,
   "next_update": "...", "definition_sha256": "<hex>"},
  {"kind": "enrollment", "bootstrap_id": "est:opcua-server", "pointer": "/enrollment/0",
   "action": "create", "type": "enrollment", "protocol": "est", "name": "opcua-server",
   "enabled": true, "ca": "ot-rsa-issuing", "profile": "tls-server"},
  {"kind": "registration", "bootstrap_id": "est:opcua-server/idial",
   "pointer": "/enrollment/0/registrations/0", "action": "create", "type": "registration",
   "protocol": "est", "alias": "opcua-server", "name": "idial", "id": 1, "uses": 0,
   "not_after": null}],
 "skipped": [{"element": "/server", "reason": "the server TLS of xca-server comes in Phase 3 (BTD-160)"}],
 "unchecked": [{"object": "ca:ot-rsa-root", "check": "..."}]}
```

  `action` is create, keep, update (with `changed`: `crl`, `distribution_points`, `aia`, `profiles`, `policies`, `document`,
  `retired`; for an alias and a registration below), remove, skip (with `reason`) or, with `--plan`, error (with `error`: `code`, `detail`; also entries of
  kind `secret` for an `op://` reference). `bootstrap_id` of a registration is not unique: an alias
  can have several of one name; `id` is. With `--plan` a new CA has `id`, `serial`,
  `fingerprint`, `issuer`, `crl_*` and `next_update` null; `unchecked` is present only with
  `--plan`. With `--text` the result is printed for people: the objects written, the counts,
  one line per object with kind, bootstrap id, action and database id (the item id of a CA,
  the id of a registration, the version of a profile or policy, `-` while there is none), `changed`, the reason of a skip
  or the error of an entry, then the skipped elements and, with `--plan`, the unchecked steps:

```
bootstrap lab.json: created 14, kept 0, updated 0, removed 0, skipped 5, errors 0
profile root-ca: create, version -
ca ot-rsa-root: create, id -
ca ot-p256-issuing: update, id 9 (changed: profiles, policies)
skipped /server: the server TLS of xca-server comes in Phase 3 (BTD-160)
unchecked database: '/data/lab.xdb' does not exist: every object would be created, ...
```
- **Warning codes**: `issued_with_mismatch`, `ca_url_outdated` and `ca_url_kept` (above), `no_cdp` for each CA
  without `crl.distribution_points`, `ca_urls_invalid` and `crl_settings_invalid` for a damaged row that the values of the
  file replace, those of Enrollment below, besides the warnings of every command.
- **Error codes**: `invalid_bootstrap_file`, `bootstrap_conflict`,
  `unresolved_secret_reference`; from the checks above `invalid_validity`, `invalid_value`,
  `invalid_subject`, `ca_url_in_use`, `ca_urls_invalid`, `crl_settings_invalid`, `missing_password`, `unknown_reference`,
  `document_retired`, `path_length_exceeded`, `not_supported`, `invalid_profile`, `invalid_policy`, and the codes of
  the services, each with the pointer of the object in front of the detail. A subject that
  `parseDn()` refuses names the pointer of its member (`/cas/2/dn`, `/cas/2/cn`, or
  `/cas/2/subject` for an attribute of `subject`): `/cas/2/subject: 'CN=R,O=' is no RFC 4514
  distinguished name: the value of O is empty`; on the command line the source is the option
  (`--subject 'CN=x,C=DEU' is no RFC 4514 distinguished name: ...`).

### Enrollment (BTD-356)

`enrollment` lists the access points for devices, one entry per EST label or CMP path. An entry
(an **alias**) names the CA, or one CA per key type, the profile and how a client logs in; its
`registrations` say who may ask for which certificate. xca-server does not serve EST and CMP yet
(BTD-360, BTD-361); what bootstrap stores is what they will use.

```json
"enrollment": [
  {"protocol": "est", "label": "opcua-server", "profile": "opcua-server", "auth": "basic",
   "ca": {"rsa": "ot-rsa-issuing", "ec-p256": "ot-p256-issuing"},
   "registrations": [
     {"name": "plc12", "secret": "env:PLC12_SECRET", "application_uri": "urn:bxc:lab:plc12",
      "allowed_names": ["plc12.lab.example.org", "192.0.2.12"], "validity": "P30D",
      "reusable": false},
     {"name": "gateway", "secret": "file:/run/secrets/gateway", "reusable": true,
      "application_uri": {"pattern": "urn:bxc:lab:*"}, "allowed_names": ["*.lab.example.org"]}]}]
```

| Member of an entry | Meaning |
|---|---|
| `protocol`, `label` | `est` or `cmp`; the label is unique per protocol |
| `enabled` | default true |
| `ca` | id of a CA of this file, or an object from key type (`rsa`, `ec-p256`, `ec-p384`, `brainpool`, `ed25519` or an OPC UA CertificateType) to such an id |
| `profile` | signs requests (`key_source` csr) and is assigned to every CA of the entry |
| `auth` | EST: `basic`, `tls-client-cert`; CMP: `pbm` |
| `min_secret_length` | characters a secret needs: default 16, at least 12 |
| `repeat_window` | how long a repeated request gets the certificate already issued: default `PT10M` |
| `path_alias` | CMP: another path of the same access point, not one of xca-server (`/v1`, `/crl`, `/ca`, `/ocsp`, `/.well-known`) |
| `pbm` | CMP: `owf` (sha1, sha256), `mac` (hmac-sha1, hmac-sha256), `iterations_min` and `iterations_max` within 500 to 100000, `salt_min` from 16 |
| `trusted_client_cas` | stored, without effect yet (warning `trusted_client_cas_unused`) |

| Member of a registration | Meaning |
|---|---|
| `name`, `secret` | the login; the name has at most 255 bytes, for EST no colon; the secret is a reference like every other. Several registrations of an entry can have one name, they then have one secret |
| `application_uri` | the URI, or `{"pattern": "urn:bxc:lab:*"}`: `*` stands for one or more letters, digits, `.`, `_`, `-` or `~`; no regular expression |
| `allowed_names` | host names, IP addresses and mailboxes the request may have. `*` is one label of a host or one number of an IPv4 address, `192.0.2.0/24` a network. Missing: the `allow` rules of the CA's policies decide, and without one every such name is refused; `[]`: none |
| `organization`, `user`, `https_host` | compared with the request under every profile, and put into the certificate where the profile takes them from the registration |
| `profile` | in place of that of the entry |
| `reusable` | default true; false: for one certificate only. A device that renews with its login needs true |
| `validity` | how long after its creation the registration can be used; missing: no end |

**Generate the secrets**, for example with `openssl rand -base64 24`: bootstrap can check their
length, not whether they can be guessed. They are stored encrypted under the database password.

**Very broad patterns.** `*` as a host, `0.0.0.0/0` and `::/0` are accepted, with the warning
`registration_pattern_broad` in every run and with `--plan`; it names the alias, the registration
and the pattern. The audit entry of the registration has them in `broad_patterns`. Whoever has the
secret of such a registration gets a certificate for every name of that kind.

**Names are compared strictly, the CN too.** A CN that has the form of a host name or an IP address
must be covered like a name of the SAN. A CN with a space at its edge, or `010.0.0.1`, which some
programs read as `10.0.0.1` and others as `8.0.0.1`, is covered by no pattern. The client gets
`san_not_registered`.

What a second run does with the stored rows:

| In the file | What happens |
|---|---|
| the same | `keep` |
| other values of an entry | `update` of the alias |
| other `allowed_names`, `organization`, `reusable` or `validity` | `update` in place: the use count stays, `validity` still counts from the first creation |
| another secret | the old registration is removed, a new one made, not used yet |
| another `name`, `application_uri`, `user`, `https_host` or `profile` | the same: another registration |
| a registration is gone | `remove` |
| it comes back with its old secret | `update` (`changed`: `retired`): it is the old one, with its use count and its creation time. Warning `registration_used` or `registration_expired` if it cannot be used any more; a new secret makes a new registration |
| an entry is gone | `remove`: the alias is disabled, its registrations are removed |
| an entry is skipped | the alias is disabled if it was stored, its registrations stay |
| no member `enrollment` | nothing is touched; `"enrollment": []` removes everything |

- **Skipped** with a reason: `approval` `manual`, `auth` `pbmac1` and `signature`, `eku_default`, and
  an entry with a CA that is skipped.
- **Refused:** a CA whose key has a password of its own (`key_password_required`) or is on a token
  (`key_on_token`): nobody types it in xca-server. A CA whose private key is missing
  (`no_private_key`). A profile that is not assigned to a CA of the
  entry once the file is applied (`profile_not_assigned`) or makes the key itself
  (`profile_key_source`). A registration without a value its profile needs
  (`profile_registration_missing`, `profile_registration_uri`), with one that no request could
  fit (`profile_registration_invalid`), with a short secret (`registration_secret_too_short`)
  or one that is not UTF-8 (`registration_secret_invalid`).
- **Warnings** besides those above: `registration_overlap` (one request can fit two registrations of
  one name; it is refused then with `registration_ambiguous`; two that differ in `user`,
  `organization` or `https_host` are not named, although a request without a CN or an O, or with
  both hosts, fits both), `profile_option_unused` (the
  profile puts the value into no certificate), `no_first_certificate` (`tls-client-cert` only
  renews).
- **--plan** reads no secret. It cannot tell that only a secret changed, nor that a removed
  registration would come back; `unchecked` says so for each registration. The registrations of an
  entry with an error are not looked at until it is corrected.
- **Removing a registration does not stop renewals with a certificate already issued. Revoking the
  certificate does.** Renewals also stop when the alias is disabled or removed, or when the last
  registration with the profile of that certificate is gone and the alias has another profile.
- **A row changed without the password** (SQL) is never used. The next run writes the values and the
  secret of the file into it (`changed`: `secret_unreadable`). If the change concerns `name`,
  `application_uri`, `user`, `https_host` or `profile`, it is another registration: the row is
  removed and a new one made, not used yet. Not protected are the use count,
  the creation time and the deletion of rows, nor is a whole older copy of a row recognized.
- **A password changed by another program** (XCA, a build before `bxc_schema` 7) leaves the key of
  the secrets behind; it can also be missing or damaged. Then every login is refused with `enrollment_unavailable`. The next run
  replaces the key and stores the secrets of the file again (warning `enrollment_key_replaced`,
  audit entry `enrollment.key_replace`). Whether a removed registration had the same secret is
  then unknown: it comes back with its use count (`registration_secret_unknown`). If there are other
  rows of this registration that can be read or are in use, the old one stays removed, and the same
  warning says that a one-time registration may be used once more. A new secret is safe in both
  cases.
- **A restored backup** does not know the requests and messages seen since: a one-time registration
  used after the backup can be used again.
- Audit: `enrollment.alias_create`, `enrollment.alias_update`, `enrollment.alias_remove`,
  `enrollment.registration_create`, `enrollment.registration_update`,
  `enrollment.registration_remove`, with alias, id, name and the changed members.

## mtc-verify (BTD-337, experimental)

Offline verification of Merkle Tree Certificates, `draft-ietf-plants-merkle-tree-certs-09`
section 7.2. No database, no network.

```
bxc-pki mtc-verify --ca <file> [--at <RFC 3339 time>] [--text] <certificate>...
```

`--ca` is the MTC CA certificate; naming it makes it trusted. The result has **no transparency**:
only the CA cosignature is required, other cosigners are ignored, and no trusted subtrees are
configured, so a landmark-relative certificate does not verify.

| Exit | Meaning | stdout |
|---|---|---|
| 0 | every certificate is valid | result document (`urn:bxc-pki:schema:mtc-verify:v1`) |
| 1 | at least one certificate is invalid | result document |
| 2 | no `--ca`, bad `--at`, no file, a file that cannot be read, a refused `--ca` | nothing; error object on stderr |

A file is DER or PEM; in a PEM file only `CERTIFICATE` blocks count, and a file holds one
certificate. `reason` of an invalid certificate is the first check that failed:

- `proof_malformed`: the MTCProof does not decode, or its inclusion proof cannot be evaluated
  (invalid subtree, index outside the subtree, wrong number of hashes); `detail` says which.
- `signature_invalid`: the proof evaluates, but the CA cosignature does not verify over the
  resulting subtree hash. This includes a signature made with a timestamp or for another log: an
  MTCProof carries neither value.

Accepted CA cosigner algorithms: ML-DSA-44/65/87, ECDSA P-256 with SHA-256, ECDSA P-384 with
SHA-384, Ed25519. The log number and the issuer are checked before the serial range (steps 5 and
6 of section 7.2 before step 4): a range belongs to one CA, and log number 0 is always below it.

Not checked, listed in `not_checked`: revocation, trusted subtrees, external cosigners, the
signature of the CA certificate, names, key usage of the end entity.

A valid certificate has more than one valid encoding (draft-09, "Certificate Malleability"), so
**its fingerprint does not identify it**; use the TBSCertificate or `leaf_hash`. No check covers:

- the cosignatures of cosigners other than the CA, ID and signature: they can be changed, added
  or removed (section 7.2 step 12, unrecognised cosigners are ignored);
- with an ECDSA CA key, the CA signature (r, s) has the second form (r, n - s).

Of the CA certificate, which is trusted as named, only what `--ca` requires and the result rests
on is read: its signature, serial number, issuer and unread non-critical extensions can change.

## Tests

`ctest -L cli` (build container, `deploy/build/linux/dev.py test -L cli` in bxc-pki): the
scripts in `cli/test/` run the binary against fresh databases; each keeps a `transcript.log`
of every call in its work directory under the build tree. `cli_fixture` is a test helper that
creates what the command line cannot (templates with a custom EKU, a key with a password of
its own, many revocations for a large CRL). Part 2: `cli_revoke`, `cli_crl`, `cli_crl_if_due` (BTD-355), `cli_ca_urls` (BTD-354), `cli_export`, `cli_renew` (BTD-56),
`cli_out` (certstrap layout and script), `cli_trustlist`, `cli_files`; the hardening of
BTD-210: `cli_files_noreplace`, `cli_files_tempfiles`, `cli_files_dirswap`,
`cli_files_longname`. `cli_crl_if_due` stops `bxc-pki-faults` between the check and the
transaction with the file named in `BXC_PKI_DUE_WAIT`. `cli_files*` run `bxc-pki-faults`, the same command line built with
`BXC_PKI_FAULTS`: `BXC_PKI_FAULT=<mode>:<step>:<text>` (several separated by `,`), step one
of `create`, `owner_check`, `probe`, `write`, `sync`, `publish`, `noreplace`, `unlink`,
`recheck`, `swap`, acts on every file or directory whose path contains the text: `fail` makes
the step fail (`probe`: as on vfat; `noreplace`: as on a file system without
`RENAME_NOREPLACE`), `kill` ends the process there (exit code 137) like a killed run, `addfile`
adds `late.txt` to a directory, `addtarget` creates the target file, `swapdir` renames the
directory away and puts a symbolic link to `<dir>.other` in its place. The shipped `bxc-pki`
has no such hook.

Bootstrap (BTD-166): `cli_bootstrap` sets up a lab-like file (`cli/test/data/bootstrap/lab.json`:
the hierarchies ot-rsa, ot-p256 and pqc with root and issuing CA each, three profiles and a
policy adapted from the bxc-pki examples) on an empty database, verifies every chain with
`openssl verify` and every CRL with `openssl crl -verify`, checks seq 1 `bootstrap.apply`,
the second run (nothing changes), `--plan` without any password source (database file
byte-identical), a file with one more CA, updates of CRL settings and a profile, the
profiles and policies assigned per CA and their change (assign, unassign), a different
`issued_with` (`bootstrap_conflict`) and `--text` with and without `--plan`;
`cli_bootstrap_errors` the refused files (schema errors with their pointers, CRL validity,
literal, unresolvable and `op://` secrets, conflicts, an error in the middle of the run,
`issued_with`, `profiles` and `policies` of the wrong type or not unique, unknown ids as
`unknown_reference`, DN errors with the pointer instead of `--subject`, `--text`),
own key passwords, skipped offline roots and the link dependencies (`ldd`, no 1Password
library); `cli_bootstrap_urls` the URLs of the CAs (BTD-354);
`cli_bootstrap_enrollment` and `cli_bootstrap_enrollment_errors` its section `enrollment` (BTD-356).
