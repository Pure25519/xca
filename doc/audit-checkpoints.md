# Signed audit checkpoints (BTD-37)

The hash chain of the audit log (BTD-29, `lib/audit.h`) detects a changed, deleted or reordered
entry, but not a chain whose hashes were recomputed after a change. Signed checkpoints close that
gap for every entry that a later checkpoint covers (PLAN.md section 6.3).

## What is written

| Entry action | When | Params |
|---|---|---|
| `audit.key_create` | before the first checkpoint, and on each key rotation | `key_id`, `key_type` (`ED25519`; entries before BTD-97 have `ed25519`), `public_key` (PEM), `adopted_entries` (only on a first key that adopted an unsigned log, see below) |
| `audit.checkpoint` | after every N entries (database setting `audit_checkpoint_interval`, default 100, at most 1000; see below for a changed setting), before each export unless the newest entry is a checkpoint, on `AuditLog::checkpoint()` and `AuditLog::rotateKey()` | `checkpoint_seq`, `checkpoint_hash`, `checkpoint_time`, `key_id`, `next_key_id` (rotation only), `checkpoint_interval` (BTD-133), `adopted_entries` (an adoption with an existing key) and `own_entries` (BTD-351, both only when they apply), `signature` |

A checkpoint signs the entry just before it: `checkpoint_seq` and `checkpoint_hash` are that
entry's `seq` and `hash`. The signature (Base64, Ed25519) covers the canonical JSON (RFC 8785) of
the checkpoint's params without `signature`. `key_id` is the lowercase hex SHA-256 of the DER
public key.

The audit key lives in the table `audit_keys`, not in `items`, so no key list, dialog, export or
delete function shows it. Its private part is encrypted with the database password: PKCS#8 with
PBES2, AES-256-CBC and PBKDF2-HMAC-SHA256 with 600000 iterations (`AuditKey::pbkdf2Iterations`,
BTD-112; OpenSSL's default is 2048). A key stored with another count stays readable, since the
count is part of the stored DER; a change of the database password stores it with the current
count. An empty database password works the same way. To check a stored key:

```
sqlite3 pki.xdb "SELECT private FROM audit_keys WHERE retired=0" | base64 -d > audit-key.der
openssl asn1parse -inform DER -in audit-key.der   # PBKDF2, INTEGER :0927C0 (600000), hmacWithSHA256
```

Certificate issuance and renewal, CSR creation and CRL generation refuse a key
whose public key is an audit key with the error code `audit_key` (for a key copied out of the
database and imported). The guard sits where XCA signs, so every caller is covered:
`pki_x509::sign()` (issuance and the renewal dialog), `pki_x509req::createReq()` and
`pki_crl::sign()`. A rotation announces the new key and signs a checkpoint with the old key that
names it in `next_key_id`; the new key signs a checkpoint directly after it, and the old key's private
part is deleted (one more `audit.checkpoint` since BTD-351). A changed database password
re-encrypts the audit key (`MainWindow::changeDbPass`).

Without the database password (`xca --no-gui` without `--password`, or the unlock dialog
cancelled) no automatic checkpoint is written, the entry itself is, and the next entry tries
again. Automatic checkpoints never ask for the password; an explicit checkpoint, a rotation and
`--audit-export` do. An automatic checkpoint prepares everything that can fail (password, key
generation, signature) before its first write, so such a failure keeps the caller's change; a
database error while it writes fails the caller's operation (BTD-111) when the entry belongs to
the caller's transaction. An entry outside any transaction, such as the failure entry a service
function appends after its rollback, is already committed: the checkpoint failure is only logged,
the caller keeps its own error code, and the next entry tries again (BTD-143).

What a checkpoint signs is the last hash that the scan before it computed itself, and the scan began
at the first entry or at a checkpoint that the current key signed (BTD-351). Everything between is
bound by SHA-256, whatever an index of a changed database file answers. The scan starts at the last
checkpoint if the current key signed it; otherwise, e.g. after a rotation by a version before BTD-351,
it checks the whole log with the rules of `--audit-verify`. So damage before the last checkpoint
does not stop the next checkpoints. A rotation always checks the whole log first and is refused with
the damaged entry named: the old key is gone after it, and with old damage nothing would be signed
any more. A key of a damaged log can therefore be replaced only after a backup of the database was
restored. An entry that another process writes during this check makes the rotation fail with
`database_error` and changes nothing; repeat it while nobody writes. Entries that do not chain, a checkpoint or announcement that is not valid, and answers
of the database that contradict each other are refused with `audit_chain_broken`. In the last case
the message names the way out: rebuild the indexes (SQLite: `REINDEX`) and run `--audit-verify`; if
that does not help, restore a backup. A refusal skips only the checkpoint, the entries are written.

Once the chain announced a key, a checkpoint without a usable current key (row deleted, retired
without successor, private part gone) fails with `audit_key_missing` and creates no new key (BTD-110).

An automatic checkpoint that failed for such a state (a broken chain, a missing key, a key that does
not decrypt) is not tried again for every following entry: each try scans the whole unsigned part,
or the whole log, so an import would take quadratic time and log one line per entry. The next try
comes when a new checkpoint changes the head, after an explicit checkpoint, rotation or adoption,
after a change of the database password, or when the database is opened again (BTD-144). A missing
or wrong password source is tried again with the next entry, since that try scans nothing. How long
a late checkpoint is still made is the subject of the next paragraphs.

No checkpoint signs a log whose unsigned part is longer than any writer with the database password
leaves (more than interval + 1 entries, the revocation baseline excepted): such a log looks exactly
like one whose checkpoints were deleted and rehashed. This holds for a log without a key (BTD-110)
and for one that has its key (BTD-351; before, the next entry signed a forged log). The automatic
checkpoint is skipped, an explicit checkpoint, rotation or export fails with
`audit_checkpoint_missing`, and `--audit-verify` keeps reporting `checkpoint_missing`. A log that
was really written without the password (e.g. `xca --no-gui` without `--password`) is signed only
on request, after it was checked:

```
xca --no-gui --database pki.xdb --password file:db.pass --audit-adopt --audit-verify
```

In a log that has its key, the entries a process wrote itself do not count towards the limit: a bulk
writer (`AuditBatch`, e.g. a CRL imported with many revocations), a checkpoint that failed with a
database error, or entries written before the password was there. The process keeps the hashes of its
own entries; since each covers everything before it, one that is still in its place proves that nothing
before it changed. The checkpoint then carries their number as `own_entries`. The entries of others,
before, between and after them, still have to be within the limit of interval + 1 (the last checkpoint
is one of them if another process wrote it), e.g. those of `xca --no-gui` calls without the password
beside an open GUI. More of them, or a process that wrote none itself, need `--audit-adopt`.

An `audit.key_create` and the checkpoint after it are written together. One without the other proves
a deletion, however short the log is. And only the key the chain leads to signs: if the current key
of `audit_keys` was never announced, or the rotation to it was deleted, every checkpoint and the
adoption fail with `audit_key_missing`, since a signature of it would make the log invalid for good.
The way out is a backup of the database that still holds the entries; without one the log stays
unsigned, and `--audit-verify` keeps failing.

A skipped automatic checkpoint is reported to the user (BTD-148), once per error code and open
database: the GUI shows it in the status bar (no dialog, the work goes on), `xca --no-gui` prints
one `Notice:` line on stderr per command. The notice names the code and the next step:

| Code | Next step named in the notice |
|---|---|
| `audit_key_unavailable` | open the database with its password; the next entry is signed then, or after more entries than the interval allows `--audit-adopt` |
| `audit_password_rejected` | check the password source |
| `audit_checkpoint_missing` | check the log with `--audit-verify`, then sign it with `--audit-adopt` |
| `audit_key_missing` | run `--audit-verify`; restore the audit key, or the entries that announced it, from a backup of the database |
| `audit_signing_failed`, `audit_key_failed`, any other | run `--audit-verify`; the message carries the OpenSSL reason |

The exit code of the command stays 0: its own operation succeeded and its entry is stored. Scripts
that must not go on with an unsigned tail run `--audit-verify`. The log line
(`No audit checkpoint after entry`) remains and carries the code as well.

`--audit-adopt` (`AuditLog::adoptUnanchored()`) records `adopted_entries`, the number of entries it
takes over without proof, and signs: in the announcement of the first key, or in the checkpoint
itself when the log has a key. The checkpoint covers both, so the mark cannot be removed later, and
`--audit-verify` reports it as `adopted_entries` and in `checkpoint_gaps`.

## An entry the database does not keep (BTD-351)

After the insert, and before its transaction can end, the writer reads the entry back and compares
every column. If the row is missing or differs, e.g. because a trigger in the database file drops it
with `RAISE(IGNORE)`, the operation fails with `audit_entry_not_stored` and is rolled back. On
SQLite the same error refuses a schema that can add entries or remove a stored one with a later write:
a trigger that names `audit_log`, on whatever table, a view called `audit_log`, or a second table on
its first page. XCA creates none of them. While such an object exists nothing can be written, not even
the failure entry; `DROP TRIGGER` or a backup of the database is the way out.

The check of the schema asks the same file: whoever prepared the file can also hide a trigger from this
query, and other changes of the file format are outside of it. It is a hurdle and no proof; the pin
with a hash of `--audit-min-checkpoint` finds what was replaced below that checkpoint. On a database
server only the row is compared; who may create triggers there is a matter of its permissions.

## The size of an entry of xca-server (BTD-351)

`auth.denied` and `auth.login` hold values that a client chooses: the names of its certificate, which
nobody has verified when the handshake is refused, or a CA reference of the request. Every string
parameter of these entries takes at most 512 bytes of canonical JSON (`AuditParams::maxUntrusted`,
quotes and escapes included), so that an entry is never larger than 8 KiB as a line of the export. A
longer value is stored as its beginning followed by

```
[cut: <n> bytes, sha256 <hex>]
```

with the length and the SHA-256 of the whole value in UTF-8. Two long values that begin alike stay
different, and a certificate at hand can be compared: `printf %s "$subject" | sha256sum`. A value
that contains `[cut: ` itself gets the mark, too, however short it is, so none can pass for the cut
form of another one. Entries written before keep their long values and verify as before.

## Interval and key rotation on the command line (BTD-100)

```
xca --no-gui --database pki.xdb --audit-checkpoint-interval current
xca --no-gui --database pki.xdb --password file:db.pass --audit-checkpoint-interval 50
xca --no-gui --database pki.xdb --password file:db.pass --audit-rotate-key
```

| Option | Effect |
|---|---|
| `--audit-checkpoint-interval current` | prints `{"setting":"audit_checkpoint_interval","value":N}`; needs no password |
| `--audit-checkpoint-interval <n>` | sets the interval (`AuditLog::setCheckpointInterval()`), 1 to 1000 (the clamp of BTD-110); prints `{"new_value":…,"old_value":…,"setting":"audit_checkpoint_interval"}` and writes one `settings.update` entry with both values in clear text. Outside the range or not a number: `invalid_value`, exit 1; without a verified password: `missing_password`, exit 1; nothing is written then |
| `--audit-rotate-key` | `AuditLog::rotateKey()`: checks the whole log, announces a new key, signs a checkpoint with the old one that names it in `next_key_id`, and one with the new key; the old key is retired. A log with an entry or checkpoint that is not valid is refused with `audit_chain_broken`, exit 1, and the old key stays. Without the password `audit_key_unavailable`, exit 1. `--audit-verify` afterwards lists both keys in `audit_keys` |

The interval decides when the next automatic checkpoint is written. Both options run before
`--audit-verify` and `--audit-export` of the same command. REST endpoints for both are a
requirement for the REST work of Phase 3; there are none yet.

## Export with and without a password

| `--audit-export` | Result |
|---|---|
| with `--password` (or an unlocked database) | signs a checkpoint over the newest entry unless it is one, then exports; exit 0, no warning: only the checkpoint row itself is left unanchored, which carries no data of its own (`unanchored_entries` 1, BTD-134) |
| without a password source | read only (BTD-70): no checkpoint, nothing written to the database; exports the log as it is, writes `Warning: no database password given, no audit checkpoint signed; the newest N audit entries are not covered …` to stderr; exit 0. N is `unanchored_entries` of `--audit-verify`, the checkpoint row of the last checkpoint included (BTD-134) |
| with a wrong password source | `audit_password_rejected`, exit 1 |
| a log no checkpoint may sign: the entries since the last checkpoint do not chain, a checkpoint or announcement is not valid, or the database contradicts itself (`audit_chain_broken`), the announced key is gone (`audit_key_missing`) or the unsigned part is too long (`audit_checkpoint_missing`) | read only for forensics (BTD-112): every entry is exported (file or standard output), no checkpoint, nothing written to the database; stderr gets `Warning: the audit log was exported read-only, no audit checkpoint signed: <code>: <reason>`; **exit 1**, so a script does not take it for a clean export. `--audit-verify` reports the break (a deleted key alone leaves the chain intact) |

`AuditLog::exportJsonLines()` reports the skipped checkpoint in its `AuditSkippedCheckpoint`
out-parameter (code and text), for the missing password source (`audit_key_unavailable`) too.

## Entries written on open

Only an open with the verified database password writes (BTD-137): the GUI unlock dialog answered
with the right password, or `xca --no-gui` with a password source that matched. With the unlock
dialog cancelled or without a password source, a current database opens read-only as upstream
allows (public items, no entry, no setting migration), and a database that still needs a schema
upgrade is not opened at all: the open fails with `schema_upgrade_needs_password` and the file
stays byte for byte as it was, because the upgrade and the audit baseline would write. The legacy
`optionflags` row of old databases is likewise converted only after the verified unlock.

`database.reindex` (BTD-372) records a repair of damaged indexes, see "Damaged indexes and
triggers".

`database.rows_skipped` (BTD-209) is written after the verified unlock when the set of unreadable rows
the open left out differs from the set of the newest such entry (BTD-221). It carries `count`,
`skipped_items` (`key:3,template:7`, sorted) and `warning=rows_skipped`; the sets are compared as
sets, so the order does not matter. Reading commands open the database too, but as long as the
same rows stay unreadable no open adds an entry, so a cron job running `--list-items` does not
fill the log. The first open after every row loads again writes one closing entry with `count`
0, an empty `skipped_items` and no warning; later clean opens write nothing. No entry is ever
changed or removed.

The entry is best effort. On a read-only or locked database it is lost and logged, and the open,
the read and `--audit-verify` work as before (`test_cli_skipped_rows_readonly`,
`test_service_loaders::skippedRowsDatabaseLocked`).

## An older database is not migrated by an audit check

`--audit-verify` and `--audit-export` do not change the database they check (BTD-70). If its
upstream schema or `bxc_schema` is behind, the open stops after the unlock and before any write:
stdout gets `{"error":"...","ok":false,"schema_upgrade_required":true}` and the exit code is 1,
and the file stays byte-identical. Any other open (the GUI, a writing or a reading command)
migrates as before, but first copies the SQLite file to `<file>.bak-<UTC yyyyMMddTHHmmss>`; if the
copy cannot be written and synced to the disk, the database is not upgraded. The copy has the owner,
group and mode of the database, or is readable for its owner only where the group cannot be set or
the database has an ACL; it is removed when the upgrade fails (BTD-346). Remote databases are migrated without a
copy. On a current database the audit check works as before, including the checkpoint that
`--audit-export` with the password writes when one is due.

## Deviations from the ticket (accepted 2026-10-28)

1. **No second checkpoint table.** BTD-37 asked for a checkpoint "as its own record and as a
   special entry in the chain". The checkpoint is only the chain entry `audit.checkpoint`, which
   holds everything needed to check it. A copy in a second table can be changed by the same
   attacker who changes `audit_log`, so it adds no protection, only a consistency check.
2. **The audit key is not a key item.** BTD-37 asked for the key "stored in the XCA database and
   marked as audit key". It is stored in its own table `audit_keys` instead of `items` with a
   marker: no key list, dialog, export, delete, token or password function of XCA reaches it, so
   only the signing paths need a guard (`audit_key`): certificate signing (issuance and renewal),
   CSR creation and CRL generation, not every key path of the GUI.

## What verify reports

`xca --audit-verify` checks each checkpoint of the intact chain in order: its key is the trusted
key (the first announced key, then the `next_key_id` of each rotation), its signature verifies,
and `checkpoint_seq` is the entry just before the checkpoint, with the hash the chain has there.
Entries are anchored up to the `checkpoint_seq` of the last valid checkpoint. The checkpoint row's
own `created`, `actor`, `channel` and `object_id` are not signed, so the row itself is anchored
only by the next checkpoint (BTD-110, chosen instead of signing them, which would change the
signed payload). At the first invalid checkpoint it reports

| Field | Meaning |
|---|---|
| `reason` | `checkpoint_hash` (chain recomputed after the checkpoint, or `checkpoint_seq` not the entry before it), `checkpoint_signature` (checkpoint params changed), `checkpoint_key` (signed by a key that was not handed over by a rotation, an announcement whose `key_id` does not match its key, or a `next_key_id` never announced) |
| `last_checkpoint_seq` | the last valid checkpoint |
| `first_broken_seq` | the first entry that is not anchored: `checkpoint_seq` of the last valid checkpoint + 1 |
| `failed_checkpoint_seq` | the invalid checkpoint |

A chain whose checkpoints all verify still fails with `reason` `checkpoint_missing`
(`failed_checkpoint_seq` null, `first_broken_seq` the first entry that is not anchored) when
checkpoints were deleted: `audit_keys` holds a key that no `audit.key_create` of the chain
announces, an `audit.key_create` is not followed by its checkpoint (BTD-351), or more than
interval + 1 entries are unanchored (a writer with the database password leaves more only until its
next checkpoint). The interval is the `checkpoint_interval` the last valid checkpoint signed
(BTD-133): the setting `audit_checkpoint_interval` lives unsigned in the same database, so raising
it there cannot hide deleted checkpoints. A checkpoint written before BTD-133 signed no interval and
counts as the default 100. Without a checkpoint the setting counts, at most up to 100. A changed
setting keeps the log valid: the writer checkpoints after the smaller of the setting and the
signed interval, so a raise takes effect after one checkpoint signed it, a lowering at once. A log
written without the password with the setting above 100 and no checkpoint yet fails after 101
unsigned entries and needs `--audit-adopt`. The revocation baseline written on the upgrade of an old
database does not count, but only when its `audit.init` counts exactly the `revocation.baseline`
rows before it. A log written without the database password for longer than that fails the same
way until it is adopted (above). An empty log with a row in `audit_keys` is a deleted log and
reports `first_broken_seq` 1.

Always reported: `checkpoints` (valid ones), `last_checkpoint_hash` (the `hash` of the entry
`last_checkpoint_seq`, null without one), `unanchored_entries` (entries after the
`checkpoint_seq` of the last valid checkpoint, the checkpoint row included), `audit_keys` (key
ids in the order they signed), `adopted_entries` (all adopted entries, 0 for none) and
`checkpoint_gaps`. An `adopted_entries` param on an announcement other than the first, or one that
does not count exactly the unsigned entries before it, is `checkpoint_key`.

`checkpoint_gaps` (BTD-351) lists every stretch of the signed part that was longer than the interval
allows when its checkpoint was made: `first_seq`, `last_seq` and `adopted`. With `adopted` true
somebody signed it with `--audit-adopt`. With false a version before BTD-351 signed it, which asked
nobody when the log had a key. Neither makes the report fail, so logs from before stay valid. The
report cannot tell the cause: a time without the password, deleted checkpoints, and for a version
before BTD-351 also a bulk writer or, before BTD-133, an interval above 100. Entries counted in
`own_entries` are no gap.

`--audit-verify` compares the audit log, the audit keys and the revocations, and checks the tables
for damaged indexes and triggers (see "Damaged indexes and triggers"). Changed rows of
policies, profiles, assignments, settings and certificates are not reported.

The revocations are read from the table itself, not through an index (BTD-371). A row that XCA cannot
have written (`caId` not an integer, or `serial` not a hexadecimal text with an optional minus sign)
is a mismatch of the field `row`. While it exists (BTD-372):

- no CRL is created (`database_damaged`); no stored CRL is handed out in a trust list: with
  `--no-reissue` or without the CA key the code is `crl_incomplete`, and `--allow-stale-crl` exports
  it with a warning
- no certificate is renewed with its own key (`database_damaged`); `renew --rekey` and `sign` go on
- no index file and no index or hierarchy report is made, and a policy that counts revoked
  certificates refuses the issuance
- the opening warns `database_damaged`: the certificate of the row may be shown as not revoked

A command that has to create a CRL (`init`, `bootstrap`, `revoke`, `crl`, or `sign` and `renew` when
the CRL is due or lacks an entry) fails as a whole; otherwise certificates are still issued.
`crl --if-due` reports the error for every CA that has a CRL and a key, due or not, also with a trigger or a
damaged index of the tables that refuse a CRL (below).

Repair: close the database and stop `xca-server` first, and open it again afterwards: an index made
before that shows the state of the last opening. Restore a backup. Without one, revoke the certificate again in XCA (this writes a new row)
and then delete the damaged row. With `bxc-pki` only, delete the row and then revoke again before
anything is renewed. A deleted row, or one changed to another CA, serial or reason, is found by
`--audit-verify` only. `list --status` compares the serial as text and reads the issuer column: a
certificate whose serial is spelled differently in the table, or whose issuer column is empty since
its generation of the CA was deleted, is shown as revoked but listed as `valid`. The certificate of
a damaged row may be shown as not revoked and is then listed as `valid`, too.

## Damaged indexes and triggers (BTD-372)

At every opening of an SQLite database each table is checked (`PRAGMA integrity_check`) and the
schema must hold no trigger and nothing but a table under the name of one of the program's tables.

| Code | Meaning |
|---|---|
| `database_index_damaged` | an index says something else than its table, or a trigger is in the file |
| `database_index_unchecked` | the check could not run (another program held the database, or an I/O error) |

With the verified password, a writable file and no audit check, XCA rebuilds the damaged indexes
(`REINDEX`), checks every table and the whole file again and keeps the result only if all of it is
clean. It then warns `database_reindexed`, names the CAs with a private key in this database whose
latest CRL lacks a revocation (check a CA whose key was removed yourself) and
writes the audit entry `database.reindex` with `tables` and `findings`. A database of an older
schema is copied first; while a finding is left it is not upgraded at all.

A database with a finding that stays opens with the warning. Keys, exports and lists keep working.
While it stays:

- no certificate, request or CRL is signed if the finding concerns a table that decides what is
  signed (`certs`, `x509super`, `authority`, `revocations`, `private_keys`, `tokens`, `settings`;
  for certificates also `policies`, `profiles`, `issued_profiles`, `assignments`). A request is
  refused only for `private_keys`, `tokens` and a finding of the whole file (a trigger). Damage in
  another table only warns and refuses deletions
- nothing can be deleted (objects, saved queries, profiles and policies), no filter column, issuer
  state or key re-encryption is written, and the file is not vacuumed. The CRL settings of an older
  build are used, but not taken over (BTD-355)
- `xca-server` does not start

What another program commits while the database is open is checked before the next signature or
deletion.

While a problem is known, XCA loads the objects and looks up CAs, keys and revocations without the
indexes. Lists with a filter and saved queries still use them and may be wrong or incomplete. This
is slow in a large database: import or export many objects only after the repair.

Repair by hand. Close the database everywhere and work on a copy of the file. The commands are
for the `sqlite3` shell; its defensive mode has to be off for them. Remove triggers first: they also
run during the `DELETE` below.

- a trigger: `sqlite3 pki.xdb 'DROP TRIGGER "name"'`, with the name of the warning. If the finding
  stays, the trigger is stored in a form that `DROP TRIGGER` leaves alone. This removes every
  trigger (the program creates none):

      sqlite3 pki.xdb ".dbconfig defensive off" "PRAGMA writable_schema=ON" "DELETE FROM sqlite_master WHERE lower(type)='trigger'"

- a duplicate that `REINDEX` refuses (`UNIQUE constraint failed: <table>.<columns>`): list the rows
  with `sqlite3 pki.xdb "SELECT rowid, * FROM <table> NOT INDEXED ORDER BY <columns>"` and compare
  both rows of the pair before you delete one. A finding `row N missing from index` names the row the
  index does not know, which need not be the wrong one. Delete the wrong row with

      sqlite3 pki.xdb ".dbconfig defensive off" "PRAGMA writable_schema=ON" "DELETE FROM <table> NOT INDEXED WHERE rowid = <number>"

  and open the database with its password.
- anything else: restore a backup. An index that another program added to a table of XCA and that
  `REINDEX` cannot build has to be dropped.

`--audit-verify` checks the tables, too, and repairs nothing: a finding makes the report not ok
(`reason` `database_index` unless the log itself is broken), `index_findings` holds the first ten as
`table: message` and `index_findings_total` their number. A check that cannot run is an error of the
verification. `--audit-verify` writes nothing to the database.

Not covered: what the indexes say is compared with the tables, not the tables with anything else. A
deleted or changed row stays deleted or changed; the revocations are compared by `--audit-verify`.

When a read of the items stops with an SQL error, XCA reports it and signs no certificate, request or
CRL until the database is opened again; audit checkpoints are still signed. A row that only does not
decode is left out and reported (BTD-95); that is no load failure.

Remaining limits, for someone who can write the database file (the pins of the next section find the
first three):

- A log rewritten from the first key announcement with a new key verifies. The new key can hand over to
  the genuine one by a rotation, then the program goes on signing that log. `--audit-key` with the id
  of the genuine first key finds it.
- Cutting off the newest entries including their checkpoints verifies, unless that removes a key
  announcement and leaves its row in `audit_keys`, and the program signs on from there.
  `--audit-min-checkpoint` with the hash of a later checkpoint finds it.
- Deleting the whole log, or its checkpoints together with the `audit_keys` rows, verifies when the
  rest is at most interval + 1 entries long (by the unsigned setting, so up to 101); a revocation
  baseline at its start does not count.
- Entries after the last checkpoint have the hash chain only. Whoever replaces them, or deletes the
  newest checkpoint, and leaves at most interval + 1 unsigned entries gets them signed again. The
  interval is the one the last checkpoint signed; a raised setting is signed by the next checkpoint and
  counts from then on, at most 1000. This holds for each checkpoint: whoever can write the file again
  and again gets such a part signed each time.
- An adopted log is only as trustworthy as the check before `--audit-adopt`.

## Trust anchor (BTD-101)

The checks above use only what is in the database. Two options pin values from outside it, kept
from an earlier `--audit-verify` report or export:

```
xca --no-gui --database pki.xdb --audit-verify --audit-key 3f2a… --audit-min-checkpoint 1204:9c41…
```

| Option | Check | `reason` on failure |
|---|---|---|
| `--audit-key <key-id-list>` | the first entry of `audit_keys` is one of the comma separated ids; every later key must lead from it by rotation, so a rotation does not need a new pin | `untrusted_key` |
| `--audit-min-checkpoint <seq>:<hash>` (BTD-351) | the entry `<seq>` is a valid checkpoint with this `hash`: `last_checkpoint_seq` and `last_checkpoint_hash` of the earlier report | `checkpoint_truncated` if `last_checkpoint_seq` is below `<seq>`, else `checkpoint_replaced` |
| `--audit-min-checkpoint <seq>` | `last_checkpoint_seq` is at least `<seq>`; the weaker pin, reported as `pin_warning` `checkpoint_number_only` | `checkpoint_truncated` |

A chain or checkpoint error is reported first; the pin check only sets `reason` when the log is
otherwise intact. The report always carries `pinned_keys` (empty without `--audit-key`) and
`pinned_min_checkpoint` and `pinned_checkpoint_hash` (null without `--audit-min-checkpoint` or its
hash), so a stored report shows which anchor it was checked against. A rewritten log (new first key)
fails with the key pinned. A log that was cut off, or replaced by an older copy of the database,
fails with the number pinned only until it has grown past that number again, since the program goes
on signing it with the same key; with the hash pinned it always fails. Keep the pins outside the
database host, e.g. with the exports.

## The check in the GUI (BTD-103)

**Extra > Verify audit log** (`act_extra_verifyAudit`) runs the same `AuditLog::verify()` as
`--audit-verify` and shows its report: result, entries, first entry not anchored, reason, valid
checkpoints with the last one and its hash, entries not signed in time (`checkpoint_gaps`),
unanchored entries, audit keys, adopted entries, unaudited revocations, the findings of the table
check (`index_findings`) and the revocation state mismatches. The fields "Pinned audit key ids" and "Minimum checkpoint" are the trust anchor of
`--audit-key` and `--audit-min-checkpoint`; **Verify** runs the check again with them, and "Pinned
checkpoint" says whether only the number was pinned. When verify reports `checkpoint_missing`,
**Adopt unanchored entries** does what `--audit-adopt` does, after a question that names the number
of entries (id `audit.adopt`). The dialog is not modal and needs an open database.

## Checking an export with the OpenSSL CLI

Each line of the export is self-contained. With `jq` and OpenSSL 3 or later (run in the build
container, 2026-10-28):

```
xca --no-gui --database pki.xdb --password file:db.pass --audit-export audit.jsonl

# one PEM file per announced key, named after its key id
jq -r 'select(.action=="audit.key_create") | .params.key_id' audit.jsonl
jq -r 'select(.action=="audit.key_create" and .params.key_id=="<key_id>") | .params.public_key' audit.jsonl > key.pem

# the key id is the SHA-256 of the DER public key
openssl pkey -pubin -in key.pem -outform DER | openssl dgst -sha256 -r

# a checkpoint (here seq 102): payload, signature, check
jq -cjS 'select(.seq==102) | .params | del(.signature)' audit.jsonl > payload.json
jq -r 'select(.seq==102) | .params.signature' audit.jsonl | base64 -d > sig.bin
jq -r 'select(.seq==102) | .params.key_id' audit.jsonl
openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in payload.json -sigfile sig.bin
```

The last command prints `Signature Verified Successfully` and exits 0. `jq -cjS` writes the
params sorted and compact without a trailing newline, which is their RFC 8785 form (the params of
a checkpoint hold only ASCII strings and integers). `test_service_checkpoint::opensslCli` runs
the `openssl` commands on every checkpoint of an export with a key rotation.
