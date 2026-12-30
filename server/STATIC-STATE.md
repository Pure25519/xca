# xca-server: process-global and static state of lib/ (BTD-154)

xca-server runs every call into `lib/` on one DB worker thread (`server/worker.h`). The HTTP pool threads of
cpp-httplib parse, authenticate (peer certificate SHA-256), queue a job and wait for its result; they do not
use the state of `lib/` (the call of BTD-162 below reads a constant). This file is the review list of the process-global and static state in `lib/`. Each item is
marked:

- **worker only**: only touched on the DB worker, so one thread uses it, as in the single-threaded GUI and CLI.
- **per request**: made per request (or per session) instead of shared.
- **thread-safe**: safe to use from any thread.

The list must be checked again whenever a request thread is to call into `lib/`, or when a second DB worker
(one per open database, after BTD-72) is added.

## How the list was made

From the fork root, on commit of BTD-154 (2026-11-13):

```
# static data members in the headers
grep -nE '^\s*static\s+[^()]*[;={]\s*$|^\s*static\s+[A-Za-z_:<>*& ,]+\s+[A-Za-z_]+(\[[^]]*\])?\s*(=.*)?;' lib/*.h | grep -v 'lib/test_'
# file-scope variables in the sources (non-const)
grep -nE '^(static\s+)?[A-Za-z_][A-Za-z0-9_:<>, *]*\s+\*?[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\s*(=[^;]*|\{[^}]*\})?;\s*(//.*|/\*.*)?$' lib/*.cpp | grep -v 'lib/test_' | grep -vE ':[0-9]+:(static )?(const|constexpr) '
# function-local statics (non-const)
grep -nE '^\s+static\s+[^(]*[;=]' lib/*.cpp | grep -vE 'static (const|constexpr)|lib/test_'
```

Constants (`static const`, `constexpr`, the action names of `AuditLog`) are immutable and left out.

## The seven items of the ticket

| Item | Where | Status | Ticket |
|---|---|---|---|
| `encAlgo::exportName` | `lib/pki_pkcs12.*` | made per call: the name is computed from the algorithm, no shared buffer | BTD-183, done |
| `encAlgo::default_encAlgo` | `lib/pki_pkcs12.h` | worker only: set from the settings when the database is opened, read by export | BTD-174 (open: make it part of the session) |
| `take_openssl_errors()` buffer | `lib/func_base.cpp` | thread-safe: a buffer of its own per call, the OpenSSL error queue is per thread | BTD-95, done |
| `DbTransaction` static state (`mutex`, `error`, `items`, `hasTransaction`, `firstRollback`, `failure`) | `lib/sql.h` | worker only: the transaction belongs to the default connection, which only the worker opened | BTD-172 (open: per connection) |
| `Settings` and `settings::setAction` defaults | `lib/settings.*` | worker only: loaded from the open database on the worker | BTD-154 (with the session, BTD-72 follow-up) |
| Passwords: the key context | `lib/key_context.h`, `KeyContext::current` | per session: the database password, pwhash and the key of the registration secrets (BTD-356) live in the session's `KeyContext` of `database_model`, ended on close | BTD-72, done |
| Passwords: front-end sources | `PwDialogCore::cmdline_passwd`, the headless source object of `PwDialogCore` | front end only: never set or read by the server; guarded by `test_service_key_context::frontEndSecretsStayInFrontEnds`. The server answers the database password through a `PasswordSourceScope` on the worker's stack (`server/worker.cpp`) | BTD-72, BTD-154 |
| `XcaPresentation` and `xcaWarningCore` hooks | `lib/XcaPresentation.h` (`gui`), `lib/XcaWarningCore.h` (`gui`, `confirmAll`, `confirmed`), `lib/XcaProgress.h` (`progress`) | set once in `main()` before any thread starts (`installHooks()`), then used on the worker only; no question is ever confirmed in the server | BTD-154 |

## The rest of the grep

| State | Where | Status |
|---|---|---|
| `Database` (`xca_db`) | `lib/database_model.cpp` | worker only: opened, used and closed on the worker |
| `Store` (`pki_lookup`) | `lib/pki_base.cpp` | worker only |
| `database_model::open_without_password`, `refuse_schema_upgrade`, `read_only`, `token_libraries`, `load_incomplete`, the file-scope `unreportedLoadFailure`, `damagedRevocationRow`, `damagedRevocationShown`, the file-scope `states`, `lastRepaired`, `reindexed`, `trigger` and `tried` of the index check | `lib/database_model.h`, `lib/database_model.cpp`, `lib/index_check.cpp` | worker only |
| `ServiceContext::processChannel`, `processPasswordVerified` | `lib/audit.h` | worker only: set to `rest` and by the open on the worker; the request threads build no `ServiceContext`, the job does |
| `AuditFailureCapture::current`, `checkpointNotices`, `failedCheckpointHead`, `lostEntries` | `lib/audit.*` | worker only |
| `skippedRows` | `lib/db_base.cpp` | worker only |
| `PwDialogCore::pwdialog`, `scope` | `lib/PwDialogCore.*` | worker only: no GUI is set; the scope lives on the worker's stack |
| `pki_key::unlocked`, `pki_key::defaultjob` | `lib/pki_key.h` | worker only |
| `pki_base::count`, `pem_comment`, `limitPattern`, `pki_base.cpp` set of unstored objects | `lib/pki_base.*` | worker only |
| `pki_export::elements` | `lib/pki_export.h` | worker only after the start; freed in `closeSession()` on the worker and again (empty) in `main()` |
| `digest::default_md` | `lib/digest.h` | worker only: from the settings |
| `XSqlQuery::table_prefix`, `DatabaseStamp`, `dbhistory::lastRemote` | `lib/sql.h`, `lib/dbhistory.h` | worker only |
| OID tables (`first_additional_oid`, `extkeyuse_nid`, `distname_nid`, `oid_name_clash`, `oid_lower_map`, `dn_translations`, `D`), `builtinCurves` | `lib/oid.cpp`, `lib/func_base.cpp`, `lib/pki_key.cpp` | worker only: `initOIDs()` runs in the worker's open job |
| `Entropy` pool and timer | `lib/entropy.*` | worker only: the `Entropy` object lives on the worker's stack |
| `pkcs11` state (`pctr`, `libraries`, `segv_data`, provider methods, `eng_idx`) | `lib/pkcs11*.cpp` | worker only; no library is loaded: `openSession()` sets `database_model::token_libraries` to false (BTD-370) |
| `pki_evp.cpp` library contexts | `lib/pki_evp.cpp` | thread-safe: guarded by its `QMutex` |
| `staged_file.cpp` directory table | `lib/staged_file.cpp` | worker only (no file output in the skeleton) |
| `JsonReport::json`, `is_gui_app`, `debug_info` patterns | `lib/json_report.h`, `lib/func_base.cpp`, `lib/debug_info.*` | set in `main()` before the threads start, read only afterwards |
| function-local caches in `lib/func.cpp` (`portable`, `docdir`, `dir`, `qm`, `id`) | `lib/func.cpp` | worker only (file locations, filled on first use) |
| `DatabaseLock` (set of exclusively held lock files) | `lib/database_lock.*` | thread-safe: guarded by its `QMutex`; written in `main()` before the threads start and at the end, read by the open on the worker |

## The database lock (BTD-302, BTD-303)

`<database>.lock` next to the SQLite file carries a kernel lock on an open file: `flock()` on Linux and the other
POSIX hosts, `LockFileEx()` on Windows (`lib/database_lock.*`). xca-server holds it exclusive for its run
(`main()`); the GUI and the command line hold it shared while `database_model` has the database open. So the
server refuses a database that a GUI or CLI has open, they refuse one the server runs on, and several GUI and CLI
instances share a database as before. The open on the server's worker takes no second lock: the process already
holds it exclusive.

The kernel releases the lock when its holder ends, also after SIGKILL, so a killed server never locks the database
for good, whatever its PID or host name was (a recreated container). The PID, application and host the server writes
into the file are only a hint for the `database_in_use` message.

The lock file for operators (BTD-315): its name comes from the canonical path of the database, so a symlink to the
database shares the lock. The first user creates it with the owner and group of the database and read and write for
whoever may write the database, nothing for the others, because a mere read access is enough to hold the lock and keep
the server out (BTD-346). If owner and group cannot be set, or the database has a POSIX ACL, it is 0644 as before. So a
server running as uid 1000 locks a file that a GUI run as root made for its database.

An existing lock file is never changed, not even by root:

- **After an upgrade** a lock file of an older version stays 0644 (or 0664, which older messages advised). Any local
  user who can reach it can keep the server out. xca-server and the command line warn at every open and print the
  command that repairs it, e.g. `chown 1000:1000 '/data/ca.xdb.lock' && chmod 600 '/data/ca.xdb.lock'`; run it once as
  the owner of the file or root. Nothing else is to do, and it may run while the database is open.
- **After `chown`, `chgrp` or `chmod` of the database**, also of one that root has just created for a service user, do
  the same with the lock file. Until then a user who cannot read it is refused with `database_lock_unavailable`, and
  the message names the command.
- With an ACL on the database, give the lock file its owner and group first, then copy the ACL: the entry `user::` is
  the one of the owner of the file. The warning prints both, `chown` and `getfacl | setfacl`, as one command.

The lock file does not protect against users who may **read** the database: an open read transaction on it blocks every
COMMIT, so the server cannot start or write. Give read access (0640, 0644) only to users you trust.

If the lock file is missing and cannot be created (the directory is not writable for that user), the open is refused
with the error code `database_lock_unavailable`, the directory and the fix named (make the directory writable, or let
its owner open the database once); only a user who cannot write the database goes on without a lock and reads it, also
while the server runs. A symlink, a hard link, anything else than a regular file or a file with other content at its
path is refused and not touched. A database opened under two hard-linked names has two locks: do not do that, SQLite
does not support it either. **Do not delete the lock file while a server, a GUI or a command line has the database open**: the next user would create a new file
and lock that one, and two holders would write the database. Delete it only when nothing has the database open.

Network file systems: on NFS, Linux maps `flock()` to NFS byte-range locks that the NFS server coordinates
between clients (NFSv4, or NFSv3 with lockd); a client that dies keeps its lock until its lease ends (NFSv4:
about 90 seconds), an exclusive lock needs a writable descriptor there (so the lock file must be writable for every
user of the database), and with the mount option `nolock` the lock covers only one client. SMB/CIFS mounts may keep
the lock on the client. SQLite is not safe on such file systems either: keep the database on a local disk or
on a volume of one host (one Docker host for the container).

## Server state of BTD-155 (authentication and roles)

| State | Where | Status |
|---|---|---|
| HMAC key of the API keys (`processKey`) | `server/auth.cpp` | written once (`std::call_once`) by `RoleTable::build()` at the start, before any thread; read-only afterwards; wiped at the end of `main()` |
| Current roles (`RoleHolder`) | `server/auth.h` | thread-safe: a `shared_ptr` to an immutable `RoleTable` behind a mutex; a request takes a snapshot, `POST /v1/reload` swaps it on the DB worker |
| Rate limit windows of `auth.denied` (`AuthAudit::limits`, one `DeniedLimit` per listener, BTD-357: each at most `auth.denied_peers_max` peer windows plus one overflow window and one total window, BTD-314) | `server/auth.cpp`, `server/denied_limit.cpp` | thread-safe: every call under the mutex of `AuthAudit`; the entries are written on the DB worker |
| Operation table (`OperationTable`) | `server/auth.cpp`, from `roles.json` | parsed in `main()` before the threads, read-only afterwards |
| Per connection: the identities with `auth.login`, the verify error of a refused certificate | `server/tls.cpp` (`ConnState`, SSL ex_data) | per connection: only the connection's own thread uses it; freed with the SSL object |
| CRL snapshot of the client CAs (`ClientCrls`, BTD-313) | `server/tls.cpp` | thread-safe: a `shared_ptr` to an immutable CRL stack, with references to the client CA certificates it covers (only read: name and key), behind a mutex; each handshake and each request takes a snapshot and hands it to `X509_verify_cert` (OpenSSL sorts a CRL's revoked list under the CRL's own lock), the start sets it before `listen_after_bind()`, a reload (`POST /v1/reload`, SIGHUP) swaps it on the DB worker; the reload never changes an `SSL_CTX` or its store |
| TLS context of a listener (`ListenerServer::ctx`, BTD-357) | `server/connections.cpp` | thread-safe: `setContext()` swaps the pointer and `newSession()` makes the session of a new connection, both under `ctxMutex`; the context itself is complete before the swap and does not change afterwards; an open connection holds a reference to the one it began with |
| Certificate and key in use of a TLS listener (`ServerCertificate::inUse`, BTD-357) | `server/server_certificate.cpp` | two hashes: written in `main()` before the threads, then only touched in the reload job on the DB worker |
| Paths of the EST and the HTTP listener (`PublicPaths`, BTD-357) | `server/public_paths.cpp` | filled in `main()` before the listeners run, read-only afterwards |
| Client CAs (`ClientCas`, BTD-313) | `server/main.cpp`, `server/tls.cpp` | read once at the start, a `shared_ptr` to an immutable list of certificates; read-only afterwards |
| `stopSignal`, `reloadSignal` | `server/main.cpp` | atomics set by the signal handlers, read by the watcher thread |
| Refusal hook of the TLS layer | `server/tls.cpp` | set before the listeners run, cleared after all of them have ended; read-only while connections run |
| `current` (identity of the request between pre-routing and route) | `server/routes.cpp` | `thread_local`: per pool thread, one request at a time |
| `PwDialogHeadless::readSource()` (the API keys, `tls.key_password`) | `lib/PwDialogCore.cpp` | at the start before the threads, and in the reload job on the DB worker; never on a request thread |

## Calls into `lib/` from a request thread (BTD-162)

| Call | Where | Status |
|---|---|---|
| `InventoryFilter::allFields()` | `server/routes.cpp`, `listFilter()` | thread-safe: reads a constant map, initialised once by C++ (function-local `static const`); the values of the filter are parsed on the DB worker |

## Server state of BTD-163 (health listener and metrics)

| State | Where | Status |
|---|---|---|
| Audit counters, last counted seq, time of the last count (`Metrics::audit`, `restored`, `auditSeq`, `auditAt`) | `server/metrics.cpp` | only touched on the DB worker (`databaseText()` runs in a worker job) |
| Unchanging values of the certificates (`Metrics::certificates`) | `server/metrics.cpp` | only touched on the DB worker; one entry per certificate of the store, those of deleted ones are removed at the next scrape |
| Request latency histograms (`Metrics::latency`) | `server/metrics.cpp` | thread-safe: under `latencyMutex`; pool threads write, the metrics request reads |
| Calls of the worker by how they ended (`DbWorker::ended`) | `server/worker.h` | thread-safe: `std::atomic` counters |
| Readiness (`Readiness::started`, `pending`) | `server/health.cpp` | thread-safe: `std::atomic`, and `pending` with its own mutex, shared with the job; one readiness job waits at a time |
| Last audit write of the server (`auditWritten`) | `server/session.cpp` | only touched on the DB worker (`appendEntry()` and the readiness job) |
| Test seam `ServerTestSeams` (stall job) | `server/test_seams.cpp` | only with BXC_PKI_TEST_SEAMS and the environment variable `BXC_PKI_TEST_SEAMS=1`; queues a job nobody waits for, touches nothing else |
| Test seam `ServerTestSeams::endListener` (BTD-357) | `server/test_seams.cpp` | set in `main()` before the health listener runs, then only read; `stop()` of the library may be called from any thread |

## Conclusion

Work off the worker touches no unresolved item. The request threads of `server/routes.cpp` use only
cpp-httplib, OpenSSL (`X509_digest` and the DNs of the peer certificate of their own connection, the HMAC of a
presented API key), Qt Core JSON, the server's own state above, the immutable action names of `AuditLog`
and `JsonReport::error()`, which builds a JSON object from its arguments and reads no global state. Audit
entries (`auth.login`, `auth.denied`, `config.reload`) and the CA lookups of the CA scope are jobs on the
worker. The open items
(BTD-174, BTD-172, the settings) are worker only until a request thread or a second worker needs them.
