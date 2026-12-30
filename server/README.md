# xca-server: operation

The probes and the metrics are in [METRICS.md](METRICS.md). This page is about the listeners, the checks for the enrollment and the CRLs of the CAs.

## The listeners (BTD-357)

| Listener | Transport | What answers there |
|---|---|---|
| REST (`listen`, `tls`, `limits`) | TLS, client certificate or API key | `/v1/...` |
| EST (`est`) | TLS with a certificate of its own, client certificate optional | nothing yet: EST is BTD-361 |
| HTTP (`http`) | plain | nothing yet: CMP is BTD-360, the CRLs and CA certificates are BTD-358 |
| health (`health`) | plain, loopback | `/health`, `/ready`, see [METRICS.md](METRICS.md) |

A section switches its listener on; without `est` and `http` the server is what it was. Every member is required but `key_password` and `connections_per_peer_max`:

```json
"est":  { "address": "0.0.0.0", "port": 8444,
          "tls": { "cert": "/etc/xca-server/est.pem", "key": "/etc/xca-server/est.key", "key_password": "file:/run/secrets/est-key" },
          "limits": { "payload_max_bytes": 131072, "header_max_bytes": 8192, "read_timeout_s": 10, "write_timeout_s": 10,
                      "keep_alive_max_count": 10, "job_timeout_s": 14, "worker_threads": 4, "accept_queue_max": 64 } },
"http": { "address": "0.0.0.0", "port": 8080,
          "limits": { "payload_max_bytes": 131072, "header_max_bytes": 8192, "read_timeout_s": 10, "write_timeout_s": 10,
                      "keep_alive_max_count": 10, "job_timeout_s": 14, "worker_threads": 8, "accept_queue_max": 128 } }
```

- **Nothing of REST answers on EST or HTTP,** also not with a valid API key. A path that a listener does not have is 404 there, without a body and without an audit entry.
- **All ports are bound before the database is opened.** If one is taken, the server does not start (`listen_failed` with address, port and listener) and has written nothing. If a listener ends by itself later, the whole server stops with exit code 1.
- **The certificate of EST** must chain to the root of the label its clients use, because a client may take that root from `cacerts` as its only trust anchor; `cert` holds the chain. Its SAN needs every name and address the clients use.
- **EST accepts any client certificate in the handshake.** Whether it counts is decided for each request. A proxy in front of EST must pass TLS through.
- **Limits and refusals count for each listener.** `accept_queue_full` and `peer_connections_full` on stderr and `auth.denied` in the audit log have the member `listener`. The job queue of the database (`limits.queue_max`) is one for all.
- Behind the published port of a container every client has the address of the gateway: set `connections_per_peer_max` to `worker_threads` plus `accept_queue_max` there.

### Reload

`POST /v1/reload` and SIGHUP re-read the roles, the CRLs of the client CAs, and the certificate and key of REST and EST. It is all or nothing: one file that does not load refuses the whole reload, and everything in use stays.

- A certificate or key counts as new when the content of its file has changed. New connections get it, open ones go on. Replace both files, then reload.
- `key_password` is read again only for a changed certificate or key, and then from `env:` or a regular file. A variable cannot change in a running process, so a key with a new password needs `file:` or a restart. A reload does not say that a new `key_password` is wrong while the files are the same: the next start does.
- `restart_required` in the answer, and in the event `config_reload` on stderr, names what has changed in the file and needs a restart, for example `/est/port`, or `/http` for a section that is new or gone. Until then the listeners go on as they started. Changed client CAs or `auth.api_keys` refuse the reload.

## Enrollment: checks at the start (BTD-356)

**A role must name a client certificate with `sha256` if its issuer is a CA where devices enroll**, that is a CA of an enabled alias of the bootstrap file. By subject and issuer alone, a device could get a certificate with the subject of an administrator from that CA and log in with it. Otherwise the server does not start: exit code 2 and the code `role_needs_sha256`, with the JSON pointer of the entry, for example `/roles/0/client_certs/1`. `POST /v1/reload` answers 422 with the same code, and SIGHUP writes it to stderr; the roles in use stay. `--check-config` opens no database and cannot tell.

```json
{ "subject": "CN=admin,O=BxC", "issuer": "CN=Device CA", "sha256": "<fingerprint of the certificate>" }
```

Only enabled aliases count. Certificates issued while an alias was enabled are valid until they expire or are revoked: keep `sha256` in the role after the alias has been disabled. Better still, issue the certificates of administrators from a CA of their own.

**A CA whose key the server cannot use** is named once at the start, on stderr and with its id in `cannot_sign` of the audit entry `server.start`. The server starts anyway, and an alias of this CA answers `enrollment_unavailable`.

```json
{ "event": "ca_cannot_sign", "ca_id": 7, "ca_name": "Own CA", "code": "key_password_required" }
```

| Code | Meaning |
|---|---|
| `key_password_required` | The key has a password of its own, and nobody types it here. Give it the password of the database |
| `key_on_token` | The key is on a token, which asks for a PIN |
| `no_private_key` | The database has only the certificate; named only for a CA of an enabled alias |

The line `crl_not_issued` below is a different one: it comes when a CRL of such a CA is due.

## The CRL scheduler (BTD-355)

While `xca-server` runs it holds the database, so `bxc-pki crl --if-due` cannot issue a CRL. The server does it itself: it looks at every CA when it has started, and then every `crl.check_interval_s` seconds. The scheduler cannot be switched off, because the CRLs would expire without a word.

```json
"crl": { "check_interval_s": 600 }
```

The member is optional: 10 to 3600 seconds, 600 without it. A CRL is valid for at least one day.

**A running `xca-server` issues CRLs without being asked.** Started on a copy of a production database it does so there, too, and the CRLs get the same numbers as those of the original. Do not start the server to look at a copy: use the command line, for example `bxc-pki crl --if-due --plan`.

The check does not delay the start: the listeners come up as without it, and each CA is an ordinary job of the database worker after that.

A CA gets a new CRL by the same rule as with `crl --if-due` (see `cli/README.md`): when the latest one lacks a revocation, or is past its re-issue point (a third of its validity unless `--crl-reissue-fraction` says otherwise).

- A CA with a key that never had a CRL gets none. The first CRL is a decision of a person: an imported CA may have CRLs with higher numbers elsewhere. The metric `xca_ca_crl_blocked` has it with the reason `crl_missing`, a line on stderr names its id; stop the server and run `bxc-pki crl --ca <id>`.
- A CA without a private key, or an expired one, is skipped.
- A CA that needs a CRL and cannot get one does not hold up the others.

### What the server tells

| Where | What |
|---|---|
| stderr, one JSON object per line | `crl_issued` for each CRL, `crl_not_issued` with `code` and `detail` once for each cause, `crl_check_failed` when the CAs could not be looked at, `warning` with the code `crl_issue_slow` |
| audit log | `crl.generate` on the channel `rest`; one failure entry for each CA and cause, and another one when the CA was in order meanwhile. A restart repeats none. A cause that concerns the whole database gives one entry for each CA that has a CRL (`crl --if-due` writes one for all). When the CAs could not be looked at at all there is only the line on stderr |
| `GET /health` | `"crl":"attention"` while a CA has not the CRL it needs. The status stays 200, and `/ready` does not change: a restart helps nobody here |
| `GET /v1/metrics` | the `xca_ca_crl_*` metrics |

Causes that need a person:

| Code | What to do |
|---|---|
| a code of a password, for example `missing_password` | The key of the CA has a password of its own. The server knows only the password of the database and asks nobody. Give the key the password of the database, in XCA with *Reset password* in the menu of the key, or issue the CRLs of this CA by hand |
| `crl_settings_invalid` | The CRL settings of the CA are damaged. Stop the server and run `bxc-pki crl --ca <id>` with all three of `--crl-validity`, `--crl-reissue-fraction` and `--crl-size-budget`: this replaces them |
| `database_damaged`, `database_index_damaged`, `database_index_unchecked` | Nothing is issued for any CA with a CRL, because a revocation could be missing in it. Repair the database or restore a backup |
| `clock_behind` | see below |

### When the clock was wrong

A clock that runs ahead makes CRLs that seem to be due. They are dated in the future, and a client with the right time refuses them. When the clock is right again, the server issues nothing for these CAs: the code is `clock_behind`, because the new CRL would be older than the one that is published. This is the way out, for each CA that is named on stderr:

1. Check the clock of the host. When it is behind now, the CRLs are right: set the clock, and the code goes away with the next check. The other steps are only for CRLs that are really dated in the future.
2. Stop the server.
3. Issue a CRL dated now, with the `ca_id` of the line on stderr and the time in UTC, for example `bxc-pki crl --db /data/bxc-pki.xdb --password env:XCA_SERVER_DB_PASSWORD --ca 2 --this-update 2027-01-15T08:00:00Z --allow-stale-crl`. Its number is higher than that of the CRL from the future.
4. Start the server and publish the new CRL.

A clock that is behind the latest CRL shows up as `clock_behind`. One that is behind but not that far issues CRLs that expire earlier than they seem to, and the metrics do not show it, because they use the same clock: watch the time synchronisation of the host.

### Large CRLs

A CRL is signed on the database worker, like every other write. Requests wait meanwhile, and `/ready` answers `503` when it has waited for two seconds. A stop (`SIGTERM`) waits for the signature that has begun and begins no other one.

Measured on 2026-12-28 with one EC P-256 CA on a busy build host:

| State of the CA | Time on the worker |
|---|---|
| 10,000 revocations in the CRL | 0.2 s for each CRL |
| 20,000 | 0.5 s |
| 50,000 | 2.1 s |
| 100,000 | 7.5 s |
| 20,000 revoked certificates that have expired and left the CRL | 2.7 s for each check, also when nothing is due; about 6 s when it issues a CRL |

So `/ready` stays 200 up to about 40,000 revocations in a CRL and about 7,000 revoked certificates that have expired and are still in the database. The second case comes back with each check, because the rule verifies the signature of every such certificate again, twice when a CRL is issued; a longer `crl.check_interval_s` makes it rarer. Give the process more time to stop than a CRL takes: `docker stop` kills it after ten seconds unless `--stop-timeout` says otherwise.

One that took longer than two seconds is named on stderr (`crl_issue_slow`, with the CA, the number of revocations and the time); `xca_ca_crl_issue_seconds` has the time of every CA. The default size budget of a CRL is 4096 bytes, about a hundred revocations; revocations of expired certificates leave the CRL.
