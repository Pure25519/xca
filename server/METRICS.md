# xca-server metrics and probes (BTD-163)

## Probes

The probes run on the health listener, which is optional and set in `xca-server.json` (`health`):

- it uses plain HTTP and needs no client certificate;
- its address is a loopback address unless `allow_remote` is `true`;
- its port must differ from the port of the TLS listener, and no other process may listen on it;
- a connection has two seconds (or `limits.read_timeout_s` if that is shorter) to send its whole header, however the bytes are spread. Until then it holds no thread. At most 16 connections wait like this; a new one takes the place of the oldest, so a peer that fills the places does not shut out the probes. The limit does not depend on the address, because behind a proxy all probes come from one;
- four threads answer whole requests, and 16 more may wait for them; further ones are closed. A write takes at most two seconds, or `limits.write_timeout_s` if that is shorter.

It answers from before the database is opened until `server.stop` is written and the database is closed. While a stop waits for the lock of another process, `/health` is `200` and `/ready` is `503`.

| Request | Answer |
|---|---|
| `GET /health` | `200 {"status":"ok"}`: the process answers. No database job. With `"crl":"attention"` while a CA has not the CRL it needs (see [README.md](README.md)). |
| `GET /ready` | `200 {"status":"ok"}`, or `503 {"status":"not_ready"}` |
| anything else | `404`, no body is read |

`/ready` is ready only when all of these hold:

- the database is open, the TLS listener is bound and the server is not stopping;
- a job on the database worker takes and gives back the write lock that an audit entry needs, within `min(limits.job_timeout_s, 2)` seconds;
- the database is not read-only;
- no read of the items stopped with an SQL error (see `doc/audit-checkpoints.md`);
- if the last audit entry of the server was lost in the database, also because the transaction around it failed, that job could also commit a write (which leaves nothing behind).

While another process holds the database lock, or the worker is busy, the answer is not ready. The job waits for that lock for one second, so it does not keep the worker from the requests.

Only one readiness job waits at a time. Requests that arrive meanwhile get its answer. At most three wait, so that a thread is left for `/health`; a further one gets `503` at once. `/ready` writes no audit entry.

## Metrics

`GET /v1/metrics` (operation `getMetrics`) runs on the mTLS listener:

- the roles `ca_admin` and `auditor` may read it;
- a role that is limited to some CAs gets `403` (reason `ca_scope_unfiltered`);
- the format is the Prometheus text format 0.0.4 (`text/plain; version=0.0.4`).

Labels hold ids, serials and fingerprints, never a subject or a name.

- **`ca_id`** is the bootstrap id of the CA (for example `ca-a`), also for a renewed certificate with the same name and key. Without one it is `item-<item id>`, and `none` when the issuer is not in the database.
- **`serial`** is the serial number in hex, as the database stores it.
- **`fingerprint`** is the SHA-256 of the certificate DER in lowercase hex.

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `xca_audit_entries_total` | counter | `action`, `channel`, `result` | entries of the audit log |
| `xca_issuances_total` | counter | `channel` | `certificate.issue` and `certificate.renew` with result `success` |
| `xca_revocations_total` | counter | `channel` | `certificate.revoke` with result `success`, without the entries that repeat one of the log (`restored_from` is `sibling` or `audit`: a renewed CA takes over the revocations of its predecessor) |
| `xca_errors_total` | counter | `channel`, `action` | entries with result `failure` or `denied` |
| `xca_ca_certificate_expiry_seconds` | gauge | `ca_id`, `fingerprint` | seconds until a CA certificate expires (negative: expired) |
| `xca_certificate_expiry_seconds` | gauge | `ca_id` (issuer), `serial`, `fingerprint` | the same for every certificate, only up to `metrics.certificates_max` certificates |
| `xca_metrics_certificates_limited` | gauge | | `1` when the per-certificate values are left out |
| `xca_certificates` | gauge | `ca_id` (issuer) | certificates per issuing CA |
| `xca_certificates_unreadable_expiry` | gauge | `ca_id` (issuer) | certificates whose `notAfter` cannot be read; they have no value in the lifetime metrics |
| `xca_certificates_expiring` | gauge | `ca_id`, `within` (`7d`, `30d`) | certificates that expire within 7 or 30 days, without the revoked ones |
| `xca_certificate_min_expiry_seconds` | gauge | `ca_id` | the shortest remaining lifetime per issuing CA, without expired and revoked certificates; absent if there is no other |
| `xca_client_crl_expiry_seconds` | gauge | `fingerprint` (of the client CA; if `tls.client_ca` has several certificates of one CA, with the same name and key, only one of them) | seconds until the `nextUpdate` of the CRL in use for a client CA; negative: its clients are refused until a new CRL is loaded |
| `xca_ca_crl_expiry_seconds` | gauge | `ca_id` | seconds until the `nextUpdate` of the latest CRL of a CA (negative: expired); absent without a CRL |
| `xca_ca_crl_blocked` | gauge | `ca_id`, `reason` | `1` for a CA without the CRL it needs; `reason` is the error code, `crl_missing` for a CA that never had one. A renewed CA has the label of its oldest generation in the database; the line `crl_not_issued` on stderr names the one that signs |
| `xca_ca_crl_issue_seconds` | gauge | `ca_id` | the time the last CRL took that this process issued for the CA |
| `xca_ca_crl_check_age_seconds` | gauge | | seconds since the last check of all CAs; absent before the first one. More than twice `crl.check_interval_s`: the scheduler does not get through |
| `xca_audit_checkpoint_age_seconds` | gauge | | seconds since the last `audit.checkpoint` entry; absent without one |
| `xca_http_request_duration_seconds` | histogram | `operation_id` | from the check of the role, after the login entry and the body, to the answer; no value for a 401 |
| `xca_db_queue_length` | gauge | | jobs waiting for the database worker |
| `xca_db_jobs_total` | counter | `state` (`done`, `failed`, `queue_full`, `timed_out`, `stopping`) | calls of the database worker by how they ended, with the audit entries a request waits for, without those nobody waits for; a read that a reload made start again counts as `failed` and once more |

A certificate without an expiry (`99991231235959Z`, RFC 5280) counts in `xca_certificates` and has no value in the lifetime metrics.

### Where the counters come from

The counters are read from the audit log. The log is append-only, so the counters only rise, they survive a restart, and they include the `cli` and `gui` channels.

- The first count reads the whole log.
- After that, only the entries after the last counted `seq` are read (`seq` is the primary key, so no extra index is needed).
- The result is cached for `metrics.audit_cache_s` seconds (required).

The latency, queue and job values belong to the process and start at zero.
A request that waits for the share of its client (`server/connections.h`) is not in the queue length, and its 503 after `job_timeout_s` is in no metric.

### The cost of a scrape

`GET /v1/metrics` runs on the database worker. What does not change of a certificate (`notAfter`, the fingerprint, whether it is a CA) is read once and kept until the certificate is deleted. A fingerprint is only made for a value that prints it: above `metrics.certificates_max` those of the CA certificates. The first scrape after the start is therefore slower than the following ones.

### Configuration

Both members of `metrics` are required (condition 5 of the architecture):

- `certificates_max`: up to this many certificates the per-certificate values are given; above it only the per-CA values.
- `audit_cache_s`: how long the audit counters are reused.

## Test seam

Only in a build with tests (`BXC_PKI_TEST_SEAMS`), and only while the environment variable `BXC_PKI_TEST_SEAMS=1` is set:

- `POST /_test/stall?seconds=N` on the health listener keeps the database worker busy for N seconds (1 to 60).
- `test_release_no_seams` checks that a build without tests has no seam.
