/* The "32bit hash" in public_keys, x509super, requests, certs and crls
 * is used to quickly find items in the DB by reference.
 * It consists of the first 4 bytes of a SHA1 hash.
 * Collisions are of course possible.
 *
 * All binaries are stored Base64 encoded in a column of type
 * ' B64_BLOB ' It is defined here as 'TEXT' which is huge, except
 * on mysql where LONGTEXT is used.
 */

#define B64_BLOB "_B64_BLOB_"

/*
 * The B64(DER(something)) function means DER encode something
 * and then Base64 encode that.
 * So finally this is PEM without newlines, header and footer
 *
 * Dates are always stored as 'CHAR(15)' in the
 * ASN.1 Generalized time 'yyyyMMddHHmmssZ' format
 */

#define DB_DATE "CHAR(15)"

/*
 * Configuration settings from
 *  the Options dialog, window size, last export directory,
 *  default key type and size,
 *  table column (position, sort order, visibility)
 */

	schemas[0]
<< "CREATE TABLE settings ("
	"key_ CHAR(20) UNIQUE, "        // mySql does not like 'key' or 'option"
	"value " B64_BLOB ")"
<< "INSERT INTO settings (key_, value) VALUES ('schema', '" INITIAL_SCHEMA_VERSION "')"

/*
 * All items (keys, tokens, requests, certs, crls, templates)
 * are stored here with the primary key and some common data
 * The other tables containing the details reference the 'id'
 * as FOREIGN KEY.
 */
<< "CREATE TABLE items("
	"id INTEGER PRIMARY KEY, "
	"name VARCHAR(128), "                // Internal name of the item
	"type INTEGER, "                // enum pki_type
	"source INTEGER, "                // enum pki_source
	"date " DB_DATE ", "                // Time of insertion (creation/import)
	"comment VARCHAR(2048), "
	"stamp INTEGER NOT NULL DEFAULT 0, " // indicate concurrent access
	"del SMALLINT NOT NULL DEFAULT 0)"

/*
 * Storage of public keys. Private keys and tokens also store
 * their public part here.
 */
<< "CREATE TABLE public_keys ("
	"item INTEGER, "                // reference to items(id)
	"type CHAR(4), "                // RSA DSA EC (as text)
	"hash INTEGER, "                // 32 bit hash
	"len INTEGER, "                        // key size in bits
	"\"public\" " B64_BLOB ", "        // B64(DER(public key))
	"FOREIGN KEY (item) REFERENCES items (id))"

/*
 * The private part of RSA, DSA, EC keys.
 * references to 'items' and 'public_keys'
 */
<< "CREATE TABLE private_keys ("
	"item INTEGER, "                // reference to items(id)
	"ownPass INTEGER, "                // Encrypted by DB pwd or own pwd
	"private " B64_BLOB ", "        // B64(Encrypt(DER(private key)))
	"FOREIGN KEY (item) REFERENCES items (id))"

/*
 * Smart cards or other PKCS#11 tokens
 * references to 'items' and 'public_keys'
 */
<< "CREATE TABLE tokens ("
	"item INTEGER, "                  // reference to items(id)
	"card_manufacturer VARCHAR(64), " // Card location data
	"card_serial VARCHAR(64), "          // as text
	"card_model VARCHAR(64), "
	"card_label VARCHAR(64), "
	"slot_label VARCHAR(64), "
	"object_id VARCHAR(64), "          // Unique ID on the token
	"FOREIGN KEY (item) REFERENCES items (id))"

/*
 * Encryption and hash mechanisms supported by a token
 */
<< "CREATE TABLE token_mechanism ("
	"item INTEGER, "                // reference to items(id)
	"mechanism INTEGER, "                // PKCS#11: CK_MECHANISM_TYPE
	"FOREIGN KEY (item) REFERENCES items (id))"

/*
 * An X509 Super class, consisting of a
 *  - Distinguishd name hash
 *  - Referenced key in the database
 *  - hash of the public key, used for lookups if there
 *    is no key to reference
 * used by Requests and certificates and the use-counter of keys:
 * 'SELECT from x509super WHERE pkey=?'
 */
<< "CREATE TABLE x509super ("
	"item INTEGER, "                // reference to items(id)
	"subj_hash INTEGER, "           // 32 bit hash of the Distinguished name
	"pkey INTEGER, "                // reference to the key items(id)
	"key_hash INTEGER, "            // 32 bit hash of the public key
	"FOREIGN KEY (item) REFERENCES items (id), "
	"FOREIGN KEY (pkey) REFERENCES items (id)) "

/*
 * PKCS#10 Certificate request details
 * also takes information from the 'x509super' table.
 */
<< "CREATE TABLE requests ("
	"item INTEGER, "                // reference to items(id)
	"hash INTEGER, "                // 32 bit hash of the request
	"signed INTEGER, "              // Whether it was once signed.
	"request " B64_BLOB ", "        // B64(DER(PKCS#10 request))
	"FOREIGN KEY (item) REFERENCES items (id)) "

/*
 * X509 certificate details
 * also takes information from the 'x509super' table.
 * The content of the columns: hash, iss_hash, serial, ca
 * can also be retrieved directly from the certificate, but are good
 * to lurk around for faster lookup
 */
<< "CREATE TABLE certs ("
	"item INTEGER, "                // reference to items(id)
	"hash INTEGER, "                // 32 bit hash of the cert
	"iss_hash INTEGER, "            // 32 bit hash of the issuer DN
	"serial VARCHAR(64), "          // Serial number of the certificate
	"issuer INTEGER, "              // The items(id) of the issuer or NULL
	"ca INTEGER, "                  // CA: yes / no from BasicConstraints
	"cert " B64_BLOB ", "           // B64(DER(certificate))
	"FOREIGN KEY (item) REFERENCES items (id), "
	"FOREIGN KEY (issuer) REFERENCES items (id)) "

/*
 * X509 cartificate Authority data
 */
<< "CREATE TABLE authority ("
	"item INTEGER, "                // reference to items(id)
	"template INTEGER, "            // items(id) of the default template
	"crlExpire " DB_DATE ", "       // CRL expiry date
	"crlNo INTEGER, "               // Last CRL Number
	"crlDays INTEGER, "             // CRL days until renewal
	"dnPolicy VARCHAR(1024), "      // DistinguishedName policy (UNUSED)
	"FOREIGN KEY (item) REFERENCES items (id), "
	"FOREIGN KEY (template) REFERENCES items (id)) "

/*
 * Storage of CRLs
 */
<< "CREATE TABLE crls ("
	"item INTEGER, "                // reference to items(id)
	"hash INTEGER, "                // 32 bit hash of the CRL
	"num INTEGER, "                 // Number of revoked certificates
	"iss_hash INTEGER, "            // 32 bit hash of the issuer DN
	"issuer INTEGER, "              // The items(id) of the issuer or NULL
	"crl " B64_BLOB ", "            // B64(DER(revocation list))
	"FOREIGN KEY (item) REFERENCES items (id), "
	"FOREIGN KEY (issuer) REFERENCES items (id)) "

/*
 * Revocations (serial, date, reason, issuer) used to create new
 * CRLs. 'Manage revocations'
 */
<< "CREATE TABLE revocations ("
	"caId INTEGER, "                // reference to certs(item)
	"serial VARCHAR(64), "          // Serial of the revoked certificate
	"date " DB_DATE ", "            // Time of creating the revocation
	"invaldate " DB_DATE ", "       // Time of invalidation
	"crlNo INTEGER, "               // Crl Number of CRL of first appearance
	"reasonBit INTEGER, "           // Bit number of the revocation reason
	"FOREIGN KEY (caId) REFERENCES items (id))"

/*
 * Templates
 */
<< "CREATE TABLE templates ("
	"item INTEGER, "                // reference to items(id)
	"version INTEGER, "             // Version of the template format
	"template " B64_BLOB ", "       // The base64 encoded template
	"FOREIGN KEY (item) REFERENCES items (id))"

/* Views */
<< "CREATE VIEW view_public_keys AS " + db_base::viewSelect("public_keys")

<< "CREATE VIEW view_certs AS " + db_base::viewSelect("certs")

<< "CREATE VIEW view_requests AS " + db_base::viewSelect("requests")

<< "CREATE VIEW view_crls AS " + db_base::viewSelect("crls")

<< "CREATE VIEW view_templates AS " + db_base::viewSelect("templates")

<< "CREATE VIEW view_private AS " + db_base::viewSelect("private")


<< "CREATE INDEX i_settings_key_ ON settings (key_)"
<< "CREATE INDEX i_items_id ON items (id)"
<< "CREATE INDEX i_public_keys_item ON public_keys (item)"
<< "CREATE INDEX i_public_keys_hash ON public_keys (hash)"
<< "CREATE INDEX i_private_keys_item ON private_keys (item)"
<< "CREATE INDEX i_tokens_item ON tokens (item)"
<< "CREATE INDEX i_token_mechanism_item ON token_mechanism (item)"
<< "CREATE INDEX i_x509super_item ON x509super (item)"
<< "CREATE INDEX i_x509super_subj_hash ON x509super (subj_hash)"
<< "CREATE INDEX i_x509super_key_hash ON x509super (key_hash)"
<< "CREATE INDEX i_x509super_pkey ON x509super (pkey)"
<< "CREATE INDEX i_requests_item ON requests (item)"
<< "CREATE INDEX i_requests_hash ON requests (hash)"
<< "CREATE INDEX i_certs_item ON certs (item)"
<< "CREATE INDEX i_certs_hash ON certs (hash)"
<< "CREATE INDEX i_certs_iss_hash ON certs (iss_hash)"
<< "CREATE INDEX i_certs_serial ON certs (serial)"
<< "CREATE INDEX i_certs_issuer ON certs (issuer)"
<< "CREATE INDEX i_certs_ca ON certs (ca)"
<< "CREATE INDEX i_authority_item ON authority (item)"
<< "CREATE INDEX i_crls_item ON crls (item)"
<< "CREATE INDEX i_crls_hash ON crls (hash)"
<< "CREATE INDEX i_crls_iss_hash ON crls (iss_hash)"
<< "CREATE INDEX i_crls_issuer ON crls (issuer)"
<< "CREATE INDEX i_revocations_caId_serial ON revocations (caId, serial)"
<< "CREATE INDEX i_templates_item ON templates (item)"
<< "CREATE INDEX i_items_stamp ON items (stamp)"

	;
/* Schema Version 2: Views added to quickly load the data */

/* Schema Version 3: Add indexes over hashes and primary, foreign keys */

/* Schema Version 4: Add private key view to extract a private key with:
	mysql:      mysql -sNp -u xca xca_msq -e
	or sqlite:  sqlite3 ~/sqlxdb.xdb
	or psql:    psql -t -h 192.168.140.7 -U xca -d xca_pg -c
	        'SELECT private FROM view_private WHERE name=\"pk8key\";' |\
	        base64 -d | openssl pkcs8 -inform DER
 * First mysql/psql will ask for a password and then OpenSSL will ask for
 * the database password.
 */

/* Schema Version 5: Extend settings value size from 1024 to B64_BLOB
 * SQLite does not support 'ALTER TABLE settings MODIFY ...'
 */

	schemas[5]
<< "ALTER TABLE settings RENAME TO __settings"
<< "CREATE TABLE settings ("
	"key_ CHAR(20) UNIQUE, "        // mySql does not like 'key' or 'option'
	"value " B64_BLOB ")"
<< "INSERT INTO settings(key_, value) "
	"SELECT key_, value "
	"FROM __settings"
<< "DROP TABLE __settings"
<< "UPDATE settings SET value='6' WHERE key_='schema'"
	;

	schemas[6]
<< "ALTER TABLE items ADD del SMALLINT NOT NULL DEFAULT 0"
<< "CREATE INDEX i_items_del ON items (del)"
<< "UPDATE settings SET value='7' WHERE key_='schema'"
	;

	schemas[7]
// OpenVPN TA (tls-auth) keys associated to the CA to be
// the same for all issued certificates
<< "CREATE TABLE takeys ("
	"item INTEGER UNIQUE, "        // reference to items(id) of the CA
	"value " B64_BLOB ", "         // The base64 encoded 2048 bit key
	"FOREIGN KEY (item) REFERENCES items (id))"
<< "UPDATE settings SET value='8' WHERE key_='schema'"
	;

/* Migrations of the bxc-pki fork. They are counted under the settings key
 * 'bxc_schema' (absent = 0), independent of upstream's 'schema', so that
 * upstream can keep numbering its own migrations: a future upstream
 * schema 9 runs as usual and never collides with a fork migration.
 * An upstream XCA still opens a fork database (its 'schema' is unchanged)
 * but writes no audit entries; verify() reports what it changed in the
 * revocations table. Decision of BTD-29, review of xca#6.
 */

	bxc_schemas[0]
// Audit log (BTD-29, lib/audit.h): append-only, every row chained to its
// predecessor by SHA-256
<< "CREATE TABLE audit_log ("
	"seq INTEGER PRIMARY KEY, "     // 1, 2, 3, ... without gaps
	"created VARCHAR(32), "         // UTC time, RFC 3339
	"actor VARCHAR(256), "          // os:<login>, apikey:<id>, cert:<fp>
	"channel VARCHAR(8), "          // gui, cli, rest, est, cmp
	"action VARCHAR(64), "          // e.g. certificate.revoke
	"object_type VARCHAR(32), "
	"object_id VARCHAR(128), "
	"params " B64_BLOB ", "         // canonical JSON (RFC 8785), not Base64
	"result VARCHAR(16), "          // success, failure, denied
	"error_code VARCHAR(64), "
	"prev_hash CHAR(64), "          // hex SHA-256 of the previous row
	"hash CHAR(64))"                // hex SHA-256 of this row
<< "INSERT INTO settings (key_, value) VALUES ('bxc_schema', '1')"
	;

	bxc_schemas[1]
// Signing keys of the audit checkpoints (BTD-37, lib/audit_key.h), kept
// apart from items so that no key function of XCA can select them
<< "CREATE TABLE audit_keys ("
	"key_id CHAR(64) PRIMARY KEY, " // hex SHA-256 of the DER public key
	"created VARCHAR(32), "         // UTC time, RFC 3339
	"key_type VARCHAR(16), "        // ed25519
	"public_key " B64_BLOB ", "     // PEM
	"private " B64_BLOB ", "        // PKCS#8, AES-256, database password;
	                                // NULL once retired
	"retired SMALLINT NOT NULL DEFAULT 0)"
// The newest checkpoint is looked up on every append
<< "CREATE INDEX i_audit_log_action ON audit_log (action)"
<< "UPDATE settings SET value='2' WHERE key_='bxc_schema'"
	;

	bxc_schemas[2]
// Full key type names in public_keys (BTD-16): CHAR(4) held "ML-D" for
// all three ML-DSA and "SLH-" for all twelve SLH-DSA parameter sets.
// SQLite cannot change a column type, so the table is rebuilt (like
// schema 5); view_public_keys depends on it and is created again. The
// "_old" name keeps the table prefix (XSqlQuery::rewriteQuery()).
<< "DROP VIEW view_public_keys"
<< "ALTER TABLE public_keys RENAME TO public_keys_old"
<< "CREATE TABLE public_keys ("
	"item INTEGER, "                // reference to items(id)
	"type VARCHAR(32), "            // RSA DSA EC ED25519 ML-DSA-65 ...
	"hash INTEGER, "                // 32 bit hash
	"len INTEGER, "                 // key size in bits
	"\"public\" " B64_BLOB ", "     // B64(DER(public key))
	"FOREIGN KEY (item) REFERENCES items (id))"
<< "INSERT INTO public_keys (item, type, hash, len, \"public\") "
	"SELECT item, type, hash, len, \"public\" FROM public_keys_old"
<< "DROP TABLE public_keys_old"
<< "CREATE INDEX i_public_keys_item ON public_keys (item)"
<< "CREATE INDEX i_public_keys_hash ON public_keys (hash)"
// The only type longer than four characters before: Ed25519. Keys of a
// type XCA did not know then (Ed448, ML-DSA, SLH-DSA imported before
// BTD-16) were stored with an empty type and keep it here: SQL cannot
// tell them apart. XCA itself reads the type from the key.
<< "UPDATE public_keys SET type='ED25519' WHERE type='ED25'"
<< "CREATE VIEW view_public_keys AS " + db_base::viewSelect("public_keys")
<< "UPDATE settings SET value='3' WHERE key_='bxc_schema'"
	;

	bxc_schemas[3]
// Profiles and name policies as versioned documents (BTD-167,
// lib/profile_store.h): one row per version, the JSON document as text.
// IF NOT EXISTS: MariaDB commits DDL at once, so a failed migration
// leaves tables behind that a second run must accept.
<< "CREATE TABLE IF NOT EXISTS profiles ("
	"name VARCHAR(64), "            // profile id of the document
	"version INTEGER, "             // 1, 2, 3, ... per name
	"document " B64_BLOB ", "       // JSON (schemas/profile.schema.json)
	"created VARCHAR(32), "         // UTC time, RFC 3339
	"retired SMALLINT NOT NULL DEFAULT 0, "
	"PRIMARY KEY (name, version))"
<< "CREATE TABLE IF NOT EXISTS policies ("
	"name VARCHAR(64), "
	"version INTEGER, "
	"document " B64_BLOB ", "       // JSON (schemas/policy.schema.json)
	"created VARCHAR(32), "
	"retired SMALLINT NOT NULL DEFAULT 0, "
	"PRIMARY KEY (name, version))"
// The profiles and policies a CA may use, the policies of a profile
<< "CREATE TABLE IF NOT EXISTS assignments ("
	"owner_type VARCHAR(8), "       // ca or profile
	"owner VARCHAR(64), "           // items(id) of the CA, or profile name
	"kind VARCHAR(8), "             // profile or policy
	"name VARCHAR(64))"
// The profile version and the policies a certificate was issued under
<< "CREATE TABLE IF NOT EXISTS issued_profiles ("
	"item INTEGER UNIQUE, "         // reference to items(id)
	"profile VARCHAR(64), "
	"version INTEGER, "
	"policy_names VARCHAR(1024), "  // comma separated policy names
	"FOREIGN KEY (item) REFERENCES items (id))"
<< "UPDATE settings SET value='4' WHERE key_='bxc_schema'"
	;

	bxc_schemas[4]
// The predecessor of a renewed certificate (BTD-56). No foreign key to
// the predecessor: a renewal with "replace" deletes it, its serial stays.
<< "CREATE TABLE IF NOT EXISTS renewals ("
	"item INTEGER UNIQUE, "         // items(id) of the new certificate
	"predecessor INTEGER, "         // items(id) of the predecessor
	"predecessor_serial VARCHAR(64), "
	"rekey SMALLINT, "              // 1: a new key, 0: the same key
	"FOREIGN KEY (item) REFERENCES items (id))"
<< "UPDATE settings SET value='5' WHERE key_='bxc_schema'"
	;

	bxc_schemas[5]
// The filtered columns of the inventory filters (BTD-162), derived from the
// certificate: written with it (lib/cert_index.cpp), filled for older
// certificates after the open. Text that a filter matches exactly is
// indexed by a hash of it, so no index has to hold a long key. A part of the
// subject is searched in subject_lower; no index helps there.
<< "CREATE TABLE IF NOT EXISTS cert_index ("
	"item INTEGER UNIQUE, "         // items(id) of the certificate
	"not_before BIGINT, "           // UTC seconds since the epoch, NULL
	"not_after BIGINT, "            // if the certificate has no valid time
	"key_type VARCHAR(32), "        // keytype name (BTD-237) or OpenSSL's
	"key_bits INTEGER, "
	"subject TEXT, "                // x509name::searchText()
	"subject_lower TEXT, "          // in lower case (Qt: all of Unicode)
	"subject_hash INTEGER, "        // CertIndex::hash(subject)
	"FOREIGN KEY (item) REFERENCES items (id))"
<< "CREATE TABLE IF NOT EXISTS cert_san ("
	"item INTEGER, "                // items(id) of the certificate
	"type VARCHAR(8), "             // dns, ip, email, uri
	"value TEXT, "
	"value_hash INTEGER, "          // CertIndex::hash(value)
	"FOREIGN KEY (item) REFERENCES items (id))"
// Named filters of REST and the CLI (BTD-162): the canonical filter JSON
<< "CREATE TABLE IF NOT EXISTS saved_queries ("
	"name VARCHAR(64) UNIQUE, "
	"collection VARCHAR(16), "      // certificates, keys, requests, crls
	"filter TEXT, "
	"ca_issuer VARCHAR(64), "       // IssuerState::issuerId() of its ca
	"created VARCHAR(32), "         // RFC 3339, UTC
	"created_by VARCHAR(256))"
<< "CREATE INDEX IF NOT EXISTS i_cert_index_not_before ON cert_index (not_before)"
<< "CREATE INDEX IF NOT EXISTS i_cert_index_not_after ON cert_index (not_after)"
<< "CREATE INDEX IF NOT EXISTS i_cert_index_key_type ON cert_index (key_type)"
<< "CREATE INDEX IF NOT EXISTS i_cert_index_subject ON cert_index (subject_hash)"
<< "CREATE INDEX IF NOT EXISTS i_cert_san_item ON cert_san (item)"
<< "CREATE INDEX IF NOT EXISTS i_cert_san_value ON cert_san (value_hash)"
<< "CREATE INDEX IF NOT EXISTS i_issued_profiles_profile ON issued_profiles (profile)"
<< "UPDATE settings SET value='6' WHERE key_='bxc_schema'"
	;

	bxc_schemas[6]
// Enrollment through EST and CMP (BTD-356, lib/enrollment.h). An alias is an
// EST label or a CMP path
<< "CREATE TABLE IF NOT EXISTS enroll_aliases ("
	"protocol VARCHAR(8), "         // est or cmp
	"label VARCHAR(64), "
	"document " B64_BLOB ", "       // JSON
	"enabled SMALLINT NOT NULL DEFAULT 1, "
	"created VARCHAR(32), "         // UTC time, RFC 3339
	"PRIMARY KEY (protocol, label))"
// Who may ask at an alias for what. Never deleted, only retired: the audit
// log names the id, and a used one must not come back
<< "CREATE TABLE IF NOT EXISTS enroll_registrations ("
	"id INTEGER PRIMARY KEY, "      // 1, 2, 3, ... set by the program
	"protocol VARCHAR(8), "
	"label VARCHAR(64), "
	"name VARCHAR(255), "           // at most 255 bytes of UTF-8
	"document " B64_BLOB ", "       // JSON
	"secret " B64_BLOB ", "         // AES-256-GCM, bound to the row
	"not_after VARCHAR(32), "       // UTC time, RFC 3339; empty: no end
	"uses INTEGER NOT NULL DEFAULT 0, "
	"created VARCHAR(32), "
	"retired SMALLINT NOT NULL DEFAULT 0)"
// What was handed out through an alias: one row for each message, also for
// one that gets a certificate issued before. A row stays when its certificate is
// deleted: a CMP message seen before must not issue again. No foreign key:
// upstream XCA deletes certificates without knowing this table. SQLite gives
// the id of a deleted item to a new one, so the row names the certificate
// by its fingerprint, too
<< "CREATE TABLE IF NOT EXISTS enroll_issued ("
	"id INTEGER PRIMARY KEY, "      // in the order of the answers
	"item INTEGER, "                // items(id); NULL: deleted
	"fingerprint CHAR(64), "        // hex SHA-256 of the certificate
	"protocol VARCHAR(8), "
	"label VARCHAR(64), "
	"registration INTEGER, "        // NULL: by a client certificate
	"request_hash CHAR(64), "       // hex SHA-256 of the signed part of
	                                // the CSR
	"message_hash CHAR(64), "       // the same of a CMP message, or NULL
	"created VARCHAR(32))"          // when the certificate was issued,
	                                // also if it is handed out again
// The key of the registration secrets, encrypted with the database password
<< "CREATE TABLE IF NOT EXISTS enroll_keys ("
	"id INTEGER PRIMARY KEY, "
	"created VARCHAR(32), "
	"wrapped " B64_BLOB ")"
<< "CREATE INDEX IF NOT EXISTS i_enroll_registrations_label ON enroll_registrations (protocol, label)"
<< "CREATE INDEX IF NOT EXISTS i_enroll_issued_fingerprint ON enroll_issued (fingerprint)"
<< "CREATE INDEX IF NOT EXISTS i_enroll_issued_item ON enroll_issued (item)"
<< "CREATE INDEX IF NOT EXISTS i_enroll_issued_request ON enroll_issued (request_hash)"
<< "CREATE INDEX IF NOT EXISTS i_enroll_issued_message ON enroll_issued (message_hash)"
<< "UPDATE settings SET value='7' WHERE key_='bxc_schema'"
	;

/* When adding new tables or views, also add them to the list
 * in XSqlQuery::rewriteQuery(QString) in lib/sql.cpp
 */
