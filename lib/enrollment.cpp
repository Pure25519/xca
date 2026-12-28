/* vi: set sw=4 ts=4:
 *
 * Enrollment aliases and registrations (BTD-356), see enrollment.h
 */

#include "enrollment.h"
#include "audit.h"
#include "enrollment_rules.h"
#include "exception.h"
#include "func_base.h"
#include "index_check.h"
#include "key_context.h"
#include "pki_evp.h"
#include "sql.h"

#include <QDateTime>
#include <QObject>
#include <QRegularExpression>
#include <QStringDecoder>

#include <memory>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace {

const int keySize = 32, nonceSize = 12, tagSize = 16, saltSize = 16;
/* like the audit key (AuditKey::pbkdf2Iterations) */
const int iterations = 600000;
/* the first byte of what is encrypted here; another form gets another */
const char formVersion = 1;

/* The columns; a longer value is an error in PostgreSQL and is cut without
 * a word by MariaDB */
const int labelBytes = 64, nameBytes = 255;

[[noreturn]] void failed()
{
	throw serviceError("internal_error", QString("%1\n%2").arg(QObject::tr(
		"OpenSSL failed on a registration secret"),
		take_openssl_errors()));
}

QByteArray randomBytes(int size)
{
	QByteArray b(size, 0);
	if (RAND_bytes(reinterpret_cast<unsigned char *>(b.data()), size) != 1)
		failed();
	return b;
}

const unsigned char *bytes(const QByteArray &b, qsizetype at = 0)
{
	return reinterpret_cast<const unsigned char *>(b.constData()) + at;
}

typedef std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
		CipherContext;

/* version, nonce, ciphertext, tag */
QByteArray seal(const Passwd &key, const QByteArray &plain,
		const QByteArray &aad)
{
	CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
	QByteArray nonce = randomBytes(nonceSize);
	QByteArray out(plain.size(), 0), tag(tagSize, 0);
	unsigned char *to = reinterpret_cast<unsigned char *>(out.data());
	int len = 0, rest = 0;

	if (!ctx || key.size() != keySize ||
	    EVP_EncryptInit_ex2(ctx.get(), EVP_aes_256_gcm(), bytes(key),
			bytes(nonce), nullptr) != 1 ||
	    EVP_EncryptUpdate(ctx.get(), nullptr, &len, bytes(aad),
			aad.size()) != 1 ||
	    EVP_EncryptUpdate(ctx.get(), to, &len, bytes(plain),
			plain.size()) != 1 ||
	    EVP_EncryptFinal_ex(ctx.get(), to + len, &rest) != 1 ||
	    EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, tagSize,
			tag.data()) != 1)
		failed();
	return QByteArray(1, formVersion) + nonce + out + tag;
}

std::optional<Passwd> unseal(const Passwd &key, const QByteArray &sealed,
		const QByteArray &aad)
{
	const int size = sealed.size() - 1 - nonceSize - tagSize;
	if (size < 0 || sealed[0] != formVersion || key.size() != keySize)
		return std::nullopt;
	CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
	QByteArray tag = sealed.right(tagSize);
	Passwd plain;
	plain.resize(size);
	unsigned char *to = reinterpret_cast<unsigned char *>(plain.data());
	int len = 0, rest = 0;
	bool ok = ctx &&
		EVP_DecryptInit_ex2(ctx.get(), EVP_aes_256_gcm(), bytes(key),
			bytes(sealed, 1), nullptr) == 1 &&
		EVP_DecryptUpdate(ctx.get(), nullptr, &len, bytes(aad),
			aad.size()) == 1 &&
		EVP_DecryptUpdate(ctx.get(), to, &len,
			bytes(sealed, 1 + nonceSize), size) == 1 &&
		EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, tagSize,
			tag.data()) == 1 &&
		EVP_DecryptFinal_ex(ctx.get(), to + len, &rest) == 1;
	if (!ok) {
		ign_openssl_error();
		return std::nullopt;
	}
	return plain;
}

/* --- the key of the secrets ---------------------------------------------- */

const char keyAad[] = "bxc-pki enroll_keys";

Passwd derive(const Passwd &pass, const QByteArray &salt)
{
	Passwd key;
	key.resize(keySize);
	if (PKCS5_PBKDF2_HMAC(pass.constData(), pass.size(), bytes(salt),
			salt.size(), iterations, EVP_sha256(), keySize,
			reinterpret_cast<unsigned char *>(key.data())) != 1)
		failed();
	return key;
}

/* Base64 of the salt and the encrypted key */
QByteArray wrap(const Passwd &key, const Passwd &pass)
{
	QByteArray salt = randomBytes(saltSize);
	return (salt + seal(derive(pass, salt), key, keyAad)).toBase64();
}

std::optional<Passwd> unwrap(const QByteArray &wrapped, const Passwd &pass)
{
	QByteArray raw = QByteArray::fromBase64(wrapped);
	std::optional<Passwd> key = unseal(derive(pass, raw.left(saltSize)),
			raw.mid(saltSize), keyAad);
	return key && key->size() == keySize ? key : std::nullopt;
}

/* As stored, empty without a key */
QByteArray storedKey(qint64 *id = nullptr)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT id, wrapped FROM enroll_keys" + noIndex() +
			" ORDER BY id DESC");
	execOrThrow(q);
	if (!nextOrThrow(q))
		return QByteArray();
	if (id)
		*id = q.value(0).toLongLong();
	return q.value(1).toByteArray();
}

[[noreturn]] void unavailable()
{
	throw serviceError("enrollment_unavailable", QObject::tr(
		"The registration secrets cannot be read: their key does not "
		"open with the password of the database"));
}

/* The key derivation runs once per session: the session keeps the key with
 * the stored form it came from, which is read again each time */
Passwd openKey(const QByteArray &wrapped, const Passwd &pass)
{
	KeyContext *session = KeyContext::session();
	if (session && !wrapped.isEmpty() &&
	    session->enrollWrapped == wrapped)
		return session->enrollKey;
	std::optional<Passwd> key = unwrap(wrapped, pass);
	if (!key)
		unavailable();
	if (session) {
		session->enrollKey = *key;
		session->enrollWrapped = wrapped;
		session->enrollRefused.clear();
	}
	return *key;
}

/* Secrets without their key: a new key would hide that it is missing */
void refuseSecrets()
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT COUNT(*) FROM enroll_registrations" +
			noIndex() + " WHERE secret IS NOT NULL");
	execOrThrow(q);
	if (!nextOrThrow(q) || q.value(0).toLongLong() > 0)
		unavailable();
}

Passwd newKey(const Passwd &pass)
{
	Passwd key;
	key.resize(keySize);
	if (RAND_priv_bytes(reinterpret_cast<unsigned char *>(key.data()),
			keySize) != 1)
		failed();
	XSqlQuery q;
	SQL_PREPARE(q, "INSERT INTO enroll_keys (id, created, wrapped) "
			"VALUES (1, ?, ?)");
	q.bindValue(0, AuditLog::rfc3339(QDateTime::currentDateTimeUtc()));
	q.bindValue(1, QString::fromLatin1(wrap(key, pass)));
	execOrThrow(q);
	return key;
}

/* For a writer, in its transaction; the first one makes the key. pass is
 * the database password, hash the stored one it was checked against */
Passwd writeKey(const Passwd &pass, const QString &hash)
{
	if (pki_evp::sessionHash() != hash)
		pki_evp::throwPasswordChanged();
	QByteArray wrapped = storedKey();
	if (!wrapped.isEmpty())
		return openKey(wrapped, pass);
	refuseSecrets();
	return newKey(pass);
}

/* --- rows ----------------------------------------------------------------- */

struct Row
{
	Enrollment::Registration reg{};
	QByteArray secret{};    // encrypted; empty: none
};

/* What is authenticated with the secret; the lengths keep two different
 * rows from giving the same bytes */
QByteArray rowAad(const Enrollment::Registration &r)
{
	QByteArray aad("bxc-pki enroll_registrations");
	for (const QByteArray &part : { r.protocol.toUtf8(), r.label.toUtf8(),
			QByteArray::number(r.id), r.name.toUtf8(), r.document,
			r.notAfter.toUtf8(), QByteArray::number(int(r.retired)) })
		aad += ' ' + QByteArray::number(part.size()) + ':' + part;
	return aad;
}

/* The rows of an alias, or those of a name. Compared again here: MariaDB
 * ignores the case and spaces at the end */
QList<Row> rows(const QString &protocol, const QString &label,
		const std::optional<QString> &name = std::nullopt)
{
	QList<Row> list;
	XSqlQuery q;
	SQL_PREPARE(q, QString("SELECT id, protocol, label, name, document, "
		"secret, not_after, uses, created, retired "
		"FROM enroll_registrations%1 WHERE protocol=? AND label=?%2 "
		"ORDER BY id").arg(IndexCheck::avoidIndex(),
			name ? " AND name=?" : ""));
	q.bindValue(0, protocol);
	q.bindValue(1, label);
	if (name)
		q.bindValue(2, *name);
	execOrThrow(q);
	while (nextOrThrow(q)) {
		Row r;
		r.reg.id = q.value(0).toLongLong();
		r.reg.protocol = q.value(1).toString();
		r.reg.label = q.value(2).toString();
		r.reg.name = q.value(3).toString();
		r.reg.document = q.value(4).toString().toUtf8();
		r.secret = QByteArray::fromBase64(q.value(5).toByteArray());
		r.reg.notAfter = q.value(6).toString();
		r.reg.uses = q.value(7).toLongLong();
		r.reg.created = q.value(8).toString();
		r.reg.retired = q.value(9).toInt() != 0;
		if (r.reg.protocol == protocol && r.reg.label == label &&
		    (!name || (!name->isEmpty() && r.reg.name == *name)))
			list << r;
	}
	return list;
}

bool expired(const Enrollment::Registration &r)
{
	if (r.notAfter.isEmpty())
		return false;
	QDateTime end = QDateTime::fromString(r.notAfter, Qt::ISODate);
	return !end.isValid() || end < QDateTime::currentDateTimeUtc();
}

QByteArray digestOf(const QByteArray &secret)
{
	QByteArray md(EVP_MAX_MD_SIZE, 0);
	unsigned int size = 0;
	if (EVP_Digest(secret.constData(), secret.size(),
			reinterpret_cast<unsigned char *>(md.data()), &size,
			EVP_sha256(), nullptr) != 1)
		failed();
	md.resize(size);
	return md;
}

/* The time does not depend on where they differ, nor on the length of the
 * stored one */
bool same(const Passwd &a, const Passwd &b)
{
	QByteArray x = digestOf(a), y = digestOf(b);
	bool equal = CRYPTO_memcmp(x.constData(), y.constData(), x.size()) == 0;
	secretCleanse(x);
	secretCleanse(y);
	return equal;
}

/* The key for a login: of the session, without a question. A failure is
 * remembered, or anybody could keep the program busy with the derivation.
 * Not for a writer: its password was checked, that of the session may be
 * empty or an old one */
std::optional<Passwd> loginKey()
{
	QByteArray wrapped = storedKey();
	if (wrapped.isEmpty()) {
		refuseSecrets();
		return std::nullopt;
	}
	KeyContext *session = KeyContext::session();
	if (session && session->enrollRefused == wrapped &&
	    session->enrollRefusedHash == session->passHash)
		unavailable();
	try {
		return openKey(wrapped, pki_evp::sessionPassword());
	} catch (serviceError &err) {
		if (session && err.code == "enrollment_unavailable") {
			session->enrollRefused = wrapped;
			session->enrollRefusedHash = session->passHash;
		}
		throw;
	}
}

void require(bool ok, const QString &what)
{
	if (!ok)
		throw serviceError("invalid_enrollment", what);
}

/* The columns take the text of a document, and rowAad() its bytes */
void checkDocument(const QByteArray &document)
{
	require(QString::fromUtf8(document).toUtf8() == document,
		QObject::tr("An enrollment document is not valid UTF-8"));
}

/* UTC to the second or finer, as it is compared by expired() */
void checkEnd(const QString &notAfter)
{
	static const QRegularExpression form("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T"
		"[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z\\z");
	require(notAfter.isEmpty() || (form.match(notAfter).hasMatch() &&
		QDateTime::fromString(notAfter, Qt::ISODate).isValid()),
		QObject::tr("'%1' is no UTC time such as 2027-01-31T12:00:00Z")
			.arg(notAfter));
}

/* A MariaDB database that is not UTF-8 stores ? for a character it does not
 * have, and says nothing */
void stored(bool same)
{
	require(same, QObject::tr("The database did not store the values as "
		"they were given; its character set may not be UTF-8"));
}

void checkAlias(const QString &protocol, const QString &label)
{
	require(protocol == "est" || protocol == "cmp", QObject::tr(
		"'%1' is no enrollment protocol").arg(protocol));
	require(!label.isEmpty() && label.toUtf8().size() <= labelBytes,
		QObject::tr("The label of an enrollment alias has 1 to %1 bytes")
			.arg(labelBytes));
	require(label.trimmed() == label, QObject::tr("The label of an "
		"enrollment alias starts or ends with a space"));
}

/* The row as it was just written */
void checkStored(const Enrollment::Registration &reg)
{
	for (const Row &r : rows(reg.protocol, reg.label, reg.name)) {
		if (r.reg.id == reg.id)
			return stored(rowAad(r.reg) == rowAad(reg));
	}
	stored(false);
}

/* The alias of the table with this label. In MariaDB OPCUA and opcua are
 * one key: another case is refused, except to remove what is there */
std::optional<Enrollment::Alias> storedAlias(const QString &protocol,
		const QString &label, bool exact = false)
{
	for (const Enrollment::Alias &a : Enrollment::aliases()) {
		if (exact && a.label != label)
			continue;
		if (a.protocol != protocol ||
		    a.label.compare(label, Qt::CaseInsensitive) != 0)
			continue;
		require(a.label == label, QObject::tr("The enrollment alias "
			"'%1' exists as '%2'").arg(label, a.label));
		return a;
	}
	return std::nullopt;
}

QString aliasId(const QString &protocol, const QString &label)
{
	return protocol + ":" + label;
}

AuditParams params(const Enrollment::Registration &r)
{
	return AuditParams().set("protocol", r.protocol).set("alias", r.label)
			.set("registration_id", r.id).set("name", r.name);
}

/* Of a row that is in use now: whoever has the secret of a registration
 * for every name gets a certificate for every name */
AuditParams written(const Enrollment::Registration &r)
{
	AuditParams p = params(r);
	QStringList broad;
	try {
		if (!r.retired)
			broad = RegistrationRules::fromJson(r.document).broad;
	} catch (serviceError &) {
		/* a document nothing can be issued with */
	}
	if (!broad.isEmpty())
		p.warn("registration_pattern_broad")
			.set("broad_patterns", broad.join(' '));
	return p;
}

} // namespace

void Enrollment::checkSecret(const Passwd &secret, int minimum)
{
	int characters = 0;
	QStringDecoder utf8(QStringDecoder::Utf8,
			QStringConverter::Flag::Stateless);
	QString text = utf8(secret);
	SecretGuard guard(text);
	if (utf8.hasError())
		throw serviceError("registration_secret_invalid", QObject::tr(
			"The secret of a registration is not valid UTF-8"));
	for (char c : secret)
		characters += (c & 0xc0) != 0x80;
	minimum = qMax(minimum, secretLengthLowest);
	if (characters < minimum)
		throw serviceError("registration_secret_too_short", QObject::tr(
			"The secret of a registration has fewer than %1 "
			"characters").arg(minimum));
}

QList<Enrollment::Alias> Enrollment::aliases()
{
	QList<Alias> list;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT protocol, label, document, enabled, created "
			"FROM enroll_aliases" + IndexCheck::avoidIndex() +
			" ORDER BY protocol, label");
	execOrThrow(q);
	while (nextOrThrow(q)) {
		Alias a;
		a.protocol = q.value(0).toString();
		a.label = q.value(1).toString();
		a.document = q.value(2).toString().toUtf8();
		a.enabled = q.value(3).toInt() != 0;
		a.created = q.value(4).toString();
		list << a;
	}
	return list;
}

void Enrollment::store(const ServiceContext &ctx, const Alias &given,
		bool removed)
{
	Alias alias = given;
	alias.enabled = alias.enabled && !removed;
	/* what another program stored can always be removed */
	if (!removed) {
		checkAlias(alias.protocol, alias.label);
		checkDocument(alias.document);
	}
	AuditParams p = AuditParams().set("protocol", alias.protocol)
			.set("alias", alias.label).set("enabled", alias.enabled);
	const QString change = removed ? AuditLog::actionAliasRemove :
			AuditLog::actionAliasUpdate;
	auditedTransaction(ctx, change, "enrollment",
			aliasId(alias.protocol, alias.label), p, [&]() {
		std::optional<Alias> known = storedAlias(alias.protocol,
				alias.label, removed);
		require(known || !removed, QObject::tr("There is no enrollment "
			"alias '%1'").arg(alias.label));
		XSqlQuery q;
		SQL_PREPARE(q, known ?
			"UPDATE enroll_aliases" + noIndex() +
				" SET document=?, enabled=? "
				"WHERE protocol=? AND label=?" :
			QString("INSERT INTO enroll_aliases (document, enabled, "
				"protocol, label, created) VALUES (?,?,?,?,?)"));
		q.bindValue(0, QString::fromUtf8(alias.document));
		q.bindValue(1, int(alias.enabled));
		q.bindValue(2, alias.protocol);
		q.bindValue(3, alias.label);
		if (!known)
			q.bindValue(4, AuditLog::rfc3339(
					QDateTime::currentDateTimeUtc()));
		execOrThrow(q);
		std::optional<Alias> now = storedAlias(alias.protocol,
				alias.label, removed);
		stored(now && now->document == alias.document &&
			now->enabled == alias.enabled);
		QStringList changed;
		if (known && known->document != alias.document)
			changed << "document";
		if (known && known->enabled != alias.enabled)
			changed << "enabled";
		if (known)
			p.set("changed", changed.join(','));
		AuditLog::append(ctx, known ? change :
				AuditLog::actionAliasCreate, "enrollment",
				aliasId(alias.protocol, alias.label), p);
	});
}

QList<Enrollment::Registration> Enrollment::registrations(
		const QString &protocol, const QString &label)
{
	QList<Registration> list;
	for (const Row &r : rows(protocol, label))
		list << r.reg;
	return list;
}

qint64 Enrollment::add(const ServiceContext &ctx, const Registration &reg,
		const Passwd &secret, int minimum)
{
	Registration r = reg;
	checkAlias(r.protocol, r.label);
	require(!r.name.isEmpty() && r.name.toUtf8().size() <= nameBytes,
		QObject::tr("The name of a registration has 1 to %1 bytes")
			.arg(nameBytes));
	require(QString::fromUtf8(r.name.toUtf8()) == r.name, QObject::tr(
		"The name of a registration is not valid Unicode"));
	checkDocument(r.document);
	checkEnd(r.notAfter);
	checkEnd(r.created);
	checkSecret(secret, minimum);
	if (r.created.isEmpty())
		r.created = AuditLog::rfc3339(QDateTime::currentDateTimeUtc());
	r.id = r.uses = 0;
	r.retired = false;

	Passwd pass;
	QString hash;
	auditedTransaction(ctx, AuditLog::actionRegistrationCreate,
			"registration", QString(), params(r), [&]() {
		pass = pki_evp::databasePassword(QObject::tr("Please enter the "
			"database password to store a registration secret"),
			&hash);
	}, [&]() {
		require(storedAlias(r.protocol, r.label).has_value(),
			QObject::tr("There is no enrollment alias '%1' for %2")
				.arg(r.label, r.protocol));
		Passwd key = writeKey(pass, hash);
		XSqlQuery q;
		SQL_PREPARE(q, "SELECT MAX(id) FROM enroll_registrations" +
				noIndex());
		execOrThrow(q);
		r.id = (nextOrThrow(q) ? q.value(0).toLongLong() : 0) + 1;
		SQL_PREPARE(q, "INSERT INTO enroll_registrations (id, protocol, "
			"label, name, document, secret, not_after, uses, "
			"created, retired) VALUES (?,?,?,?,?,?,?,0,?,0)");
		q.bindValue(0, r.id);
		q.bindValue(1, r.protocol);
		q.bindValue(2, r.label);
		q.bindValue(3, r.name);
		q.bindValue(4, QString::fromUtf8(r.document));
		q.bindValue(5, QString::fromLatin1(
				seal(key, secret, rowAad(r)).toBase64()));
		q.bindValue(6, r.notAfter);
		q.bindValue(7, r.created);
		execOrThrow(q);
		checkStored(r);
		AuditLog::append(ctx, AuditLog::actionRegistrationCreate,
			"registration", QString::number(r.id), written(r));
	});
	return r.id;
}

void Enrollment::update(const ServiceContext &ctx, const Registration &reg,
		const Passwd *given)
{
	QString action = reg.retired ? AuditLog::actionRegistrationRemove :
			AuditLog::actionRegistrationUpdate;
	Passwd pass;
	QString hash;
	auditedTransaction(ctx, action, "registration", QString::number(reg.id),
			params(reg), [&]() {
		pass = pki_evp::databasePassword(QObject::tr("Please enter the "
			"database password to store a registration secret"),
			&hash);
	}, [&]() {
		std::optional<Row> old;
		/* rows() finds nothing by an empty name, which only another
		 * program can have stored */
		for (const Row &r : reg.name.isEmpty() ?
				rows(reg.protocol, reg.label) :
				rows(reg.protocol, reg.label, reg.name)) {
			if (r.reg.id == reg.id && r.reg.name == reg.name)
				old = r;
		}
		require(old.has_value(), QObject::tr("There is no registration "
			"%1 of this name in the alias").arg(reg.id));
		Registration next = old->reg;
		next.document = reg.document;
		next.notAfter = reg.notAfter;
		next.retired = reg.retired;
		/* what another program stored must not keep the row alive */
		if (next.document != old->reg.document)
			checkDocument(next.document);
		if (next.notAfter != old->reg.notAfter)
			checkEnd(next.notAfter);
		std::optional<Passwd> key, secret;
		try {
			key = writeKey(pass, hash);
			secret = unseal(*key, old->secret, rowAad(old->reg));
		} catch (serviceError &err) {
			if (err.code != "enrollment_unavailable")
				throw;
		}
		if (given && !key)
			unavailable();
		const bool lost = !secret;
		if (given) {
			require(lost || same(*secret, *given), QObject::tr(
				"The secret of the registration %1 can be read "
				"and is another one").arg(reg.id));
			secret = *given;
		}
		if (!secret && !reg.retired)
			throw serviceError("registration_unreadable",
				QObject::tr("The secret of the registration %1 "
				"cannot be read; it can only be retired")
				.arg(reg.id));
		XSqlQuery q;
		SQL_PREPARE(q, "UPDATE enroll_registrations" + noIndex() +
			" SET document=?, not_after=?, retired=?, secret=? "
			"WHERE id=?");
		q.bindValue(0, QString::fromUtf8(next.document));
		q.bindValue(1, next.notAfter);
		q.bindValue(2, int(next.retired));
		q.bindValue(3, secret ? QVariant(QString::fromLatin1(
			seal(*key, *secret, rowAad(next)).toBase64())) :
			QVariant(QMetaType(QMetaType::QString)));
		q.bindValue(4, next.id);
		execOrThrow(q);
		if (secret)
			checkStored(next);
		QStringList changed;
		if (next.document != old->reg.document)
			changed << "document";
		if (next.notAfter != old->reg.notAfter)
			changed << "not_after";
		if (next.retired != old->reg.retired)
			changed << "retired";
		if (lost)
			changed << "secret";
		AuditLog::append(ctx, next.retired && !old->reg.retired ?
				AuditLog::actionRegistrationRemove :
				AuditLog::actionRegistrationUpdate,
				"registration", QString::number(next.id),
				written(next).set("changed", changed.join(',')));
	});
}

QMap<qint64, Enrollment::SecretState> Enrollment::compare(
		const QList<Presented> &secrets)
{
	QMap<qint64, SecretState> states;
	std::optional<Passwd> key;
	QByteArray wrapped = storedKey();
	if (!wrapped.isEmpty()) {
		Passwd pass = pki_evp::databasePassword(QObject::tr("Please "
			"enter the database password to read the registration "
			"secrets"));
		try {
			key = openKey(wrapped, pass);
		} catch (serviceError &err) {
			if (err.code != "enrollment_unavailable")
				throw;
		}
	}
	for (const Presented &p : secrets) {
		for (const Row &r : rows(p.protocol, p.label, p.name)) {
			std::optional<Passwd> secret;
			if (key)
				secret = unseal(*key, r.secret, rowAad(r.reg));
			states[r.reg.id] = !secret ? unreadableSecret :
				same(*secret, p.secret) ? sameSecret :
						otherSecret;
		}
	}
	return states;
}

bool Enrollment::replaceLostKey(const ServiceContext &ctx)
{
	Passwd pass;
	QString hash;
	bool replaced = false;
	auditedTransaction(ctx, AuditLog::actionEnrollKeyReplace, "enrollment",
			QString(), AuditParams(), [&]() {
		pass = pki_evp::databasePassword(QObject::tr("Please enter the "
			"database password to store a registration secret"),
			&hash);
	}, [&]() {
		try {
			writeKey(pass, hash);
			return;
		} catch (serviceError &err) {
			if (err.code != "enrollment_unavailable")
				throw;
		}
		XSqlQuery q;
		SQL_PREPARE(q, "DELETE FROM enroll_keys" + noIndex());
		execOrThrow(q);
		newKey(pass);
		replaced = true;
		AuditLog::append(ctx, AuditLog::actionEnrollKeyReplace,
				"enrollment", QString(), AuditParams());
	});
	return replaced;
}

QList<Enrollment::Registration> Enrollment::candidates(const QString &protocol,
		const QString &label, const QString &name,
		const Passwd &presented, QList<qint64> *unreadable)
{
	QList<Registration> list;
	std::optional<Passwd> key = loginKey();
	bool compared = false;
	if (key) {
		for (const Row &r : rows(protocol, label, name)) {
			if (r.reg.retired || expired(r.reg))
				continue;
			std::optional<Passwd> secret = unseal(*key, r.secret,
					rowAad(r.reg));
			if (!secret) {
				if (unreadable)
					*unreadable << r.reg.id;
				continue;
			}
			compared = true;
			if (same(*secret, presented))
				list << r.reg;
		}
	}
	if (!compared) {
		/* what a known name costs */
		static const Passwd zeros(QByteArray(keySize, 0));
		static const QByteArray dummy = seal(zeros, zeros, keyAad);
		std::optional<Passwd> secret = unseal(zeros, dummy, keyAad);
		(void)same(secret.value_or(zeros), presented);
	}
	return list;
}

std::optional<Passwd> Enrollment::secretFor(const QString &protocol, const QString &label,
		const QString &name, QList<qint64> *unreadable)
{
	std::optional<Passwd> newest;
	std::optional<Passwd> key = loginKey();
	if (!key)
		return newest;
	for (const Row &r : rows(protocol, label, name)) {
		if (r.reg.retired || expired(r.reg))
			continue;
		std::optional<Passwd> secret = unseal(*key, r.secret,
				rowAad(r.reg));
		if (secret)
			newest = secret;
		else if (unreadable)
			*unreadable << r.reg.id;
	}
	return newest;
}

bool Enrollment::reencrypt(const Passwd &newPass)
{
	qint64 id = 0;
	QByteArray wrapped = storedKey(&id);
	if (wrapped.isEmpty())
		return true;
	Passwd key;
	try {
		key = openKey(wrapped, pki_evp::databasePassword(QObject::tr(
			"Please enter the current database password")));
	} catch (serviceError &err) {
		if (err.code != "enrollment_unavailable")
			throw;
		return false;
	}
	XSqlQuery q;
	SQL_PREPARE(q, "UPDATE enroll_keys" + noIndex() +
			" SET wrapped=? WHERE id=?");
	q.bindValue(0, QString::fromLatin1(wrap(key, newPass)));
	q.bindValue(1, id);
	execOrThrow(q);
	return true;
}
