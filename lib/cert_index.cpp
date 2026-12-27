/* vi: set sw=4 ts=4:
 *
 * Inventory filter columns (BTD-162), see cert_index.h.
 */

#include "cert_index.h"
#include "index_check.h"

#include <ctime>

#include <QCryptographicHash>
#include <QDateTime>
#include <QList>
#include <QPair>
#include <QTimeZone>
#include <QVariant>

#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "dn_text.h"
#include "func.h"
#include "pki_key.h"
#include "pki_x509.h"
#include "sql.h"
#include "test_seams.h"
#include "x509name.h"

namespace CertIndex {

qint64 hash(const QString &text)
{
#ifdef BXC_PKI_TEST_SEAMS
	/* a collision of every text (test_service_inventory_filter) */
	if (TestSeams::filterHashForced())
		return 1;
#endif
	QByteArray d = QCryptographicHash::hash(text.toUtf8(),
						QCryptographicHash::Sha256);
	/* 31 bits: fits a signed INTEGER of every database, stable across
	 * builds and platforms */
	return ((quint32(uchar(d[0])) << 24) | (quint32(uchar(d[1])) << 16) |
		(quint32(uchar(d[2])) << 8) | quint32(uchar(d[3]))) & 0x7fffffff;
}

QString withoutNul(const QString &text)
{
	return QString(text).replace(QChar(0), "\\00");
}

static QString ip(const ASN1_OCTET_STRING *o)
{
	return dntext::ipText(ASN1_STRING_get0_data(o), ASN1_STRING_get_length(o));
}

static QString ia5(const ASN1_IA5STRING *s)
{
	return withoutNul(QString::fromLatin1(reinterpret_cast<const char *>(
		ASN1_STRING_get0_data(s)), ASN1_STRING_get_length(s)));
}

/* (type, value) of every dNSName, iPAddress, rfc822Name and URI */
static QList<QPair<QString, QString>> sans(X509 *x)
{
	QList<QPair<QString, QString>> out;
	GENERAL_NAMES *names = static_cast<GENERAL_NAMES *>(
		X509_get_ext_d2i(x, NID_subject_alt_name, nullptr, nullptr));
	if (!names) {
		ign_openssl_error();
		return out;
	}
	for (int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
		const GENERAL_NAME *n = sk_GENERAL_NAME_value(names, i);
		switch (n->type) {
		case GEN_DNS:
			/* DNS names compare without case (RFC 4343) */
			out << qMakePair(QString("dns"), ia5(n->d.dNSName).toLower());
			break;
		case GEN_IPADD:
			out << qMakePair(QString("ip"), ip(n->d.iPAddress));
			break;
		case GEN_EMAIL:
			out << qMakePair(QString("email"), ia5(n->d.rfc822Name));
			break;
		case GEN_URI:
			out << qMakePair(QString("uri"), ia5(n->d.uniformResourceIdentifier));
			break;
		}
	}
	GENERAL_NAMES_free(names);
	return out;
}

/* not a1time: that keeps 99991231235959Z as the epoch 0 */
std::optional<qint64> seconds(const ASN1_TIME *t)
{
	struct tm tm{};
	/* without a time ASN1_TIME_to_tm() returns now */
	if (!t || !ASN1_TIME_to_tm(t, &tm)) {
		ign_openssl_error();
		return std::nullopt;
	}
	return QDateTime(QDate(tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday),
			QTime(tm.tm_hour, tm.tm_min, tm.tm_sec),
			QTimeZone::utc()).toSecsSinceEpoch();
}

static QVariant sqlSeconds(const ASN1_TIME *t)
{
	std::optional<qint64> s = seconds(t);
	return s ? QVariant(*s) : QVariant(QMetaType(QMetaType::LongLong));
}

QString keyType(const EVP_PKEY *pkey)
{
	QString type = keytype::byPKEY(pkey).name;
	if (type.isEmpty()) {
		const char *n = EVP_PKEY_get0_type_name(pkey);
		type = n ? QString(n) : QString("unknown");
	}
	return type;
}

/* The rows of one certificate; the caller holds the transaction */
static QSqlError write(qint64 item, X509 *x)
{
	XSqlQuery q;
	SQL_PREPARE(q, "DELETE FROM cert_index" + IndexCheck::avoidIndex() +
			" WHERE item=?");
	q.bindValue(0, item);
	q.exec();
	if (q.lastError().isValid())
		return q.lastError();
	SQL_PREPARE(q, "DELETE FROM cert_san" + IndexCheck::avoidIndex() +
			" WHERE item=?");
	q.bindValue(0, item);
	q.exec();
	if (q.lastError().isValid())
		return q.lastError();

	const EVP_PKEY *pkey = X509_get0_pubkey(x);
	QString subject = x509name(X509_get_subject_name(x)).searchText();
	SQL_PREPARE(q, "INSERT INTO cert_index (item, not_before, not_after, "
			"key_type, key_bits, subject, subject_lower, "
			"subject_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
	q.bindValue(0, item);
	q.bindValue(1, sqlSeconds(X509_get0_notBefore(x)));
	q.bindValue(2, sqlSeconds(X509_get0_notAfter(x)));
	q.bindValue(3, pkey ? keyType(pkey) : QString("unknown"));
	q.bindValue(4, pkey ? EVP_PKEY_get_bits(pkey) : 0);
	q.bindValue(5, subject);
	q.bindValue(6, subject.toLower());
	q.bindValue(7, hash(subject));
	q.exec();
	if (q.lastError().isValid())
		return q.lastError();

	for (const auto &san : sans(x)) {
		SQL_PREPARE(q, "INSERT INTO cert_san (item, type, value, "
				"value_hash) VALUES (?, ?, ?, ?)");
		q.bindValue(0, item);
		q.bindValue(1, san.first);
		q.bindValue(2, san.second);
		q.bindValue(3, hash(san.second));
		q.exec();
		if (q.lastError().isValid())
			return q.lastError();
	}
	ign_openssl_error();
	return QSqlError();
}

QSqlError store(const pki_x509 *cert)
{
	return write(cert->getSqlItemId().toLongLong(), cert->getCert());
}

/* Certificates of undeleted items without a cert_index row */
static const char *missingRows =
	"FROM certs c JOIN items i ON i.id = c.item "
	"LEFT JOIN cert_index x ON x.item = c.item "
	"WHERE i.del = 0 AND x.item IS NULL";

int missing()
{
	XSqlQuery q;
	SQL_PREPARE(q, QString("SELECT count(*) %1").arg(missingRows));
	q.exec();
	return q.first() ? q.value(0).toInt() : -1;
}

QList<qint64> missingItems()
{
	QList<qint64> items;
	XSqlQuery q;
	SQL_PREPARE(q, QString("SELECT c.item %1 ORDER BY c.item")
			.arg(missingRows));
	execOrThrow(q);
	while (nextOrThrow(q))
		items << q.value(0).toLongLong();
	return items;
}

namespace {

enum class Wrote { nothingLeft, all, refused, stopped };

/* The rows of the next limit certificates after the item id after, in one
 * transaction; after moves on to the last one it looked at. refused: the
 * database did not take the row of that one, nothing is written. */
Wrote writeNext(qint64 &after, int limit, int &written)
{
	Transaction;
	if (!TransBegin())
		return Wrote::stopped;
	XSqlQuery q;
	SQL_PREPARE(q, QString("SELECT c.item, c.cert %1 AND c.item > ? "
			"ORDER BY c.item LIMIT ?").arg(missingRows));
	q.bindValue(0, after);
	q.bindValue(1, limit);
	if (!q.exec())
		return Wrote::stopped;
	QList<QPair<qint64, QByteArray>> batch;
	while (q.next())
		batch << qMakePair(q.value(0).toLongLong(),
			QByteArray::fromBase64(q.value(1).toByteArray()));
	if (batch.isEmpty())
		return Wrote::nothingLeft;
	int rows = 0;
	for (const auto &row : batch) {
		after = row.first;
		const unsigned char *p = reinterpret_cast<const unsigned char *>(
				row.second.constData());
		X509 *x = d2i_X509(nullptr, &p, row.second.size());
		if (!x) {
			/* stays without a row; the loaders report the
			 * certificate itself (BTD-95) */
			ign_openssl_error();
			qWarning() << "cert_index: item" << row.first
				<< "does not decode";
			continue;
		}
		QSqlError e = write(row.first, x);
		X509_free(x);
		if (e.isValid()) {
			qWarning() << "cert_index: item" << row.first << e.text();
			/* a full or read-only database refuses every row */
			return sqlErrorCode(QSqlDatabase::database().driverName(),
				e.nativeErrorCode()) == "database_error" ?
				Wrote::refused : Wrote::stopped;
		}
		rows++;
	}
	if (!TransCommit())
		return Wrote::stopped;
	written += rows;
	return Wrote::all;
}

} // namespace

int backfill(int batchSize, int *batches)
{
	int written = 0, done = 0;
	/* Keyset over the item id: a certificate without a row that stays
	 * is left behind instead of being selected again. A batch with a
	 * row that is refused is written again one by one: PostgreSQL takes
	 * nothing more in a transaction after an error. */
	qint64 after = -1;
	int single = 0;
	for (;;) {
		qint64 last = after;
		Wrote w = writeNext(last, single ? 1 : batchSize, written);
		if (w == Wrote::nothingLeft || w == Wrote::stopped)
			break;
		if (w == Wrote::refused && !single) {
			single = batchSize;
			continue;
		}
		after = last;
		if (single)
			single--;
		if (w == Wrote::all)
			done++;
	}
	if (batches)
		*batches = done;
	return written;
}

}
