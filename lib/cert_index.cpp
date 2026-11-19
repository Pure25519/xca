/* vi: set sw=4 ts=4:
 *
 * Inventory filter columns (BTD-162), see cert_index.h.
 */

#include "cert_index.h"

#include <QCryptographicHash>
#include <QList>
#include <QPair>

#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "asn1time.h"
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

static QString ip(const ASN1_OCTET_STRING *o)
{
	const unsigned char *p = ASN1_STRING_get0_data(o);
	int len = ASN1_STRING_get_length(o);
	if (len == 4)
		return QString("%1.%2.%3.%4").arg(p[0]).arg(p[1]).arg(p[2])
			.arg(p[3]);
	if (len != 16)
		return QString(QByteArray(reinterpret_cast<const char *>(p), len)
				.toHex());
	/* RFC 5952: lower case, leading zeros dropped, the longest run of
	 * two or more zero groups (the first of equal ones) as "::" */
	int groups[8];
	for (int i = 0; i < 8; i++)
		groups[i] = (p[2 * i] << 8) | p[2 * i + 1];
	int best = -1, bestLen = 0;
	for (int i = 0; i < 8;) {
		if (groups[i]) {
			i++;
			continue;
		}
		int j = i;
		while (j < 8 && !groups[j])
			j++;
		if (j - i > bestLen && j - i >= 2) {
			best = i;
			bestLen = j - i;
		}
		i = j;
	}
	QString out;
	for (int i = 0; i < 8; i++) {
		if (i == best) {
			out += "::";
			i += bestLen - 1;
			continue;
		}
		if (!out.isEmpty() && !out.endsWith(':'))
			out += ':';
		out += QString::number(groups[i], 16);
	}
	return out;
}

static QString ia5(const ASN1_IA5STRING *s)
{
	return QString::fromLatin1(reinterpret_cast<const char *>(
		ASN1_STRING_get0_data(s)), ASN1_STRING_get_length(s));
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
			out << qMakePair(QString("dns"), ia5(n->d.dNSName));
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

static QString keyType(const EVP_PKEY *pkey)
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
	SQL_PREPARE(q, "DELETE FROM cert_index WHERE item=?");
	q.bindValue(0, item);
	q.exec();
	if (q.lastError().isValid())
		return q.lastError();
	SQL_PREPARE(q, "DELETE FROM cert_san WHERE item=?");
	q.bindValue(0, item);
	q.exec();
	if (q.lastError().isValid())
		return q.lastError();

	const EVP_PKEY *pkey = X509_get0_pubkey(x);
	QString subject = x509name(X509_get_subject_name(x)).rfc4514();
	SQL_PREPARE(q, "INSERT INTO cert_index (item, not_before, not_after, "
			"key_type, key_bits, subject, subject_hash) "
			"VALUES (?, ?, ?, ?, ?, ?, ?)");
	q.bindValue(0, item);
	q.bindValue(1, a1time(X509_get0_notBefore(x)).toSecsSinceEpoch());
	q.bindValue(2, a1time(X509_get0_notAfter(x)).toSecsSinceEpoch());
	q.bindValue(3, pkey ? keyType(pkey) : QString("unknown"));
	q.bindValue(4, pkey ? EVP_PKEY_get_bits(pkey) : 0);
	q.bindValue(5, subject);
	q.bindValue(6, hash(subject));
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

int backfill(int batchSize, int *batches)
{
	int written = 0, done = 0;
	qint64 after = -1;
	/* keyset over the item id: a certificate that does not decode is
	 * left behind instead of being selected again */
	for (;;) {
		Transaction;
		if (!TransBegin())
			break;
		XSqlQuery q;
		SQL_PREPARE(q, QString("SELECT c.item, c.cert %1 AND c.item > ? "
				"ORDER BY c.item LIMIT ?").arg(missingRows));
		q.bindValue(0, after);
		q.bindValue(1, batchSize);
		q.exec();
		QList<QPair<qint64, QByteArray>> batch;
		while (q.next())
			batch << qMakePair(q.value(0).toLongLong(),
				QByteArray::fromBase64(q.value(1).toByteArray()));
		if (batch.isEmpty())
			break;
		int rows = 0;
		bool failed = false;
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
				failed = true;
				break;
			}
			rows++;
		}
		if (failed || !TransCommit())
			break;
		written += rows;
		done++;
	}
	if (batches)
		*batches = done;
	return written;
}

}
