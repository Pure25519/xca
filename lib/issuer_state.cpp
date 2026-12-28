/* vi: set sw=4 ts=4:
 *
 * Revocations and CRL number of an issuer (BTD-342), see issuer_state.h
 */

#include "issuer_state.h"
#include "crl_policy.h"
#include "audit.h"
#include "database_model.h"
#include "db_crl.h"
#include "db_x509.h"
#include "exception.h"
#include "func.h"
#include "index_check.h"
#include "issuance.h"
#include "pki_crl.h"
#include "pki_key.h"
#include "pki_x509.h"
#include "sql.h"

#include <QCryptographicHash>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

#include <algorithm>
#include <optional>

#include <openssl/err.h>
#include <openssl/x509v3.h>

int IssuerState::deferred = 0;

static const char markerKey[] = "bxc_issuer_heal";

/* The same for a certificate that is not in memory; one that cannot be read
 * counts, so that nothing stored for it is lost */
static bool storedCountsAsCA(const QByteArray &b64)
{
	pki_x509 cert;
	QByteArray der = QByteArray::fromBase64(b64);
	try {
		cert.d2i(der);
	} catch (errorEx &) {
		return true;
	}
	return cert.countsAsCA();
}

QList<QVariant> IssuerState::ids(const pki_x509 *ca)
{
	QList<QVariant> list;
	pki_x509 *self = const_cast<pki_x509 *>(ca);
	if (!ca || !ca->countsAsCA() || !ca->getSqlItemId().isValid())
		return list;
	XSqlQuery q;
	/* certs.ca is 0 for a CA with a damaged extension (BTD-345) */
	QString raw = IndexCheck::avoidIndex();
	SQL_PREPARE(q, "SELECT x509super.item, certs.ca, certs.cert "
		"FROM x509super" + raw + " JOIN certs" + raw +
		" ON certs.item = x509super.item "
		"WHERE x509super.subj_hash=? "
		"AND x509super.key_hash=? ORDER BY x509super.item");
	q.bindValue(0, QVariant(ca->getSubject().hashNum()));
	q.bindValue(1, QVariant(self->pubHash()));
	execOrThrow(q);
	bool seen = false;
	while (nextOrThrow(q)) {
		QVariant id = q.value(0);
		/* an item another process added is not in memory: the
		 * hashes of name and key have to do for it */
		pki_x509 *g = dynamic_cast<pki_x509 *>(
				Store.find(id.toULongLong()));
		if (g && g != self && !g->compareNameAndKey(self))
			continue;
		if (!q.value(1).toInt() && !(g ? g->countsAsCA() :
				storedCountsAsCA(q.value(2).toByteArray())))
			continue;
		seen = seen || id.toULongLong() ==
				ca->getSqlItemId().toULongLong();
		list << id;
	}
	if (!seen)
		list << ca->getSqlItemId();
	return list;
}

QVariant IssuerState::heir(const pki_x509 *ca, bool *signs)
{
	QVariant first;
	XSqlQuery q;
	if (signs)
		*signs = false;
	SQL_PREPARE(q, "SELECT ca FROM certs" + IndexCheck::avoidIndex() +
			" WHERE item=?");
	foreach(const QVariant &id, ids(ca)) {
		if (id.toULongLong() == ca->getSqlItemId().toULongLong())
			continue;
		q.bindValue(0, id);
		execOrThrow(q);
		if (nextOrThrow(q) && q.value(0).toInt()) {
			if (signs)
				*signs = true;
			return id;
		}
		if (!first.isValid())
			first = id;
	}
	return first;
}

QList<pki_x509 *> IssuerState::generations(const pki_x509 *ca)
{
	QList<pki_x509 *> list;
	for (const QVariant &id : ids(ca)) {
		pki_x509 *g = dynamic_cast<pki_x509 *>(
				Store.find(id.toULongLong()));
		if (g)
			list << g;
	}
	return list;
}

QList<revocationRow> IssuerState::rows(const QVariant &caId)
{
	QList<revocationRow> list;
	XSqlQuery q;

	SQL_PREPARE(q, "SELECT serial, date, invaldate, crlNo, reasonBit, "
			"caId FROM revocations" + noIndex() + " WHERE caId=?");
	q.bindValue(0, caId);
	execOrThrow(q);
	while (nextOrThrow(q)) {
		/* never copied to another generation or into a CRL */
		if (damagedRow(q.value(5), q.value(0)))
			continue;
		revocationRow row;
		row.serial = q.value(0).toString();
		row.record = q.record();
		list << row;
	}
	return list;
}

QString IssuerState::searchableTable()
{
	/* NOT INDEXED on the correlated table itself scans it once per
	 * outer row. The LIMIT keeps the planner from merging the inner
	 * query, so it reads the table once and indexes what it read */
	if (noIndex().isEmpty())
		return "revocations";
	return "(SELECT caId, serial FROM revocations" + noIndex() +
			" LIMIT -1 OFFSET 0)";
}

bool IssuerState::damagedRow(const QVariant &caId, const QVariant &serial)
{
	return damagedRow(caId, serial, !noIndex().isEmpty());
}

bool IssuerState::damagedRow(const QVariant &caId, const QVariant &serial,
		bool storageTypes)
{
	static const QRegularExpression hex(
			QRegularExpression::anchoredPattern("-?[0-9A-Fa-f]+"));
	int t = caId.userType();
	if (caId.isNull() || !hex.match(serial.toString()).hasMatch())
		return true;
	/* only SQLite stores anything else in these columns */
	return storageTypes &&
		((t != QMetaType::Int && t != QMetaType::LongLong) ||
		 serial.userType() != QMetaType::QString);
}

void IssuerState::refuseDamagedRows(const QVariant &caId)
{
	XSqlQuery q;

	SQL_PREPARE(q, "SELECT caId, serial FROM revocations" + noIndex() +
			(caId.isValid() ? " WHERE caId=?" : ""));
	if (caId.isValid())
		q.bindValue(0, caId);
	execOrThrow(q);
	while (nextOrThrow(q)) {
		if (!damagedRow(q.value(0), q.value(1)))
			continue;
		throw serviceError("database_damaged", QObject::tr(
			"The table revocations of the database is damaged: the "
			"row with CA '%1' and serial '%2' cannot be read. "
			"Repair the database or restore a backup")
			.arg(q.value(0).toString(), q.value(1).toString()));
	}
}

/* as a1int::toHex() writes it: rows of older databases may differ */
QString IssuerState::normalized(const QString &stored)
{
	a1int serial;
	serial.setHex(stored);
	return serial.toHex();
}

/* The serial as stored in the row of serial, null if caId has none. The
 * exact text first; the other spellings are compared only after a miss */
static QString storedSerial(const QVariant &caId, const QString &hex)
{
	XSqlQuery q;

	SQL_PREPARE(q, "SELECT serial FROM revocations" + noIndex() +
			" WHERE caId=? AND serial=?");
	q.bindValue(0, caId);
	q.bindValue(1, hex);
	execOrThrow(q);
	if (q.first())
		return q.value(0).toString();
	SQL_PREPARE(q, "SELECT serial FROM revocations" + noIndex() +
			" WHERE caId=?");
	q.bindValue(0, caId);
	execOrThrow(q);
	while (nextOrThrow(q)) {
		if (IssuerState::damagedRow(caId.toLongLong(), q.value(0)))
			continue;
		if (IssuerState::normalized(q.value(0).toString()) == hex)
			return q.value(0).toString();
	}
	return QString();
}

/* serial (a1int::toHex()) to row */
static QHash<QString, revocationRow> rowMap(const QVariant &caId)
{
	QHash<QString, revocationRow> map;
	/* of two rows for one serial the first one, as in crlEntries() */
	for (const revocationRow &r : IssuerState::rows(caId)) {
		QString hex = IssuerState::normalized(r.serial);
		if (!map.contains(hex))
			map.insert(hex, r);
	}
	return map;
}

static void insertRow(const QVariant &caId, x509rev rev)
{
	XSqlQuery q;

	SQL_PREPARE(q, "INSERT INTO revocations "
			"(caId, serial, date, invaldate, crlNo, reasonBit) "
			"VALUES (?,?,?,?,?,?)");
	q.bindValue(0, caId);
	rev.executeQuery(q);
	if (q.lastError().isValid())
		throwSqlError(q.lastError(), QObject::tr("The revocation "
			"could not be stored"));
}

/* Reason and dates only: the CRL number of the first appearance stays */
static void updateRow(const QVariant &caId, const QString &serial,
			const x509rev &rev)
{
	XSqlQuery q;

	SQL_PREPARE(q, "UPDATE revocations" + noIndex() + " SET date=?, "
			"invaldate=?, reasonBit=? WHERE caId=? AND serial=?");
	q.bindValue(0, rev.getDate().toPlain());
	q.bindValue(1, rev.getInvalDate().toPlain());
	q.bindValue(2, rev.getReasonBit());
	q.bindValue(3, caId);
	q.bindValue(4, serial);
	execOrThrow(q);
}

static void deleteRow(const QVariant &caId, const QString &serial)
{
	XSqlQuery q;

	SQL_PREPARE(q, "DELETE FROM revocations" + noIndex() +
			" WHERE caId=? AND serial=?");
	q.bindValue(0, caId);
	q.bindValue(1, serial);
	execOrThrow(q);
}

static QString itemId(const pki_base *pki)
{
	return pki ? pki->getSqlItemId().toString() : QString();
}

/* The state AuditLog::verify() recomputes the row from */
static void auditRevoke(AuditBatch &log, const QVariant &caId,
		const QString &serial, const x509rev &rev,
		const QString &object, const QString &from,
		const QString &name = QString())
{
	AuditParams p = AuditParams::revocation(caId.toLongLong(), serial,
		rev.getReasonBit(), rev.getDate(), rev.getInvalDate());
	if (rev.hasReason())
		p.set("reason", rev.getReason());
	if (rev.getCrlNo())
		p.set("crl_number", (qint64)rev.getCrlNo());
	if (!from.isEmpty())
		p.set("restored_from", from);
	if (!name.isEmpty())
		p.set("name", name);
	log.append(AuditLog::actionRevoke, "certificate", object, p);
}

static void auditUnrevoke(AuditBatch &log, const QVariant &caId,
		const QString &serial, const QString &object,
		const QString &from, const QString &name = QString())
{
	AuditParams p = AuditParams::unrevocation(caId.toLongLong(), serial);
	if (!from.isEmpty())
		p.set("restored_from", from);
	if (!name.isEmpty())
		p.set("name", name);
	log.append(AuditLog::actionUnrevoke, "certificate", object, p);
}

/* ca first: its entry is the revocation, the others mirror it */
static QList<QVariant> primaryFirst(const pki_x509 *ca)
{
	QList<QVariant> list;
	list << ca->getSqlItemId();
	for (const QVariant &id : IssuerState::ids(ca)) {
		if (id.toULongLong() != ca->getSqlItemId().toULongLong())
			list << id;
	}
	return list;
}

bool IssuerState::isRevoked(const pki_x509 *ca, const a1int &serial)
{
	for (const QVariant &id : ids(ca)) {
		if (!storedSerial(id, serial.toHex()).isNull())
			return true;
	}
	return false;
}

bool IssuerState::compromisesKey(int reason)
{
	return reason == CRL_REASON_KEY_COMPROMISE ||
		reason == CRL_REASON_CA_COMPROMISE ||
		reason == CRL_REASON_AA_COMPROMISE;
}

bool IssuerState::compromisesKey(const QVariant &stored)
{
	bool number;
	int reason = stored.toInt(&number);
	return !stored.isNull() && (!number || compromisesKey(reason));
}

bool IssuerState::keyCompromised(const pki_x509 *ca, const a1int &serial)
{
	const QString hex = serial.toHex();
	for (const QVariant &id : primaryFirst(ca)) {
		for (const revocationRow &r : rows(id)) {
			if (normalized(r.serial) == hex &&
			    compromisesKey(r.record.value(4)))
				return true;
		}
	}
	return false;
}

void IssuerState::revoke(const ServiceContext &ctx, pki_x509 *ca,
		const x509rev &rev, const pki_x509 *cert)
{
	QString serial = rev.getSerial().toHex();
	AuditBatch log(ctx);
	for (const QVariant &id : primaryFirst(ca)) {
		if (!storedSerial(id, serial).isNull())
			continue;
		insertRow(id, rev);
		auditRevoke(log, id, serial, rev, itemId(cert),
			id == ca->getSqlItemId() ? QString() :
			QString("sibling"),
			cert ? cert->getIntName() : QString());
	}
	log.finish();
}

void IssuerState::unrevoke(const ServiceContext &ctx, pki_x509 *ca,
		const a1int &serial, const pki_x509 *cert)
{
	QString hex = serial.toHex();
	bool primary = true;
	AuditBatch log(ctx);
	for (const QVariant &id : primaryFirst(ca)) {
		QString stored = storedSerial(id, hex);
		if (stored.isNull())
			continue;
		deleteRow(id, stored);
		auditUnrevoke(log, id, stored,
			itemId(cert), primary ? QString() :
			QString("sibling"),
			cert ? cert->getIntName() : QString());
		primary = false;
	}
	log.finish();
}

/* serial to the certificate item of any generation, for the object id */
static QHash<QString, pki_x509 *> childMap(const QList<pki_x509 *> &gens)
{
	QHash<QString, pki_x509 *> map;
	for (pki_x509 *g : gens) {
		foreach(pki_base *p, g->getChildItems()) {
			pki_x509 *c = dynamic_cast<pki_x509 *>(p);
			if (c && c != g)
				map.insert(c->getSerial().toHex(), c);
		}
	}
	return map;
}

void IssuerState::replace(const ServiceContext &ctx, pki_x509 *ca,
		const QList<x509rev> &list)
{
	QHash<QString, pki_x509 *> certs = childMap(generations(ca));
	QHash<QString, x509rev> wanted;
	for (const x509rev &r : list)
		wanted.insert(r.getSerial().toHex(), r);
	AuditBatch log(ctx);
	/* the date a CRL published holds for every generation, also for
	 * the ones whose row no CRL was made from */
	QHash<QString, a1time> published;
	for (const QVariant &caId : primaryFirst(ca)) {
		for (const revocationRow &row : rows(caId)) {
			if (!row.record.value(3).toLongLong())
				continue;
			QString hex = normalized(row.serial);
			if (!published.contains(hex))
				published.insert(hex, row.rev().getDate());
		}
	}

	for (const QVariant &caId : primaryFirst(ca)) {
		QString from = caId == ca->getSqlItemId() ? QString() :
						QString("sibling");
		QList<revocationRow> have = rows(caId);
		QSet<QString> seen;
		for (const revocationRow &row : have) {
			QString hex = normalized(row.serial);
			seen << hex;
			if (!wanted.contains(hex)) {
				deleteRow(caId, row.serial);
				auditUnrevoke(log, caId, row.serial,
					itemId(certs.value(hex)), from);
				continue;
			}
			x509rev rev = wanted[hex], old = row.rev();
			if (published.contains(hex))
				rev.setDate(published[hex]);
			rev.setCrlNo(old.getCrlNo());
			if (rev.identical(old))
				continue;
			updateRow(caId, row.serial, rev);
			auditRevoke(log, caId, row.serial, rev,
				itemId(certs.value(hex)), from);
		}
		/* in the order of the list */
		for (x509rev rev : list) {
			QString hex = rev.getSerial().toHex();
			if (seen.contains(hex))
				continue;
			if (published.contains(hex))
				rev.setDate(published[hex]);
			insertRow(caId, rev);
			auditRevoke(log, caId, hex, rev,
				itemId(certs.value(hex)), from);
		}
	}
	log.finish();
}

static qint64 storedNumber(const QVariant &caId)
{
	XSqlQuery q;

	SQL_PREPARE(q, "SELECT crlNo FROM authority" + IndexCheck::avoidIndex() +
			" WHERE item=?");
	q.bindValue(0, caId);
	execOrThrow(q);
	return q.first() ? q.value(0).toLongLong() : 0;
}

a1int IssuerState::crlNumber(const pki_x509 *ca)
{
	/* the object and the database may differ until a commit */
	a1int last = ca->getCrlNumber();
	for (const QVariant &id : ids(ca)) {
		a1int n;
		n.setDec(QString::number(storedNumber(id)));
		if (n > last)
			last = n;
	}
	return last;
}

static void memoryCrlNumber(pki_x509 *ca, qint64 number)
{
	a1int old = ca->getCrlNumber(), n;
	n.setDec(QString::number(number));
	ca->setCrlNumber(n);
	DbTransaction::onRollback([ca, old]() {
		ca->setCrlNumber(old);
	});
}

void IssuerState::storeCrlNumber(pki_x509 *ca, qint64 number,
		const a1time &expire)
{
	for (const QVariant &id : ids(ca)) {
		XSqlQuery q;
		SQL_PREPARE(q, "UPDATE authority" + IndexCheck::avoidIndex() +
				" set crlNo=?, crlExpire=? WHERE item=?");
		q.bindValue(0, number);
		q.bindValue(1, expire.toPlain());
		q.bindValue(2, id);
		AffectedItems(id);
		execOrThrow(q);
	}
}

/* The state of cert from its row in own, else in all; undone by a
 * rollback */
static void show(pki_x509 *cert, const QHash<QString, revocationRow> &own,
		const QHash<QString, revocationRow> &all)
{
	const QString hex = cert->getSerial().toHex();
	const x509rev old = cert->getRevocation();
	cert->setRevoked(own.contains(hex) ? own[hex].rev() :
			all.contains(hex) ? all[hex].rev() : x509rev());
	DbTransaction::onRollback([cert, old]() {
		cert->setRevoked(old);
	});
}

void IssuerState::refresh(const pki_x509 *ca)
{
	/* as loadContainer(): a row of any generation in the database
	 * counts, also of one that did not load */
	QHash<QString, revocationRow> all;
	QList<pki_x509 *> list;
	QList<QHash<QString, revocationRow> > maps;
	for (const QVariant &id : ids(ca)) {
		const QHash<QString, revocationRow> map = rowMap(id);
		for (auto i = map.cbegin(); i != map.cend(); ++i)
			if (!all.contains(i.key()))
				all.insert(i.key(), i.value());
		pki_x509 *g = dynamic_cast<pki_x509 *>(
				Store.find(id.toULongLong()));
		if (g) {
			list << g;
			maps << map;
		}
	}
	/* certificates whose issuer column is empty hang below no CA */
	for (pki_x509 *cert : Store.getAll<pki_x509>()) {
		if (cert->getSigner())
			continue;
		const QString hex = cert->getSerial().toHex();
		const bool listed = all.contains(hex);
		if (!cert->isRevoked() && !listed)
			continue;
		/* issuerOf() walks the store: only for a certificate of this
		 * issuer whose state changes */
		if (X509_NAME_cmp(X509_get_issuer_name(cert->getCert()),
				X509_get_subject_name(ca->getCert())) != 0 ||
		    (listed && cert->isRevoked() &&
		     cert->getRevocation().identical(all[hex].rev().adopted())))
			continue;
		if (list.contains(RenewalSpec::issuerOf(cert)))
			show(cert, all, all);
	}
	for (int k = 0; k < list.size(); k++) {
		pki_x509 *g = list[k];
		foreach(pki_base *p, g->getChildItems()) {
			pki_x509 *cert = dynamic_cast<pki_x509 *>(p);
			if (cert)
				show(cert, maps[k], all);
		}
		qint64 n = storedNumber(g->getSqlItemId());
		a1int num;
		num.setDec(QString::number(n));
		if (num > g->getCrlNumber())
			memoryCrlNumber(g, n);
	}
}

QString IssuerState::signingObstacle(const pki_x509 *ca)
{
	pki_key *key = ca->getRefKey();
	if (!key || key->isPubKey())
		return "no_private_key";
	if (key->isToken())
		return "key_on_token";
	return key->getOwnPass() == pki_key::ptPrivate ?
				"key_password_required" : "";
}

QString IssuerState::issuerId(const pki_x509 *ca)
{
	return issuerId(ca->getSubject(), X509_get0_pubkey(ca->getCert()));
}

QString IssuerState::issuerId(const x509name &name, const EVP_PKEY *key)
{
	QByteArray data = name.idText().simplified()
				.toCaseFolded().toUtf8() + '\0';
	unsigned char *der = nullptr;
	int len = i2d_PUBKEY(key, &der);
	if (len > 0)
		data.append((const char *)der, len);
	OPENSSL_free(der);
	return QString::fromLatin1(QCryptographicHash::hash(data,
				QCryptographicHash::Sha256).toHex());
}

/* --- history ------------------------------------------------------------ */

namespace {
/* The audit log, read at most once per operation and only when a
 * generation lacks something */
class History
{
	QList<AuditEntry> list{};
	bool loaded{}, verified{};
	qint64 broken{};

  public:
	const QList<AuditEntry> &entries()
	{
		if (!loaded) {
			list = AuditLog::entries();
			loaded = true;
		}
		return list;
	}
	/* the chain up to the entry verifies */
	bool sound(qint64 seq)
	{
		if (!verified) {
			broken = AuditLog::verifyEntries().firstBrokenSeq;
			verified = true;
		}
		return !broken || seq < broken;
	}
	/* The item ids of former generations: connected by renewals with
	 * the same key, or deleted with this issuer id */
	QSet<qint64> items(const QList<pki_x509 *> &gens)
	{
		QSet<qint64> ids;
		QSet<QString> issuers;
		for (pki_x509 *g : gens) {
			ids << g->getSqlItemId().toLongLong();
			issuers << IssuerState::issuerId(g);
		}
		for (const AuditEntry &e : entries()) {
			if (e.action == AuditLog::actionDelete &&
			    e.result == "success" && issuers.contains(
				    e.params.value("issuer_id").toString()))
				ids << e.objectId.toLongLong();
		}
		QList<QPair<qint64, qint64> > edges;
		for (const AuditEntry &e : entries()) {
			if (e.action == "certificate.renew" &&
			    e.result == "success" &&
			    !e.params.value("rekey").toBool())
				edges << qMakePair(e.objectId.toLongLong(),
					e.params.value("predecessor_id")
						.toLongLong());
		}
		for (int before = -1; before != ids.size();) {
			before = ids.size();
			for (const auto &edge : edges) {
				if (ids.contains(edge.first))
					ids << edge.second;
				if (ids.contains(edge.second))
					ids << edge.first;
			}
		}
		return ids;
	}
};

/* What a serial should look like where it is missing. Nothing is parsed
 * before it is needed: most serials are alike everywhere */
class Source
{
  public:
	QString from{};		// sibling, crl or audit
	revocationRow row{};	// of a sibling
	std::optional<x509rev> rev{};	// of a CRL or the audit log
	x509rev value() const
	{
		return rev ? *rev : row.rev();
	}
};
}

static x509rev revocationOfEntry(const AuditEntry &e)
{
	x509rev rev;
	a1int serial;
	serial.setHex(e.params.value("serial").toString());
	rev.setSerial(serial);
	auto date = [&e](const char *key) {
		QDateTime t = QDateTime::fromString(
			e.params.value(key).toString(), Qt::ISODate);
		a1time r;
		r.setUndefined();
		if (t.isValid() && t.toSecsSinceEpoch())
			r = a1time(t);
		return r;
	};
	rev.setDate(date("revocation_date"));
	rev.setInvalDate(date("invalidity_date"));
	rev.setReasonBit(e.params.value("reason_bit").toInt());
	rev.setCrlNo(e.params.value("crl_number").toLongLong());
	return rev;
}

/* A CRL counts only with a signature that verifies (a result other than 1
 * is no match, see BTD-344), the issuer name of ca and no critical
 * extension this code does not know */
static bool crlOfIssuer(pki_crl *crl, const pki_x509 *ca)
{
	X509_CRL *c = const_cast<X509_CRL *>(crl->getCrl());
	if (X509_NAME_cmp(X509_CRL_get_issuer(c),
			X509_get_subject_name(ca->getCert())))
		return false;
	for (int i = 0; i < X509_CRL_get_ext_count(c); i++) {
		auto ext = X509_CRL_get_ext(c, i);
		int nid = OBJ_obj2nid(X509_EXTENSION_get_object(ext));
		if (X509_EXTENSION_get_critical(ext) && nid != NID_delta_crl &&
		    nid != NID_issuing_distribution_point)
			return false;
	}
	bool ok = X509_CRL_verify(c, X509_get0_pubkey(ca->getCert())) == 1;
	ERR_clear_error();
	return ok;
}

/* The entries of crl that hold for the issuer ca */
template <class F> static void ownEntries(const pki_crl *crl,
		const pki_x509 *ca, F use)
{
	X509_CRL *c = const_cast<X509_CRL *>(crl->getCrl());
	STACK_OF(X509_REVOKED) *revs = X509_CRL_get_REVOKED(c);
	bool own = true;
	for (int i = 0; i < sk_X509_REVOKED_num(revs); i++) {
		X509_REVOKED *r = sk_X509_REVOKED_value(revs, i);
		GENERAL_NAMES *names = static_cast<GENERAL_NAMES *>(
			X509_REVOKED_get_ext_d2i(r, NID_certificate_issuer,
						nullptr, nullptr));
		if (names) {
			own = false;
			for (int n = 0; n < sk_GENERAL_NAME_num(names); n++) {
				GENERAL_NAME *gn = sk_GENERAL_NAME_value(names, n);
				if (gn->type == GEN_DIRNAME && !X509_NAME_cmp(
						gn->d.directoryName,
						X509_get_subject_name(
							ca->getCert())))
					own = true;
			}
			GENERAL_NAMES_free(names);
		}
		if (own)
			use(r);
	}
	ERR_clear_error();
}

x509revList IssuerState::crlRevocations(pki_crl *crl, const pki_x509 *ca,
		bool withRemoved)
{
	x509revList list;
	ownEntries(crl, ca, [&](X509_REVOKED *r) {
		x509rev rev = x509rev(r).adopted();
		if (withRemoved ||
		    rev.getReasonCode() != CRL_REASON_REMOVE_FROM_CRL)
			list << rev;
	});
	return list;
}

/* The serials of crlRevocations() withRemoved, without their dates */
static QSet<QString> crlSerials(const pki_crl *crl, const pki_x509 *ca)
{
	QSet<QString> serials;
	ownEntries(crl, ca, [&serials](const X509_REVOKED *r) {
		serials << a1int(X509_REVOKED_get0_serialNumber(r)).toHex();
	});
	return serials;
}

QStringList IssuerState::sync(const ServiceContext &ctx, pki_x509 *ca,
		bool full)
{
	QStringList changed;
	QList<pki_x509 *> gens = generations(ca);
	QList<QVariant> members = IssuerState::ids(ca);
	if (members.isEmpty() || (members.size() < 2 && !full))
		return changed;

	History history;
	QList<QHash<QString, revocationRow> > have;
	for (const QVariant &id : members)
		have << rowMap(id);

	QSet<qint64> former;
	for (const QVariant &id : members)
		former << id.toLongLong();
	qint64 number = 0;
	for (const QVariant &id : members)
		number = qMax(number, storedNumber(id));
	qint64 before = number;

	QList<pki_crl *> sources;
	if (full) {
		former.unite(history.items(gens));
		bool orphan = false;
		for (pki_crl *crl : Store.getAll<pki_crl>()) {
			if (!crlOfIssuer(crl, ca))
				continue;
			sources << crl;
			if (!crl->getIssuer())
				orphan = true;
		}
		/* an issuer that never had another item has nothing to
		 * restore: its old CRLs may list what was unrevoked */
		if (members.size() < 2 && former.size() < 2 && !orphan)
			return changed;
	}

	QHash<QString, Source> want;
	QStringList order;
	auto add = [&](const QString &hex, const Source &source) {
		want.insert(hex, source);
		order << hex;
	};
	for (int i = 0; i < members.size(); i++) {
		QStringList keys = have[i].keys();
		keys.sort();
		for (const QString &hex : keys) {
			if (!want.contains(hex))
				add(hex, Source{ "sibling", have[i][hex],
						std::nullopt });
		}
	}

	/* serials not in every generation, or not alike */
	auto uneven = [&](const QString &hex) {
		for (const auto &h : have) {
			if (!h.contains(hex) ||
			    !h[hex].sameData(have[0][hex]))
				return true;
		}
		return false;
	};
	bool anyUneven = std::any_of(order.begin(), order.end(), uneven);

	/* the newest revoke or unrevoke per serial, and the newest revoke */
	QHash<QString, const AuditEntry *> newest, revoked;
	/* every reason the log ever revoked the serial for */
	QHash<QString, QSet<int> > reasons;
	if (full || anyUneven) {
		for (const AuditEntry &e : history.entries()) {
			if (e.result != "success" ||
			    !former.contains(e.params.value("ca_id")
					.toLongLong()))
				continue;
			if (e.action != AuditLog::actionRevoke &&
			    e.action != AuditLog::actionUnrevoke &&
			    e.action != AuditLog::actionRevocationBaseline)
				continue;
			a1int serial;
			serial.setHex(e.params.value("serial").toString());
			newest[serial.toHex()] = &e;
			if (e.action != AuditLog::actionUnrevoke) {
				revoked[serial.toHex()] = &e;
				reasons[serial.toHex()] << e.params
						.value("reason_bit").toInt();
			}
		}
		/* before the first write of this sync: its own unsigned
		 * entries would count against the log */
		for (const AuditEntry *e : newest) {
			if (e->action == AuditLog::actionUnrevoke) {
				history.sound(e->seq);
				break;
			}
		}
	}
	if (full) {
		QStringList keys = newest.keys();
		keys.sort();
		for (const QString &hex : keys) {
			if (want.contains(hex))
				continue;
			const AuditEntry *e = newest[hex];
			if (e->action == AuditLog::actionUnrevoke) {
				if (history.sound(e->seq))
					continue;
				e = revoked.value(hex);
			}
			if (e)
				add(hex, Source{ "audit", revocationRow(),
					revocationOfEntry(*e) });
		}
		for (pki_crl *crl : sources) {
			for (const x509rev &rev : crlRevocations(crl, ca)) {
				QString hex = rev.getSerial().toHex();
				if (!want.contains(hex)) {
					add(hex, Source{ "crl",
						revocationRow(), rev });
					continue;
				}
				/* of several CRLs the latest revocation */
				if (QString(want[hex].from) == "crl" &&
				    (QDateTime)x509rev(rev).getDate() >
				    (QDateTime)want[hex].value().getDate())
					want[hex].rev = rev;
			}
			a1int num;
			qint64 n;
			if (crl->getCrlNumber(&num) &&
			    db_crl::crlNumberValue(num, &n))
				number = qMax(number, n);
		}
		for (const AuditEntry &e : history.entries()) {
			if (e.action == AuditLog::actionCrlGenerate &&
			    e.result == "success" &&
			    former.contains(e.params.value("ca_id")
					.toLongLong()))
				number = qMax(number, e.params.value(
						"crl_number").toLongLong());
		}
	}

	QHash<QString, pki_x509 *> certs = childMap(gens);
	AuditBatch log(ctx);
	for (const QString &hex : order) {
		if (!uneven(hex))
			continue;
		const AuditEntry *last = newest.value(hex);
		bool touched = false;
		/* released deliberately (certificateHold, Manage
		 * revocations): only an intact chain says so, else the
		 * revocation stays */
		/* It releases only what it knows: a row revoked after it,
		 * or for another reason than the one the log holds, was
		 * written by a program without audit log */
		auto released = [&]() {
			QDateTime at = QDateTime::fromString(last->time,
							Qt::ISODate);
			if (want.contains(hex) &&
			    QString(want[hex].from) == "crl" &&
			    (QDateTime)want[hex].value().getDate() > at)
				return false;
			for (const auto &h : have) {
				if (!h.contains(hex))
					continue;
				x509rev rev = h[hex].rev();
				if ((QDateTime)rev.getDate() > at ||
				    (reasons.contains(hex) && !reasons[hex]
						.contains(rev.getReasonBit())))
					return false;
			}
			return true;
		};
		if (last && last->action == AuditLog::actionUnrevoke &&
		    history.sound(last->seq) && released()) {
			for (int i = 0; i < members.size(); i++) {
				if (!have[i].contains(hex))
					continue;
				deleteRow(members[i], have[i][hex].serial);
				auditUnrevoke(log, members[i],
					have[i][hex].serial,
					itemId(certs.value(hex)), "sibling");
				touched = true;
			}
			if (touched)
				changed << hex;
			continue;
		}
		/* rows that differ: the one of the newest entry, else the
		 * earliest revocation */
		/* the rows that differ from each other */
		QList<revocationRow> distinct;
		for (const auto &h : have) {
			if (!h.contains(hex))
				continue;
			revocationRow row = h[hex];
			if (std::none_of(distinct.begin(), distinct.end(),
					[&row](const revocationRow &d) {
						return d.sameData(row);
					}))
				distinct << row;
		}
		bool differ = distinct.size() > 1;
		/* any reason wins over certificateHold, which could be
		 * released again */
		auto onHold = [](const revocationRow &r) {
			return r.record.value(4).toInt() ==
					CRL_REASON_CERTIFICATE_HOLD;
		};
		if (differ && !std::all_of(distinct.begin(), distinct.end(),
				onHold))
			distinct.erase(std::remove_if(distinct.begin(),
				distinct.end(), onHold), distinct.end());
		x509rev winner = distinct.isEmpty() ? want[hex].value() :
						distinct[0].rev();
		bool fromAudit = false;
		if (differ && last &&
		    last->action != AuditLog::actionUnrevoke) {
			x509rev logged = revocationOfEntry(*last);
			for (const revocationRow &row : distinct) {
				x509rev rev = row.rev();
				logged.setCrlNo(rev.getCrlNo());
				if (rev.identical(logged)) {
					winner = rev;
					fromAudit = true;
				}
			}
		}
		if (differ && !fromAudit) {
			for (const revocationRow &row : distinct) {
				x509rev rev = row.rev();
				if ((QDateTime)rev.getDate() <
						(QDateTime)winner.getDate())
					winner = rev;
			}
		}
		for (int i = 0; i < members.size(); i++) {
			QVariant caId = members[i];
			QString object = itemId(certs.value(hex));
			if (!have[i].contains(hex)) {
				insertRow(caId, winner);
				/* the rows after the first are copies of it */
				auditRevoke(log, caId, hex, winner, object,
					touched ? "sibling" : want[hex].from);
				touched = true;
			} else if (differ &&
				   !have[i][hex].rev().identical(winner)) {
				x509rev rev = winner;
				rev.setCrlNo(have[i][hex].rev().getCrlNo());
				updateRow(caId, have[i][hex].serial, rev);
				auditRevoke(log, caId, have[i][hex].serial,
					rev, object, want[hex].from);
				touched = true;
			}
		}
		if (touched)
			changed << hex;
	}

	log.finish();

	bool raised = false;
	for (const QVariant &id : members) {
		if (storedNumber(id) >= number)
			continue;
		XSqlQuery q;
		SQL_PREPARE(q, "UPDATE authority" + IndexCheck::avoidIndex() +
				" SET crlNo=? WHERE item=?");
		q.bindValue(0, number);
		q.bindValue(1, id);
		AffectedItems(id);
		execOrThrow(q);
		raised = raised || number > before;
	}
	if (!changed.isEmpty() || raised) {
		AuditParams p;
		p.set("ca_id", ca->getSqlItemId().toLongLong());
		p.set("name", ca->getIntName());
		p.set("count", (qint64)changed.size());
		p.set("crl_number", number);
		AuditLog::append(ctx, "ca.issuer_sync", "certificate",
				itemId(ca), p);
	}
	refresh(ca);
	return changed;
}

void IssuerState::certificateStored(pki_x509 *ca)
{
	if (deferred || !ca || !ca->countsAsCA())
		return;
	/* if the database was healed before ca came, it is afterwards */
	bool current = markerCurrent(ca);
	sync(ServiceContext::localUser(ServiceContext::processChannel), ca,
		true);
	if (current)
		saveMarker();
}

QList<QPair<pki_x509 *, int> > IssuerState::issuers()
{
	QList<QPair<pki_x509 *, int> > list;
	QSet<pki_x509 *> seen;
	for (pki_x509 *ca : Store.getAll<pki_x509>()) {
		if (!ca->countsAsCA() || !ca->getSqlItemId().isValid() ||
		    seen.contains(ca))
			continue;
		QList<pki_x509 *> gens = IssuerState::generations(ca);
		for (pki_x509 *g : gens)
			seen << g;
		list << qMakePair(ca, (int)gens.size());
	}
	return list;
}

/* The CA items the last full heal saw: it runs again when another
 * build or program added or removed one */
static QString caSet(const pki_x509 *without = nullptr)
{
	QByteArray ids;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT item FROM certs" + IndexCheck::avoidIndex() +
			" WHERE ca=1 ORDER BY item");
	execOrThrow(q);
	while (nextOrThrow(q)) {
		if (!without || q.value(0).toULongLong() !=
				without->getSqlItemId().toULongLong())
			ids += q.value(0).toByteArray() + ',';
	}
	return QString::fromLatin1(QCryptographicHash::hash(ids,
				QCryptographicHash::Sha256).toHex());
}

static QString marker()
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT value FROM settings" + noIndex() +
			" WHERE key_=?");
	q.bindValue(0, markerKey);
	execOrThrow(q);
	return q.first() ? q.value(0).toString() : QString();
}

QStringList IssuerState::heal(const ServiceContext &ctx)
{
	QStringList restored;
	/* nothing is written from a part of the items, and the database
	 * stays usable for saving its keys (BTD-371); a damaged database
	 * is not written either (BTD-372) */
	if (database_model::load_incomplete || IndexCheck::anyProblem())
		return restored;
	Transaction;
	TransThrow();
	QString now = caSet(), then = marker();
	bool full = now != then;
	for (const auto &issuer : issuers()) {
		if (issuer.second < 2 && !full)
			continue;
		for (const QString &serial : sync(ctx, issuer.first, full))
			restored << QString("%1: %2").arg(
				issuer.first->getIntName(), serial);
	}
	if (full)
		saveMarker();
	TransCommitThrow();
	return restored;
}

bool IssuerState::markerCurrent(const pki_x509 *without)
{
	return marker() == caSet(without);
}

void IssuerState::saveMarker()
{
	QSqlError e = storeSettingsRow(markerKey, caSet());
	if (e.isValid())
		throwSqlError(e, QObject::tr("Database error"));
}

bool IssuerState::incomplete()
{
	bool stale = caSet() != marker();
	for (const auto &issuer : issuers()) {
		QList<QVariant> members = ids(issuer.first);
		if (members.size() > 1) {
			QStringList first = rowMap(members[0]).keys();
			first.sort();
			for (const QVariant &id : members) {
				QStringList other = rowMap(id).keys();
				other.sort();
				if (other != first)
					return true;
			}
		}
		if (!stale)
			continue;
		for (const QVariant &id : members) {
			XSqlQuery q;
			SQL_PREPARE(q, "SELECT predecessor FROM renewals" +
				IndexCheck::avoidIndex() +
				" WHERE item=? AND rekey=0");
			q.bindValue(0, id);
			execOrThrow(q);
			if (q.first())
				return true;
		}
	}
	return false;
}

QList<qint64> IssuerState::revokedElsewhere()
{
	QList<qint64> items;
	for (const auto &issuer : issuers()) {
		if (issuer.second < 2)
			continue;
		QStringList members;
		for (const QVariant &id : ids(issuer.first))
			members << QString::number(id.toLongLong());
		XSqlQuery q;
		SQL_PREPARE(q, QString("SELECT c.item FROM certs c%4 "
			"WHERE c.issuer IN (%1) AND c.serial IN "
			"(SELECT serial FROM revocations%2 "
			"WHERE caId IN (%1)) "
			"AND NOT EXISTS (SELECT 1 FROM %3 r "
			"WHERE r.caId = c.issuer AND r.serial = c.serial)")
			.arg(members.join(","), noIndex(), searchableTable(),
				IndexCheck::avoidIndex()));
		execOrThrow(q);
		while (nextOrThrow(q))
			items << q.value(0).toLongLong();
	}
	return items;
}

QString IssuerState::restoredText(const QStringList &restored)
{
	const int shown = 10;
	QString list = restored.mid(0, shown).join(", ");
	if (restored.size() > shown)
		list += QObject::tr(" and %1 more").arg(restored.size() - shown);
	return QObject::tr("The revocations of CA certificates with the same "
		"name and key were not alike and have been completed or "
		"released (%1 serial numbers: %2). CRLs published before have "
		"to be issued and published again. In a database without an "
		"audit log a released certificateHold may have come back.")
		.arg(restored.size()).arg(list);
}

/* --- the next CRL ------------------------------------------------------- */

/* The signature of cert verifies with the key of one of the generations;
 * no key or a failed verification is no */
static bool signedBy(const pki_x509 *cert, const QList<pki_x509 *> &gens)
{
	for (pki_x509 *g : gens) {
		if (cert->signatureVerifies(g))
			return true;
	}
	return false;
}

/* The item of the certificate last revoked under each serial of one of the
 * CA items members, from the audit log. Only the parameters of its revocations
 * are parsed: a long log would hold up the server (BTD-355). No WHERE: a
 * collation of the database could decide otherwise than this comparison */
static QHash<QString, qint64> revokedItems(const QSet<qint64> &members)
{
	QHash<QString, qint64> items;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT action, result, object_id, params FROM audit_log" +
		noIndex() + " ORDER BY seq");
	execOrThrow(q);
	while (nextOrThrow(q)) {
		if (q.value(0).toString() != AuditLog::actionRevoke ||
		    q.value(1).toString() != "success")
			continue;
		QString item = q.value(2).toString();
		QJsonObject params = QJsonDocument::fromJson(
				q.value(3).toString().toUtf8()).object();
		if (item.isEmpty() || !members.contains(
				params["ca_id"].toVariant().toLongLong()))
			continue;
		items[IssuerState::normalized(params["serial"].toVariant()
				.toString())] = item.toLongLong();
	}
	return items;
}

QList<x509rev> IssuerState::crlEntries(const pki_x509 *ca,
		const a1time &issued, const QSet<QString> *only)
{
	QList<pki_x509 *> gens = generations(ca);
	QList<x509rev> all, list;
	QSet<QString> have;
	/* from the database, not from memory: another process may have
	 * revoked since this one read the items */
	for (const QVariant &id : ids(ca)) {
		for (const revocationRow &row : rows(id)) {
			QString hex = normalized(row.serial);
			if (have.contains(hex) || (only && !only->contains(hex)))
				continue;
			have << hex;
			all << row.rev();
		}
	}

	/* the latest notAfter of the certificates of each serial */
	QHash<QString, a1time> expiry;
	QHash<QString, pki_x509 *> expiring;
	QSet<qint64> items;
	for (pki_x509 *g : gens) {
		foreach(pki_base *p, g->getChildItems()) {
			pki_x509 *c = dynamic_cast<pki_x509 *>(p);
			if (!c)
				continue;
			items << c->getSqlItemId().toLongLong();
			QString hex = c->getSerial().toHex();
			a1time t = c->getNotAfter();
			if (!expiry.contains(hex) || t.isUndefined() ||
			    (!expiry[hex].isUndefined() &&
			     (QDateTime)t > (QDateTime)expiry[hex])) {
				expiry[hex] = t;
				expiring[hex] = c;
			}
		}
	}

	QList<QPair<a1time, QSet<QString> > > crls;
	QHash<QString, qint64> revokedItem;
	bool loaded = false;
	a1time now;
	for (const x509rev &rev : all) {
		QString hex = rev.getSerial().toHex();
		a1time end = expiry.value(hex);
		/* expired now and when the CRL is issued */
		if (!expiry.contains(hex) || end.isUndefined() ||
		    (QDateTime)end >= (QDateTime)now ||
		    (QDateTime)end >= (QDateTime)issued) {
			list << rev;
			continue;
		}
		if (!loaded) {
			foreach(pki_crl *crl, Store.getAll<pki_crl>()) {
				if (!gens.contains(crl->getIssuer()))
					continue;
				crls << qMakePair(crl->getLastUpdate(),
						crlSerials(crl, ca));
			}
			QSet<qint64> members;
			for (const QVariant &id : IssuerState::ids(ca))
				members << id.toLongLong();
			revokedItem = revokedItems(members);
			loaded = true;
		}
		/* the revoked certificate itself is gone: it may still be
		 * valid, whatever other certificate has its serial */
		bool listed = false;
		if (!revokedItem.contains(hex) ||
		    items.contains(revokedItem[hex])) {
			for (const auto &c : crls) {
				/* published: a CRL dated ahead is not yet */
				if (c.first > end &&
				    (QDateTime)c.first <= (QDateTime)now &&
				    c.second.contains(hex))
					listed = true;
			}
		}
		/* the date of a certificate the CA did not sign proves
		 * nothing (BTD-371) */
		if (!listed || !signedBy(expiring.value(hex), gens))
			list << rev;
	}
	return list;
}

QStringList IssuerState::casWithWrongCrl()
{
	bool unreadable = false;
	try {
		refuseDamagedRows();
	} catch (serviceError &) {
		/* it may belong to any CA */
		unreadable = true;
	}
	QStringList names;
	for (const auto &issuer : issuers()) {
		/* XCA signs no CRL without the key of the CA */
		pki_key *key = issuer.first->getRefKey();
		if (!key || key->isPubKey())
			continue;
		pki_crl *crl = CrlPolicy::latestCrl(issuer.first);
		if (crl && (unreadable || lacksEntries(issuer.first, crl)))
			names << issuer.first->getIntName();
	}
	return names;
}

bool IssuerState::lacksEntries(const pki_x509 *ca, pki_crl *crl)
{
	/* Most rows are in the CRL: comparing the serials is ten times
	 * faster than crlEntries(), which then judges only the other rows,
	 * each by its serial alone. The result is the same (BTD-355) */
	const QSet<QString> listed = crlSerials(crl, ca);
	QSet<QString> missing;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT caId, serial FROM revocations" + noIndex() +
			" WHERE caId=?");
	for (const QVariant &id : ids(ca)) {
		q.bindValue(0, id);
		execOrThrow(q);
		while (nextOrThrow(q)) {
			QString serial = q.value(1).toString();
			if (listed.contains(serial) ||
			    damagedRow(q.value(0), q.value(1)))
				continue;
			serial = normalized(serial);
			if (!listed.contains(serial))
				missing << serial;
		}
	}
	return !missing.isEmpty() &&
		!crlEntries(ca, a1time(), &missing).isEmpty();
}
