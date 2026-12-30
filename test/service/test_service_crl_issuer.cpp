/* vi: set sw=4 ts=4:
 *
 * Revocations and CRL number belong to the issuer, subject name and key,
 * not to one certificate item (BTD-342): every CRL that any generation
 * of a renewed CA signs lists every revocation of that issuer and has a
 * number above every earlier one.
 */

#include <openssl/x509.h>

#include <QRandomGenerator>

#include "lib/audit.h"
#include "lib/crl_policy.h"
#include "lib/database_model.h"
#include "lib/db_crl.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/importexport.h"
#include "lib/exception.h"
#include "lib/issuer_state.h"
#include "lib/key_context.h"
#include "lib/issuance.h"
#include "lib/pki_crl.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"
#include "lib/sql.h"

#include "ServiceTestCase.h"

class test_service_crl_issuer : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	static db_x509 *certs()
	{
		return Database.model<db_x509>();
	}
	pki_x509 *issue(const QString &cn, pki_x509 *ca, int fromDays,
			int toDays);
	pki_x509 *renew(pki_x509 *old, const QString &validity,
			bool keepSerial = false);
	pki_crl *crl(pki_x509 *ca);
	void revoke(pki_x509 *cert);
	static QStringList serials(pki_crl *crl);
	static qint64 number(pki_crl *crl);

  private slots:
	void renewalKeepsRevocations_data();
	void renewalKeepsRevocations();
	void guiDefaultReplace();
	void deleteNewerGeneration();
	void duplicateSerial_data();
	void duplicateSerial();
	void damagedDatabase();
	void unrevokeHoldsInEveryGeneration();
	void restoredAfterPredecessorDeleted();
	void restoredAfterIssuerReturns();
	void otherKeySharesNothing();
	void sameNameAndKeyShares();
	void writtenToOneGenerationOnly();
	void restoredFromCrlCountsOnce();
	void crossCertificateShares();
	void caWithoutPrivateKey();
	void newerThanTheReleaseStays();
	void staleRevocationList();
	void importedCaKeepsReleased();
	void healManyKeepsReleased();
	void failureLeavesNothing();
	void entryDropsOnlyWhenPublished_data();
	void entryDropsOnlyWhenPublished();
	void takeoverOfRenewedCa_data();
	void takeoverOfRenewedCa();
	void staleRowOfAnOlderReason();
	void crlNewerThanTheRelease();
	void deleteKeepsMarker();
	void bulkAuditEntries_data();
	void bulkAuditEntries();
	void lacksEntriesAsTheFullRule_data();
	void lacksEntriesAsTheFullRule();
};

pki_x509 *test_service_crl_issuer::issue(const QString &cn, pki_x509 *ca,
			int fromDays, int toDays)
{
	try {
		IssuanceSpec spec;
		spec.name = cn;
		spec.subject.addEntryByNid(NID_commonName, cn);
		spec.key = Database.model<db_key>()->newKey(
				keyjob("EC:prime256v1"), cn + " key");
		spec.signer = ca;
		QDateTime now = QDateTime::currentDateTimeUtc();
		spec.notBefore = a1time(now.addDays(fromDays));
		spec.notAfter = a1time(now.addDays(toDays));
		spec.hashAlgo = digest(NID_sha256);
		spec.extensions.basicCA = ca ? ExtensionSpec::bc_not_ca :
						ExtensionSpec::bc_ca;
		spec.extensions.subjectKeyId = true;
		if (ca)
			spec.extensions.keyUsage << "digitalSignature";
		else
			spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
		return certs()->newCert(ctx, spec);
	} catch (errorEx &err) {
		qWarning() << "newCert failed:" << err.getString();
		return nullptr;
	}
}

/* validity empty: no well-defined expiration date (99991231235959Z) */
pki_x509 *test_service_crl_issuer::renew(pki_x509 *old,
			const QString &validity, bool keepSerial)
{
	try {
		RenewalSpec r;
		r.predecessor = old;
		r.notBefore = a1time(QDateTime::currentDateTimeUtc());
		if (validity.isEmpty())
			r.notAfter.setUndefined();
		else
			r.validity = IsoDuration::parse(validity);
		r.hashAlgo = digest(NID_sha256);
		r.keepSerial = keepSerial;
		return certs()->renew(ctx, { r }).value(0);
	} catch (errorEx &err) {
		qWarning() << "renew failed:" << err.getString();
		return nullptr;
	}
}

pki_crl *test_service_crl_issuer::crl(pki_x509 *ca)
{
	try {
		return Database.model<db_crl>()->newCrl(ctx, crljob(ca));
	} catch (errorEx &err) {
		qWarning() << "newCrl failed:" << err.getString();
		return nullptr;
	}
}

void test_service_crl_issuer::revoke(pki_x509 *cert)
{
	x509rev rev;
	rev.setReason("Key Compromise");
	certs()->revoke(ctx, cert, rev);
}

QStringList test_service_crl_issuer::serials(pki_crl *crl)
{
	QStringList l;
	if (!crl)
		return l;
	foreach(x509rev rev, crl->getRevList())
		l << rev.getSerial().toHex();
	l.sort();
	return l;
}

qint64 test_service_crl_issuer::number(pki_crl *crl)
{
	a1int n;
	if (!crl || !crl->getCrlNumber(&n))
		return -1;
	return n.toDec().toLongLong();
}

static QStringList sorted(QStringList l)
{
	l.sort();
	return l;
}

void test_service_crl_issuer::renewalKeepsRevocations_data()
{
	QTest::addColumn<QString>("validity");
	QTest::newRow("longer") << "P20Y";
	QTest::newRow("shorter") << "P1Y";
	QTest::newRow("no expiry") << QString();
}

/* D1CRL-1, D1CRL-2, VD12AC1-1 */
void test_service_crl_issuer::renewalKeepsRevocations()
{
	QFETCH(QString, validity);
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	pki_x509 *b = issue("leaf-b", ca, -1, 90);
	QVERIFY(ca && a && b);

	revoke(a);
	pki_crl *first = crl(ca);
	QVERIFY(first);
	pki_x509 *nu = renew(ca, validity);
	QVERIFY(nu);
	revoke(b);
	QStringList both = sorted({ a->getSerial().toHex(),
				b->getSerial().toHex() });

	pki_crl *fromNew = crl(nu);
	pki_crl *fromOld = crl(ca);
	QVERIFY(fromNew && fromOld);
	QCOMPARE(serials(fromNew), both);
	QCOMPARE(serials(fromOld), both);
	QVERIFY2(number(fromNew) > number(first), CCHAR(
		QString::number(number(fromNew))));
	QVERIFY2(number(fromOld) > number(fromNew), CCHAR(
		QString::number(number(fromOld))));
	/* every row of every generation has its audit entry */
	QVERIFY(AuditLog::verify().ok());
}

/* D10ISSUE-03: the GUI proposes one year and "replace" */
void test_service_crl_issuer::guiDefaultReplace()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *stored = issue("leaf-a", ca, -1, 90);
	pki_x509 *gone = issue("leaf-b", ca, -1, 90);
	QVERIFY(ca && stored && gone);
	revoke(stored);
	revoke(gone);
	QStringList want { stored->getSerial().toHex(),
			gone->getSerial().toHex(), "1234ABCD" };
	/* entered by hand (Manage revocations) */
	x509revList list = ca->getRevList();
	x509rev manual;
	manual.setSerial(a1int("1234ABCD"));
	list << manual;
	certs()->setRevocations(ctx, ca, list);
	certs()->deleteItems(ctx, { gone });
	pki_crl *first = crl(ca);
	QVERIFY(first);
	qint64 before = number(first);

	pki_x509 *nu = renew(ca, "P1Y");
	QVERIFY(nu);
	certs()->deleteItems(ctx, { ca });

	pki_crl *next = crl(nu);
	QVERIFY(next);
	QCOMPARE(serials(next), sorted(want));
	QVERIFY2(number(next) > before, CCHAR(QString::number(number(next))));
	QVERIFY(AuditLog::verify().ok());
}

/* D1CRL-3 */
void test_service_crl_issuer::deleteNewerGeneration()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	QVERIFY(ca);
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	pki_x509 *leaf = issue("leaf-a", nu, 0, 90);
	QVERIFY(leaf);
	revoke(leaf);
	QString serial = leaf->getSerial().toHex();
	certs()->deleteItems(ctx, { leaf });
	pki_crl *fromNew = crl(nu);
	QVERIFY(fromNew);
	qint64 before = number(fromNew);
	certs()->deleteItems(ctx, { nu });

	pki_crl *next = crl(ca);
	QVERIFY(next);
	QCOMPARE(serials(next), QStringList{ serial });
	QVERIFY2(number(next) > before, CCHAR(QString::number(number(next))));
	QVERIFY(AuditLog::verify().ok());
}

void test_service_crl_issuer::duplicateSerial_data()
{
	QTest::addColumn<bool>("expiredFirst");
	QTest::newRow("expired stored first") << true;
	QTest::newRow("valid stored first") << false;
}

/* D12AC1-1: the expired certificate with the same serial must not
 * remove the revocation of the valid one */
void test_service_crl_issuer::duplicateSerial()
{
	QFETCH(bool, expiredFirst);
	pki_x509 *ca = issue("Issuer CA", nullptr, -30, 1825);
	QVERIFY(ca);
	pki_x509 *valid = nullptr, *expired = nullptr;
	if (expiredFirst) {
		expired = issue("twin", ca, -20, -10);
		QVERIFY(expired);
		valid = renew(expired, "P1Y", true);
	} else {
		valid = issue("twin", ca, -20, 90);
		QVERIFY(valid);
		try {
			RenewalSpec r;
			QDateTime now = QDateTime::currentDateTimeUtc();
			r.predecessor = valid;
			r.notBefore = a1time(now.addDays(-20));
			r.notAfter = a1time(now.addDays(-10));
			r.hashAlgo = digest(NID_sha256);
			r.keepSerial = true;
			expired = certs()->renew(ctx, { r }).value(0);
		} catch (errorEx &err) {
			QFAIL(CCHAR(err.getString()));
		}
	}
	QVERIFY(valid && expired);
	QCOMPARE(valid->getSerial().toHex(), expired->getSerial().toHex());
	revoke(valid);
	QStringList want { valid->getSerial().toHex() };

	pki_crl *first = crl(ca);
	QVERIFY(first);
	QCOMPARE(serials(first), want);
	pki_crl *second = crl(ca);
	QVERIFY(second);
	QCOMPARE(serials(second), want);

	/* the certificate that was revoked is gone: only the audit log tells
	 * that the expired one is another */
	certs()->deleteItems(ctx, { valid });
	QVERIFY(!IssuerState::lacksEntries(ca, second));
	pki_crl *third = crl(ca);
	QVERIFY(third);
	QCOMPARE(serials(third), want);
}

/* A database renewed by the faulty version: the new CA item has no
 * revocations and starts at CRL number 0 */
void test_service_crl_issuer::damagedDatabase()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(ca && a);
	revoke(a);
	QString serial = a->getSerial().toHex();
	pki_crl *first = crl(ca);
	pki_crl *second = crl(ca);
	QVERIFY(first && second);
	pki_x509 *nu = renew(ca, "P1Y");
	QVERIFY(nu);
	QVariant id = nu->getSqlItemId();

	for (const char *sql : {
			"DELETE FROM revocations WHERE caId=?",
			"UPDATE authority SET crlNo=0 WHERE item=?" }) {
		XSqlQuery q;
		SQL_PREPARE(q, sql);
		q.bindValue(0, id);
		q.exec();
		QVERIFY(!q.lastError().isValid());
	}
	reopenDatabase();
	nu = Store.lookupPki<pki_x509>(id);
	QVERIFY(nu);

	pki_crl *next = crl(nu);
	QVERIFY(next);
	QCOMPARE(serials(next), QStringList{ serial });
	QVERIFY2(number(next) > 2, CCHAR(QString::number(number(next))));
}

static void sql(const char *statement, const QList<QVariant> &values)
{
	XSqlQuery q;
	SQL_PREPARE(q, statement);
	for (int i = 0; i < values.size(); i++)
		q.bindValue(i, values[i]);
	q.exec();
	QVERIFY2(!q.lastError().isValid(), CCHAR(q.lastError().text()));
}

void test_service_crl_issuer::unrevokeHoldsInEveryGeneration()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(ca && a);
	x509rev hold;
	hold.setReason("Certificate Hold");
	certs()->revoke(ctx, a, hold);
	QVERIFY(crl(ca));
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	certs()->unrevoke(ctx, a);
	QCOMPARE(serials(crl(nu)), QStringList());
	QCOMPARE(serials(crl(ca)), QStringList());
	/* the stored CRL and the log still name it: a heal keeps it out */
	sql("DELETE FROM settings WHERE key_=?", { "bxc_issuer_heal" });
	QCOMPARE(IssuerState::heal(ctx), QStringList());
	QCOMPARE(serials(crl(nu)), QStringList());
	QVERIFY(AuditLog::verify().ok());
}

/* an older replace deleted the predecessor: the stored CRL and the
 * audit log still know the revocation */
void test_service_crl_issuer::restoredAfterPredecessorDeleted()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(ca && a);
	revoke(a);
	QString serial = a->getSerial().toHex();
	QVERIFY(crl(ca));
	pki_x509 *nu = renew(ca, "P1Y");
	QVERIFY(nu);
	QVariant id = nu->getSqlItemId();
	certs()->deleteItems(ctx, { ca });
	sql("DELETE FROM revocations WHERE caId=?", { id });
	reopenDatabase();
	nu = Store.lookupPki<pki_x509>(id);
	QCOMPARE(IssuerState::heal(ctx).size(), 1);
	QCOMPARE(IssuerState::heal(ctx), QStringList());
	QCOMPARE(serials(crl(nu)), QStringList{ serial });
}

/* the last generation is deleted and the certificate imported again */
void test_service_crl_issuer::restoredAfterIssuerReturns()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(ca && a);
	revoke(a);
	QString serial = a->getSerial().toHex();
	QByteArray der = ca->i2d();
	qint64 before = number(crl(ca));
	certs()->deleteItems(ctx, { ca });

	pki_x509 *again = new pki_x509();
	again->d2i(der);
	again->setIntName("Issuer CA again");
	QVERIFY(certs()->insert(again));
	pki_crl *next = crl(again);
	QCOMPARE(serials(next), QStringList{ serial });
	QVERIFY2(number(next) > before, CCHAR(QString::number(number(next))));
	QVERIFY(AuditLog::verify().ok());
}

void test_service_crl_issuer::otherKeySharesNothing()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(ca && a);
	revoke(a);
	QVERIFY(crl(ca));
	/* the same name, another key */
	pki_x509 *other = issue("Issuer CA", nullptr, -1, 1825);
	QVERIFY(other);
	QCOMPARE(IssuerState::generations(ca).size(), 1);
	QCOMPARE(serials(crl(other)), QStringList());
	QVERIFY(!CrlPolicy::latestCrl(other) ||
		CrlPolicy::latestCrl(other)->getRevList().isEmpty());
}

/* two certificates of one name and key, as with a cross certificate:
 * one issuer, so one list and one latest CRL */
void test_service_crl_issuer::sameNameAndKeyShares()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	QVERIFY(ca);
	pki_x509 *nu = renew(ca, "P20Y");
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(nu && a);
	pki_crl *before = crl(ca);
	QVERIFY(before);
	QCOMPARE(CrlPolicy::latestCrl(nu), before);
	QVERIFY(!IssuerState::lacksEntries(nu, before));
	revoke(a);
	QVERIFY(IssuerState::lacksEntries(nu, before));
	pki_crl *next = crl(nu);
	QCOMPARE(CrlPolicy::latestCrl(ca), next);
}

/* an older build or upstream XCA writes one item only */
void test_service_crl_issuer::writtenToOneGenerationOnly()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	QVERIFY(ca);
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	sql("INSERT INTO revocations (caId, serial, date, invaldate, crlNo, "
		"reasonBit) VALUES (?, 'ABCD', '20260101000000Z', '', 0, 0)",
		{ ca->getSqlItemId() });
	sql("UPDATE authority SET crlNo=41 WHERE item=?",
		{ ca->getSqlItemId() });
	pki_crl *next = crl(nu);
	QCOMPARE(serials(next), QStringList{ "ABCD" });
	QCOMPARE(number(next), 42);
}

/* a revocation only a stored CRL knows goes to every generation, but the log
 * has it once: the other entries are copies (BTD-163, the counter
 * xca_revocations_total leaves these out) */
void test_service_crl_issuer::restoredFromCrlCountsOnce()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	QVERIFY(ca);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(a);
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	revoke(a);
	QVERIFY(crl(nu));
	/* as if a program without audit log had written the CRL */
	sql("DELETE FROM revocations", { });
	sql("UPDATE audit_log SET action='test.gone' WHERE action=?",
		{ AuditLog::actionRevoke });
	sql("DELETE FROM settings WHERE key_=?", { "bxc_issuer_heal" });
	QCOMPARE(IssuerState::heal(ctx).size(), 1);
	QStringList from;
	for (const AuditEntry &e : AuditLog::entries())
		if (e.action == AuditLog::actionRevoke)
			from << e.params.value("restored_from").toString();
	QCOMPARE(from, (QStringList{ "crl", "sibling" }));
}

/* the same subject and key, certified by another root */
void test_service_crl_issuer::crossCertificateShares()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *root = issue("Other Root", nullptr, -1, 1825);
	QVERIFY(ca && root);
	pki_x509 *cross = nullptr;
	try {
		IssuanceSpec spec;
		spec.name = "cross";
		spec.subject.addEntryByNid(NID_commonName, "Issuer CA");
		spec.key = ca->getRefKey();
		spec.signer = root;
		QDateTime now = QDateTime::currentDateTimeUtc();
		spec.notBefore = a1time(now.addDays(-1));
		spec.notAfter = a1time(now.addDays(900));
		spec.hashAlgo = digest(NID_sha256);
		spec.extensions.basicCA = ExtensionSpec::bc_ca;
		spec.extensions.subjectKeyId = true;
		spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
		cross = certs()->newCert(ctx, spec);
	} catch (errorEx &err) {
		QFAIL(CCHAR(err.getString()));
	}
	QVERIFY(cross);
	QCOMPARE(IssuerState::generations(cross).size(), 2);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(a);
	revoke(a);
	QStringList want { a->getSerial().toHex() };
	QCOMPARE(serials(crl(cross)), want);
	/* the root signs its own list */
	QCOMPARE(serials(crl(root)), QStringList());
	QVERIFY(AuditLog::verify().ok());
}

/* a generation whose key is gone holds the revocations all the same */
void test_service_crl_issuer::caWithoutPrivateKey()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(ca && a);
	pki_x509 *nu = renew(ca, "P20Y");
	pki_crl *first = crl(nu);
	QVERIFY(nu && first);
	certs()->setRevocations(ctx, ca, x509revList());
	Database.model<db_key>()->deleteItems(ctx, { ca->getRefKey() });
	revoke(a);
	QCOMPARE(nu->getRevList().size(), 1);
	QCOMPARE(ca->getRevList().size(), 1);
	QVERIFY(IssuerState::lacksEntries(ca, first));
}

/* released with audit, revoked again by a program without audit log */
void test_service_crl_issuer::newerThanTheReleaseStays()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(ca && a);
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	x509rev hold;
	hold.setReason("Certificate Hold");
	certs()->revoke(ctx, a, hold);
	certs()->unrevoke(ctx, a);
	sql("INSERT INTO revocations (caId, serial, date, invaldate, crlNo, "
		"reasonBit) VALUES (?, ?, '20260101000000Z', '', 0, 1)",
		{ ca->getSqlItemId(), a->getSerial().toHex() });
	QCOMPARE(serials(crl(nu)), QStringList{ a->getSerial().toHex() });
}

void test_service_crl_issuer::staleRevocationList()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(ca && a);
	x509revList opened = ca->getRevList();
	revoke(a);
	QString code;
	try {
		certs()->setRevocations(ctx, ca, opened, &opened);
	} catch (serviceError &err) {
		code = err.code;
	}
	QCOMPARE(code, QString("revocations_changed"));
	QCOMPARE(ca->getRevList().size(), 1);
}

/* the stored CRL lists what was released before the CA is imported */
void test_service_crl_issuer::importedCaKeepsReleased()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(ca && a);
	x509rev hold;
	hold.setReason("Certificate Hold");
	certs()->revoke(ctx, a, hold);
	QVERIFY(crl(ca));
	certs()->unrevoke(ctx, a);
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	QByteArray der = nu->i2d();
	certs()->deleteItems(ctx, { nu });
	pki_x509 *again = new pki_x509();
	again->d2i(der);
	again->setIntName("Issuer CA again");
	ImportSpec spec;
	spec.items << again;
	Database.importItems(ctx, spec);
	QCOMPARE(ca->getRevList().size(), 0);
}

/* more restored rows than the checkpoint interval do not make the log
 * look broken to the same heal */
void test_service_crl_issuer::healManyKeepsReleased()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("zz-leaf", ca, -1, 90);
	QVERIFY(ca && a);
	x509revList list;
	for (int i = 0; i < AuditLog::checkpointInterval() + 20; i++) {
		x509rev r;
		r.setSerial(a1int(1000 + i));
		list << r;
	}
	certs()->setRevocations(ctx, ca, list);
	x509rev hold;
	hold.setReason("Certificate Hold");
	certs()->revoke(ctx, a, hold);
	QVERIFY(crl(ca));
	certs()->unrevoke(ctx, a);
	AuditLog::checkpoint(ctx);
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	sql("DELETE FROM revocations WHERE caId=?", { nu->getSqlItemId() });
	sql("DELETE FROM settings WHERE key_=?", { "bxc_issuer_heal" });
	IssuerState::heal(ctx);
	QCOMPARE(nu->getRevList().size(), list.size());
}

void test_service_crl_issuer::bulkAuditEntries_data()
{
	QTest::addColumn<int>("before");
	/* no checkpoint yet, and a signed log */
	QTest::newRow("unsigned log") << 0;
	QTest::newRow("signed log") << 1;
	QTest::newRow("no key") << 2;
}

/* more entries in one batch than the checkpoint interval: the chain
 * verifies, one checkpoint signs the stretch */
void test_service_crl_issuer::bulkAuditEntries()
{
	QFETCH(int, before);
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	QVERIFY(ca);
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	if (before)
		AuditLog::checkpoint(ctx);
	/* before == 2: the database is open without its password */
	Passwd password = KeyContext::session()->password;
	if (before == 2)
		KeyContext::session()->password.cleanse();
	x509revList list;
	for (int i = 0; i < AuditLog::checkpointInterval() * 2; i++) {
		x509rev r;
		r.setSerial(a1int(1000 + i));
		list << r;
	}
	certs()->setRevocations(ctx, ca, list);
	AuditVerifyResult v = AuditLog::verify();
	/* without the key the tail stays unsigned, as with single
	 * appends, and verify() says so; signed later, the stretch
	 * between two checkpoints is no finding */
	if (before == 2) {
		QCOMPARE(v.reason, QString("checkpoint_missing"));
		KeyContext::session()->password = password;
		AuditLog::checkpoint(ctx);
		v = AuditLog::verify();
	}
	QVERIFY2(v.ok(), CCHAR(v.reason));
	/* what the signing process wrote itself is no gap (BTD-351) */
	QVERIFY(v.gaps.isEmpty());
	QCOMPARE(AuditLog::lastParams(AuditLog::actionRevoke)
			.value("restored_from").toString(), QString("sibling"));
	if (before != 2)
		QVERIFY(!AuditLog::lastParams(AuditLog::actionCheckpoint)
				.isEmpty());
}

/* a write that fails in the middle of the operation leaves neither rows
 * nor entries */
void test_service_crl_issuer::failureLeavesNothing()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	QVERIFY(ca);
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	int entries = AuditLog::entries().size();
	x509revList list;
	for (int i = 0; i < AuditLog::checkpointInterval() * 2; i++) {
		x509rev r;
		r.setSerial(a1int(1000 + i));
		list << r;
	}
	/* the batch of audit entries, past the checkpoint interval */
	sql("CREATE TEMP TRIGGER fail_mid BEFORE INSERT ON audit_log "
		"WHEN NEW.params LIKE '%047E%' "
		"BEGIN SELECT RAISE(ABORT, 'mid'); END", {});
	bool failed = false;
	try {
		certs()->setRevocations(ctx, ca, list);
	} catch (errorEx &) {
		failed = true;
	}
	sql("DROP TRIGGER fail_mid", {});
	QVERIFY(failed);
	QCOMPARE(ca->getRevList().size(), 0);
	QCOMPARE(nu->getRevList().size(), 0);
	/* at most the failure entry of the operation */
	QVERIFY(AuditLog::entries().size() <= entries + 1);
	foreach(const AuditEntry &e, AuditLog::entries().mid(entries))
		QCOMPARE(e.result, QString("failure"));
	QVERIFY(AuditLog::verify().ok());

	/* a renewal whose issuer state cannot be written */
	certs()->setRevocations(ctx, ca, list);
	int certificates = Store.getAll<pki_x509>().size();
	sql("CREATE TRIGGER fail_rev BEFORE INSERT ON revocations "
		"BEGIN SELECT RAISE(ABORT, 'rev'); END", {});
	pki_x509 *none = renew(ca, "P10Y");
	sql("DROP TRIGGER fail_rev", {});
	QVERIFY(!none);
	QCOMPARE(Store.getAll<pki_x509>().size(), certificates);
}

/* An entry leaves only after a CRL issued after the certificate had
 * expired has been published (RFC 5280 3.3); days are offsets to now */
void test_service_crl_issuer::entryDropsOnlyWhenPublished_data()
{
	QTest::addColumn<int>("notAfter");
	QTest::addColumn<int>("listing");	/* thisUpdate, stored CRL */
	QTest::addColumn<bool>("imported");
	QTest::addColumn<int>("issued");	/* thisUpdate, new CRL */
	QTest::addColumn<bool>("listed");
	QTest::newRow("made in advance") << 90 << 100 << false << 0 << true;
	QTest::newRow("imported future CRL") << 90 << 100 << true << 0 << true;
	QTest::newRow("clock ran ahead") << 90 << 400 << false << 0 << true;
	QTest::newRow("expired, future CRL") << -10 << 30 << false << 0
		<< true;
	QTest::newRow("expired, imported future") << -10 << 30 << true << 0
		<< true;
	QTest::newRow("new CRL dated before") << -10 << 0 << false << -15
		<< true;
	QTest::newRow("published after expiry") << -10 << 0 << false << 0
		<< false;
}

void test_service_crl_issuer::entryDropsOnlyWhenPublished()
{
	QFETCH(int, notAfter);
	QFETCH(int, listing);
	QFETCH(bool, imported);
	QFETCH(int, issued);
	QFETCH(bool, listed);
	pki_x509 *ca = issue("Issuer CA", nullptr, -30, 1825);
	pki_x509 *a = issue("leaf-a", ca, -20, notAfter);
	QVERIFY(ca && a);
	revoke(a);
	QStringList want { a->getSerial().toHex() };
	QDateTime now = QDateTime::currentDateTimeUtc();
	auto crlAt = [&](int days) -> pki_crl * {
		try {
			crljob job(ca);
			job.lastUpdate = a1time(now.addDays(days));
			job.nextUpdate = a1time(now.addDays(days + 30));
			return Database.model<db_crl>()->newCrl(ctx, job);
		} catch (errorEx &err) {
			qWarning() << "newCrl failed:" << err.getString();
			return nullptr;
		}
	};
	pki_crl *earlier = crlAt(listing);
	QVERIFY(earlier);
	if (imported) {
		QByteArray der = earlier->i2d();
		Database.model<db_crl>()->deleteItems(ctx, { earlier });
		pki_crl *again = new pki_crl();
		again->d2i(der);
		again->setIntName("imported");
		ImportSpec spec;
		spec.items << again;
		Database.importItems(ctx, spec);
	}
	pki_crl *next = crlAt(issued);
	QVERIFY(next);
	QCOMPARE(serials(next), listed ? want : QStringList());
}

/* A CA with its old and its renewed certificate is taken over; the
 * leaves name the old one by issuer and serial */
void test_service_crl_issuer::takeoverOfRenewedCa_data()
{
	QTest::addColumn<QString>("order");
	QTest::newRow("CRL last") << "old,new,leaf,gone,crl";
	QTest::newRow("CRL after the CAs") << "old,new,crl,leaf,gone";
	QTest::newRow("leaves first") << "leaf,gone,crl,new,old";
}

void test_service_crl_issuer::takeoverOfRenewedCa()
{
	QFETCH(QString, order);
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	QVERIFY(ca);
	auto leaf = [&](const QString &cn) -> pki_x509 * {
		try {
			IssuanceSpec spec;
			spec.name = cn;
			spec.subject.addEntryByNid(NID_commonName, cn);
			spec.key = Database.model<db_key>()->newKey(
					keyjob("EC:prime256v1"), cn + " key");
			spec.signer = ca;
			QDateTime now = QDateTime::currentDateTimeUtc();
			spec.notBefore = a1time(now.addDays(-1));
			spec.notAfter = a1time(now.addDays(90));
			spec.hashAlgo = digest(NID_sha256);
			spec.extensions.authorityKeyId = true;
			spec.extensions.authorityKeyIdIssuer = true;
			return certs()->newCert(ctx, spec);
		} catch (errorEx &err) {
			qWarning() << "newCert failed:" << err.getString();
			return nullptr;
		}
	};
	pki_x509 *a = leaf("leaf-a"), *g = leaf("leaf-gone");
	QVERIFY(a && g);
	QString gone = g->getSerial().toHex(), kept = a->getSerial().toHex();
	QString oldSerial = ca->getSerial().toHex();
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	revoke(g);
	pki_crl *list = crl(nu);
	QVERIFY(list);
	qint64 last = number(list);
	QHash<QString, QByteArray> der { { "old", ca->i2d() },
		{ "new", nu->i2d() }, { "leaf", a->i2d() },
		{ "gone", g->i2d() }, { "crl", list->i2d() } };
	Database.model<db_crl>()->deleteItems(ctx, { list });
	certs()->deleteItems(ctx, { a, g, ca, nu });

	ImportSpec spec;
	for (const QString &name : order.split(",")) {
		QByteArray data = der[name];
		pki_base *p;
		if (name == "crl") {
			pki_crl *c = new pki_crl();
			c->d2i(data);
			p = c;
		} else {
			pki_x509 *c = new pki_x509();
			c->d2i(data);
			p = c;
		}
		p->setIntName("taken " + name);
		spec.items << p;
	}
	Database.importItems(ctx, spec);
	pki_x509 *old = nullptr, *renewed = nullptr, *leafA = nullptr;
	for (pki_x509 *c : Store.getAll<pki_x509>()) {
		if (c->getIntName() == "taken old")
			old = c;
		if (c->getIntName() == "taken new")
			renewed = c;
		if (c->getIntName() == "taken leaf")
			leafA = c;
	}
	QVERIFY(old && renewed && leafA);
	QCOMPARE(leafA->getSigner()->getSerial().toHex(), oldSerial);

	/* right after the import */
	QCOMPARE(serials(crl(old)), QStringList{ gone });
	revoke(leafA);
	QStringList both { gone, kept };
	both.sort();
	pki_crl *fromOld = crl(old);
	QCOMPARE(serials(fromOld), both);
	QVERIFY(number(fromOld) > last);
	pki_crl *fromNew = crl(renewed);
	QCOMPARE(serials(fromNew), both);
	QVERIFY(number(fromNew) > number(fromOld));
}

/* a stale row of an earlier audited reason is released as well */
void test_service_crl_issuer::staleRowOfAnOlderReason()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(ca && a);
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	x509rev hold;
	hold.setReason("Certificate Hold");
	certs()->revoke(ctx, a, hold);
	certs()->unrevoke(ctx, a);
	x509rev superseded;
	superseded.setReason("Superseded");
	certs()->revoke(ctx, a, superseded);
	x509revList none;
	certs()->setRevocations(ctx, ca, none);
	sql("INSERT INTO revocations (caId, serial, date, invaldate, crlNo, "
		"reasonBit) VALUES (?, ?, '20200101000000Z', '', 0, 6)",
		{ ca->getSqlItemId(), a->getSerial().toHex() });
	QCOMPARE(serials(crl(nu)), QStringList());
}

/* revoked again by a program without audit log, only a CRL still has it */
void test_service_crl_issuer::crlNewerThanTheRelease()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	pki_x509 *a = issue("leaf-a", ca, -1, 90);
	QVERIFY(ca && a);
	x509rev hold;
	hold.setReason("Certificate Hold");
	certs()->revoke(ctx, a, hold);
	certs()->unrevoke(ctx, a);
	sql("INSERT INTO revocations (caId, serial, date, invaldate, crlNo, "
		"reasonBit) VALUES (?, ?, '20990101000000Z', '', 0, 1)",
		{ ca->getSqlItemId(), a->getSerial().toHex() });
	QVERIFY(crl(ca));
	sql("DELETE FROM revocations WHERE serial=?",
		{ a->getSerial().toHex() });
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	QCOMPARE(serials(crl(nu)), QStringList{ a->getSerial().toHex() });
}

void test_service_crl_issuer::deleteKeepsMarker()
{
	pki_x509 *ca = issue("Issuer CA", nullptr, -1, 1825);
	QVERIFY(ca);
	pki_x509 *nu = renew(ca, "P20Y");
	QVERIFY(nu);
	IssuerState::heal(ctx);
	QVERIFY(IssuerState::markerCurrent());
	certs()->deleteItems(ctx, { nu });
	QVERIFY(IssuerState::markerCurrent());
}

void test_service_crl_issuer::lacksEntriesAsTheFullRule_data()
{
	QTest::addColumn<quint32>("seed");
	for (quint32 seed = 1; seed <= 6; seed++)
		QTest::addRow("seed %u", seed) << seed;
}

/* lacksEntries() looks at the serials first and asks the rule for the next
 * CRL only about the others (BTD-355). It must say what the whole rule says,
 * whatever is in the table: rows gone, restored with an old CRL number,
 * changed, spelled otherwise, in one generation only, expired and left */
void test_service_crl_issuer::lacksEntriesAsTheFullRule()
{
	QFETCH(quint32, seed);
	QRandomGenerator random(seed);
	auto one = [&random](const auto &list) {
		return list[random.bounded(int(list.size()))];
	};
	pki_x509 *ca = issue("Issuer CA", nullptr, -30, 1825);
	QVERIFY(ca);
	QList<pki_x509 *> gens{ ca }, leaves;
	for (int i = 0; i < 6; i++)
		leaves << issue(QString("leaf-%1").arg(i), ca, -20,
				i % 2 ? 90 : -10);
	QVERIFY(!leaves.contains(nullptr));
	gens << renew(ca, "P20Y");
	QVERIFY(gens.last());
	QStringList known{ "ABCD", "abcd", "00ABCD", "-1F" };
	for (const pki_x509 *c : leaves)
		known << c->getSerial().toHex();

	const QDateTime now = QDateTime::currentDateTimeUtc();
	QCOMPARE(CrlPolicy().reissueReason(ca, nullptr, now),
		QString("missing"));
	int lacking = 0, complete = 0, left = 0;
	QStringList steps;
	for (int step = 0; step < 80; step++) {
		QVariant id = one(gens)->getSqlItemId();
		QString serial = one(known);
		int what = random.bounded(12);
		steps << QString("%1:%2").arg(what).arg(serial);
		if (what < 2) {
			sql("DELETE FROM revocations WHERE serial=?",
				{ serial });
		} else if (what < 4) {
			/* a serial may have several rows */
			sql("INSERT INTO revocations (caId, serial, "
				"date, invaldate, crlNo, reasonBit) VALUES "
				"(?, ?, ?, '', ?, ?)", { id, serial,
				one(QStringList{ "20260101000000Z",
					"20260601000000Z" }),
				random.bounded(9), random.bounded(6) });
		} else if (what == 4) {
			sql("UPDATE revocations SET reasonBit=?, date="
				"'20260701000000Z' WHERE serial=?",
				{ random.bounded(6), serial });
		} else if (what < 7) {
			pki_x509 *c = one(leaves);
			if (!c->isRevoked() &&
			    !IssuerState::isRevoked(ca, c->getSerial()))
				revoke(c);
		} else if (what < 11 || leaves.size() < 3) {
			crljob job(one(gens));
			int day = one(QList<int>{ -15, -5, 0, 0, 0, 30 });
			job.lastUpdate = a1time(now.addDays(day));
			job.nextUpdate = a1time(now.addDays(day + 40));
			try {
				Database.model<db_crl>()->newCrl(ctx, job);
			} catch (errorEx &err) {
				QFAIL(CCHAR(err.getString()));
			}
		} else if (random.bounded(3) == 0) {
			certs()->deleteItems(ctx, { leaves.takeAt(
				random.bounded(int(leaves.size()))) });
		}

		QSet<QString> rule, rows;
		for (const x509rev &r : IssuerState::crlEntries(ca))
			rule << r.getSerial().toHex();
		foreach(x509rev r, ca->getRevList())
			rows << r.getSerial().toHex();
		for (pki_crl *list : Store.getAll<pki_crl>()) {
			QSet<QString> listed;
			foreach(x509rev r, IssuerState::crlRevocations(list,
							ca, true))
				listed << r.getSerial().toHex();
			const bool full = !listed.contains(rule);
			const bool rowLeft = !listed.contains(rows);
			(full ? lacking : complete)++;
			left += rowLeft && !full;
			for (const pki_x509 *g : gens)
				QVERIFY2(IssuerState::lacksEntries(g, list) ==
					full, CCHAR(steps.join(" ")));
			if (list == CrlPolicy::latestCrl(ca))
				QCOMPARE(CrlPolicy::check(ca, now).reason ==
					"incomplete", full);
		}
	}
	/* the steps have led to each kind of state */
	QVERIFY2(lacking > 20 && complete > 20 && left > 5, CCHAR(QString(
		"%1 %2 %3").arg(lacking).arg(complete).arg(left)));
}

XCA_SERVICE_TEST_MAIN(test_service_crl_issuer)
#include "test_service_crl_issuer.moc"
