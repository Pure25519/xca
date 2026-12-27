/* vi: set sw=4 ts=4:
 *
 * The CRL settings per issuer and the rule when a CRL is due (BTD-355):
 * every generation of a CA has the same setting, in the command line and in
 * the dialogs; what older builds stored per certificate is taken over once,
 * all or none, a damaged one stays an error of its CA; a re-key copies the
 * setting; CrlPolicy::check() names the reason and the signing generation.
 */

#include <functional>

#include <QSqlError>
#include <QSqlQuery>

#include "lib/audit.h"
#include "lib/crl_policy.h"
#include "lib/database_model.h"
#include "lib/db_crl.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/exception.h"
#include "lib/issuance.h"
#include "lib/issuer_state.h"
#include "lib/pki_crl.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"
#include "lib/sql.h"

#include "ServiceTestCase.h"

class test_service_crl_settings : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	static db_x509 *certs()
	{
		return Database.model<db_x509>();
	}
	static qint64 id(const pki_x509 *c)
	{
		return c->getSqlItemId().toLongLong();
	}
	static QDateTime now()
	{
		return QDateTime::currentDateTimeUtc();
	}
	pki_x509 *issue(const QString &cn, pki_x509 *signer = nullptr,
			const QDateTime &end = QDateTime());
	pki_x509 *renew(pki_x509 *old, const QString &validity = "P1Y",
			pki_key *key = nullptr);
	pki_crl *crlAt(pki_x509 *ca, const QDateTime &thisUpdate, int days = 7);
	void store(pki_x509 *ca, const QString &validity, qint64 budget = 4096);
	QString code(const std::function<void()> &f);
	static QVariant value(const QString &statement,
			const QVariantList &args = {});
	static void sql(const QString &statement, const QVariantList &args = {});
	static QString oldKey(const pki_x509 *ca)
	{
		return QString("crlpolicy_%1").arg(id(ca));
	}
	/* as a build before BTD-355 stores a setting */
	static void oldSetting(pki_x509 *ca, int days, qint64 budget,
			bool row = true);
	static QString row(const QString &key)
	{
		return value("SELECT value FROM settings WHERE key_=?",
				{ key }).toString();
	}
	static QString issuerRow(const pki_x509 *ca)
	{
		return row("crlset_" + IssuerState::issuerId(ca).left(13));
	}
	static int storedDays(const pki_x509 *ca)
	{
		return value("SELECT crlDays FROM authority WHERE item=?",
				{ ca->getSqlItemId() }).toInt();
	}
	static QString validity(const pki_x509 *ca)
	{
		return CrlPolicy::of(ca).validity.toString();
	}
	static QList<AuditEntry> settingEntries();

  private slots:
	void sharedByTheGenerations();
	void oldRowOfTheNewestGeneration();
	void oldCrlDays();
	void damagedOldRow();
	void damagedRowOfTheNewestGeneration();
	void failureKeepsTheOldRows();
	void writtenByAnOlderBuildAfterwards();
	void goneWithTheLastGeneration();
	void goneWithItsGeneration();
	void rekeyCopiesThem();
	void rekeyOfDamagedOnes();
	void rekeyToAnExistingIssuer();
	void damagedCrlDays_data();
	void damagedCrlDays();
	void notLoadedIsNotDamaged();
	void unreadableHeirOfAnExpiredOne();
	void reasons();
	void whoSigns();
	void expiredCa();
	void blocked();
	void damagedRevocation();
	void onlyPartOfTheItems();
	void issuedByAnotherProcess();
	void issuerIdStays_data();
	void issuerIdStays();
	void issuerIdWithoutOidNames();
};

struct NamePart
{
	const char *oid;
	QByteArray value;
	int type = V_ASN1_UTF8STRING;
	int set = 0;            // -1: in the RDN of the part before
};
Q_DECLARE_METATYPE(QList<NamePart>)

/* the name as it comes out of a certificate */
static x509name nameOf(const QList<NamePart> &parts)
{
	X509_NAME *n = X509_NAME_new();
	for (const NamePart &p : parts) {
		ASN1_OBJECT *o = OBJ_txt2obj(p.oid, 0);
		X509_NAME_add_entry_by_OBJ(n, o, p.type,
			reinterpret_cast<const unsigned char *>(
				p.value.constData()), p.value.size(), -1, p.set);
		ASN1_OBJECT_free(o);
	}
	x509name name(n), decoded;
	X509_NAME_free(n);
	QByteArray der = name.i2d();
	decoded.d2i(der);
	return decoded;
}

static QString idOf(const x509name &name)
{
	const QByteArray raw(32, 1);
	EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
		reinterpret_cast<const unsigned char *>(raw.constData()),
		raw.size());
	QString id = IssuerState::issuerId(name, key);
	EVP_PKEY_free(key);
	return id;
}

pki_x509 *test_service_crl_settings::issue(const QString &cn, pki_x509 *signer,
			const QDateTime &end)
{
	IssuanceSpec s;
	s.name = cn;
	s.subject.addEntryByNid(NID_commonName, cn);
	s.key = Database.model<db_key>()->newKey(keyjob("EC:prime256v1"),
						cn + " key");
	s.signer = signer;
	s.notBefore = a1time(now().addDays(-30));
	s.notAfter = a1time(end.isValid() ? end :
				now().addDays(signer ? 90 : 365));
	s.hashAlgo = digest(NID_sha256);
	ExtensionSpec &e = s.extensions;
	e.basicCA = signer ? ExtensionSpec::bc_not_ca : ExtensionSpec::bc_ca;
	e.basicCritical = true;
	if (signer)
		e.keyUsage << "digitalSignature";
	else
		e.keyUsage << "keyCertSign" << "cRLSign";
	try {
		return certs()->newCert(ctx, s);
	} catch (errorEx &err) {
		qWarning() << "newCert failed:" << err.getString();
		return nullptr;
	}
}

pki_x509 *test_service_crl_settings::renew(pki_x509 *old,
			const QString &validity, pki_key *key)
{
	RenewalSpec r;
	r.predecessor = old;
	r.newKey = key;
	r.notBefore = a1time(now().addSecs(-60));
	r.validity = IsoDuration::parse(validity);
	r.hashAlgo = digest(NID_sha256);
	try {
		return certs()->renew(ctx, { r })[0];
	} catch (errorEx &err) {
		qWarning() << "renew failed:" << err.getString();
		return nullptr;
	}
}

pki_crl *test_service_crl_settings::crlAt(pki_x509 *ca,
			const QDateTime &thisUpdate, int days)
{
	try {
		crljob job(ca);
		job.lastUpdate = a1time(thisUpdate);
		job.nextUpdate = a1time(thisUpdate.addDays(days));
		return Database.model<db_crl>()->newCrl(ctx, job);
	} catch (errorEx &err) {
		qWarning() << "newCrl failed:" << err.getString();
		return nullptr;
	}
}

void test_service_crl_settings::store(pki_x509 *ca, const QString &validity,
			qint64 budget)
{
	CrlPolicy p;
	p.validity = IsoDuration::parse(validity);
	p.sizeBudget = budget;
	p.store(ctx, ca);
}

QString test_service_crl_settings::code(const std::function<void()> &f)
{
	try {
		f();
	} catch (serviceError &err) {
		return err.code;
	} catch (errorEx &err) {
		return "untyped: " + err.getString();
	}
	return QString();
}

QVariant test_service_crl_settings::value(const QString &statement,
			const QVariantList &args)
{
	QSqlQuery q(QSqlDatabase::database());
	q.prepare(statement);
	for (const QVariant &a : args)
		q.addBindValue(a);
	if (!q.exec())
		qWarning() << statement << q.lastError().text();
	return q.first() ? q.value(0) : QVariant();
}

void test_service_crl_settings::sql(const QString &statement,
			const QVariantList &args)
{
	QSqlQuery q(QSqlDatabase::database());
	q.prepare(statement);
	for (const QVariant &a : args)
		q.addBindValue(a);
	QVERIFY2(q.exec(), CCHAR(statement + ": " + q.lastError().text()));
}

void test_service_crl_settings::oldSetting(pki_x509 *ca, int days,
			qint64 budget, bool row)
{
	if (row)
		sql("INSERT INTO settings (key_, value) VALUES (?, ?)",
			{ oldKey(ca), QString("{\"reissue_fraction\":0.25,"
			"\"size_budget\":%1,\"validity\":\"P%2D\"}")
			.arg(budget).arg(days) });
	sql("UPDATE authority SET crlDays=? WHERE item=?",
		{ days, ca->getSqlItemId() });
	ca->setCrlDays(days);
}

QList<AuditEntry> test_service_crl_settings::settingEntries()
{
	QList<AuditEntry> l;
	for (const AuditEntry &e : AuditLog::entries())
		if (e.action == CrlPolicy::actionSettings)
			l << e;
	return l;
}

/* one setting for all, in the command line, the dialogs and a CRL job */
void test_service_crl_settings::sharedByTheGenerations()
{
	pki_x509 *ca = issue("Shared CA"), *other = issue("Other CA");
	QVERIFY(ca && other);
	QCOMPARE(validity(ca), QString("P7D"));
	pki_x509 *nu = renew(ca);
	QVERIFY(nu);
	store(ca, "P30D", 8192);
	QCOMPARE(validity(nu), QString("P30D"));
	QCOMPARE(CrlPolicy::of(nu).sizeBudget, (qint64)8192);
	QCOMPARE(CrlPolicy::days(nu), 30);
	QCOMPARE(crljob(nu).crlDays, 30);
	QCOMPARE(storedDays(ca), 30);
	QCOMPARE(storedDays(nu), 30);
	QCOMPARE(nu->getCrlDays(), 30);

	/* a generation that comes later */
	pki_x509 *third = renew(nu, "P2Y");
	QVERIFY(third);
	QCOMPARE(CrlPolicy::days(third), 30);
	QCOMPARE(storedDays(third), 30);
	QCOMPARE(settingEntries().size(), 1);

	/* CA Properties of one changes all; the same days write nothing */
	certs()->setCaProperties(ctx, third, 30, QVariant());
	QCOMPARE(settingEntries().size(), 1);
	certs()->setCaProperties(ctx, third, 14, QVariant());
	QCOMPARE(settingEntries().size(), 2);
	QCOMPARE(validity(ca), QString("P14D"));
	QCOMPARE(CrlPolicy::of(ca).sizeBudget, (qint64)8192);
	QCOMPARE(storedDays(ca), 14);
	QCOMPARE(validity(other), QString("P7D"));
	QVERIFY(issuerRow(other).isEmpty());

	/* a row that names another issuer is no setting */
	QString key = "crlset_" + IssuerState::issuerId(ca).left(13);
	sql("UPDATE settings SET value=? WHERE key_=?", { issuerRow(ca)
		.replace(IssuerState::issuerId(ca),
			IssuerState::issuerId(other)), key });
	QCOMPARE(code([&]() { CrlPolicy::of(nu); }),
		QString("crl_settings_invalid"));
	QVERIFY(AuditLog::verify().ok());
}

/* two generations with a setting each: that of the newest, the other is
 * named; read the same before and after; the second time writes nothing */
void test_service_crl_settings::oldRowOfTheNewestGeneration()
{
	pki_x509 *ca = issue("Old CA");
	QVERIFY(ca);
	pki_x509 *nu = renew(ca);
	QVERIFY(nu && id(nu) > id(ca));
	oldSetting(ca, 30, 8192);
	oldSetting(nu, 14, 16384);
	for (pki_x509 *c : { ca, nu }) {
		QCOMPARE(validity(c), QString("P14D"));
		QCOMPARE(CrlPolicy::of(c).sizeBudget, (qint64)16384);
	}
	QVERIFY(issuerRow(ca).isEmpty());

	CrlPolicy::adoptOld();
	QVERIFY(!issuerRow(ca).isEmpty());
	QVERIFY(row(oldKey(ca)).isEmpty() && row(oldKey(nu)).isEmpty());
	for (pki_x509 *c : { ca, nu }) {
		QCOMPARE(validity(c), QString("P14D"));
		QCOMPARE(CrlPolicy::of(c).sizeBudget, (qint64)16384);
		QCOMPARE(CrlPolicy::of(c).reissueFraction, 0.25);
		QCOMPARE(storedDays(c), 14);
		QCOMPARE(c->getCrlDays(), 14);
	}
	QList<AuditEntry> l = settingEntries();
	QCOMPARE(l.size(), 1);
	QCOMPARE(l[0].params["crl_validity"].toString(), QString("P14D"));
	QCOMPARE(l[0].params["settings_from"].toLongLong(), id(nu));
	QCOMPARE(l[0].params["discarded_settings"].toString(),
		QString("%1=P30D,0.25,8192").arg(id(ca)));

	int entries = AuditLog::entries().size();
	qint64 changes = value("SELECT total_changes()").toLongLong();
	CrlPolicy::adoptOld();
	QCOMPARE(value("SELECT total_changes()").toLongLong(), changes);
	QCOMPARE(AuditLog::entries().size(), entries);
	QVERIFY(AuditLog::verify().ok());
}

/* CA Properties of a build before BTD-219: only crlDays; a row wins over it */
void test_service_crl_settings::oldCrlDays()
{
	pki_x509 *ca = issue("Days CA"), *mixed = issue("Mixed CA"),
		*plain = issue("Plain CA");
	QVERIFY(ca && mixed && plain);
	pki_x509 *nu = renew(ca), *mixedNu = renew(mixed);
	QVERIFY(nu && mixedNu);
	oldSetting(ca, 21, 0, false);
	oldSetting(mixed, 30, 8192);
	oldSetting(mixedNu, 10, 0, false);
	/* stock XCA changed the days beside the row of the command line */
	pki_x509 *beside = issue("Beside CA");
	QVERIFY(beside);
	oldSetting(beside, 30, 8192);
	sql("UPDATE authority SET crlDays=14 WHERE item=?",
		{ beside->getSqlItemId() });
	QCOMPARE(validity(nu), QString("P21D"));
	QCOMPARE(validity(mixedNu), QString("P30D"));

	CrlPolicy::adoptOld();
	QCOMPARE(validity(nu), QString("P21D"));
	QCOMPARE(CrlPolicy::of(nu).sizeBudget, CrlPolicy::defaultSizeBudget);
	QCOMPARE(storedDays(nu), 21);
	QCOMPARE(validity(mixedNu), QString("P30D"));
	QCOMPARE(storedDays(mixedNu), 30);
	QVERIFY(issuerRow(plain).isEmpty());
	QList<AuditEntry> l = settingEntries();
	QCOMPARE(l.size(), 3);
	QCOMPARE(validity(beside), QString("P30D"));
	QCOMPARE(storedDays(beside), 30);
	QStringList discarded;
	for (const AuditEntry &e : l)
		discarded << e.params["discarded_settings"].toString();
	discarded.sort();
	QStringList want({ "", QString("%1=P10D").arg(id(mixedNu)),
		QString("%1=P14D").arg(id(beside)) });
	want.sort();
	QCOMPARE(discarded, want);
}

/* never the defaults, and never the problem of another CA */
void test_service_crl_settings::damagedOldRow()
{
	pki_x509 *bad = issue("Bad CA"), *good = issue("Good CA");
	QVERIFY(bad && good);
	oldSetting(bad, 30, 8192);
	oldSetting(good, 14, 8192);
	sql("UPDATE settings SET value='{\"validity\":' WHERE key_=?",
		{ oldKey(bad) });
	CrlPolicy::adoptOld();
	QCOMPARE(validity(good), QString("P14D"));
	QVERIFY(!issuerRow(good).isEmpty());
	QCOMPARE(row(oldKey(bad)), QString("{\"validity\":"));
	QCOMPARE(code([&]() { CrlPolicy::of(bad); }),
		QString("crl_settings_invalid"));
	/* the dialog still opens */
	QCOMPARE(CrlPolicy::days(bad), 30);
	int entries = AuditLog::entries().size();
	CrlPolicy::adoptOld();
	QCOMPARE(AuditLog::entries().size(), entries);

	store(bad, "P3D");
	QCOMPARE(validity(bad), QString("P3D"));
	QVERIFY(row(oldKey(bad)).isEmpty());
}

/* the newest row holds although it is damaged: the setting of the older
 * generation neither replaces it nor disappears without a trace */
void test_service_crl_settings::damagedRowOfTheNewestGeneration()
{
	pki_x509 *ca = issue("Two CA");
	QVERIFY(ca);
	pki_x509 *nu = renew(ca);
	QVERIFY(nu && id(nu) > id(ca));
	oldSetting(ca, 30, 8192);
	oldSetting(nu, 14, 16384);
	sql("UPDATE settings SET value='{\"validity\":' WHERE key_=?",
		{ oldKey(nu) });
	QString older = row(oldKey(ca));
	int entries = AuditLog::entries().size();
	CrlPolicy::adoptOld();
	QVERIFY(issuerRow(ca).isEmpty());
	QCOMPARE(row(oldKey(ca)), older);
	QCOMPARE(row(oldKey(nu)), QString("{\"validity\":"));
	QCOMPARE(AuditLog::entries().size(), entries);
	for (pki_x509 *c : { ca, nu })
		QCOMPARE(code([&]() { CrlPolicy::of(c); }),
			QString("crl_settings_invalid"));

	/* the administrator replaces them: both are named */
	store(ca, "P3D");
	for (pki_x509 *c : { ca, nu }) {
		QCOMPARE(validity(c), QString("P3D"));
		QVERIFY(row(oldKey(c)).isEmpty());
	}
	QCOMPARE(settingEntries().last().params["discarded_settings"]
		.toString(), QString("%1=invalid %1=P14D %2=P30D,0.25,8192")
		.arg(id(nu)).arg(id(ca)));
	store(ca, "P4D");
	QVERIFY(!settingEntries().last().params.contains(
		"discarded_settings"));
}

/* the second CA fails: nothing of the first is left, and the next time
 * takes both over */
void test_service_crl_settings::failureKeepsTheOldRows()
{
	pki_x509 *a = issue("First CA"), *b = issue("Second CA");
	QVERIFY(a && b);
	/* without a setting of their own: the days change in memory, too */
	pki_x509 *aOld = a, *bOld = b;
	a = renew(aOld);
	b = renew(bOld);
	QVERIFY(a && b);
	oldSetting(a, 30, 8192);
	oldSetting(b, 14, 8192);
	oldSetting(aOld, 7, 0, false);
	oldSetting(bOld, 7, 0, false);
	int entries = AuditLog::entries().size();
	/* the second one, whichever that is */
	sql("CREATE TRIGGER btd355_fault BEFORE INSERT ON settings "
		"WHEN NEW.key_ LIKE 'crlset%' AND EXISTS (SELECT 1 FROM "
		"settings WHERE key_ LIKE 'crlset%') BEGIN "
		"SELECT RAISE(ABORT, 'fault'); END");
	CrlPolicy::adoptOld();
	QVERIFY(issuerRow(a).isEmpty() && issuerRow(b).isEmpty());
	QVERIFY(!row(oldKey(a)).isEmpty() && !row(oldKey(b)).isEmpty());
	QCOMPARE(validity(a), QString("P30D"));
	QCOMPARE(validity(b), QString("P14D"));
	QCOMPARE(AuditLog::entries().size(), entries);
	QCOMPARE(aOld->getCrlDays(), 7);
	QCOMPARE(bOld->getCrlDays(), 7);
	QVERIFY(!DbTransaction::active());

	sql("DROP TRIGGER btd355_fault");
	CrlPolicy::adoptOld();
	QVERIFY(!issuerRow(a).isEmpty() && !issuerRow(b).isEmpty());
	QCOMPARE(aOld->getCrlDays(), 30);
	QCOMPARE(bOld->getCrlDays(), 14);
	QCOMPARE(validity(a), QString("P30D"));
	QCOMPARE(validity(b), QString("P14D"));
	QVERIFY(AuditLog::verify().ok());
}

/* the row of the issuer is the setting, whatever comes later */
void test_service_crl_settings::writtenByAnOlderBuildAfterwards()
{
	pki_x509 *ca = issue("Later CA");
	QVERIFY(ca);
	store(ca, "P30D");
	oldSetting(ca, 5, 8192);
	int entries = AuditLog::entries().size();
	CrlPolicy::adoptOld();
	QCOMPARE(validity(ca), QString("P30D"));
	QCOMPARE(CrlPolicy::days(ca), 30);
	QCOMPARE(crljob(ca).crlDays, 30);
	QCOMPARE(AuditLog::entries().size(), entries);
}

void test_service_crl_settings::goneWithTheLastGeneration()
{
	pki_x509 *ca = issue("Gone CA");
	QVERIFY(ca);
	pki_x509 *nu = renew(ca);
	QVERIFY(nu);
	store(ca, "P30D");
	QString key = "crlset_" + IssuerState::issuerId(ca).left(13);
	certs()->deleteItems(ctx, { ca });
	QCOMPARE(validity(nu), QString("P30D"));
	/* a leftover of an older build must not reach the next CA that
	 * gets the item id */
	oldSetting(nu, 5, 8192);
	qint64 freed = id(nu);
	certs()->deleteItems(ctx, { nu });
	QVERIFY(row(key).isEmpty());
	QVERIFY(row(QString("crlpolicy_%1").arg(freed)).isEmpty());
	AuditEntry e = AuditLog::entries().last();
	QCOMPARE(e.action, QString("object.delete"));
	QCOMPARE(e.params["crl_validity"].toString(), QString("P30D"));

	qint64 next = value("SELECT MAX(id)+1 FROM items").toLongLong();
	/* the key of the CA is stored before its certificate */
	for (int i = 0; i < 3; i++)
		sql("INSERT INTO settings (key_, value) VALUES (?, '{')",
			{ QString("crlpolicy_%1").arg(next + i) });
	pki_x509 *another = issue("Another CA");
	QVERIFY(another);
	QCOMPARE(validity(another), QString("P7D"));
}

/* a new key is a new issuer; its CRLs are to be issued like the old ones */
/* Not taken over, because the newest one is damaged: it must not stay for the
 * next CA with the item id, and the entry says what is gone */
void test_service_crl_settings::goneWithItsGeneration()
{
	pki_x509 *ca = issue("Damaged CA");
	QVERIFY(ca);
	pki_x509 *nu = renew(ca);
	QVERIFY(nu);
	oldSetting(ca, 30, 8192);
	oldSetting(nu, 14, 8192);
	sql("UPDATE settings SET value='{' WHERE key_=?", { oldKey(nu) });
	QString key = oldKey(nu);
	qint64 item = id(nu);
	certs()->deleteItems(ctx, { nu });
	QVERIFY(row(key).isEmpty());
	AuditEntry e = AuditLog::entries().last();
	QCOMPARE(e.action, QString("object.delete"));
	QCOMPARE(e.params["discarded_settings"].toString(),
		QString("%1=invalid %1=P14D").arg(item));
	QCOMPARE(validity(ca), QString("P30D"));
}

/* The re-key is the way out of a lost key: damaged settings do not stop it */
void test_service_crl_settings::rekeyOfDamagedOnes()
{
	pki_x509 *ca = issue("Damaged CA");
	QVERIFY(ca);
	store(ca, "P30D", 8192);
	sql("UPDATE settings SET value='{' WHERE key_=?",
		{ "crlset_" + IssuerState::issuerId(ca).left(13) });
	int entries = settingEntries().size();
	pki_x509 *nu = renew(ca, "P1Y", Database.model<db_key>()->newKey(
				keyjob("EC:prime256v1"), "new key"));
	QVERIFY(nu);
	QVERIFY(issuerRow(nu).isEmpty());
	QCOMPARE(validity(nu), QString("P7D"));
	QCOMPARE(settingEntries().size(), entries);
	QCOMPARE(issuerRow(ca), QString("{"));
	AuditEntry e = AuditLog::entries().last();
	QCOMPARE(e.action, QString("certificate.renew"));
	QVERIFY(e.params["warning"].toString().split(',').contains(
			"crl_settings_not_inherited"));
}

/* A renewal with the key of another CA of the same name makes a generation
 * of that one, whose own setting holds, also a damaged one */
void test_service_crl_settings::rekeyToAnExistingIssuer()
{
	pki_x509 *a = issue("Twin CA"), *b = issue("Twin CA");
	QVERIFY(a && b);
	QVERIFY(IssuerState::issuerId(a) != IssuerState::issuerId(b));
	store(a, "P30D", 8192);
	sql("INSERT INTO settings (key_, value) VALUES (?, '{')",
		{ oldKey(b) });
	int entries = settingEntries().size();
	pki_x509 *nu = renew(a, "P1Y", b->getRefKey());
	QVERIFY(nu);
	QCOMPARE(IssuerState::issuerId(nu), IssuerState::issuerId(b));
	QVERIFY(issuerRow(b).isEmpty());
	QCOMPARE(row(oldKey(b)), QString("{"));
	QCOMPARE(settingEntries().size(), entries);
}

/* No number of days in crlDays is no reason for the defaults */
void test_service_crl_settings::damagedCrlDays_data()
{
	QTest::addColumn<QVariant>("value");
	QTest::newRow("text") << QVariant("abc");
	QTest::newRow("64 bits") << QVariant((qint64)3000000000);
	QTest::newRow("7 in the low bits") << QVariant((qint64)4294967303);
}

void test_service_crl_settings::damagedCrlDays()
{
	QFETCH(QVariant, value);
	pki_x509 *ca = issue("Text CA");
	QVERIFY(ca);
	sql("UPDATE authority SET crlDays=? WHERE item=?",
		{ value, ca->getSqlItemId() });
	int entries = settingEntries().size();
	/* as every opening reads it: 0 days in memory for a text */
	reopenDatabase();
	ca = dynamic_cast<pki_x509 *>(
			Database.model<db_x509>()->getByName("Text CA"));
	QVERIFY(ca);
	QVERIFY(issuerRow(ca).isEmpty());
	QCOMPARE(settingEntries().size(), entries);
	QCOMPARE(code([&]() { CrlPolicy::of(ca); }),
		QString("crl_settings_invalid"));
	/* no CRL that ends when it begins */
	QCOMPARE(CrlPolicy::days(ca), 7);
	/* the way out, which names what it replaces; the same for a
	 * damaged row of this version */
	store(ca, "P30D");
	QCOMPARE(settingEntries().last().params["discarded_settings"]
		.toString(), ca->getSqlItemId().toString() + "=invalid");
	QCOMPARE(storedDays(ca), 30);
	sql("UPDATE settings SET value='{' WHERE key_=?",
		{ "crlset_" + IssuerState::issuerId(ca).left(13) });
	store(ca, "P3D");
	QCOMPARE(settingEntries().last().params["discarded_settings"]
		.toString(), QString("invalid"));
	QCOMPARE(validity(ca), QString("P3D"));
}

/* What another process added after the load is no damage, and an issuer
 * with a readable generation has its own check */
void test_service_crl_settings::notLoadedIsNotDamaged()
{
	pki_x509 *ca = issue("Late CA");
	QVERIFY(ca);
	pki_x509 *nu = renew(ca);
	QVERIFY(nu);
	pki_key *key = ca->getRefKey();
	QVERIFY(key);
	const QVariant kid = key->getSqlItemId(), cid = ca->getSqlItemId();
	Store.remove(kid);
	CrlCheck c = CrlPolicy::check(ca, now());
	sql("UPDATE public_keys SET \"public\"='/////w==' WHERE item=?",
		{ kid });
	CrlCheck damaged = CrlPolicy::check(ca, now());
	Store.add(kid, key);
	QCOMPARE(c.state, CrlCheck::skipped);
	QCOMPARE(c.code, QString("no_private_signing_key"));
	QCOMPARE(damaged.state, CrlCheck::blocked);
	QCOMPARE(damaged.code, QString("database_damaged"));

	const QVariant nid = nu->getSqlItemId();
	Store.remove(cid);
	Store.remove(nid);
	int readable = CrlPolicy::unreadableCas().size();
	sql("UPDATE certs SET cert='/////w==' WHERE item=?", { cid });
	int alone = CrlPolicy::unreadableCas().size();
	Store.add(nid, nu);
	int withSibling = CrlPolicy::unreadableCas().size();
	Store.add(cid, ca);
	QCOMPARE(readable, 0);
	QCOMPARE(alone, 1);
	QCOMPARE(withSibling, 0);
}

/* The certificate in use may be the one that does not decode */
void test_service_crl_settings::unreadableHeirOfAnExpiredOne()
{
	/* time enough for a slow machine to create all three */
	QDateTime end = now().addSecs(10);
	pki_x509 *ca = issue("Old CA", nullptr, end);
	QVERIFY(ca);
	QVERIFY(crlAt(ca, now().addDays(-6)));
	pki_x509 *nu = renew(ca);
	QVERIFY(nu);
	QTRY_VERIFY_WITH_TIMEOUT(now() > end, 20000);
	QCOMPARE(CrlPolicy::check(ca, now()).state, CrlCheck::due);

	const QVariant nid = nu->getSqlItemId();
	Store.remove(nid);
	CrlCheck added = CrlPolicy::check(ca, now());
	sql("UPDATE certs SET cert='/////w==' WHERE item=?", { nid });
	CrlCheck damaged = CrlPolicy::check(ca, now());
	Store.add(nid, nu);
	QCOMPARE(added.state, CrlCheck::skipped);
	QCOMPARE(added.code, QString("issuer_expired"));
	QCOMPARE(damaged.state, CrlCheck::blocked);
	QCOMPARE(damaged.code, QString("database_damaged"));
}

void test_service_crl_settings::rekeyCopiesThem()
{
	pki_x509 *ca = issue("Rekey CA"), *plain = issue("Plain CA");
	QVERIFY(ca && plain);
	store(ca, "P30D", 8192);
	int entries = settingEntries().size();
	auto key = [](const QString &name) {
		return Database.model<db_key>()->newKey(
				keyjob("EC:prime256v1"), name);
	};
	pki_x509 *nu = renew(ca, "P1Y", key("new key"));
	QVERIFY(nu);
	QVERIFY(IssuerState::issuerId(nu) != IssuerState::issuerId(ca));
	QCOMPARE(validity(nu), QString("P30D"));
	QCOMPARE(CrlPolicy::of(nu).sizeBudget, (qint64)8192);
	QCOMPARE(storedDays(nu), 30);
	QList<AuditEntry> l = settingEntries();
	QCOMPARE(l.size(), entries + 1);
	QCOMPARE(l.last().params["ca_id"].toLongLong(), id(nu));
	QCOMPARE(l.last().params["predecessor_id"].toLongLong(), id(ca));
	/* a copy: the old one can change without the new one */
	store(ca, "P3D");
	QCOMPARE(validity(nu), QString("P30D"));

	entries = settingEntries().size();
	pki_x509 *plainNu = renew(plain, "P1Y", key("plain new key"));
	QVERIFY(plainNu);
	QVERIFY(issuerRow(plainNu).isEmpty());
	QCOMPARE(settingEntries().size(), entries);
}

void test_service_crl_settings::reasons()
{
	pki_x509 *ca = issue("Due CA");
	QVERIFY(ca);
	pki_x509 *leaf = issue("leaf", ca);
	QVERIFY(leaf);
	QCOMPARE(CrlPolicy::check(ca, now()).state, CrlCheck::missing);

	/* 56 hours of 7 days */
	QVERIFY(crlAt(ca, now().addSecs(-55 * 3600)));
	int entries = AuditLog::entries().size();
	qint64 changes = value("SELECT total_changes()").toLongLong();
	CrlCheck c = CrlPolicy::check(ca, now());
	QCOMPARE(c.state, CrlCheck::notDue);
	QVERIFY(c.reason.isEmpty() && c.code.isEmpty());
	c = CrlPolicy::check(ca, now().addSecs(2 * 3600));
	QCOMPARE(c.state, CrlCheck::due);
	QCOMPARE(c.reason, QString("reissue_due"));
	QCOMPARE(c.ca, ca);
	/* it writes nothing */
	QCOMPARE(value("SELECT total_changes()").toLongLong(), changes);
	QCOMPARE(AuditLog::entries().size(), entries);

	x509rev rev;
	rev.setReason("Key Compromise");
	certs()->revoke(ctx, leaf, rev);
	c = CrlPolicy::check(ca, now());
	QCOMPARE(c.state, CrlCheck::due);
	QCOMPARE(c.reason, QString("incomplete"));
	QVERIFY(crlAt(ca, now()));
	QCOMPARE(CrlPolicy::check(ca, now()).state, CrlCheck::notDue);

	/* all issuers, the CRL that ends first in front, none at the end */
	pki_x509 *none = issue("No CRL CA"), *first = issue("First CA");
	QVERIFY(none && first);
	QVERIFY(crlAt(first, now(), 2));
	QList<CrlCheck> all = CrlPolicy::checkAll(now());
	QCOMPARE(all.size(), 3);
	QCOMPARE(all[0].ca, first);
	QCOMPARE(all[1].ca, ca);
	QCOMPARE(all[2].ca, none);
}

/* one issuer, one check: the generation that ends last */
void test_service_crl_settings::whoSigns()
{
	pki_x509 *ca = issue("Signing CA");
	QVERIFY(ca);
	pki_x509 *nu = renew(ca, "P5Y"), *shorter = renew(ca, "P10D");
	QVERIFY(nu && shorter);
	QVERIFY(crlAt(ca, now().addDays(-6)));
	QCOMPARE(CrlPolicy::checkAll(now()).size(), 1);
	for (pki_x509 *c : { ca, nu, shorter }) {
		CrlCheck r = CrlPolicy::check(c, now());
		QCOMPARE(r.state, CrlCheck::due);
		QCOMPARE(r.ca, nu);
	}
}

/* An expired CA with its key: no CRL is due, and none is reported missing */
void test_service_crl_settings::expiredCa()
{
	QDateTime end = now().addSecs(4);
	pki_x509 *ca = issue("Expired CA", nullptr, end);
	QVERIFY(ca);
	QVERIFY(crlAt(ca, now().addDays(-6)));
	QTRY_VERIFY_WITH_TIMEOUT(now() > end, 10000);
	CrlCheck c = CrlPolicy::check(ca, now());
	QCOMPARE(c.state, CrlCheck::skipped);
	QCOMPARE(c.code, QString("issuer_expired"));
}

void test_service_crl_settings::blocked()
{
	pki_x509 *ca = issue("Blocked CA");
	QVERIFY(ca);
	QVERIFY(crlAt(ca, now().addDays(1)));
	CrlCheck c = CrlPolicy::check(ca, now());
	QCOMPARE(c.state, CrlCheck::blocked);
	QCOMPARE(c.code, QString("clock_behind"));
	/* within the tolerated difference it is just not due */
	QCOMPARE(CrlPolicy::check(ca, now().addDays(1).addSecs(-200)).state,
		CrlCheck::notDue);
	/* the way out: the CRL of now has the higher number */
	QVERIFY(crlAt(ca, now()));
	QCOMPARE(CrlPolicy::check(ca, now()).state, CrlCheck::notDue);

	QString key = "crlset_" + IssuerState::issuerId(ca).left(13);
	store(ca, "P3D");
	sql("UPDATE settings SET value='[]' WHERE key_=?", { key });
	c = CrlPolicy::check(ca, now());
	QCOMPARE(c.state, CrlCheck::blocked);
	QCOMPARE(c.code, QString("crl_settings_invalid"));
	sql("DELETE FROM settings WHERE key_=?", { key });

	Database.model<db_key>()->deleteItems(ctx, { ca->getRefKey() });
	c = CrlPolicy::check(ca, now().addDays(6));
	QCOMPARE(c.state, CrlCheck::skipped);
	QCOMPARE(c.code, QString("no_private_signing_key"));
}

/* newCrl() refuses while any row of the table is damaged (BTD-371): no CA is
 * "not due" then, the row may be the revocation its CRL lacks */
void test_service_crl_settings::damagedRevocation()
{
	pki_x509 *due = issue("Due CA"), *fresh = issue("Fresh CA"),
		*none = issue("No CRL CA"), *other = issue("Other CA");
	QVERIFY(due && fresh && none && other);
	QVERIFY(crlAt(due, now().addDays(-6)) && crlAt(fresh, now()));
	sql("INSERT INTO revocations (caId, serial, date, invaldate, crlNo, "
		"reasonBit) VALUES (?, '0AZ', '20260101000000Z', '', 1, 0)",
		{ other->getSqlItemId() });
	for (pki_x509 *ca : { due, fresh }) {
		CrlCheck c = CrlPolicy::check(ca, now());
		QCOMPARE(c.state, CrlCheck::blocked);
		QCOMPARE(c.code, QString("database_damaged"));
		QVERIFY(c.detail.contains("0AZ"));
	}
	QCOMPARE(CrlPolicy::check(none, now()).state, CrlCheck::missing);
	/* sign and renew go on: their rule passes over the row */
	QCOMPARE(CrlPolicy::of(fresh).reissueReason(fresh,
		CrlPolicy::latestCrl(fresh), now()), QString());
	sql("DELETE FROM revocations WHERE serial='0AZ'");
	QCOMPARE(CrlPolicy::check(due, now()).state, CrlCheck::due);
	QCOMPARE(CrlPolicy::check(fresh, now()).state, CrlCheck::notDue);
}

/* The newest generation may be the one that is missing in memory */
void test_service_crl_settings::onlyPartOfTheItems()
{
	pki_x509 *ca = issue("Part CA");
	QVERIFY(ca);
	oldSetting(ca, 30, 8192);
	int entries = AuditLog::entries().size();
	database_model::load_incomplete = true;
	CrlPolicy::adoptOld();
	database_model::load_incomplete = false;
	QVERIFY(issuerRow(ca).isEmpty());
	QVERIFY(!row(oldKey(ca)).isEmpty());
	QCOMPARE(AuditLog::entries().size(), entries);
	CrlPolicy::adoptOld();
	QVERIFY(!issuerRow(ca).isEmpty());
}

/* a CRL of the database that this process has not loaded */
void test_service_crl_settings::issuedByAnotherProcess()
{
	pki_x509 *ca = issue("Parallel CA");
	QVERIFY(ca);
	QVERIFY(crlAt(ca, now().addDays(-6)));
	QVERIFY(!CrlPolicy::issuedElsewhere(ca));
	QByteArray next;
	{
		Transaction;
		TransThrow();
		pki_crl *crl = crlAt(ca, now());
		QVERIFY(crl);
		next = crl->i2d().toBase64();
		TransRollback();
	}
	QVERIFY(!CrlPolicy::issuedElsewhere(ca));
	auto add = [&](int item, const QByteArray &b64) {
		sql("INSERT INTO items (id, name, type, source, date, comment) "
			"VALUES (?, 'other', 4, 1, '20260101000000Z', '')",
			{ item });
		sql("INSERT INTO crls (item, hash, num, iss_hash, issuer, crl) "
			"VALUES (?, 1, 0, 1, ?, ?)", { item,
			ca->getSqlItemId(), QString::fromLatin1(b64) });
	};
	/* a row that cannot be read is no CRL */
	add(900, "AAAA");
	QVERIFY(!CrlPolicy::issuedElsewhere(ca));
	add(901, next);
	QVERIFY(CrlPolicy::issuedElsewhere(ca));
}

/* The ids are stored: rows of the settings, saved queries, the audit log. The
 * values are those of the builds before x509name::idText() */
void test_service_crl_settings::issuerIdStays_data()
{
	QTest::addColumn<QList<NamePart>>("parts");
	QTest::addColumn<QString>("text");
	QTest::addColumn<QString>("id");

	QTest::newRow("ordinary") << QList<NamePart>{
			{ "C", "DE", V_ASN1_PRINTABLESTRING },
			{ "O", "BxC, \"Lab\"" }, { "CN", "Root CA M\xc3\xbcller" } }
		<< QString::fromUtf8("CN=Root CA M\xc3\xbcller,O=BxC\\, \\\"Lab\\\",C=DE")
		<< "1d10721fd4752222727f97fb612651893d42ccb4c396fbc532923ae43569441b";
	/* not sorted, unlike in searchText() */
	QTest::newRow("two values in one RDN") << QList<NamePart>{
			{ "O", "x" }, { "CN", "ab" },
			{ "serialNumber", "123", V_ASN1_UTF8STRING, -1 } }
		<< "serialNumber=123+CN=ab,O=x"
		<< "692b5680c751fec9092a6cfe7bfb29fe6f9f4ae4c1ec31620a583c067a752247";
	QTest::newRow("type without a name") << QList<NamePart>{
			{ "O", "x" }, { "1.3.6.1.4.1.99999.7", "abc" } }
		<< "1.3.6.1.4.1.99999.7=#0C03616263,O=x"
		<< "6111f49063b785a4191f832c3d6bdc1b3da8095a6317100045d92483c4ffe001";
	/* fromUtf8() drops it only at the start of the whole text */
	QTest::newRow("byte order mark") << QList<NamePart>{
			{ "O", "x" }, { "CN", "\xef\xbb\xbfRoot" } }
		<< QString::fromUtf8("CN=\xef\xbb\xbfRoot,O=x")
		<< "73c9180070ad1db40ecd13392df1bfc61d828f99bb35132df39e5e74d24bea7a";
	/* X509_NAME_print_ex() cuts an OID after 79 characters */
	QTest::newRow("long OID") << QList<NamePart>{
			{ "O", "x" }, { "1.3.6.1.4.1.99999.1234567.1234567.1234567."
			"1234567.1234567.1234567.1234567.1234567.1234567.1234567",
			"abc" } }
		<< "1.3.6.1.4.1.99999.1234567.1234567.1234567.1234567.1234567."
			"1234567.1234567.12345=#0C03616263,O=x"
		<< "07f5cffd7bb8f819fb016151d90104ce375dde0442651b814a5b13c4cb89541c";
	/* the CA id of a Merkle Tree CA (BTD-338): 32473.1 as RELATIVE-OID */
	QTest::newRow("RELATIVE-OID") << QList<NamePart>{
			{ "1.3.6.1.5.5.7.25.3", QByteArray("\x81\xfd\x59\x01"), 13 } }
		<< "1.3.6.1.5.5.7.25.3=#0D0481FD5901"
		<< "75d0379b768f8e54b1fd34c5970cefdf51a8dbd45a0a8de2aad66e231225842e";
}

void test_service_crl_settings::issuerIdStays()
{
	QFETCH(QList<NamePart>, parts);
	QFETCH(QString, text);
	QFETCH(QString, id);
	x509name name = nameOf(parts);
	QCOMPARE(name.rfc4514(), text);
	QCOMPARE(idOf(name), id);
}

/* A name for the type in oids.txt of one host: the CA is the same one */
void test_service_crl_settings::issuerIdWithoutOidNames()
{
	const QList<NamePart> parts { { "O", "x" }, { "1.2.3.355", "abc" },
			{ "CN", "ab", V_ASN1_UTF8STRING, -1 } };
	x509name name = nameOf(parts);
	const QString text = name.rfc4514(), id = idOf(name);
	QVERIFY(OBJ_create("1.2.3.355", "plantId355", "Plant ID 355") != NID_undef);
	x509name named = nameOf(parts);
	QVERIFY(named.rfc4514().contains("plantId355=abc"));
	QCOMPARE(idOf(named), id);
	QCOMPARE(idOf(name), id);
	QCOMPARE(named.idText(), text);
}

XCA_SERVICE_TEST_MAIN(test_service_crl_settings)
#include "test_service_crl_settings.moc"
