/* vi: set sw=4 ts=4:
 *
 * The CRL, caIssuers and OCSP URLs of a CA (BTD-354): CaUrls stores them
 * per issuer (name and key), db_x509::issue() puts them into every
 * certificate another CA signs. A template with its own extension wins, a
 * request never does, a renewal takes the CA's instead of the copy. A CA
 * without URLs issues as before.
 */

#include <QDir>
#include <QProcess>
#include <QSqlError>
#include <QSqlQuery>

#include <openssl/x509v3.h>

#include "lib/audit.h"
#include "lib/ca_urls.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/db_x509req.h"
#include "lib/exception.h"
#include "lib/issuance.h"
#include "lib/issuer_state.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "lib/request.h"

#include "ServiceTestCase.h"

static const char crlUrl[] = "http://pki.lab/crl/root.crl";
static const char cerUrl[] = "http://pki.lab/aia/root.cer";
static const char ocspUrl[] = "http://ocsp.lab:8080/root";
static const int cdp = NID_crl_distribution_points;
static const int aia = NID_info_access;

class test_service_ca_urls : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	static db_x509 *certs()
	{
		return Database.model<db_x509>();
	}
	static pki_key *newKey(const QString &name)
	{
		return Database.model<db_key>()->newKey(
				keyjob("EC:prime256v1"), name);
	}
	static CaUrls urls(const QStringList &crl, const QStringList &cer = {},
			const QStringList &ocsp = {})
	{
		CaUrls u;
		u.set(CaUrls::crl, crl);
		u.set(CaUrls::caIssuers, cer);
		u.set(CaUrls::ocsp, ocsp);
		return u;
	}
	static CaUrls all()
	{
		return urls({ crlUrl }, { cerUrl }, { ocspUrl });
	}
	IssuanceSpec spec(const QString &cn, pki_x509 *signer, bool ca = false);
	pki_x509 *issue(const IssuanceSpec &s, CaUrlNotes *notes = nullptr);
	pki_x509 *root(const QString &cn = "Root")
	{
		return issue(spec(cn, nullptr, true));
	}
	RenewalSpec renewal(pki_x509 *old, pki_key *key = nullptr);
	pki_x509 *renew(pki_x509 *old, pki_key *key, CaUrlNotes *notes);
	pki_x509req *request(const QString &cn, const QString &advanced);
	QString code(const std::function<void()> &f);
	static int count(pki_x509 *c, int nid);
	static QByteArray der(pki_x509 *c, int nid);
	static QString row(const pki_x509 *ca);
	static bool sql(const QString &s);
	bool otherProcess(const QString &s);

  private slots:
	void storedPerIssuer();
	void onlyTheseUrls_data();
	void onlyTheseUrls();
	void urlAndPath();
	void leafHasTheUrls();
	void encodedAsFromConfiguration();
	void templateWins();
	void requestDoesNotDecide_data();
	void requestDoesNotDecide();
	void onlyFromAnotherIssuer();
	void noRevAvail();
	void renewalTakesThem();
	void renewalWithoutUrls();
	void rekeyDoesNotInherit();
	void goneWithTheLastGeneration();
	void changedByAnotherProcess();
	void damagedRow();
	void fileNamesAreUnique();
	void damagedRowOfAnotherCa();
	void failureLeavesTheRow();
};

IssuanceSpec test_service_ca_urls::spec(const QString &cn, pki_x509 *signer,
			bool ca)
{
	IssuanceSpec s;
	s.name = cn;
	s.subject.addEntryByNid(NID_commonName, cn);
	s.key = newKey(cn + " key");
	s.signer = signer;
	s.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
	s.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(
							ca ? 3650 : 90));
	s.hashAlgo = digest(NID_sha256);
	ExtensionSpec &e = s.extensions;
	e.basicCA = ca ? ExtensionSpec::bc_ca : ExtensionSpec::bc_not_ca;
	e.basicCritical = true;
	e.subjectKeyId = true;
	if (ca)
		e.keyUsage << "keyCertSign" << "cRLSign";
	else
		e.keyUsage << "digitalSignature";
	e.keyUsageCritical = true;
	return s;
}

pki_x509 *test_service_ca_urls::issue(const IssuanceSpec &s, CaUrlNotes *notes)
{
	try {
		return certs()->newCert(ctx, s, notes);
	} catch (errorEx &err) {
		qWarning() << "newCert failed:" << err.getString();
		return nullptr;
	}
}

RenewalSpec test_service_ca_urls::renewal(pki_x509 *old, pki_key *key)
{
	RenewalSpec r;
	r.predecessor = old;
	r.newKey = key;
	r.notBefore = a1time(QDateTime::currentDateTimeUtc());
	r.validity = IsoDuration::parse("P1Y");
	r.hashAlgo = digest(NID_sha256);
	return r;
}

pki_x509 *test_service_ca_urls::renew(pki_x509 *old, pki_key *key,
			CaUrlNotes *notes)
{
	QList<CaUrlNotes> l;
	try {
		pki_x509 *c = certs()->renew(ctx, { renewal(old, key) }, &l)[0];
		*notes = l.value(0);
		return c;
	} catch (errorEx &err) {
		qWarning() << "renew failed:" << err.getString();
		return nullptr;
	}
}

pki_x509req *test_service_ca_urls::request(const QString &cn,
			const QString &advanced)
{
	RequestSpec r;
	r.name = cn;
	r.subject.addEntryByNid(NID_commonName, cn);
	r.key = newKey(cn + " key");
	r.hashAlgo = digest(NID_sha256);
	r.extensions.advanced = advanced;
	try {
		return Database.model<db_x509req>()->newRequest(ctx, r);
	} catch (errorEx &err) {
		qWarning() << "newRequest failed:" << err.getString();
		return nullptr;
	}
}

/* The code of the serviceError f throws, empty without one */
QString test_service_ca_urls::code(const std::function<void()> &f)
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

int test_service_ca_urls::count(pki_x509 *c, int nid)
{
	int n = 0;
	for (const x509v3ext &e : c->getV3ext())
		n += e.nid() == nid;
	return n;
}

QByteArray test_service_ca_urls::der(pki_x509 *c, int nid)
{
	X509 *x = c->getCert();
	int i = X509_get_ext_by_NID(x, nid, -1);
	if (i < 0)
		return QByteArray();
	unsigned char *p = nullptr;
	int len = i2d_X509_EXTENSION(X509_get_ext(x, i), &p);
	QByteArray ba((const char *)p, len);
	OPENSSL_free(p);
	return ba;
}

QString test_service_ca_urls::row(const pki_x509 *ca)
{
	QSqlQuery q(QSqlDatabase::database());
	q.prepare("SELECT value FROM settings WHERE key_=?");
	q.addBindValue("caurl_" + IssuerState::issuerId(ca).left(14));
	return q.exec() && q.first() ? q.value(0).toString() : QString();
}

bool test_service_ca_urls::sql(const QString &s)
{
	QSqlQuery q(QSqlDatabase::database());
	if (q.exec(s))
		return true;
	qWarning() << s << q.lastError().text();
	return false;
}

bool test_service_ca_urls::otherProcess(const QString &s)
{
	QProcess p;
	p.start(QCoreApplication::applicationDirPath() + "/sql_exec",
		{ dbFile, "-c", s });
	return p.waitForFinished(30000) && p.exitCode() == 0;
}

void test_service_ca_urls::storedPerIssuer()
{
	pki_x509 *ca = root();
	QVERIFY(ca);
	QVERIFY(CaUrls::of(ca).isEmpty());
	QVERIFY(all().store(ctx, ca));
	QVERIFY(CaUrls::of(ca) == all());
	AuditEntry e = AuditLog::entries().last();
	QCOMPARE(e.action, QString("ca.urls"));
	QCOMPARE(e.params["cdp"].toString(), QString(crlUrl));
	QCOMPARE(e.params["ca_issuers"].toString(), QString(cerUrl));
	QCOMPARE(e.params["ocsp"].toString(), QString(ocspUrl));
	QCOMPARE(e.params["issuer_id"].toString(), IssuerState::issuerId(ca));

	/* the same again: nothing written, no entry */
	int entries = AuditLog::entries().size();
	QVERIFY(!all().store(ctx, ca));
	QCOMPARE(AuditLog::entries().size(), entries);

	/* one kind changed: the entry has both values */
	CaUrls u = CaUrls::of(ca);
	u.set(CaUrls::crl, { "http://new.lab/root.crl" });
	QVERIFY(u.store(ctx, ca));
	QCOMPARE(CaUrls::of(ca).urls(CaUrls::ocsp), QStringList(ocspUrl));
	e = AuditLog::entries().last();
	QCOMPARE(e.params["old_cdp"].toString(), QString(crlUrl));
	QCOMPARE(e.params["cdp"].toString(), QString("http://new.lab/root.crl"));

	/* another generation of the issuer has them, nothing copied */
	CaUrlNotes n;
	pki_x509 *next = renew(ca, nullptr, &n);
	QVERIFY(next);
	QVERIFY(CaUrls::of(next) == u);
	QVERIFY(!n.notInherited);

	QVERIFY(CaUrls().store(ctx, ca));
	QVERIFY(row(ca).isEmpty());
	pki_x509 *leaf = issue(spec("leaf", ca));
	QVERIFY(leaf);
	QCOMPARE(code([&]() { all().store(ctx, leaf); }),
		QString("issuer_not_ca"));
	QVERIFY(AuditLog::verify().ok());
}

void test_service_ca_urls::onlyTheseUrls_data()
{
	QTest::addColumn<int>("kind");
	QTest::addColumn<QString>("url");
	QTest::addColumn<bool>("accepted");
	int c = CaUrls::crl, i = CaUrls::caIssuers, o = CaUrls::ocsp;
	auto add = [](int kind, const QString &url, bool ok) {
		QTest::newRow(qPrintable(QString("%1 %2").arg(kind)
			.arg(url.left(60)))) << kind << url << ok;
	};
	add(c, crlUrl, true);
	add(c, "http://10.0.0.1:80/a.crl", true);
	add(c, "http://[2001:db8::1]/a/b%20c/x-1_2.v3.crl", true);
	add(c, "http://pki.lab/a,b/x.crl", true);
	add(c, "http://pki.lab/" + QString(96, 'a') + ".crl", true);
	add(c, "http://pki.lab/" + QString(97, 'a') + ".crl", false);
	add(c, "https://pki.lab/x.crl", false);
	add(c, "HTTP://pki.lab/x.crl", false);
	add(c, "ldap://pki.lab/cn=x.crl", false);
	add(c, "http:///x.crl", false);
	add(c, "http://pki.lab/x", false);
	add(c, "http://pki.lab/x.CRL", false);
	add(c, "http://pki.lab/x.cer", false);
	add(c, "http://pki.lab/", false);
	add(c, "http://pki.lab", false);
	add(c, "http://user:geheim@pki.lab/x.crl", false);
	add(c, "http://pki.lab/x.crl?a=1", false);
	add(c, "http://pki.lab/?f=x.crl", false);
	add(c, "http://pki.lab/#x.crl", false);
	add(c, "http://pki.lab/a b/x.crl", false);
	add(c, "http://pki.lab/x.crl\n", false);
	add(c, "http://pki.lab/a\\x.crl", false);
	add(c, "http://pki.lab/%2e%2e%2fx.crl", false);
	add(c, "http://pki.lab/a%2Fb%4.crl", false);
	add(c, "http://pki.lab/../x.crl", false);
	add(c, "http://pki.lab/./x.crl", false);
	add(c, "http://pki.lab/a..b.crl", false);
	add(c, "http://pki.lab/.x.crl", false);
	add(c, "http://pki.lab/con.crl", false);
	add(c, "http://pki.lab/Lpt1.old.crl", false);
	add(c, "http://pki.lab/console.crl", true);
	add(c, QString::fromUtf8("http://pki.lab/\xc3\xa4.crl"), false);
	add(c, "http://pki.lab/" + QString(500, 'a') + "/x.crl", false);
	add(c, "http://pki.lab:99999/x.crl", false);
	add(c, "", false);
	add(i, cerUrl, true);
	add(i, "http://pki.lab/x.crt", true);
	add(i, "http://pki.lab/x.p7c", false);
	add(i, crlUrl, false);
	add(o, ocspUrl, true);
	add(o, "http://ocsp.lab", true);
	add(o, "http://ocsp.lab/", true);
	add(o, "http://ocsp.lab/a/b/", true);
	add(o, "http://ocsp.lab/../a", false);
	add(o, "http://ocsp.lab/a/..", false);
	add(o, "http://a@ocsp.lab/", false);
	add(o, "https://ocsp.lab/", false);
}

void test_service_ca_urls::onlyTheseUrls()
{
	QFETCH(int, kind);
	QFETCH(QString, url);
	QFETCH(bool, accepted);
	CaUrls u;
	QString detail;
	try {
		u.set((enum CaUrls::kind)kind, { url });
	} catch (serviceError &err) {
		QCOMPARE(err.code, QString("invalid_ca_url"));
		detail = err.getString();
	}
	QCOMPARE(detail.isEmpty(), accepted);
	QCOMPARE(u.isEmpty(), !accepted);
	if (accepted)
		return;
	/* what is accepted, and never a password */
	QVERIFY2(detail.contains("http://host"), CCHAR(detail));
	QVERIFY2(!detail.contains("geheim"), CCHAR(detail));
	QVERIFY2(detail.contains("at most 512 ASCII"), CCHAR(detail));
	if (!url.contains('@') && url.size() < 100)
		QVERIFY2(detail.contains("'" + url + "'"), CCHAR(detail));
}

/* One call gives the URL of the certificate and the path of the file */
void test_service_ca_urls::urlAndPath()
{
	PublishedFile f = CaUrls::published(CaUrls::crl, crlUrl, "/srv/www");
	QCOMPARE(f.url, QString(crlUrl));
	QCOMPARE(f.name, QString("root.crl"));
	QCOMPARE(f.path, QString("/srv/www/root.crl"));
	f = CaUrls::published(CaUrls::ocsp, ocspUrl, "/srv/www");
	QVERIFY(f.name.isEmpty() && f.path.isEmpty());

	CaUrls u;
	QCOMPARE(code([&]() { u.set(CaUrls::crl, { crlUrl, crlUrl }); }),
		QString("invalid_ca_url"));
	QStringList five;
	for (int i = 0; i < 5; i++)
		five << QString("http://pki.lab/%1.crl").arg(i);
	QCOMPARE(code([&]() { u.set(CaUrls::crl, five); }),
		QString("invalid_ca_url"));
	QVERIFY(u.isEmpty());
}

void test_service_ca_urls::leafHasTheUrls()
{
	pki_x509 *ca = root();
	QVERIFY(ca);
	CaUrlNotes n;
	pki_x509 *before = issue(spec("before", ca), &n);
	QVERIFY(before);
	QCOMPARE(count(before, cdp) + count(before, aia), 0);
	QVERIFY(n.noCdp);
	QVERIFY(n.decisions.isEmpty());
	QVERIFY(!AuditLog::entries().last().params.contains("ca_urls"));

	QVERIFY(all().store(ctx, ca));
	IssuanceSpec s = spec("leaf", ca);
	extList planned = certs()->plannedExtensions(s, &n);
	QVERIFY(planned.idxByNid(cdp) >= 0 && planned.idxByNid(aia) >= 0);
	pki_x509 *leaf = issue(s, &n);
	QVERIFY(leaf);
	QCOMPARE(count(leaf, cdp), 1);
	QCOMPARE(count(leaf, aia), 1);
	QCOMPARE(CaUrls::text(leaf, cdp), QString(crlUrl));
	QCOMPARE(CaUrls::text(leaf, aia), QString("OCSP:%1 caIssuers:%2")
		.arg(ocspUrl, cerUrl));
	QVERIFY(!n.noCdp);
	QCOMPARE(AuditLog::entries().last().params["ca_urls"].toString(),
		QString("cdp=ca,aia=ca"));
	QVERIFY(all().differing(leaf).isEmpty());
	QCOMPARE(all().differing(before), (QList<int> { cdp, aia }));
	/* only what a renewal would change: a kind the CA has no URL for
	 * stays as the predecessor has it */
	QVERIFY(CaUrls().differing(leaf).isEmpty());
	QCOMPARE(urls({}, { "http://new.lab/r.cer" }).differing(leaf),
		QList<int> { aia });

	/* a sub CA as well */
	pki_x509 *sub = issue(spec("sub", ca, true));
	QVERIFY(sub);
	QCOMPARE(CaUrls::text(sub, cdp), QString(crlUrl));
}

/* The bytes OpenSSL makes of the configuration text bootstrap used for a
 * sub CA before; a comma in a URL starts no second entry */
void test_service_ca_urls::encodedAsFromConfiguration()
{
	pki_x509 *plain = root("Plain"), *ca = root("Urls");
	QVERIFY(plain && ca);
	QStringList two { "http://a.lab/x.crl", "http://b.lab/x.crl" };
	QVERIFY(urls(two, { cerUrl }, { ocspUrl }).store(ctx, ca));
	IssuanceSpec s = spec("configured", plain);
	s.extensions.crlDistPoints = "URI:" + two.join(", URI:");
	s.extensions.authInfoAccess = QString("OCSP;URI:%1, caIssuers;URI:%2")
		.arg(ocspUrl, cerUrl);
	pki_x509 *configured = issue(s), *leaf = issue(spec("leaf", ca));
	QVERIFY(configured && leaf);
	QVERIFY(!der(leaf, cdp).isEmpty());
	QCOMPARE(der(leaf, cdp).toHex(), der(configured, cdp).toHex());
	QCOMPARE(der(leaf, aia).toHex(), der(configured, aia).toHex());

	QString comma = "http://a.lab/p,URI:q/y.crl";
	QVERIFY(urls({ comma }).store(ctx, ca));
	leaf = issue(spec("comma", ca));
	QVERIFY(leaf);
	QCOMPARE(CaUrls::text(leaf, cdp), comma);
}

/* A template or dialog value wins, per extension */
void test_service_ca_urls::templateWins()
{
	pki_x509 *ca = root();
	QVERIFY(ca && all().store(ctx, ca));
	IssuanceSpec s = spec("field", ca);
	s.extensions.crlDistPoints = "URI:http://own.lab/own.crl";
	CaUrlNotes n;
	pki_x509 *c = issue(s, &n);
	QVERIFY(c);
	QCOMPARE(count(c, cdp), 1);
	QCOMPARE(CaUrls::text(c, cdp), QString("http://own.lab/own.crl"));
	QCOMPARE(count(c, aia), 1);
	QCOMPARE(n.decisions.join(","), QString("cdp=template,aia=ca"));

	s = spec("advanced", ca);
	s.extensions.advanced =
		"authorityInfoAccess=OCSP;URI:http://own.lab/ocsp";
	c = issue(s, &n);
	QVERIFY(c);
	QCOMPARE(count(c, aia), 1);
	QCOMPARE(CaUrls::text(c, aia), QString("OCSP:http://own.lab/ocsp"));
	QCOMPARE(CaUrls::text(c, cdp), QString(crlUrl));
}

void test_service_ca_urls::requestDoesNotDecide_data()
{
	QTest::addColumn<bool>("copy");
	QTest::newRow("copy extensions") << true;
	QTest::newRow("not copied") << false;
}

void test_service_ca_urls::requestDoesNotDecide()
{
	QFETCH(bool, copy);
	pki_x509 *ca = root();
	pki_x509req *req = request("device",
		"crlDistributionPoints=URI:http://evil.lab/e.crl\n"
		"authorityInfoAccess=OCSP;URI:http://evil.lab/\n"
		"noRevAvail=ignored\n"
		"freshestCRL=URI:http://evil.lab/d.crl\n");
	QVERIFY(ca && req);
	IssuanceSpec s = spec("device", ca);
	s.key = nullptr;
	s.request = req;
	s.copyRequestExtensions = copy;

	/* a CA without URLs: as before */
	CaUrlNotes n;
	pki_x509 *c = issue(s, &n);
	QVERIFY(c);
	QCOMPARE(CaUrls::text(c, cdp),
		QString(copy ? "http://evil.lab/e.crl" : ""));
	QCOMPARE(count(c, NID_no_rev_avail), copy ? 1 : 0);
	QVERIFY(n.dropped.isEmpty());

	/* any value: both are the CA's decision */
	QVERIFY(urls({}, { cerUrl }).store(ctx, ca));
	c = issue(s, &n);
	QVERIFY(c);
	QCOMPARE(count(c, cdp), 0);
	QCOMPARE(count(c, NID_no_rev_avail), 0);
	QCOMPARE(count(c, NID_freshest_crl), 0);
	QCOMPARE(CaUrls::text(c, aia), QString("caIssuers:%1").arg(cerUrl));
	QCOMPARE(n.dropped, (QStringList { "crlDistributionPoints",
				"authorityInfoAccess", "noRevAvail",
				"freshestCRL" }));
	QString merge = AuditLog::entries().last().params["merge"].toString();
	QVERIFY2(merge.contains("crlDistributionPoints=csr_dropped") &&
		merge.contains("authorityInfoAccess=csr_dropped"),
		CCHAR(merge));
}

/* None in a self-signed certificate; self-issued with the old key it is
 * the certificate of another issuer and has that issuer's URLs */
void test_service_ca_urls::onlyFromAnotherIssuer()
{
	pki_x509 *ca = root();
	QVERIFY(ca && all().store(ctx, ca));
	CaUrlNotes n;
	pki_x509 *next = renew(ca, nullptr, &n);
	QVERIFY(next);
	QCOMPARE(count(next, cdp) + count(next, aia), 0);
	QVERIFY(!n.noCdp);

	IssuanceSpec s = spec("Root", ca, true);
	s.name = "Root new with old";
	pki_x509 *cross = issue(s, &n);
	QVERIFY(cross);
	QVERIFY(IssuerState::issuerId(cross) != IssuerState::issuerId(ca));
	QCOMPARE(CaUrls::text(cross, cdp), QString(crlUrl));
	QCOMPARE(count(cross, aia), 1);
	QVERIFY(CaUrls::of(cross).isEmpty());
}

/* RFC 9608: neither a CDP nor OCSP beside noRevAvail */
void test_service_ca_urls::noRevAvail()
{
	pki_x509 *ca = root();
	QVERIFY(ca && all().store(ctx, ca));
	IssuanceSpec s = spec("short", ca);
	s.extensions.advanced = "noRevAvail=ignored";
	CaUrlNotes n;
	pki_x509 *c = issue(s, &n);
	QVERIFY(c);
	QCOMPARE(count(c, NID_no_rev_avail), 1);
	QCOMPARE(count(c, cdp), 0);
	QCOMPARE(CaUrls::text(c, aia), QString("caIssuers:%1").arg(cerUrl));
	QVERIFY(!n.noCdp);
	QCOMPARE(n.decisions.join(","),
		QString("cdp=no_rev_avail,ocsp=no_rev_avail,aia=ca"));

	/* one beside noRevAvail that a renewal copies is named as well */
	s = spec("both", ca);
	s.extensions.advanced = "noRevAvail=ignored";
	s.extensions.crlDistPoints = "URI:http://own.lab/own.crl";
	c = issue(s);
	QVERIFY(c);
	c = renew(c, nullptr, &n);
	QVERIFY(c);
	QCOMPARE(CaUrls::text(c, cdp), QString("http://own.lab/own.crl"));
	QCOMPARE(n.kept.size(), 1);
	QCOMPARE(n.kept[0].before, QString("http://own.lab/own.crl"));
}

void test_service_ca_urls::renewalTakesThem()
{
	pki_x509 *ca = root();
	QVERIFY(ca && urls({ crlUrl }).store(ctx, ca));
	pki_x509 *old = issue(spec("leaf", ca));
	QVERIFY(old);
	int at = X509_get_ext_by_NID(old->getCert(), cdp, -1);

	/* unchanged: the same bytes, nothing to say */
	CaUrlNotes n;
	pki_x509 *c = renew(old, nullptr, &n);
	QVERIFY(c);
	QCOMPARE(der(c, cdp), der(old, cdp));
	QVERIFY(n.replaced.isEmpty());

	/* changed: in its place, both values named; the AIA is new */
	QString other = "http://new.lab/root.crl";
	QVERIFY(urls({ other }, { cerUrl }).store(ctx, ca));
	c = renew(old, nullptr, &n);
	QVERIFY(c);
	QCOMPARE(count(c, cdp), 1);
	QCOMPARE(X509_get_ext_by_NID(c->getCert(), cdp, -1), at);
	QCOMPARE(CaUrls::text(c, cdp), other);
	QCOMPARE(count(c, aia), 1);
	QCOMPARE(n.replaced.size(), 1);
	QCOMPARE(n.replaced[0].extension, QString("crlDistributionPoints"));
	QCOMPARE(n.replaced[0].before, QString(crlUrl));
	QCOMPARE(n.replaced[0].now, other);
	QCOMPARE(AuditLog::entries().last().params["ca_urls"].toString(),
		QString("cdp=replaced,aia=ca"));

	/* with the AIA behind it, the CDP keeps its position */
	at = X509_get_ext_by_NID(c->getCert(), cdp, -1);
	QVERIFY(at < X509_get_ext_by_NID(c->getCert(), aia, -1));
	QVERIFY(urls({ crlUrl }, { cerUrl }).store(ctx, ca));
	c = renew(c, nullptr, &n);
	QVERIFY(c);
	QCOMPARE(CaUrls::text(c, cdp), QString(crlUrl));
	QCOMPARE(X509_get_ext_by_NID(c->getCert(), cdp, -1), at);

	/* the AIA is one extension: replaced as a whole */
	QVERIFY(urls({ crlUrl }, {}, { ocspUrl }).store(ctx, ca));
	c = renew(c, nullptr, &n);
	QVERIFY(c);
	QCOMPARE(CaUrls::text(c, aia), QString("OCSP:%1").arg(ocspUrl));
	QCOMPARE(n.replaced.size(), 1);
	QCOMPARE(n.replaced[0].before, QString("caIssuers:%1").arg(cerUrl));
}

void test_service_ca_urls::renewalWithoutUrls()
{
	pki_x509 *ca = root();
	QVERIFY(ca);
	IssuanceSpec s = spec("leaf", ca);
	s.extensions.crlDistPoints = "URI:http://own.lab/own.crl";
	pki_x509 *old = issue(s);
	QVERIFY(old);
	CaUrlNotes n;
	pki_x509 *c = renew(old, nullptr, &n);
	QVERIFY(c);
	QCOMPARE(der(c, cdp), der(old, cdp));
	QCOMPARE(c->getV3ext().size(), old->getV3ext().size());
	QVERIFY(n.replaced.isEmpty());
	/* no silent copy: the result and the audit entry name it */
	QCOMPARE(n.kept.size(), 1);
	QCOMPARE(n.kept[0].extension, QString("crlDistributionPoints"));
	QCOMPARE(n.kept[0].before, QString("http://own.lab/own.crl"));
	QCOMPARE(AuditLog::entries().last().params["ca_urls"].toString(),
		QString("cdp=kept"));
	QCOMPARE(AuditLog::entries().last().params["kept_urls"].toString(),
		QString("crlDistributionPoints=http://own.lab/own.crl"));

	/* other URLs, but none of this kind: the copy stays */
	QVERIFY(urls({}, { cerUrl }).store(ctx, ca));
	c = renew(old, nullptr, &n);
	QVERIFY(c);
	QCOMPARE(der(c, cdp), der(old, cdp));
	QCOMPARE(count(c, aia), 1);
	QCOMPARE(n.decisions.join(","), QString("aia=ca,cdp=kept"));
	QCOMPARE(n.kept.size(), 1);

	/* the AIA of a CA that has none anymore */
	QVERIFY(urls({ crlUrl }).store(ctx, ca));
	c = renew(c, nullptr, &n);
	QVERIFY(c);
	QCOMPARE(n.decisions.join(","), QString("cdp=replaced,aia=kept"));
	QCOMPARE(n.kept.value(0).before, QString("caIssuers:%1").arg(cerUrl));

	/* a certificate without any: nothing to say */
	QVERIFY(CaUrls().store(ctx, ca));
	old = issue(spec("bare", ca));
	QVERIFY(old);
	c = renew(old, nullptr, &n);
	QVERIFY(c);
	QVERIFY(n.kept.isEmpty() && n.decisions.isEmpty());
	QVERIFY(!AuditLog::entries().last().params.contains("kept_urls"));
}

/* The old URL serves a CRL of the old key: not for the new one, and its
 * file name stays the old CA's */
void test_service_ca_urls::rekeyDoesNotInherit()
{
	pki_x509 *ca = root();
	QVERIFY(ca && all().store(ctx, ca));
	CaUrlNotes n;
	pki_x509 *next = renew(ca, newKey("second key"), &n);
	QVERIFY(next);
	QVERIFY(n.notInherited);
	QVERIFY(CaUrls::of(next).isEmpty());
	QVERIFY(CaUrls::of(ca) == all());
	QVERIFY(AuditLog::entries().last().params["warning"].toString()
		.contains("ca_urls_not_inherited"));
	QCOMPARE(code([&]() { all().store(ctx, next); }),
		QString("ca_url_in_use"));
	QVERIFY(urls({ "http://pki.lab/crl/root-2.crl" }).store(ctx, next));

	/* a leaf has nothing to inherit */
	pki_x509 *leaf = issue(spec("leaf", ca));
	QVERIFY(leaf && renew(leaf, newKey("leaf 2"), &n));
	QVERIFY(!n.notInherited);
}

void test_service_ca_urls::goneWithTheLastGeneration()
{
	pki_x509 *ca = root();
	QVERIFY(ca && all().store(ctx, ca));
	CaUrlNotes n;
	pki_x509 *next = renew(ca, nullptr, &n);
	QVERIFY(next);
	certs()->deleteItems(ctx, { ca });
	QVERIFY(CaUrls::of(next) == all());
	QVERIFY(!AuditLog::entries().last().params.contains("old_cdp"));
	QString id = IssuerState::issuerId(next).left(14);
	certs()->deleteItems(ctx, { next });
	QSqlQuery q(QSqlDatabase::database());
	QVERIFY(q.exec("SELECT COUNT(*) FROM settings WHERE key_='caurl_" +
		id + "'") && q.first());
	QCOMPARE(q.value(0).toInt(), 0);
	AuditEntry e = AuditLog::entries().last();
	QCOMPARE(e.action, QString("object.delete"));
	QCOMPARE(e.params["old_cdp"].toString(), QString(crlUrl));
	QCOMPARE(e.params["old_ocsp"].toString(), QString(ocspUrl));
}

/* A server runs for weeks: what the command line stored meanwhile counts
 * for the next certificate */
void test_service_ca_urls::changedByAnotherProcess()
{
	pki_x509 *ca = root();
	QVERIFY(ca && all().store(ctx, ca));
	QVERIFY(issue(spec("first", ca)));
	QVERIFY(otherProcess("UPDATE settings SET value=REPLACE(value, "
		"'pki.lab/crl', 'moved.lab/crl') WHERE key_ LIKE 'caurl%'"));
	pki_x509 *c = issue(spec("second", ca));
	QVERIFY(c);
	QCOMPARE(CaUrls::text(c, cdp), QString("http://moved.lab/crl/root.crl"));
	QVERIFY(otherProcess("DELETE FROM settings WHERE key_ LIKE 'caurl%'"));
	c = issue(spec("third", ca));
	QVERIFY(c);
	QCOMPARE(count(c, cdp), 0);
}

/* Damaged is an error, never "no URLs"; new values and an empty set are
 * the way out */
void test_service_ca_urls::damagedRow()
{
	pki_x509 *ca = root();
	QVERIFY(ca);
	const QStringList damage {
		"value='{'", "value='[]'", "value='{}'",
		"value=REPLACE(value, 'http://pki', 'ftp://pki')",
		"value=REPLACE(value, '\"ocsp\"', '\"other\"')",
		"value=REPLACE(value, '\"issuer_id\":\"', '\"issuer_id\":\"0')",
	};
	for (const QString &d : damage) {
		all().store(ctx, ca);
		QVERIFY(sql("UPDATE settings SET " + d +
			" WHERE key_ LIKE 'caurl%'"));
		QCOMPARE(code([&]() { CaUrls::of(ca); }),
			QString("ca_urls_invalid"));
		IssuanceSpec s = spec("leaf", ca);
		QCOMPARE(code([&]() { certs()->newCert(ctx, s); }),
			QString("ca_urls_invalid"));
		QVERIFY(CaUrls::stored(ca));
		QVERIFY(all().store(ctx, ca));
		QVERIFY(AuditLog::entries().last().params["warning"].toString()
			.contains("ca_urls_invalid"));
		QVERIFY(CaUrls::of(ca) == all());
	}
	QVERIFY(sql("UPDATE settings SET value='{' WHERE key_ LIKE 'caurl%'"));
	QVERIFY(CaUrls().store(ctx, ca));
	QVERIFY(!CaUrls::stored(ca));
}

void test_service_ca_urls::fileNamesAreUnique()
{
	pki_x509 *a = root("A"), *b = root("B");
	QVERIFY(a && b);
	/* two hosts of one CA serve the same file */
	QVERIFY(urls({ "http://one.lab/a.crl", "http://two.lab/a.crl" },
			{ "http://one.lab/Big.cer" }).store(ctx, a));
	QCOMPARE(code([&]() { urls({}, { "http://two.lab/big.cer" })
			.checkNames(b); }), QString("ca_url_in_use"));
	int entries = AuditLog::entries().size();
	for (const QString &u : { QString("http://one.lab/a.crl"),
				QString("http://other.lab/x/A.crl") })
		QCOMPARE(code([&]() { urls({ u }).store(ctx, b); }),
			QString("ca_url_in_use"));
	QVERIFY(row(b).isEmpty());
	QCOMPARE(AuditLog::entries().size(), entries + 2);
	QCOMPARE(AuditLog::entries().last().result, QString("failure"));
	QCOMPARE(code([&]() { urls({ "http://one.lab/a.crl" })
			.checkNames(nullptr); }), QString("ca_url_in_use"));
	/* the same responder may serve both */
	QVERIFY(urls({ "http://one.lab/b.crl" }, {}, { ocspUrl })
		.store(ctx, b));
}

void test_service_ca_urls::damagedRowOfAnotherCa()
{
	pki_x509 *a = root("Damaged CA"), *b = root("B");
	QVERIFY(a && b);
	/* no certificate of that issuer: ignored, damaged or with the URLs
	 * another CA takes, e.g. under an id of before BTD-355 */
	QVERIFY(sql("INSERT INTO settings (key_, value) VALUES "
		"('caurl_00000000000000', '{')"));
	QVERIFY(sql(QString("INSERT INTO settings (key_, value) VALUES "
		"('caurl_11111111111111', '{\"crl\":[\"%1\"],"
		"\"ca_issuers\":[],\"ocsp\":[],\"issuer_id\":\"%2\"}')")
		.arg(crlUrl, QString(64, '1'))));
	QVERIFY(all().store(ctx, a));
	QVERIFY(sql("UPDATE settings SET value='{' WHERE key_='caurl_" +
		IssuerState::issuerId(a).left(14) + "'"));
	QString detail;
	try {
		urls({ "http://pki.lab/b.crl" }).store(ctx, b);
	} catch (serviceError &err) {
		QCOMPARE(err.code, QString("ca_urls_invalid"));
		detail = err.getString();
	}
	QVERIFY2(detail.contains("Damaged CA"), CCHAR(detail));
	QVERIFY(row(b).isEmpty());
	QVERIFY(CaUrls().store(ctx, a));
	QVERIFY(urls({ "http://pki.lab/b.crl" }).store(ctx, b));
}

/* An issuance that fails after the URLs were read, and a store that fails
 * after the old row was deleted, leave the row as it was */
void test_service_ca_urls::failureLeavesTheRow()
{
	pki_x509 *ca = root();
	QVERIFY(ca && all().store(ctx, ca));
	QString before = row(ca);
	IssuanceSpec s = spec("leaf", ca);
	QVERIFY(sql("CREATE TRIGGER btd354_c BEFORE INSERT ON certs "
		"BEGIN SELECT RAISE(ABORT, 'no'); END"));
	QVERIFY(!code([&]() { certs()->newCert(ctx, s); }).isEmpty());
	QVERIFY(sql("DROP TRIGGER btd354_c"));
	QCOMPARE(row(ca), before);

	QVERIFY(sql("CREATE TRIGGER btd354_s BEFORE INSERT ON settings "
		"BEGIN SELECT RAISE(ABORT, 'no'); END"));
	QCOMPARE(code([&]() { urls({ "http://x.lab/x.crl" }).store(ctx, ca); }),
		QString("database_error"));
	QVERIFY(sql("DROP TRIGGER btd354_s"));
	QCOMPARE(row(ca), before);
	QVERIFY(issue(s));
}

XCA_SERVICE_TEST_MAIN(test_service_ca_urls)
#include "test_service_ca_urls.moc"
