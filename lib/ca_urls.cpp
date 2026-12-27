/* vi: set sw=4 ts=4:
 *
 * The URLs a CA puts into its certificates (BTD-354), see ca_urls.h.
 */

#include "ca_urls.h"

#include <memory>

#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QRegularExpression>

#include "audit.h"
#include "exception.h"
#include "index_check.h"
#include "func.h"
#include "issuer_state.h"
#include "name_form.h"
#include "pki_x509.h"
#include "sql.h"

const QList<enum CaUrls::kind> CaUrls::kinds { CaUrls::crl,
	CaUrls::caIssuers, CaUrls::ocsp };
const char CaUrls::actionUrls[] = "ca.urls";

static const char *members[] = { "crl", "ca_issuers", "ocsp" };
static const char prefixKey[] = "caurl_";

/* settings.key_ is CHAR(20) */
static QString keyOf(const QString &issuerId)
{
	return prefixKey + issuerId.left(14);
}

QString CaUrls::kindName(enum kind k)
{
	return k == crl ? QString("crl_distribution_points") :
		QString(members[k]);
}

/* --- the URLs ----------------------------------------------------------- */

QString CaUrls::pattern(enum kind k)
{
	static const QString host = "http://"
		"(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|"
		"\\[[0-9A-Fa-f:.]+\\])(?::[0-9]{1,5})?";
	static const QString pchar = "(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|"
		"%[0-9A-Fa-f]{2})";
	/* no device name of Windows in front of the first dot */
	static const QString name = "(?!(?:[Cc][Oo][Nn]|[Pp][Rr][Nn]|"
		"[Aa][Uu][Xx]|[Nn][Uu][Ll]|[Cc][Oo][Mm][0-9]|"
		"[Ll][Pp][Tt][0-9])\\.)(?![^/]*\\.\\.)"
		"[A-Za-z0-9][A-Za-z0-9._-]{0,95}\\.";

	if (k == ocsp)
		return "^" + host + "(?!.*/\\.{1,2}(?:/|$))(?:/" + pchar +
			"*)*$";
	return "^" + host + "(?!.*/\\.{1,2}/)(?:/" + pchar + "+)*/" + name +
		(k == crl ? "crl$" : "(?:cer|crt)$");
}

static serviceError invalidUrl(CaUrls::kind k, const QString &url)
{
	/* what stands before an '@' may be a password */
	QString shown = url.contains('@') ?
		QObject::tr("The given value (not shown, it has an '@')") :
		QString("'%1'").arg(url.left(CaUrls::maxLength));
	QString what = k == CaUrls::ocsp ? QObject::tr(
		"http://host[:port][/path]") : QObject::tr(
		"http://host[:port]/path/<file name>.%1, the file name of at "
		"most 100 letters, digits, '.', '_' and '-', starting with a "
		"letter or digit, without '..' and no device name of Windows")
		.arg(k == CaUrls::crl ? QString("crl") : QString("cer or .crt"));
	/* one arg() call: the URL may hold a %1 of its own */
	return serviceError("invalid_ca_url", QObject::tr(
		"%1 is not accepted as %2 URL of a CA. Accepted is %3; at most "
		"%4 ASCII characters, only http, no user, password, query, "
		"fragment or space").arg(shown, k == CaUrls::crl ? "CRL" :
			k == CaUrls::ocsp ? "OCSP" : "caIssuers", what,
			QString::number(CaUrls::maxLength)));
}

PublishedFile CaUrls::published(enum kind k, const QString &url,
			const QString &directory)
{
	QString p = pattern(k);
	/* '$' of PCRE also matches before a final line feed */
	QRegularExpression re(QRegularExpression::anchoredPattern(
			p.mid(1, p.size() - 2)));
	if (url.size() > maxLength || !re.match(url).hasMatch() ||
	    !NameForm::ofUri(url).ok())
		throw invalidUrl(k, url);
	PublishedFile f;
	f.url = url;
	if (k == ocsp)
		return f;
	/* the pattern leaves no separator, escape or '..' in the name: the
	 * path stays in the directory */
	f.name = url.mid(url.lastIndexOf('/') + 1);
	f.path = QDir(directory).filePath(f.name);
	return f;
}

void CaUrls::set(enum kind k, const QStringList &urls)
{
	for (const QString &u : urls)
		published(k, u);
	if (urls.size() > maxCount)
		throw serviceError("invalid_ca_url", QObject::tr(
			"A CA has at most %1 URLs of one kind, not %2")
			.arg(maxCount).arg(urls.size()));
	QStringList unique = urls;
	if (unique.removeDuplicates())
		throw serviceError("invalid_ca_url", QObject::tr(
			"A URL of a CA is given twice"));
	list[k] = urls;
}

bool CaUrls::isEmpty() const
{
	return list[crl].isEmpty() && list[caIssuers].isEmpty() &&
		list[ocsp].isEmpty();
}

bool CaUrls::operator==(const CaUrls &other) const
{
	for (enum kind k : kinds)
		if (list[k] != other.list[k])
			return false;
	return true;
}

/* --- storage ------------------------------------------------------------ */

static bool readRow(const QString &key, QString *value)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT value FROM settings" + noIndex() +
			" WHERE key_=?");
	q.bindValue(0, key);
	execOrThrow(q);
	if (!q.first())
		return false;
	*value = q.value(0).toString();
	return true;
}

static CaUrls parseRow(const QString &value, const QString &issuerId,
			const QString &ca)
{
	auto invalid = [&](const QString &why) {
		return serviceError("ca_urls_invalid", QObject::tr(
			"The stored URLs of the CA '%1' (settings row %2) are "
			"invalid: %3; remove them with 'bxc-pki ca-urls --clear' "
			"or set new ones").arg(ca, keyOf(issuerId), why));
	};
	QJsonParseError pe;
	QJsonDocument doc = QJsonDocument::fromJson(value.toUtf8(), &pe);
	if (pe.error != QJsonParseError::NoError || !doc.isObject())
		throw invalid(QObject::tr("no JSON object"));
	QJsonObject o = doc.object();
	if (o["issuer_id"].toString() != issuerId)
		throw invalid(QObject::tr("they name another issuer"));
	if (o.size() != 4)
		throw invalid(QObject::tr("a member is missing or unknown"));
	CaUrls urls;
	for (enum CaUrls::kind k : CaUrls::kinds) {
		QStringList l;
		if (!o[members[k]].isArray())
			throw invalid(QObject::tr("%1 is no list")
				.arg(members[k]));
		for (const QJsonValue &v : o[members[k]].toArray())
			l << v.toString();
		try {
			urls.set(k, l);
		} catch (serviceError &err) {
			throw invalid(err.getString());
		}
	}
	return urls;
}

CaUrls CaUrls::of(const pki_x509 *ca)
{
	QString value;
	if (!ca || !ca->countsAsCA() || !QSqlDatabase::database().isOpen())
		return CaUrls();
	QString id = IssuerState::issuerId(ca);
	return readRow(keyOf(id), &value) ?
		parseRow(value, id, ca->getIntName()) : CaUrls();
}

bool CaUrls::stored(const pki_x509 *ca)
{
	QString value;
	return ca && ca->countsAsCA() && QSqlDatabase::database().isOpen() &&
		readRow(keyOf(IssuerState::issuerId(ca)), &value);
}

static void deleteRow(const QString &key)
{
	XSqlQuery q;
	SQL_PREPARE(q, "DELETE FROM settings" + noIndex() + " WHERE key_=?");
	q.bindValue(0, key);
	execOrThrow(q);
}

void CaUrls::remove(const pki_x509 *ca)
{
	deleteRow(keyOf(IssuerState::issuerId(ca)));
}

void CaUrls::deletionParams(const pki_x509 *ca, AuditParams &params)
{
	try {
		CaUrls urls = of(ca);
		if (!urls.isEmpty())
			urls.auditParams(params, "old_");
	} catch (serviceError &err) {
		params.warn(err.code);
	}
}

/* The issuers of the database by the key of their row: id and name. Those
 * another process added are not in memory and are read */
static QMap<QString, QPair<QString, QString> > issuersByKey()
{
	QMap<QString, QPair<QString, QString> > map;
	auto add = [&map](const pki_x509 *c, const QString &name) {
		QString id = IssuerState::issuerId(c);
		map[keyOf(id)] = qMakePair(id, name);
	};
	for (pki_x509 *c : Store.getAll<pki_x509>())
		if (c->countsAsCA())
			add(c, c->getIntName());
	QList<QVariant> missing;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT item FROM certs" + IndexCheck::avoidIndex());
	execOrThrow(q);
	while (nextOrThrow(q))
		if (!Store.find(q.value(0).toULongLong()))
			missing << q.value(0);
	SQL_PREPARE(q, "SELECT cert FROM certs" + IndexCheck::avoidIndex() +
			" WHERE item=?");
	for (const QVariant &item : missing) {
		q.bindValue(0, item);
		execOrThrow(q);
		if (!q.first())
			continue;
		pki_x509 cert;
		QByteArray der = QByteArray::fromBase64(
					q.value(0).toByteArray());
		try {
			cert.d2i(der);
			if (cert.countsAsCA())
				add(&cert, item.toString());
		} catch (errorEx &) {
			ign_openssl_error();
		}
	}
	return map;
}

void CaUrls::checkNames(const pki_x509 *ca,
			const QList<pki_x509 *> &sameRun) const
{
	QMap<QString, QString> mine;    // name in lower case -> URL
	for (enum kind k : { crl, caIssuers })
		for (const QString &u : list[k])
			mine[published(k, u).name.toLower()] = u;
	if (mine.isEmpty() || !QSqlDatabase::database().isOpen())
		return;
	QSet<QString> skip;
	if (ca)
		skip << keyOf(IssuerState::issuerId(ca));
	for (const pki_x509 *c : sameRun)
		skip << keyOf(IssuerState::issuerId(c));
	QMap<QString, QString> rows;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT key_, value FROM settings" + noIndex() +
			" WHERE key_ LIKE 'caurl%'");
	execOrThrow(q);
	while (nextOrThrow(q)) {
		QString key = q.value(0).toString().trimmed();
		if (!skip.contains(key) && key.startsWith(prefixKey))
			rows[key] = q.value(1).toString();
	}
	if (rows.isEmpty())
		return;
	const auto issuers = issuersByKey();
	for (auto r = rows.constBegin(); r != rows.constEnd(); ++r) {
		/* no certificate of that issuer is left */
		if (!issuers.contains(r.key()))
			continue;
		const auto other = issuers[r.key()];
		CaUrls urls = parseRow(r.value(), other.first, other.second);
		for (enum kind k : { crl, caIssuers }) {
			for (const QString &u : urls.list[k]) {
				QString name = published(k, u).name;
				if (!mine.contains(name.toLower()))
					continue;
				throw serviceError("ca_url_in_use", QObject::tr(
					"'%1': the CA '%2' already publishes a "
					"file named %3 (%4), one would overwrite "
					"the other; give another file name")
					.arg(mine[name.toLower()], other.second,
						name, u));
			}
		}
	}
}

void CaUrls::auditParams(AuditParams &params, const QString &prefix) const
{
	params.set(prefix + "cdp", list[crl].join(' '));
	params.set(prefix + "ca_issuers", list[caIssuers].join(' '));
	params.set(prefix + "ocsp", list[ocsp].join(' '));
}

bool CaUrls::store(const ServiceContext &ctx, const pki_x509 *ca,
			const QList<pki_x509 *> &sameRun) const
{
	if (!ca || !ca->isCA() || !ca->getSqlItemId().isValid())
		throw serviceError("issuer_not_ca", QObject::tr(
			"The URLs need a CA certificate of the database"));
	QString id = IssuerState::issuerId(ca), key = keyOf(id);
	AuditParams params;
	params.set("ca_id", ca->getSqlItemId().toLongLong());
	params.set("name", ca->getIntName());
	params.set("issuer_id", id);
	auditParams(params, QString());
	bool changed = true;
	auditedTransaction(ctx, actionUrls, "certificate",
			ca->getSqlItemId().toString(), params, [&]() {
		CaUrls old;
		QString value;
		bool row = readRow(key, &value);
		try {
			if (row)
				old = parseRow(value, id, ca->getIntName());
			changed = old != *this;
		} catch (serviceError &err) {
			params.warn(err.code);
		}
		if (!changed)
			return;
		checkNames(ca, sameRun);
		if (isEmpty()) {
			deleteRow(key);
		} else {
			QJsonObject o;
			o["issuer_id"] = id;
			for (enum kind k : kinds)
				o[members[k]] = QJsonArray::fromStringList(
							list[k]);
			QSqlError e = storeSettingsRow(key, QString::fromUtf8(
				QJsonDocument(o).toJson(
						QJsonDocument::Compact)));
			if (e.isValid())
				throwSqlError(e, QObject::tr("Database error"));
		}
		old.auditParams(params, "old_");
		AuditLog::append(ctx, actionUrls, "certificate",
				ca->getSqlItemId().toString(), params);
	});
	return changed;
}

/* --- the extensions ----------------------------------------------------- */

static GENERAL_NAME *uriName(const QString &url)
{
	return a2i_GENERAL_NAME(nullptr, nullptr, nullptr, GEN_URI,
			url.toLatin1().constData(), 0);
}

/* The ASN.1 objects, no OpenSSL configuration text: a comma in a URL would
 * start a new entry there. Each CDP URL is a distribution point of its own,
 * as "URI:a, URI:b" gives it */
static x509v3ext cdpOf(const QStringList &urls)
{
	std::unique_ptr<CRL_DIST_POINTS, void (*)(CRL_DIST_POINTS *)> points(
			CRL_DIST_POINTS_new(), CRL_DIST_POINTS_free);
	bool ok = points != nullptr;
	for (const QString &u : urls) {
		DIST_POINT *dp = DIST_POINT_new();
		DIST_POINT_NAME *dn = DIST_POINT_NAME_new();
		GENERAL_NAMES *names = GENERAL_NAMES_new();
		GENERAL_NAME *name = uriName(u);
		ok = ok && dp && dn && names && name &&
			sk_GENERAL_NAME_push(names, name) > 0;
		if (!ok) {
			GENERAL_NAME_free(name);
			GENERAL_NAMES_free(names);
			DIST_POINT_NAME_free(dn);
			DIST_POINT_free(dp);
			break;
		}
		dn->type = 0;
		dn->name.fullname = names;
		dp->distpoint = dn;
		if (sk_DIST_POINT_push(points.get(), dp) <= 0) {
			DIST_POINT_free(dp);
			ok = false;
			break;
		}
	}
	X509_EXTENSION *ext = ok ? X509V3_EXT_i2d(NID_crl_distribution_points,
			0, points.get()) : nullptr;
	x509v3ext e(ext);
	X509_EXTENSION_free(ext);
	return e;
}

static x509v3ext aiaOf(const QStringList &caIssuers, const QStringList &ocsp)
{
	std::unique_ptr<AUTHORITY_INFO_ACCESS,
		void (*)(AUTHORITY_INFO_ACCESS *)> aia(
		AUTHORITY_INFO_ACCESS_new(), AUTHORITY_INFO_ACCESS_free);
	bool ok = aia != nullptr;
	auto add = [&](int method, const QStringList &urls) {
		for (const QString &u : urls) {
			ACCESS_DESCRIPTION *ad = ACCESS_DESCRIPTION_new();
			GENERAL_NAME *name = uriName(u);
			if (!ok || !ad || !name) {
				ACCESS_DESCRIPTION_free(ad);
				GENERAL_NAME_free(name);
				ok = false;
				return;
			}
			ASN1_OBJECT_free(ad->method);
			ad->method = OBJ_nid2obj(method);
			GENERAL_NAME_free(ad->location);
			ad->location = name;
			if (sk_ACCESS_DESCRIPTION_push(aia.get(), ad) <= 0) {
				ACCESS_DESCRIPTION_free(ad);
				ok = false;
			}
		}
	};
	add(NID_ad_OCSP, ocsp);
	add(NID_ad_ca_issuers, caIssuers);
	X509_EXTENSION *ext = ok ? X509V3_EXT_i2d(NID_info_access, 0,
			aia.get()) : nullptr;
	x509v3ext e(ext);
	X509_EXTENSION_free(ext);
	return e;
}

static serviceError notBuilt(int nid)
{
	return serviceError("invalid_extension", QString("%1\n%2").arg(
		QObject::tr("The extension %1 cannot be built from the URLs of "
		"the CA.").arg(OBJ_nid2sn(nid)), take_openssl_errors()));
}

extList CaUrls::extensions() const
{
	extList el;
	if (!list[crl].isEmpty()) {
		el << cdpOf(list[crl]);
		if (!el.last().isValid())
			throw notBuilt(NID_crl_distribution_points);
	}
	if (!list[caIssuers].isEmpty() || !list[ocsp].isEmpty()) {
		el << aiaOf(list[caIssuers], list[ocsp]);
		if (!el.last().isValid())
			throw notBuilt(NID_info_access);
	}
	return el;
}

QList<int> CaUrls::notFromRequest() const
{
	if (isEmpty())
		return QList<int>();
	return QList<int> { NID_crl_distribution_points, NID_info_access,
		NID_no_rev_avail, NID_freshest_crl,
		NID_netscape_base_url, NID_netscape_revocation_url,
		NID_netscape_ca_revocation_url };
}

static QByteArray derOf(const X509_EXTENSION *ext)
{
	unsigned char *der = nullptr;
	int len = ext ? i2d_X509_EXTENSION((X509_EXTENSION *)ext, &der) : 0;
	QByteArray ba;
	if (len > 0)
		ba = QByteArray((const char *)der, len);
	OPENSSL_free(der);
	return ba;
}

/* the same text for the URLs themselves */
QString CaUrls::text(int nid) const
{
	QStringList l;
	if (nid == NID_crl_distribution_points)
		return list[crl].join(' ');
	for (const QString &u : list[ocsp])
		l << "OCSP:" + u;
	for (const QString &u : list[caIssuers])
		l << "caIssuers:" + u;
	return l.join(' ');
}

static const X509_EXTENSION *find(const pki_x509 *cert, int nid)
{
	X509 *x = cert->getCert();
	int i = X509_get_ext_by_NID(x, nid, -1);
	return i < 0 ? nullptr : X509_get_ext(x, i);
}

/* "http://a http://b" of a CDP, "OCSP:http://a caIssuers:http://b" of an
 * AIA; OpenSSL's text for anything but plain URLs */
QString CaUrls::text(const pki_x509 *cert, int nid)
{
	const X509_EXTENSION *ext = find(cert, nid);
	QStringList l;
	bool plain = ext && !X509_EXTENSION_get_critical(
				(X509_EXTENSION *)ext);
	auto add = [&](const GENERAL_NAME *n, const QString &method) {
		if (n->type != GEN_URI) {
			plain = false;
			return;
		}
		l << method + QString::fromLatin1((const char *)
			ASN1_STRING_get0_data(n->d.ia5),
			ASN1_STRING_get_length(n->d.ia5));
	};
	void *value = ext ? X509V3_EXT_d2i((X509_EXTENSION *)ext) : nullptr;
	ign_openssl_error();
	if (!ext)
		return QString();
	if (!value)
		return QObject::tr("(not readable)");
	if (nid == NID_crl_distribution_points) {
		CRL_DIST_POINTS *points = (CRL_DIST_POINTS *)value;
		for (int i = 0; i < sk_DIST_POINT_num(points); i++) {
			const DIST_POINT *dp = sk_DIST_POINT_value(points, i);
			if (!dp->distpoint || dp->distpoint->type != 0 ||
			    dp->reasons || dp->CRLissuer) {
				plain = false;
				continue;
			}
			const GENERAL_NAMES *names =
						dp->distpoint->name.fullname;
			for (int j = 0; j < sk_GENERAL_NAME_num(names); j++)
				add(sk_GENERAL_NAME_value(names, j), QString());
		}
		CRL_DIST_POINTS_free(points);
	} else {
		AUTHORITY_INFO_ACCESS *aia = (AUTHORITY_INFO_ACCESS *)value;
		for (int i = 0; i < sk_ACCESS_DESCRIPTION_num(aia); i++) {
			const ACCESS_DESCRIPTION *ad =
					sk_ACCESS_DESCRIPTION_value(aia, i);
			add(ad->location, QString("%1:").arg(OBJ_nid2sn(
				OBJ_obj2nid(ad->method))));
		}
		AUTHORITY_INFO_ACCESS_free(aia);
	}
	/* a foreign value: no escape sequence reaches a terminal */
	static const QRegularExpression control("[\\x00-\\x1f\\x7f-\\x9f]");
	return (plain ? l.join(' ') : x509v3ext(ext).getValue().simplified())
		.replace(control, " ");
}

QList<int> CaUrls::differing(const pki_x509 *cert) const
{
	QList<int> nids;
	QMap<int, QByteArray> now;
	for (const x509v3ext &e : extensions()) {
		X509_EXTENSION *mine = e.get();
		now[e.nid()] = derOf(mine);
		X509_EXTENSION_free(mine);
	}
	for (int nid : { NID_crl_distribution_points, NID_info_access })
		if (now.contains(nid) && now[nid] != derOf(find(cert, nid)))
			nids << nid;
	return nids;
}

QList<int> CaUrls::kept(const pki_x509 *cert) const
{
	QList<int> nids;
	if (list[crl].isEmpty() && find(cert, NID_crl_distribution_points))
		nids << NID_crl_distribution_points;
	if (list[caIssuers].isEmpty() && list[ocsp].isEmpty() &&
	    find(cert, NID_info_access))
		nids << NID_info_access;
	return nids;
}

void CaUrls::apply(pki_x509 *cert, bool renewal, CaUrlNotes &notes) const
{
	X509 *x = cert->getCert();
	/* RFC 9608: neither CDP nor OCSP beside noRevAvail */
	bool noRev = X509_get_ext_by_NID(x, NID_no_rev_avail, -1) >= 0;
	CaUrls urls(*this);
	if (noRev) {
		urls.list[crl].clear();
		urls.list[ocsp].clear();
	}
	if (noRev && !list[crl].isEmpty())
		notes.decisions << "cdp=no_rev_avail";
	if (noRev && !list[ocsp].isEmpty())
		notes.decisions << "ocsp=no_rev_avail";
	for (const x509v3ext &e : urls.extensions()) {
		int nid = e.nid();
		int at = X509_get_ext_by_NID(x, nid, -1);
		QString decision = nid == NID_info_access ? "aia" : "cdp";
		if (at >= 0 && !renewal) {
			notes.decisions << decision + "=template";
			continue;
		}
		if (at < 0) {
			cert->addV3ext(e);
			notes.decisions << decision + "=ca";
			continue;
		}
		QString before = text(cert, nid);
		X509_EXTENSION *mine = e.get();
		QByteArray der = derOf(mine);
		bool same = der == derOf(X509_get_ext(x, at));
		bool ok = same;
		if (!same) {
			/* in its place: the order of the predecessor stays */
			X509_EXTENSION_free(X509_delete_ext(x, at));
			ok = mine && X509_add_ext(x, mine, at) == 1;
		}
		X509_EXTENSION_free(mine);
		if (!ok)
			throw notBuilt(nid);
		notes.decisions << decision + (same ? "=ca" : "=replaced");
		if (same)
			continue;
		CaUrlNotes::Replaced r;
		r.extension = OBJ_nid2sn(nid);
		r.before = before;
		r.now = text(cert, nid);
		notes.replaced << r;
	}
	if (!renewal)
		return;
	/* beside noRevAvail also what the CA has a value for */
	for (int nid : urls.kept(cert)) {
		CaUrlNotes::Replaced k;
		k.extension = OBJ_nid2sn(nid);
		k.before = text(cert, nid);
		notes.decisions << (nid == NID_info_access ? "aia=kept" :
							"cdp=kept");
		notes.kept << k;
	}
}
