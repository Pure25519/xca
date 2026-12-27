/* vi: set sw=4 ts=4:
 *
 * The URLs a CA puts into the certificates it issues (BTD-354): the CRL
 * distribution points, the AIA caIssuers and the OCSP responder. They
 * belong to the issuer, i.e. name and key (IssuerState::issuerId()), not to
 * one CA certificate, so every generation has them and a renewal needs no
 * copy. db_x509::issue() puts them into the certificate, for every channel.
 *
 * Storage: one row of the settings table, key "caurl_" and the first 14 hex
 * digits of the issuer id, value a JSON object {"issuer_id", "crl": [],
 * "ca_issuers": [], "ocsp": []}. No row: no URLs. A row that is no such
 * object is an error (ca_urls_invalid), never "no URLs". It is read from the
 * database every time: a server sees what the command line changed.
 */

#ifndef __CA_URLS_H
#define __CA_URLS_H

#include <QList>
#include <QString>
#include <QStringList>

#include "x509v3ext.h"

class AuditParams;
class pki_x509;
class ServiceContext;

/* A URL and the file it is published as: the only place that relates them.
 * The file name is the last segment of the URL */
class PublishedFile
{
  public:
	QString url{};
	QString name{};             // empty for an OCSP URL
	QString path{};             // below the directory asked for
};

/* What the URLs of the issuer did to one certificate and what a re-keyed CA
 * did not get, for the result of a command and the audit entry */
class CaUrlNotes
{
  public:
	class Replaced
	{
	  public:
		QString extension{}, before{}, now{};
	};
	QStringList decisions{};    // "cdp=ca", "aia=template", ...
	QList<Replaced> replaced{}; // renewal: other values than before
	QList<Replaced> kept{};     // renewal: copied (before), CA has none
	QStringList dropped{};      // extensions of the CSR not taken
	bool noCdp{};               // signed by a CA and without CDP
	bool notInherited{};        // re-key of a CA that has URLs
	bool crlSettingsLost{};     // re-key of a CA with damaged CRL settings
};

class CaUrls
{
  public:
	enum kind { crl, caIssuers, ocsp };
	static const QList<enum kind> kinds;
	static const int maxLength = 512;
	static const int maxCount = 4;
	static const char actionUrls[];     // "ca.urls"

	CaUrls() = default;
	/* The stored URLs of the issuer ca; throws serviceError
	 * ca_urls_invalid for a damaged row */
	static CaUrls of(const pki_x509 *ca);
	/* a row exists, damaged or not */
	static bool stored(const pki_x509 *ca);
	/* The row in the caller's transaction, when the last generation of
	 * the issuer is deleted */
	static void remove(const pki_x509 *ca);
	/* The URLs that go with ca, for the entry object.delete */
	static void deletionParams(const pki_x509 *ca, AuditParams &params);

	const QStringList &urls(enum kind k) const
	{
		return list[k];
	}
	/* Checks every URL; throws serviceError invalid_ca_url */
	void set(enum kind k, const QStringList &urls);
	bool isEmpty() const;
	bool operator==(const CaUrls &other) const;
	bool operator!=(const CaUrls &other) const
	{
		return !(*this == other);
	}

	/* Stores the URLs in a transaction with one audit entry ca.urls;
	 * empty removes the row. Returns whether anything changed: the same
	 * URLs again write nothing. A damaged row is replaced. Throws
	 * issuer_not_ca, ca_url_in_use, ca_urls_invalid (a damaged row of
	 * another issuer), database_error */
	bool store(const ServiceContext &ctx, const pki_x509 *ca,
			const QList<pki_x509 *> &sameRun = {}) const;
	/* No other issuer publishes a file of the same name (the case is
	 * ignored); ca: nullptr for one that does not exist yet. sameRun:
	 * CAs whose rows are not looked at, because the caller sets their
	 * URLs in the same transaction and compares the names itself */
	void checkNames(const pki_x509 *ca,
			const QList<pki_x509 *> &sameRun = {}) const;

	/* The one function for URL and publishing path; throws
	 * invalid_ca_url for a URL that has no safe file name */
	static PublishedFile published(enum kind k, const QString &url,
			const QString &directory = QString());
	/* Schema pattern (bxc-pki bootstrap.schema.json has the same) */
	static QString pattern(enum kind k);
	/* crl_distribution_points, ca_issuers, ocsp */
	static QString kindName(enum kind k);

	/* crlDistributionPoints and authorityInfoAccess, those with URLs */
	extList extensions() const;
	/* Puts them into cert, which this issuer signs. renewal: the
	 * extensions cert has are those of its predecessor and are replaced,
	 * otherwise they are the template's, which win */
	void apply(pki_x509 *cert, bool renewal, CaUrlNotes &notes) const;
	/* The extensions a request does not decide when the CA has URLs:
	 * all that say whether and where the revocation is looked up */
	QList<int> notFromRequest() const;
	/* The URLs of the extension nid of cert as text; empty: none */
	static QString text(const pki_x509 *cert, int nid);
	QString text(int nid) const;
	/* The extensions of cert, CDP and AIA, that are not what a
	 * certificate issued now would have */
	QList<int> differing(const pki_x509 *cert) const;
	/* Those a renewal keeps because the CA has no value for them */
	QList<int> kept(const pki_x509 *cert) const;

  private:
	QStringList list[3]{};
	void auditParams(AuditParams &params, const QString &prefix) const;
};

#endif
