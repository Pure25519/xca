/* vi: set sw=4 ts=4:
 *
 * Revocations and CRL number of an issuer (BTD-342). For relying parties
 * the issuer is subject name and key (RFC 5280 6.3.3), while the database
 * holds them per CA certificate item. Invariant: every generation of an
 * issuer, i.e. every CA item with the same name and key, holds the same
 * revocation rows and the same authority.crlNo. Every writer of the
 * revocations table and of the CRL number goes through this unit, so
 * that every reader of one item sees the whole issuer.
 */

#ifndef __ISSUER_STATE_H
#define __ISSUER_STATE_H

#include <openssl/types.h>
#include <QList>
#include <QSqlRecord>
#include <QString>
#include <QStringList>
#include <QVariant>

#include "asn1int.h"
#include "asn1time.h"
#include "x509rev.h"

class AuditBatch;
class pki_base;
class pki_crl;
class pki_x509;
class x509name;
class ServiceContext;

/* A row of the revocations table as stored. Parsed on demand: dates are
 * expensive and most operations compare a few serials only */
class revocationRow
{
  public:
	QString serial{};	// as stored
	QSqlRecord record{};	// serial, date, invaldate, crlNo, reasonBit
	x509rev rev() const
	{
		return x509rev(record);
	}
	/* the same date, invalidity date and reason */
	bool sameData(const revocationRow &other) const
	{
		return record.value(1).toString() ==
				other.record.value(1).toString() &&
			record.value(2).toString() ==
				other.record.value(2).toString() &&
			record.value(4).toInt() ==
				other.record.value(4).toInt();
	}
};

class IssuerState
{
  public:
	/* Holds back the mirroring of db_x509::insert() while an import
	 * audits its own changes; the import calls sync() afterwards */
	class Deferred
	{
	  public:
		Deferred() { deferred++; }
		~Deferred() { deferred--; }
	};

	/* One CA per issuer of the database, with the number of its
	 * generations in memory */
	static QList<QPair<pki_x509 *, int> > issuers();
	/* The item ids of the generations of ca, as the database has them;
	 * generations(): those that are in memory. A CA certificate with a
	 * damaged extension is one, too (pki_x509::countsAsCA()) */
	static QList<QVariant> ids(const pki_x509 *ca);
	static QList<pki_x509 *> generations(const pki_x509 *ca);
	/* The generation that takes over when ca is deleted: one that may
	 * sign, else any; invalid if none is left. Asks the database, as
	 * another process may have stored one that is not loaded here */
	static QVariant heir(const pki_x509 *ca, bool *signs = nullptr);
	static QList<revocationRow> rows(const QVariant &caId);
	/* revocations as the source of a correlated subquery that reads
	 * the table and not its index, once per statement (BTD-371) */
	static QString searchableTable();
	/* A row of revocations that XCA cannot have written: caId is no
	 * integer or serial is no text as a1int::toHex() writes it, in any
	 * case and with leading zeros (BTD-371) */
	static bool damagedRow(const QVariant &caId, const QVariant &serial);
	/* storageTypes: the driver hands out the type of the stored value
	 * (SQLite). MariaDB hands out text of a binary collation as bytes */
	static bool damagedRow(const QVariant &caId, const QVariant &serial,
			bool storageTypes);
	/* database_damaged, naming the row, if the table (or the rows of
	 * caId) holds such a row */
	static void refuseDamagedRows(const QVariant &caId = QVariant());
	/* A serial of the table as a1int::toHex() writes it */
	static QString normalized(const QString &stored);
	/* keyCompromise, cACompromise or aACompromise: the private key is no
	 * longer safe (RFC 5280 5.3.1) */
	static bool compromisesKey(int reason);
	/* The same for revocations.reasonBit: a value that is no number is
	 * taken for the worse */
	static bool compromisesKey(const QVariant &stored);
	/* A row of any generation of ca revokes serial for one of these;
	 * damaged rows are not seen */
	static bool keyCompromised(const pki_x509 *ca, const a1int &serial);
	/* The highest CRL number of all generations */
	static a1int crlNumber(const pki_x509 *ca);
	/* authority.crlNo of all generations; in a write transaction */
	static void storeCrlNumber(pki_x509 *ca, qint64 number,
			const a1time &expire);

	/* The revocations a CRL holds for the issuer ca: in an indirect CRL
	 * a certificateIssuer extension holds for the following entries,
	 * too (RFC 5280 5.3.3). withRemoved: also removeFromCRL entries,
	 * which list a serial and revoke nothing (5.3.1) */
	static x509revList crlRevocations(pki_crl *crl, const pki_x509 *ca,
			bool withRemoved = false);

	/* The CA set as the last full heal saw it, and its new value after
	 * this build changed it and repaired what that needs */
	static bool markerCurrent(const pki_x509 *without = nullptr);
	static void saveMarker();

	/* The writes, in the caller's write transaction. Each row written
	 * gets its audit entry; the entries for other generations than ca
	 * carry restored_from=sibling, so that one revocation is not
	 * counted several times. certItem is the object id of the entries */
	static bool isRevoked(const pki_x509 *ca, const a1int &serial);
	static void revoke(const ServiceContext &ctx, pki_x509 *ca,
			const x509rev &rev, const pki_x509 *cert);
	static void unrevoke(const ServiceContext &ctx, pki_x509 *ca,
			const a1int &serial, const pki_x509 *cert);
	/* "Manage revocations": list replaces the revocations */
	static void replace(const ServiceContext &ctx, pki_x509 *ca,
			const QList<x509rev> &list);

	/* Makes the generations of ca equal. full: also restore from
	 * stored CRLs that verify under the key and from the audit log.
	 * Returns the serials added or removed. In a write transaction */
	static QStringList sync(const ServiceContext &ctx, pki_x509 *ca,
			bool full);
	/* db_x509::insert() of a CA certificate */
	static void certificateStored(pki_x509 *ca);
	/* At the first opening that may write: sync() of every issuer, the
	 * full one when the set of CA items is not the one it last saw.
	 * Returns "issuer: serial" of what was restored; a transaction of
	 * its own, or part of the caller's */
	static QStringList heal(const ServiceContext &ctx);
	/* For readers, writes nothing: a heal would change something */
	static bool incomplete();
	/* For readers, too: the certificate items whose revocation stands
	 * under another generation of their issuer only. Empty once healed */
	static QList<qint64> revokedElsewhere();
	/* The text of the warning revocations_restored */
	static QString restoredText(const QStringList &restored);

	/* The entries of the next CRL of ca: every revocation of the
	 * issuer but those of expired certificates that may leave (RFC
	 * 5280 3.3); in doubt an entry stays. Each is judged by its serial
	 * alone, so only (serials as normalized()) gives that part of them */
	static QList<x509rev> crlEntries(const pki_x509 *ca,
			const a1time &issued = a1time(),
			const QSet<QString> *only = nullptr);
	/* A stored CRL that lacks one of crlEntries() */
	static bool lacksEntries(const pki_x509 *ca, pki_crl *crl);
	/* The CAs whose latest CRL may lack a revocation (BTD-372): after a
	 * repair of the indexes. All CAs with a CRL if a row of the
	 * revocations cannot be read. Throws errorEx */
	static QStringList casWithWrongCrl();

	/* Identifies an issuer beyond the items of the database */
	static QString issuerId(const pki_x509 *ca);
	/* Why xca-server cannot sign with the key of ca, where nobody types a
	 * password or a PIN: no_private_key, key_on_token or
	 * key_password_required; empty if it can (BTD-356) */
	static QString signingObstacle(const pki_x509 *ca);
	static QString issuerId(const x509name &name, const EVP_PKEY *key);
	/* The revocation state and CRL number of the objects in memory */
	static void refresh(const pki_x509 *ca);

  private:
	static int deferred;
};

#endif
