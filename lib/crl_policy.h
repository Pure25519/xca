/* vi: set sw=4 ts=4:
 *
 * CRL lifecycle settings of a CA (BTD-42; rule 7 of bxc-pki PLAN.md 8.4,
 * PLAN.md 14.6, bootstrap schema $defs/crlSettings). The defaults are the
 * initial values the user confirmed on 2026-10-27: validity P7D, a new
 * CRL after one third of the validity (IDIAL replaces a CRL on a device
 * once half of its lifetime has passed, so bxc-pki must hold a newer one
 * before that), 4096 bytes per CRL (the S7 budget).
 *
 * Storage (BTD-355): the setting belongs to the issuer, i.e. name and key
 * (IssuerState::issuerId()), so every generation of a CA has it. It is one
 * row of the settings table, key "crlset_" and the first 13 hex digits of
 * the issuer id, value a JSON object {"issuer_id", "validity": "P7D",
 * "reissue_fraction": 0.333..., "size_budget": 4096}. No row: the defaults.
 * A row that is no such object, or with a value the command line would
 * refuse, is an error (crl_settings_invalid), never the defaults (BTD-211).
 * The validity is a whole number of days (BTD-211) and is copied to
 * authority.crlDays of every generation, for older builds only.
 *
 * Before BTD-355 the setting belonged to one CA certificate: a row
 * "crlpolicy_<item id>" or, without one, crlDays. adoptOld() moves them at
 * the first opening that may write; until then they are read by the same
 * rule: the row of the newest generation (highest item id) that has one,
 * else crlDays of the newest one that has not the default.
 */

#ifndef __CRL_POLICY_H
#define __CRL_POLICY_H

#include <QDateTime>
#include <QJsonObject>
#include <QString>

#include "issuance.h"

class AuditParams;
class CrlCheck;
class crljob;
class pki_crl;
class pki_x509;
class ServiceContext;

class CrlPolicy
{
  public:
	static const char defaultValidity[];        // "P7D"
	static const double defaultReissueFraction; // 1/3
	static const qint64 defaultSizeBudget;      // 4096
	static const qint64 defaultTrustListBudget; // 65535
	static const qint64 minSizeBudget;          // 512
	static const char actionSettings[];         // "ca.crl_settings"
	/* Tolerated clock difference in seconds (BTD-211) */
	static const qint64 clockSkew = 300;

	IsoDuration validity{};
	double reissueFraction{ defaultReissueFraction };
	qint64 sizeBudget{ defaultSizeBudget };

	CrlPolicy();
	/* The stored setting of the issuer ca, or the defaults; throws
	 * serviceError crl_settings_invalid naming the CA and the member
	 * for a stored row that is not a valid setting */
	static CrlPolicy of(const pki_x509 *ca);
	/* Its validity in days, for the dialogs; crlDays, or the default if
	 * that is no number of days, if the setting cannot be read. Only
	 * where a person sees problem() and the days before they are used */
	static int days(const pki_x509 *ca);
	/* Why the setting cannot be read, or empty */
	static QString problem(const pki_x509 *ca);
	/* Stores the setting of the issuer ca, and crlDays of every
	 * generation, in the caller's transaction (or one of its own) and
	 * writes one audit entry ca.crl_settings (ca_id, name,
	 * crl_validity, reissue_fraction, size_budget); throws
	 * serviceError issuer_not_ca, database_error. */
	void store(const ServiceContext &ctx, pki_x509 *ca) const;
	/* store() inside the caller's audited transaction: the writes
	 * and the success entry ca.crl_settings, no failure entry; for
	 * a service function that changes more than the CRL setting
	 * (db_x509::setCaProperties(), BTD-219) */
	void storeIn(const ServiceContext &ctx, pki_x509 *ca) const;
	/* The parameters of the ca.crl_settings entry */
	AuditParams auditParams(const pki_x509 *ca) const;

	/* At an opening that may write: the settings of older builds
	 * become the issuer's, with one entry ca.crl_settings each. All
	 * or none; a failure is logged and the old ones stay. A damaged
	 * one stays, too, and is an error for that CA only. Nothing is
	 * written while a part of the items is not loaded */
	static void adoptOld();
	/* A new CA certificate in the caller's transaction: crlDays of
	 * its issuer */
	static void certificateStored(pki_x509 *ca);
	/* A re-key in the caller's transaction: the new issuer to gets the
	 * setting of the old one, with an entry ca.crl_settings. False: that
	 * one is damaged, the new issuer has the defaults */
	static bool inherit(const ServiceContext &ctx, const pki_x509 *from,
			pki_x509 *to);
	/* As CaUrls: the row goes with the last generation; what an older
	 * build stored for ca goes with ca */
	static void remove(const pki_x509 *ca, bool last);
	static void deletionParams(const pki_x509 *ca, bool last,
			AuditParams &params);

	/* the validity as crlDays has it */
	int wholeDays() const;
	/* nextUpdate of a CRL issued at thisUpdate */
	QDateTime nextUpdate(const QDateTime &thisUpdate) const;
	/* The job for the next CRL of ca, issued at thisUpdate because of
	 * trigger, with the default digest or none for a key type without */
	crljob job(pki_x509 *ca, const QDateTime &thisUpdate,
			const QString &trigger) const;
	/* thisUpdate + reissueFraction * (nextUpdate - thisUpdate) */
	QDateTime reissueAt(const pki_crl *crl) const;
	bool reissueDue(const pki_crl *crl, const QDateTime &now) const;
	static bool expired(const pki_crl *crl, const QDateTime &now);
	/* The one rule when a CA needs a new CRL: "missing" without a
	 * latest one, "incomplete" if that lacks a revocation, "reissue_due"
	 * past its re-issue point, else empty */
	QString reissueReason(const pki_x509 *ca, pki_crl *latest,
			const QDateTime &now) const;
	/* What an automatic re-issue (crl --if-due) has to do for the
	 * issuer ca now; writes nothing */
	static CrlCheck check(const pki_x509 *ca, const QDateTime &now);
	/* Every issuer, the CRL that expires first in front */
	static QList<CrlCheck> checkAll(const QDateTime &now);
	/* Item id and name of the CA certificates that do not decode, of
	 * issuers without a loaded one: checkAll() does not know them */
	static QList<QPair<qint64, QString> > unreadableCas();
	/* The database has a later CRL of the issuer than this process has
	 * loaded: another process issued it. In a write transaction */
	static bool issuedElsewhere(const pki_x509 *ca);

	/* "1/3", "0.25": strictly between 0 and 0.5; throws serviceError
	 * invalid_value naming option */
	static double parseFraction(const QString &text,
			const QString &option);
	/* A validity of whole days, at least P1D (crlDays, which the GUI
	 * uses); throws invalid_validity naming option */
	static IsoDuration checkValidity(const IsoDuration &d,
			const QString &option);
	/* Why d is no CRL validity, or an empty string */
	static QString validityError(const IsoDuration &d);
	static QString fractionText(double f);
	QJsonObject toJson() const;

	/* The CRL of ca with the highest CRL number in the store, or
	 * nullptr */
	static pki_crl *latestCrl(const pki_x509 *ca);
	/* An ISO 8601 duration of whole seconds, e.g. "P6DT23H59M58S";
	 * "PT0S" for zero or less */
	static QString durationText(qint64 seconds);

  private:
	void write(pki_x509 *ca) const;
	static CrlCheck check(const pki_x509 *ca, const QDateTime &now,
			const QPair<QString, QString> &refused);
};

class CrlCheck
{
  public:
	enum State {
		skipped,    // no private key or expired: cannot issue any more
		notDue,
		missing,    // no CRL yet; the first one is never automatic
		due,
		blocked,    // code says why none can be issued
	};
	State state{ skipped };
	pki_x509 *ca{};             // the generation that signs
	pki_crl *latest{};
	CrlPolicy policy{};
	QString reason{};           // CrlPolicy::reissueReason()
	QString code{}, detail{};   // skipped and blocked
	bool everyCa{};             // blocked, and so is every CA with a CRL
};

#endif
