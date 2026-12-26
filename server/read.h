/* vi: set sw=4 ts=4:
 *
 * The read resources of xca-server (BTD-156) and the saved queries of the
 * lists (BTD-162): jobs for the DB worker only (worker.h), one per
 * operation of roles.json.
 *
 * CA scope (BTD-311, decisions of 2026-11-19): a restricted identity sees
 *   a certificate      issued by a CA of its scope, or the CA certificate
 *                      of such a CA itself;
 *   a CRL              issued by a CA of its scope;
 *   a key              used by a certificate it sees;
 *   a request          with the public key of a certificate it sees (the
 *                      request a certificate was issued from), whether the
 *                      key is in the database or not;
 *   a profile, policy  unbound (no assignment to a CA, no certificate
 *                      issued under it, also none deleted since), or bound
 *                      to a CA of its scope;
 *   the index          the entries of the certificates it sees.
 * An object outside the scope is unknown_reference (404), so its existence
 * does not leak (both are an auth.denied of routes.cpp); a document that
 * names one (issuer_item, the issuer of a hierarchy node) has null there, as
 * has crl_expiration of a CA whose CRLs are outside; its counters
 * (certificate_count, use_count) count the visible objects only, and the
 * comment of a key or request, where XCA writes the names of the CAs that
 * signed it, is empty. Two values stay as they
 * are: signed of a request, which is also true if another CA signed it, and
 * the name of a key, which the GUI takes from the certificate a public key
 * came from. Tokens and the audit log
 * belong to no CA and are not filtered: routes.cpp refuses them for a
 * restricted identity (ca_scope_unfiltered).
 *
 * Lists are ordered by item id and paged by keyset: limit (1-1000) items
 * after the item id after; next is the item id to continue after, or null
 * at the end.
 *
 * A filter (BTD-162) only narrows what a restricted identity sees, and tells
 * nothing of a CA outside: ca with an id that is no CA of the scope, whether
 * it exists or not, matches nothing, as does a saved query with such a ca or
 * one whose CA is gone; profile matches certificates the CAs of the scope
 * issued, not that of such a CA itself if another CA issued it.
 */

#ifndef __XCA_SERVER_READ_H
#define __XCA_SERVER_READ_H

#include <atomic>

#include <QByteArray>
#include <QJsonObject>
#include <QMap>
#include <QString>

#include "session.h"

namespace xcaserver {

/* The error code of a job for an object or document that exists outside the
 * scope; the answer to the client is that for one that does not exist */
extern const char outsideScope[];

/* The filter parameters of listObjects as given: fields, or with byQuery the
 * saved query of the name query */
struct ListFilter
{
	QMap<QString, QString> fields{};
	bool byQuery{};
	QString query{};
};

/* listObjects: {"list": the item list (kind items) of a collection (keys,
 * requests, certificates, crls) with next}; for a filtered list of
 * certificates also "index_missing", the number of certificates of the
 * scope without their filter columns. invalid_filter, unknown_query */
QJsonObject listObjectsJob(const QString &collection, const CaScope &scope,
		qint64 after, int limit, const ListFilter &filter);
/* listQueries: {"list": the list document (kind queries), "unreadable": the
 * number of saved queries it lacks because they cannot be read} */
QJsonObject listQueriesJob();
/* getQuery, createQuery, deleteQuery: the saved-query document; the writes
 * have an audit entry of the actor on the channel rest */
QJsonObject getQueryJob(const QString &name);
QJsonObject createQueryJob(const QString &actor, const QString &name,
		const QString &collection, const QJsonObject &filter);
QJsonObject deleteQueryJob(const QString &actor, const QString &name);
/* getObject: the document of bxc-pki show; unknown_reference for an item
 * that does not exist, is deleted, is outside the scope or belongs to
 * another collection (wrong_object_type for the last one) */
QJsonObject getObjectJob(const QString &collection, qint64 id,
		const CaScope &scope);
/* listProfiles, listPolicies: {"documents": [...]}, the newest version of
 * every name the scope sees */
QJsonObject listDocumentsJob(const QString &kind, const CaScope &scope);
/* getProfile, getPolicy: the newest version; document_not_found also for
 * one outside the scope */
QJsonObject getDocumentJob(const QString &kind, const QString &name,
		const CaScope &scope);
/* exportIndex: the list document of kind index or hierarchy */
QJsonObject indexJob(bool hierarchy, const CaScope &scope);
/* listTokens: {"slots": [...]}, the slots of the loaded PKCS#11 libraries.
 * Always empty today: the server loads no library, whatever the database
 * names (BTD-370) */
QJsonObject tokensJob();
/* verifyAudit: {"report": <the canonical JSON of --audit-verify>} */
QJsonObject verifyAuditJob();
/* exportAudit: *lines gets the JSON Lines of at most limit entries after the
 * sequence number after; {"unanchored": n, "next": the last sequence number,
 * null at the end of the log}. Never signs a checkpoint (GET is safe; the
 * export is that of --audit-export without a password source), then writes
 * audit.export with the actor, the range and the count, or with the error of
 * an export that failed: job_timeout if the caller has given up waiting. */
QJsonObject exportAuditJob(const QString &actor, qint64 after, qint64 limit,
		QByteArray *lines, const std::atomic<bool> &givenUp);

}

#endif
