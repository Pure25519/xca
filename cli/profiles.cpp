/* vi: set sw=4 ts=4:
 *
 * The stored profiles and name policies on the command line (BTD-353):
 * profile-list, profile-show, policy-list, policy-show. They only read; the
 * documents are written by bootstrap. A show prints the stored document as
 * it is, so it validates against profile.schema.json or policy.schema.json.
 */

#include <QJsonArray>

#include "lib/exception.h"
#include "lib/func.h"
#include "lib/json_report.h"
#include "lib/pki_x509.h"
#include "lib/policy.h"
#include "lib/profile.h"
#include "lib/profile_store.h"
#include "cli.h"

namespace bxcpki {

static void listDocuments(CommandContext &ctx, const QString &kind)
{
	const QMap<QString, QList<const pki_x509 *> > cas =
				ProfileStore::assignedCas(kind);
	bool policies = kind == "policy";
	QMap<QString, QStringList> profiles;
	if (policies)
		profiles = ProfileStore::policyProfiles();

	QJsonArray a;
	QString text;
	for (const ProfileStore::Document &d : ProfileStore::list(kind)) {
		QJsonArray c;
		QStringList names;
		for (const pki_x509 *ca : cas.value(d.name)) {
			c << QJsonObject{
				{ "id", ca->getSqlItemId().toLongLong() },
				{ "name", ca->getIntName() } };
			names << QString("%1 '%2'").arg(ca->getSqlItemId()
					.toString(), ca->getIntName());
		}
		QJsonObject o{ { "name", d.name }, { "version", d.version },
			{ "created", d.created }, { "retired", d.retired },
			{ "cas", c } };
		if (policies)
			o["profiles"] = QJsonArray::fromStringList(
						profiles.value(d.name));
		a << o;
		text += QString("%1 %2 %3 %4").arg(d.name, -24)
			.arg(d.version, 4)
			.arg(d.retired ? QObject::tr("retired") : QString("-"),
				-8)
			.arg(names.isEmpty() ? QString("-") : names.join(", "));
		if (policies && !profiles.value(d.name).isEmpty())
			text += QObject::tr("; profiles %1")
				.arg(profiles.value(d.name).join(", "));
		text += "\n";
	}
	if (ctx.text)
		console_write(stdout, text.toUtf8());
	else
		JsonReport::write(stdout, JsonReport::documentList(policies ?
				"policies" : "profiles", a));
}

static void showDocument(CommandContext &ctx, const QString &kind)
{
	ProfileStore::Document d = ProfileStore::show(kind,
					ctx.opts.args().value(0));
	/* stored before BTD-347 or BTD-374 with a mistake: shown for the
	 * repair */
	try {
		if (kind == "policy")
			ProfileStore::policy(d.name);
		else
			ProfileStore::profile(d.name);
	} catch (serviceError &err) {
		readerWarning(err.code, err.getString());
	}
	JsonReport::write(stdout, d.document);
}

void registerProfileCommands(Registry &r)
{
	for (const QString &kind : { QString("profile"), QString("policy") }) {
		bool policy = kind == "policy";
		Command c;
		c.name = kind + "-list";
		c.summary = policy ?
			QObject::tr("list the name policies, their CAs and profiles") :
			QObject::tr("list the certificate profiles and their CAs");
		c.handler = [kind](CommandContext &ctx) {
			listDocuments(ctx, kind);
		};
		r.add(c);

		c = Command();
		c.name = kind + "-show";
		c.usage = "<name>";
		c.summary = policy ?
			QObject::tr("show the newest version of a name policy as JSON") :
			QObject::tr("show the newest version of a profile as JSON");
		c.minArgs = c.maxArgs = 1;
		c.handler = [kind](CommandContext &ctx) {
			showDocument(ctx, kind);
		};
		r.add(c);
	}
}

} // namespace bxcpki
