/* vi: set sw=4 ts=4:
 *
 * bxc-pki mtc-verify (BTD-337): offline verification of Merkle Tree
 * Certificates, draft-ietf-plants-merkle-tree-certs-09. Experimental.
 * No database; the result is schemas/mtc-verify.schema.json of bxc-pki.
 */

#include <QFile>
#include <QJsonArray>
#include <QJsonObject>

#include "lib/func.h"
#include "lib/json_report.h"
#include "lib/mtc_verify.h"
#include "cli.h"

namespace bxcpki {

static QByteArray inputFile(const QString &name)
{
	QFile f(name);
	QByteArray data;

	/* a certificate or CA file is small; no endless device */
	const qint64 limit = 1 << 20;
	if (f.open(QIODevice::ReadOnly))
		data = f.read(limit + 1);
	if (!f.isOpen() || f.error() != QFileDevice::NoError ||
	    data.size() > limit)
		throw usageError("unreadable_input", QObject::tr(
			"'%1' cannot be read, or is longer than 1 MiB")
			.arg(name));
	return data;
}

static QString dotted(const QByteArray &id)
{
	QString ascii;
	return mtc::trustAnchorIdToAscii(id, ascii) ? ascii : QString();
}

static QJsonObject certificateResult(const QString &file,
					const mtc::VerifyResult &r)
{
	static const char *const status[] = {
		"not_checked", "unknown", "valid", "invalid" };
	QJsonObject o { { "file", file }, { "valid", r.valid } };

	if (!r.valid) {
		o["reason"] = mtc::reasonCode(r.reason);
		o["detail"] = r.detail;
	}
	if (!r.serial.isEmpty())
		o["serial"] = QString::fromLatin1(r.serial.toHex().toUpper());
	if (r.logNumber)
		o["log_number"] = static_cast<qint64>(*r.logNumber);
	if (r.index)
		o["index"] = static_cast<qint64>(*r.index);
	if (r.subtree)
		o["subtree"] = QJsonObject {
			{ "start", static_cast<qint64>(r.subtree->start) },
			{ "end", static_cast<qint64>(r.subtree->end) } };
	if (!r.leafHash.isEmpty())
		o["leaf_hash"] = QString::fromLatin1(r.leafHash.toHex());
	if (r.cosigners) {
		QJsonArray a;
		for (const mtc::CosignerResult &c : *r.cosigners) {
			const QString id = dotted(c.id);
			if (!id.isEmpty())
				a.append(QJsonObject { { "id", id },
					{ "status", status[c.status] } });
		}
		o["cosigners"] = a;
	}
	return o;
}

static void cmdMtcVerify(CommandContext &ctx)
{
	const Options &o = ctx.opts;
	const QString caFile = o.value("ca");
	mtc::CaConfig ca;
	QString error;

	if (!mtc::loadCa(mtc::certificateBytes(inputFile(caFile)), ca,
			&error))
		throw usageError("invalid_value", QObject::tr(
			"--ca '%1' is no usable MTC CA certificate: %2")
			.arg(caFile, error)).with("field", "--ca");

	/* every file is read before the first is verified: an unreadable
	 * one leaves no half document */
	QList<QByteArray> inputs;
	for (const QString &file : o.args())
		inputs << inputFile(file);

	const QDateTime at = o.has("at") ?
		QDateTime(parseTimestamp(o.value("at"), "at")) : nowSeconds();
	/* parseTimestamp() sees the written year; an offset can move
	 * the instant out of what "time" of the result can say */
	const int year = at.toUTC().date().year();
	if (year < 1 || year > 9999)
		throw usageError("invalid_value", QObject::tr(
			"--at '%1' is outside the years 1 to 9999 (UTC)")
			.arg(o.value("at"))).with("field", "at");

	QJsonArray results;
	QString text;
	bool valid = true;
	for (int i = 0; i < inputs.size(); i++) {
		const QString file = o.args()[i];
		const mtc::VerifyResult r = mtc::verifyCertificate(ca,
				mtc::certificateBytes(inputs[i]),
				at.toSecsSinceEpoch());
		valid = valid && r.valid;
		results.append(certificateResult(file, r));
		text += r.valid ? QString("%1: valid\n").arg(file) :
			QString("%1: invalid: %2: %3\n").arg(file,
				mtc::reasonCode(r.reason), r.detail);
	}
	ctx.status = valid ? exitOk : exitFailure;

	if (ctx.text) {
		text += QObject::tr("Experimental (%1). Only the CA "
			"cosignature is required: no transparency.\n"
			"Not checked: %2\n").arg(mtc::draftName,
				mtc::notChecked().join(", "));
		console_write(stdout, text.toUtf8());
		return;
	}
	JsonReport::write(stdout, QJsonObject {
		{ "schema", "urn:bxc-pki:schema:mtc-verify:v1" },
		{ "draft", mtc::draftVersion },
		{ "ca_id", dotted(ca.caId) },
		{ "time", AuditLog::rfc3339(at) },
		{ "valid", valid },
		{ "transparency", "none" },
		{ "not_checked", QJsonArray::fromStringList(mtc::notChecked()) },
		{ "certificates", results } });
}

void registerMtcCommands(Registry &r)
{
	Command c;
	c.name = "mtc-verify";
	c.usage = "<certificate>...";
	c.summary = QObject::tr("verify Merkle Tree Certificates offline "
				"(experimental, draft-%1)").arg("09");
	c.description = QObject::tr(
		"  Verifies certificate files (PEM or DER) against one MTC CA "
		"certificate file,\n  %1 section 7.2. No database. Only the CA "
		"cosignature is required, so the result\n  gives no "
		"transparency. Exit code 0 all valid, 1 one invalid, 2 usage "
		"error\n  (also an unreadable file or a refused --ca)."
		).arg(mtc::draftName);
	c.options = QList<OptionSpec> {
		opt("ca", OptionSpec::string, "<file>", QObject::tr(
			"the MTC CA certificate, trusted because it is named "
			"here"), false, true),
		opt("at", OptionSpec::timestamp, "<time>", QObject::tr(
			"check the validity at this time (default: now)")),
	};
	c.minArgs = 1;
	c.maxArgs = 1000;
	c.needsDatabase = false;
	c.handler = cmdMtcVerify;
	r.add(c);
}

} // namespace bxcpki
