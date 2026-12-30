/* vi: set sw=4 ts=4:
 *
 * The certificate and key of a TLS listener (BTD-357), see
 * server_certificate.h.
 */

#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QObject>

#include "lib/exception.h"
#include "lib/Passwd.h"
#include "lib/PwDialogCore.h"

/* last: sys/param.h of httplib.h redefines MIN of lib/base.h, which is quiet
 * only in this order (system header) */
#include "server_certificate.h"

namespace xcaserver {

ServerCertificate::ServerCertificate(Listener l, const QString &p, Setup s)
	: name(listenerName(l)), pointer(p), setup(std::move(s))
{
}

void ServerCertificate::setListener(std::function<bool(TlsContext)> setContext)
{
	listener = std::move(setContext);
}

QByteArray ServerCertificate::sumsOf(const TlsFiles &files) const
{
	QByteArray sums;
	for (const auto &f : { qMakePair(QString("/cert"), files.cert),
			       qMakePair(QString("/key"), files.key) }) {
		QCryptographicHash hash(QCryptographicHash::Sha256);
		QFile file(f.second);
		/* a FIFO would block */
		if (!QFileInfo(f.second).isFile() ||
		    !file.open(QIODevice::ReadOnly) || !hash.addData(&file))
			throw ConfigError(pointer + f.first, QObject::tr(
				"'%1' is not a readable file").arg(f.second));
		sums += hash.result();
	}
	return sums;
}

ServerCertificate::Fresh ServerCertificate::make(const TlsFiles &files) const
{
	Fresh fresh;
	fresh.sums = sumsOf(files);
	Passwd password;
	if (!files.keyPassword.isEmpty()) {
		try {
			password = PwDialogHeadless::readSource(
						files.keyPassword);
		} catch (errorEx &e) {
			throw ConfigError(pointer + "/key_password",
						e.getString());
		}
	}
	QString where, message;
	fresh.context = makeTlsContext([&](SSL_CTX *ctx) {
		return setup(ctx, files, password, &where, &message);
	});
	password.cleanse();
	if (!fresh.context)
		throw where.isEmpty() ? ConfigError(pointer, QObject::tr(
			"the certificate, key or client CA cannot be loaded")) :
			ConfigError(where, message);
	/* else the next reload would take the new files for those in use */
	if (sumsOf(files) != fresh.sums)
		throw ConfigError(pointer + "/cert", QObject::tr("the "
			"certificate or key changed while they were read"));
	return fresh;
}

TlsContext ServerCertificate::load(const TlsFiles &files)
{
	Fresh fresh = make(files);
	inUse = fresh.sums;
	return std::move(fresh.context);
}

std::unique_ptr<ServerCertificate::Fresh> ServerCertificate::changed(
		const TlsFiles &files) const
{
	if (sumsOf(files) == inUse)
		return nullptr;
	if (files.keyPassword.startsWith("file:") &&
	    !QFileInfo(files.keyPassword.mid(5)).isFile())
		throw ConfigError(pointer + "/key_password", QObject::tr(
			"'%1' is not a regular file").arg(
			files.keyPassword.mid(5)));
	return std::make_unique<Fresh>(make(files));
}

void ServerCertificate::apply(Fresh &fresh)
{
	listener(std::move(fresh.context));
	inUse = fresh.sums;
}

}
