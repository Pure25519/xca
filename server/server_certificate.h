/* vi: set sw=4 ts=4:
 *
 * The certificate and key of a TLS listener of xca-server (BTD-357), REST or
 * EST. A reload replaces them without a restart when the content of one of
 * the two files has changed: new connections get the new certificate, those
 * that are open keep theirs.
 *
 * Unchanged files change nothing, and the password of the key is not read
 * again: its source may be gone by now, or give it only once. For changed ones
 * it is read from a variable or a regular file only, because anything else,
 * such as a FIFO, could block the DB worker. A variable cannot change in a
 * running process, so a key with a new password needs "file:" or a restart.
 */

#ifndef __XCA_SERVER_SERVER_CERTIFICATE_H
#define __XCA_SERVER_SERVER_CERTIFICATE_H

#include <functional>
#include <memory>

#include <QByteArray>
#include <QString>

#include "config.h"
#include "connections.h"

class Passwd;

namespace xcaserver {

class ServerCertificate
{
  public:
	/* sets up a context with the files, as setupTls() (tls.h) */
	using Setup = std::function<bool(SSL_CTX *, const TlsFiles &,
		const Passwd &, QString *pointer, QString *message)>;
	/* A context that is ready for the listener */
	class Fresh
	{
	  public:
		TlsContext context{};
		QByteArray sums{};
	};

	ServerCertificate(Listener listener, const QString &pointer,
			Setup setup);

	const QString name;

	/* At the start, before any thread. Throws ConfigError */
	TlsContext load(const TlsFiles &files);
	/* The listener that apply() gives a new context; set before it runs */
	void setListener(std::function<bool(TlsContext)> setContext);

	/* On the DB worker. A new context if a file has changed, else nullptr;
	 * throws ConfigError. Nothing is replaced before apply() */
	std::unique_ptr<Fresh> changed(const TlsFiles &files) const;
	void apply(Fresh &fresh);

  private:
	QByteArray sumsOf(const TlsFiles &files) const;
	Fresh make(const TlsFiles &files) const;

	const QString pointer;
	const Setup setup;
	std::function<bool(TlsContext)> listener{};
	/* SHA-256 of the two files in use; after the start only on the worker */
	QByteArray inUse{};
};

}

#endif
