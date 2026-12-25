/* vi: set sw=4 ts=4:
 *
 * The accepted PKCS#11 libraries (BTD-370), see pkcs11_accept.h
 */

#include "pkcs11_accept.h"
#include "exception.h"
#include "func.h"
#include "staged_file.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStandardPaths>

#if !defined(Q_OS_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

QString AcceptedLibraries::fileName()
{
	/* Not getUserSettingsDir(): it keeps the directory of its first call,
	 * which the GUI makes before the application name is set, so the GUI
	 * and the command line would have a list each */
	QString dir = QStandardPaths::writableLocation(
				QStandardPaths::AppDataLocation);
#if defined(Q_OS_WIN32)
	if (portable_app())
		dir = getUserSettingsDir();
#endif
	return dir.isEmpty() ? QString() : dir + "/pkcs11-libraries.json";
}

QString AcceptedLibraries::canonical(const QString &name)
{
	QString path = QDir::fromNativeSeparators(name);

	/* the portable application stores paths below its own directory
	 * without it (relativePath()) */
	if (portable_app() && !path.isEmpty() && QDir::isRelativePath(path))
		path.prepend(getHomeDir() + "/");
	/* ":" starts a Qt resource, which counts as absolute. The file
	 * functions would end the name at a NUL character. */
	if (!QDir::isAbsolutePath(path) || path.startsWith(":") ||
	    path.contains(QChar(0)))
		throw serviceError("token_library_refused", QObject::tr(
			"The PKCS#11 library '%1' is not loaded: only absolute "
			"paths are accepted").arg(shortened(name)));
#if defined(Q_OS_WIN32)
	/* a network share is not contacted before the user accepted it */
	if (path.startsWith("//"))
		return QDir::cleanPath(path);
#endif
	path = QFileInfo(path).canonicalFilePath();
	if (path.isEmpty() || !QFileInfo(path).isFile())
		throw serviceError("token_library_missing", QObject::tr(
			"The PKCS#11 library '%1' does not exist")
			.arg(shortened(name)));
#if !defined(Q_OS_WIN32)
	/* dlopen() replaces $ORIGIN, $LIB and $PLATFORM in a path */
	if (path.contains('$'))
		throw serviceError("token_library_refused", QObject::tr(
			"The PKCS#11 library '%1' is not loaded: its path "
			"contains a '$'").arg(shortened(path)));
#endif
	return path;
}

/* An unreadable list accepts nothing. The same for one that another user
 * owns or may write. */
QStringList AcceptedLibraries::read(bool *usable)
{
	QStringList libs;
	QFile f(fileName());

	if (usable)
		*usable = !f.exists();
	if (f.fileName().isEmpty() || !f.open(QIODevice::ReadOnly))
		return libs;
#if !defined(Q_OS_WIN32)
	struct stat st;
	if (fstat(f.handle(), &st) || !S_ISREG(st.st_mode) ||
	    st.st_uid != geteuid() || (st.st_mode & (S_IWGRP | S_IWOTH))) {
		qWarning().noquote() << "Ignored, another user can write it:"
				<< f.fileName();
		return libs;
	}
#endif
	QJsonObject o = QJsonDocument::fromJson(f.readAll()).object();
	if (o["version"].toInt() != 1)
		return libs;
	if (usable)
		*usable = true;
	for (const QJsonValue &v : o["libraries"].toArray()) {
		if (v.isString())
			libs << v.toString();
	}
	return libs;
}

bool AcceptedLibraries::contains(const QString &path)
{
	return !path.isEmpty() && read().contains(path);
}

void AcceptedLibraries::add(const QString &path)
{
	bool usable;
	QStringList libs = read(&usable);
	QString file = fileName();

	if (path.isEmpty() || libs.contains(path))
		return;
	if (file.isEmpty())
		throw serviceError("write_failed", QObject::tr(
			"There is no settings directory to store the accepted "
			"PKCS#11 library in"));
	if (!usable)
		throw serviceError("write_failed", QObject::tr(
			"The list of accepted PKCS#11 libraries '%1' is damaged, "
			"or another user owns it or can write it. Correct or "
			"remove it").arg(file));
	bool isNew = !QFile::exists(file);
	libs << path;
	QDir().mkpath(QFileInfo(file).path());
	/* no secret: a secret file is refused on a volume without access
	 * rights or with fixed ones (portable application, CIFS). read()
	 * checks that nobody else can write it. */
	StagedFile::writeFile(file, QJsonDocument(QJsonObject {
			{ "version", 1 },
			{ "libraries", QJsonArray::fromStringList(libs) },
		}).toJson(), false, true);
	/* fixed modes that let others write: read() ignores the list */
	if (!contains(path)) {
		if (isNew)
			QFile::remove(file);
		throw serviceError("write_failed", QObject::tr(
			"The PKCS#11 library is not accepted: other users can "
			"write files in the directory of '%1'").arg(file));
	}
}

QString AcceptedLibraries::printable(const QString &path)
{
	QString s;

	for (const QChar &c : path) {
		if (c.isPrint() && (!c.isSpace() || c == ' '))
			s += c;
		else
			s += QString("\\u%1").arg((uint)c.unicode(), 4, 16,
						QChar('0'));
	}
	return s;
}

QString AcceptedLibraries::shortened(const QString &path)
{
	const int half = 100;
	QString s = printable(path);

	return s.size() <= 2 * half ? s :
		s.left(half) + QChar(0x2026) + s.right(half);
}
