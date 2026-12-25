/* vi: set sw=4 ts=4:
 *
 * The lock of a local database (BTD-154, BTD-302, BTD-303), see
 * database_lock.h.
 */

#include "database_lock.h"

#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMutex>
#include <QObject>
#include <QSet>
#include <QStringList>
#include <QSysInfo>
#include <QThread>

#include "exception.h"

#ifdef Q_OS_WIN
#include <string>
#include <windows.h>
#else
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(Q_OS_LINUX)
#include <sys/xattr.h>
#elif defined(Q_OS_MACOS)
#include <sys/acl.h>
#endif
#endif

namespace {

/* The lock files this process holds exclusive */
QMutex exclusiveMutex;
QSet<QString> exclusiveFiles;

QString systemError(int code)
{
#ifdef Q_OS_WIN
	return QString("Windows error %1").arg(code);
#else
	return QString::fromLocal8Bit(strerror(code));
#endif
}

#ifdef Q_OS_WIN
/* A byte far behind the hint: Windows byte-range locks are mandatory, a
 * lock on the hint itself would keep others from reading it */
const DWORD lockOffsetHigh = 0x40000000;
#else
/* Readable for all: what every version before BTD-346 made */
const mode_t commonMode = 0644;
/* How often and how long (ms) an open is tried again that another process
 * holds up for a moment */
const int retries = 10, retryMs = 20;

bool hasAcl(const QByteArray &file)
{
	return DatabaseLock::hasAcl(QFile::decodeName(file));
}

/* The write bits of the database as the mode of its lock file */
mode_t lockMode(const struct stat &db)
{
	return 0600 | (db.st_mode & S_IWGRP ? 0060 : 0) |
		(db.st_mode & S_IWOTH ? 0006 : 0);
}

/* A lock file that this process has just made (0600, O_EXCL): the owner
 * and group of the database and its write bits. If they cannot be set, or
 * an ACL says who may write the database, it is readable for all, so that
 * no user of the database is shut out. A database that does not exist yet
 * will be made by this user with 0600, as the file is. */
void shareLikeDatabase(int fd, const QByteArray &database)
{
	struct stat db, lock;
	if (::stat(database.constData(), &db) != 0 || ::fstat(fd, &lock) != 0)
		return;
	mode_t mode = lockMode(db);
	if (hasAcl(database) ||
	    ((db.st_uid != lock.st_uid || db.st_gid != lock.st_gid) &&
	     ::fchown(fd, db.st_uid, db.st_gid) != 0))
		mode = commonMode;
	if (::fchmod(fd, mode) != 0)
		qWarning() << "The database lock file stays readable for its "
			"owner only:" << systemError(errno);
}

/* A path as one word of a shell command */
QString quoted(QString path)
{
	return "'" + path.replace("'", "'\\''") + "'";
}

/* The commands that give an existing lock file the owner, group and mode
 * it would get as a new one */
QString repairCommand(const QString &lockFile, const QString &dbFile)
{
	struct stat db, lock;
	QByteArray database = QFile::encodeName(dbFile);
	if (::stat(database.constData(), &db) != 0)
		return QString();
	QString cmd;
	if (::lstat(QFile::encodeName(lockFile).constData(), &lock) != 0 ||
	    lock.st_uid != db.st_uid || lock.st_gid != db.st_gid)
		cmd = QString("chown %1:%2 %3 && ").arg(db.st_uid)
			.arg(db.st_gid).arg(quoted(lockFile));
#ifndef Q_OS_MACOS
	/* macOS has no such tools: there the mode has to do */
	if (hasAcl(database))
		return cmd + QString("getfacl -cp %1 | setfacl --set-file=- %2 "
			"&& chmod o= %2").arg(quoted(
			QFileInfo(dbFile).canonicalFilePath()),
			quoted(lockFile));
#endif
	return cmd + QString("chmod %1 %2")
		.arg(QString::number(lockMode(db), 8), quoted(lockFile));
}

/* Read access is enough to hold the lock and keep the server out: true if
 * somebody has it who may not write the database */
bool widerThanDatabase(const struct stat &lock, const QByteArray &database)
{
	struct stat db;
	if (::stat(database.constData(), &db) != 0)
		return false;
	if ((lock.st_mode & S_IROTH) && !(db.st_mode & S_IWOTH))
		return true;
	return (lock.st_mode & S_IRGRP) && !(db.st_mode & S_IWOTH) &&
		!hasAcl(database) &&
		(!(db.st_mode & S_IWGRP) || lock.st_gid != db.st_gid);
}

/* An existing database that this user may only read */
bool readOnlyUser(const QByteArray &database)
{
	return ::access(database.constData(), W_OK) != 0 &&
		(errno == EACCES || errno == EPERM || errno == EROFS);
}
#endif

}

bool DatabaseLock::hasAcl(const QString &file)
{
#if defined(Q_OS_LINUX)
	return ::getxattr(QFile::encodeName(file).constData(),
			"system.posix_acl_access", nullptr, 0) > 0;
#elif defined(Q_OS_MACOS)
	acl_t acl = ::acl_get_file(QFile::encodeName(file).constData(),
			ACL_TYPE_EXTENDED);
	if (acl)
		::acl_free(acl);
	return acl != nullptr;
#else
	(void)file;
	return false;
#endif
}

QString DatabaseLock::lockFileName(const QString &database)
{
	/* the canonical path: two paths to one database (a symlink) share
	 * one lock (BTD-315); a database that does not exist yet has none */
	QFileInfo info(database);
	QString path = info.exists() ? info.canonicalFilePath() :
		info.absoluteFilePath();
	return path + ".lock";
}

bool DatabaseLock::heldExclusive(const QString &database)
{
	QMutexLocker guard(&exclusiveMutex);
	return exclusiveFiles.contains(lockFileName(database));
}

DatabaseLock::DatabaseLock(const QString &db, Mode m)
	: database(db), mode(m)
{
	QString lock = lockFileName(database);
#ifdef Q_OS_WIN
	std::wstring path = QDir::toNativeSeparators(lock).toStdWString();
	DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
	HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
		share, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
	DWORD err = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
	if (h == INVALID_HANDLE_VALUE && mode == Shared &&
	    err == ERROR_ACCESS_DENIED) {
		h = CreateFileW(path.c_str(), GENERIC_READ, share, nullptr,
			OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
		err = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
		/* no lock file, and none can be made here: no server can
		 * hold one either */
		if (err == ERROR_FILE_NOT_FOUND)
			return;
	}
	if (h == INVALID_HANDLE_VALUE)
		refuse(QObject::tr("The lock file '%1' of the database '%2' "
			"cannot be opened: %3").arg(lock, database,
			systemError(int(err))));
	handle = h;
	OVERLAPPED ov{};
	ov.OffsetHigh = lockOffsetHigh;
	DWORD flags = LOCKFILE_FAIL_IMMEDIATELY |
		(mode == Exclusive ? LOCKFILE_EXCLUSIVE_LOCK : 0);
	if (!LockFileEx(h, flags, 0, 1, 0, &ov)) {
		err = GetLastError();
		if (err == ERROR_LOCK_VIOLATION || err == ERROR_IO_PENDING)
			refuse(inUse(), "database_in_use");
		refuse(QObject::tr("The lock file '%1' of the database '%2' "
			"cannot be locked: %3").arg(lock, database,
			systemError(int(err))));
	}
#else
	QByteArray path = QFile::encodeName(lock);
	/* absolute, but not canonical: the same file */
	QByteArray dbPath = QFile::encodeName(
		QFileInfo(database).absoluteFilePath());
	/* never through a symlink, and no wait at the open of a FIFO: who
	 * may write in the directory chooses what is at the path, and the
	 * file is emptied below (BTD-346) */
	const int flags = O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
	struct stat locked, named;
	int err = 0, waits = 0;
	auto linkRefused = [&]() {
		refuse(QObject::tr("The lock file '%1' of the database "
			"'%2' is a link or no regular file and is not "
			"used. Check who can write in the directory "
			"'%3', then delete it while no server, GUI or "
			"command line has the database open")
			.arg(lock, database, QFileInfo(lock).absolutePath()));
	};
	/* a few rounds: the file can be replaced between open and lock */
	for (int round = 0; ; round++) {
		/* flock() works on a read-only descriptor, so a lock file
		 * of another uid can be locked as long as it is readable;
		 * only the hint needs write access (BTD-315) */
		fd = ::open(path.constData(), O_RDWR | flags);
		err = fd < 0 ? errno : 0;
		if (fd < 0 && (err == EACCES || err == EPERM || err == EROFS)) {
			fd = ::open(path.constData(), O_RDONLY | flags);
			err = fd < 0 ? errno : 0;
		}
		if (fd < 0 && err == ENOENT) {
			fd = ::open(path.constData(),
				O_RDWR | O_CREAT | O_EXCL | flags, 0600);
			err = fd < 0 ? errno : 0;
			if (fd < 0 && err == EEXIST && round < 5)
				continue;
			/* never an existing file, not even as root */
			if (fd >= 0)
				shareLikeDatabase(fd, dbPath);
			/* no lock file and none can be made here: another
			 * uid could make one and hold it, so only a reader
			 * that cannot write the database goes on without
			 * a lock (BTD-315) */
			if (fd < 0 && mode == Shared &&
			    (err == EACCES || err == EPERM || err == EROFS) &&
			    readOnlyUser(dbPath))
				return;
			if (fd < 0)
				refuse(QObject::tr("The lock file '%1' of the "
					"database '%2' cannot be created: %4. "
					"The server, the GUI and the command "
					"line need it to share the database. "
					"Make the directory '%3' writable for "
					"this user, or let its owner open the "
					"database once")
					.arg(lock, database,
					QFileInfo(lock).absolutePath(),
					systemError(err)));
		}
		/* the lock file of a database that this user cannot write
		 * is not readable either: reading goes on without a lock */
		if (fd < 0 && mode == Shared &&
		    (err == EACCES || err == EPERM) && readOnlyUser(dbPath))
			return;
		/* another user has just made the file and not yet given it
		 * its owner and mode, or (EWOULDBLOCK, from O_NONBLOCK) the
		 * kernel takes back a lease of a network client */
		if (fd < 0 && (err == EACCES || err == EPERM ||
			       err == EWOULDBLOCK) && waits < retries) {
			waits++;
			round--;
			QThread::msleep(retryMs);
			continue;
		}
		if (err == ELOOP || err == EMLINK || err == EISDIR ||
		    err == ENXIO ||
		    (fd >= 0 && ::fstat(fd, &locked) == 0 &&
		     (!S_ISREG(locked.st_mode) || locked.st_nlink > 1)))
			linkRefused();
		if (fd < 0) {
			QString fix = repairCommand(lock, database);
			refuse(QObject::tr("The lock file '%1' of the database "
				"'%2' cannot be opened: %3.").arg(lock,
				database, systemError(err)) +
				(err != EACCES && err != EPERM ? QString() :
				 fix.isEmpty() ? QObject::tr(" The database does "
				"not exist: delete the lock file if it is a "
				"left-over") : QObject::tr(" Its owner or root "
				"gives it the permissions of the database: %1")
				.arg(fix)));
		}
		if (::flock(fd, (mode == Exclusive ? LOCK_EX : LOCK_SH) |
				LOCK_NB) != 0) {
			err = errno;
			if (err == EWOULDBLOCK)
				refuse(inUse(), "database_in_use");
			/* NFS emulates flock() with byte-range locks, which
			 * need a writable descriptor for an exclusive lock */
			refuse(QObject::tr("The lock file '%1' of the "
				"database '%2' cannot be locked: %3. On NFS "
				"the lock file must be writable for every "
				"user of the database").arg(lock, database,
				systemError(err)));
		}
		/* the path must still name the locked file: one deleted or
		 * replaced between open and lock is tried again */
		if (::fstat(fd, &locked) == 0 &&
		    ::lstat(path.constData(), &named) == 0 &&
		    locked.st_dev == named.st_dev &&
		    locked.st_ino == named.st_ino) {
			/* the path as it is now, under the lock */
			if (named.st_nlink > 1)
				linkRefused();
			break;
		}
		::close(fd);
		fd = -1;
		if (round >= 5)
			refuse(QObject::tr("The lock file '%1' of the database "
				"'%2' keeps changing while it is locked")
				.arg(lock, database));
	}
	/* The file is emptied below. One with other content was renamed to
	 * this name; zeros are a hint that a power loss cut off. */
	if (locked.st_size > 0 && holderHint().isEmpty()) {
		char buf[512];
		ssize_t n = ::pread(fd, buf, sizeof(buf), 0);
		if (locked.st_size > ssize_t(sizeof(buf)) || n < 0 ||
		    QByteArray(buf, n).count('\0') != n)
			refuse(QObject::tr("The lock file '%1' of the database "
				"'%2' has the content of another file and is "
				"not used. Check who can write in the directory "
				"'%3', then move it away while no server, GUI "
				"or command line has the database open")
				.arg(lock, database,
				QFileInfo(lock).absolutePath()));
	}
	if (widerThanDatabase(locked, dbPath))
		qWarning().noquote() << QObject::tr("The lock file '%1' can be "
			"held by users who may not write the database, which "
			"keeps xca-server from starting. Its owner or root "
			"changes that once: %2")
			.arg(lock, repairCommand(lock, database));
#endif
	if (mode == Exclusive) {
		writeHint();
		QMutexLocker guard(&exclusiveMutex);
		exclusiveFiles.insert(lock);
	} else {
		/* no exclusive holder now: a hint is one of a server that
		 * is gone */
		clearHint();
	}
}

DatabaseLock::~DatabaseLock()
{
	if (mode == Exclusive) {
		clearHint();
		QMutexLocker guard(&exclusiveMutex);
		exclusiveFiles.remove(lockFileName(database));
	}
	release();
}

void DatabaseLock::release()
{
#ifdef Q_OS_WIN
	if (handle) {
		OVERLAPPED ov{};
		ov.OffsetHigh = lockOffsetHigh;
		UnlockFileEx(handle, 0, 1, 0, &ov);
		CloseHandle(handle);
		handle = nullptr;
	}
#else
	if (fd >= 0) {
		::close(fd);
		fd = -1;
	}
#endif
}

void DatabaseLock::refuse(const QString &detail, const char *code)
{
	release();
	throw serviceError(code, detail);
}

QString DatabaseLock::inUse() const
{
	QString lock = lockFileName(database);
	QString holder = holderHint();
	if (mode == Shared || !holder.isEmpty())
		return QObject::tr("The database '%1' is in use by xca-server: "
			"the lock file '%2' is held by another process%3. Stop "
			"the server or use its REST interface.")
			.arg(database, lock, holder);
	return QObject::tr("The database '%1' is open in another process "
		"(the GUI or the command line): the lock file '%2' is held. "
		"Close the database there before xca-server starts.")
		.arg(database, lock);
}

void DatabaseLock::writeHint()
{
	QByteArray hint = QString("%1\n%2\n%3\n")
		.arg(QCoreApplication::applicationPid())
		.arg(QCoreApplication::applicationName())
		.arg(QSysInfo::machineHostName()).toUtf8();
#ifdef Q_OS_WIN
	DWORD written = 0;
	if (SetFilePointer(handle, 0, nullptr, FILE_BEGIN) !=
			INVALID_SET_FILE_POINTER && SetEndOfFile(handle))
		WriteFile(handle, hint.constData(), DWORD(hint.size()),
			&written, nullptr);
#else
	if (fd >= 0 && ::ftruncate(fd, 0) == 0) {
		ssize_t written = ::pwrite(fd, hint.constData(),
			size_t(hint.size()), 0);
		Q_UNUSED(written);
	}
#endif
}

void DatabaseLock::clearHint()
{
	/* best effort: a read-only lock file keeps its hint */
#ifdef Q_OS_WIN
	if (handle && SetFilePointer(handle, 0, nullptr, FILE_BEGIN) !=
			INVALID_SET_FILE_POINTER)
		SetEndOfFile(handle);
#else
	if (fd >= 0) {
		int cleared = ::ftruncate(fd, 0);
		Q_UNUSED(cleared);
	}
#endif
}

QString DatabaseLock::holderHint() const
{
	char buf[512];
	qint64 n = 0;
#ifdef Q_OS_WIN
	DWORD got = 0;
	OVERLAPPED ov{};
	if (handle && ReadFile(handle, buf, sizeof(buf), &got, &ov))
		n = got;
#else
	if (fd >= 0)
		n = ::pread(fd, buf, sizeof(buf), 0);
#endif
	if (n <= 0)
		return QString();
	QStringList l = QString::fromUtf8(buf, int(n)).split('\n');
	bool ok = false;
	qint64 pid = l.value(0).toLongLong(&ok);
	if (!ok || l.size() < 3)
		return QString();
	return QObject::tr(" (process %1 '%2' on %3)").arg(pid)
		.arg(l.value(1)).arg(l.value(2));
}
