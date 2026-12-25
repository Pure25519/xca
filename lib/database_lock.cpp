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
/* The mode that every version before BTD-346 made */
const mode_t oldMode = 0644;

/* Who may write the database may lock it, nobody else: flock() needs a
 * mere read access, so a lock file that everybody can read lets any local
 * user keep the server and the command line out (BTD-346). Owner, group
 * and mode follow the database; only the owner of the lock file and root
 * can change them, for the others it stays as it is. An existing mode is
 * only ever widened, except the old default. */
void shareLikeDatabase(int fd, const QByteArray &database, bool created)
{
	struct stat db, lock;
	if (::stat(database.constData(), &db) != 0 || ::fstat(fd, &lock) != 0)
		return;
	uid_t me = ::geteuid();
	if (me != 0 && me != lock.st_uid)
		return;
	mode_t now = lock.st_mode & 0777;
	bool fresh = created || now == oldMode;
	bool group = db.st_mode & S_IWGRP, all = db.st_mode & S_IWOTH;
	mode_t mode = 0600 | (group ? 0060 : 0) | (all ? 0006 : 0);
	if (!fresh && (now | mode) == now)
		return;

	bool owner = lock.st_uid == db.st_uid ||
		(fresh && ::fchown(fd, db.st_uid, gid_t(-1)) == 0);
	if (lock.st_gid != db.st_gid && (fresh || group) &&
	    ::fchown(fd, uid_t(-1), db.st_gid) != 0)
		group = false;
	/* made by somebody else who cannot hand it over (write access by
	 * an ACL or to the directory only): readable for all as before,
	 * rather than shutting out the owner of the database */
	if (!all && ((db.st_mode & S_IWGRP && !group) || (!owner && !group)))
		mode = oldMode;
	if (!fresh)
		mode |= now;
	if (mode != now && ::fchmod(fd, mode) != 0)
		qWarning() << "The mode of the database lock file stays"
			<< QString::number(now, 8);
}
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
	int err = 0;
	/* a few rounds: the file can be replaced between open and lock */
	for (int round = 0; ; round++) {
		bool created = false;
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
			created = fd >= 0;
			if (fd < 0 && err == EEXIST && round < 5)
				continue;
			/* no lock file and none can be made here: another
			 * uid could make one and hold it, so only a reader
			 * that cannot write the database goes on without
			 * a lock (BTD-315) */
			if (fd < 0 && mode == Shared &&
			    (err == EACCES || err == EPERM || err == EROFS) &&
			    ::access(dbPath.constData(), W_OK) != 0)
				return;
			if (fd < 0)
				refuse(QObject::tr("The lock file '%1' of the "
					"database '%2' cannot be created: %4. "
					"The server, the GUI and the command "
					"line need it to share the database. "
					"Make the directory '%3' writable for "
					"this user, or create '%1' once with "
					"read and write for the group of every "
					"user of the database (chmod 660)")
					.arg(lock, database,
					QFileInfo(lock).absolutePath(),
					systemError(err)));
		}
		/* the lock file of a database that this user cannot write
		 * is not readable either: reading goes on without a lock */
		if (fd < 0 && mode == Shared &&
		    (err == EACCES || err == EPERM) &&
		    ::access(dbPath.constData(), W_OK) != 0)
			return;
		struct stat locked, named;
		if (err == ELOOP || err == EMLINK || err == EISDIR ||
		    err == ENXIO ||
		    (fd >= 0 && ::fstat(fd, &locked) == 0 &&
		     (!S_ISREG(locked.st_mode) || locked.st_nlink > 1)))
			refuse(QObject::tr("The lock file '%1' of the database "
				"'%2' is a link or no regular file and is not "
				"used. Check who can write in the directory "
				"'%3', then delete it while no server, GUI or "
				"command line has the database open")
				.arg(lock, database,
				QFileInfo(lock).absolutePath()));
		if (fd < 0)
			refuse(QObject::tr("The lock file '%1' of the database "
				"'%2' cannot be opened: %3. Give it the owner, "
				"the group and the write permissions of the "
				"database (chmod 660 with a group of every "
				"user of the database)").arg(lock,
				database, systemError(err)));
		shareLikeDatabase(fd, dbPath, created);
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
				"user of the database (chmod 660 with a "
				"common group)").arg(lock, database,
				systemError(err)));
		}
		/* the path must still name the locked file: one deleted or
		 * replaced between open and lock is tried again */
		if (::fstat(fd, &locked) == 0 &&
		    ::lstat(path.constData(), &named) == 0 &&
		    locked.st_dev == named.st_dev &&
		    locked.st_ino == named.st_ino)
			break;
		::close(fd);
		fd = -1;
		if (round >= 5)
			refuse(QObject::tr("The lock file '%1' of the database "
				"'%2' keeps changing while it is locked")
				.arg(lock, database));
	}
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
