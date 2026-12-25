/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2011 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#ifndef __PASSWD_H
#define __PASSWD_H

#include <QByteArray>
#include <QString>

/* Zero the bytes of a secret in place (BTD-74). A buffer shared with
 * another QByteArray or QString is detached first, so only this copy is
 * zeroed: whoever holds the other one must wipe it too */
void secretWipe(QByteArray &b);
void secretWipe(QString &s);
/* secretWipe() and clear() */
void secretCleanse(QByteArray &b);
void secretCleanse(QString &s);

/* A secret that owns its bytes (BTD-74): copies and assignments copy the
 * bytes instead of sharing the buffer, so cleanse() and the destructor
 * zero the bytes this Passwd used and not a copy that data() detached.
 * Whoever converts it to a plain QByteArray owns that copy. */
class Passwd: public QByteArray
{
	void assign(const char *data, qsizetype size);

  public:
	Passwd() = default;
	Passwd(const Passwd &other);
	Passwd(const QByteArray &other);
	Passwd(Passwd &&other) noexcept = default;
	/* zero the bytes, keep the size */
	void wipe();
	void cleanse();
	~Passwd();
	unsigned char *constUchar() const;
	Passwd &operator= (const Passwd &other);
	Passwd &operator= (Passwd &&other) noexcept;
	Passwd &operator= (const QByteArray &other);
	Passwd &operator= (const char *p);
};

/* The bytes of a password that is text: UTF-8, whatever source it comes
 * from (BTD-348) */
Passwd passwordBytes(const QString &text);

/* The bytes the versions before BTD-348 made of the same text in the GUI
 * and from pass: Latin-1, with a question mark for every character outside
 * it. Empty if pass is ASCII or no text: then there is only one form */
Passwd legacyPassword(const Passwd &pass);

/* Whether fits() accepts pass or, for what an older version has encrypted,
 * its legacy form; pass is the accepted form afterwards. Only to open what
 * exists: new secrets are never written with the legacy form of a text */
template <class Fits> bool fitPassword(Passwd &pass, Fits fits)
{
	if (fits(pass))
		return true;
	Passwd old = legacyPassword(pass);
	if (old.isEmpty() || !fits(old))
		return false;
	pass = old;
	return true;
}

/* Wipes a string with a secret, for example a pass: source, when the
 * scope ends */
class SecretGuard
{
	QString &str;

  public:
	explicit SecretGuard(QString &s) : str(s) { }
	~SecretGuard()
	{
		secretCleanse(str);
	}
	SecretGuard(const SecretGuard &) = delete;
	SecretGuard &operator=(const SecretGuard &) = delete;
};
#endif
