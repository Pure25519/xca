/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2012 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QByteArray>
#include <cstring>
#include <utility>
#include <openssl/crypto.h>
#if defined(Q_OS_WIN32)
#include <windows.h>
#endif
#include "Passwd.h"

void secretWipe(QByteArray &b)
{
	if (!b.isEmpty())
		OPENSSL_cleanse(b.data(), b.size());
}

void secretWipe(QString &s)
{
	if (!s.isEmpty())
		OPENSSL_cleanse(s.data(), s.size() * sizeof(QChar));
}

void secretCleanse(QByteArray &b)
{
	secretWipe(b);
	b.clear();
}

void secretCleanse(QString &s)
{
	secretWipe(s);
	s.clear();
}

Passwd::Passwd(const Passwd &other) : QByteArray()
{
	assign(other.constData(), other.size());
}

Passwd::Passwd(const QByteArray &other) : QByteArray()
{
	assign(other.constData(), other.size());
}

/* The bytes are copied into a buffer of its own: append() to an empty
 * array allocates, it never shares */
void Passwd::assign(const char *data, qsizetype size)
{
	cleanse();
	if (data && size > 0)
		append(data, size);
}

Passwd &Passwd::operator= (const Passwd &other)
{
	if (this != &other)
		assign(other.constData(), other.size());
	return *this;
}

Passwd &Passwd::operator= (Passwd &&other) noexcept
{
	if (this != &other) {
		cleanse();
		QByteArray::operator=(std::move(other));
	}
	return *this;
}

Passwd &Passwd::operator= (const QByteArray &other)
{
	if (other.constData() != constData())
		assign(other.constData(), other.size());
	return *this;
}

Passwd &Passwd::operator= (const char *p)
{
	if (p != constData())
		assign(p, p ? (qsizetype)strlen(p) : 0);
	return *this;
}

void Passwd::wipe()
{
	secretWipe(*this);
}

void Passwd::cleanse()
{
	secretCleanse(*this);
}

Passwd::~Passwd()
{
	Passwd::cleanse();
}
unsigned char *Passwd::constUchar() const
{
	return (unsigned char *)(size() ? constData() : "");
}

Passwd passwordBytes(const QString &text)
{
	QByteArray utf8 = text.toUtf8();
	Passwd pass(utf8);
	secretCleanse(utf8);
	return pass;
}

QList<Passwd> legacyPasswords(const Passwd &pass)
{
	QList<Passwd> forms;
	/* the "x": fromUtf8() drops a leading byte order mark */
	Passwd marked("x");
	marked.append(pass.constData(), pass.size());
	QString text = QString::fromUtf8(marked.constData(), marked.size());
	SecretGuard guard(text);
	QByteArray latin = text.toLatin1();
	/* bytes that are no UTF-8 do not come back the same */
	if (passwordBytes(text) != marked || latin == marked) {
		secretCleanse(latin);
		return forms;
	}
	Passwd old;
	old.append(latin.constData() + 1, latin.size() - 1);
	secretCleanse(latin);
	forms << old;
#if defined(Q_OS_WIN32)
	/* as the C runtime made the environment for getenv() */
	LPCWSTR wide = reinterpret_cast<LPCWSTR>(text.utf16()) + 1;
	int chars = int(text.size()) - 1;
	Passwd ansi;
	ansi.resize(WideCharToMultiByte(CP_ACP, 0, wide, chars,
				nullptr, 0, nullptr, nullptr));
	WideCharToMultiByte(CP_ACP, 0, wide, chars, ansi.data(),
				int(ansi.size()), nullptr, nullptr);
	if (!ansi.isEmpty() && ansi != old && ansi != pass)
		forms << ansi;
#endif
	return forms;
}
