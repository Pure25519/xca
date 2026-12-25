/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2014 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include "func_base.h"
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/sha.h>
#include <openssl/asn1.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/x509_vfy.h>

#include <QDir>
#include <QStringList>
#include <QDebug>
#include <QRegularExpression>

#include "exception.h"

bool is_gui_app = false;

const QStringList getLibExtensions()
{
	return QStringList {
#if defined(Q_OS_WIN32)
		QString("*.dll"), QString("*.DLL"),
#elif defined(Q_OS_MACOS)
		QString("*.dylib"), QString("*.so"),
#else
		QString("*.so"),
#endif
	};
}

// Qt's open and save dialogs result in some undesirable quirks.
// This function makes sure that a filename has the user-selected extension.
QString getFullFilename(const QString & filename, const QString & selectedFilter)
{
	QString rv = filename.trimmed(), ext;
	auto match = QRegularExpression(".* \\( ?\\*(.[a-z]{1,3}) ?\\)")
					.match(selectedFilter);

	ext = match.captured(1);
	if (ext.isEmpty() || rv.endsWith(ext))
		return rv;

	return rv + ext;
}

QString compressFilename(const QString &filename, int maxlen)
{
	QString fn = filename;
	if (fn.length() >= maxlen) {
		fn.replace("\\", "/");
		int len, lastslash = fn.lastIndexOf('/');
		QString base = filename.mid(lastslash);
		len = maxlen - base.length() - 3;
		if (len < 0) {
			fn = "..." + base.right(maxlen -3);
		} else {
			fn = fn.left(len);
			lastslash = fn.lastIndexOf('/');
			fn = filename.left(lastslash + 1) + "..." + base;
		}
	}
	return nativeSeparator(fn);
}

QString asn1ToQString(const ASN1_STRING *str, bool quote)
{
	unsigned char *out = NULL;
	int len;
	QString utf8;

	len = ASN1_STRING_to_UTF8(&out, str);
	if (len != -1) {
		utf8 = QString::fromUtf8((const char*)out, len);
		OPENSSL_free(out);
	}
	if (quote)
		utf8.replace('\n', "\\n\\");
	return utf8;
}

/* returns an encoded ASN1 string from QString for a special nid*/
ASN1_STRING *QStringToAsn1(const QString s, int nid)
{
	QByteArray ba = s.toUtf8();
	const unsigned char *utf8 = (const unsigned char *)ba.constData();
	unsigned long global_mask = ASN1_STRING_get_default_mask();
	unsigned long mask = DIRSTRING_TYPE & global_mask;
	ASN1_STRING *out = NULL;
	ASN1_STRING_TABLE *tbl;

	tbl = ASN1_STRING_TABLE_get(nid);
	if (tbl) {
		mask = tbl->mask;
		if (!(tbl->flags & STABLE_NO_MASK))
			mask &= global_mask;
	}
	ASN1_mbstring_copy(&out, utf8, -1, MBSTRING_UTF8, mask);
	/* a character the attribute's string types cannot hold: both
	 * callers passed NULL on and the entry went missing (BTD-95) */
	if (!out)
		throwInvalidString(s, nid);
	return out;
}

void throwInvalidString(const QString &s, int nid)
{
	throw serviceError("invalid_string", QString("%1\n%2")
		.arg(QObject::tr("The value '%1' is not valid for %2.")
			.arg(s, OBJ_nid2ln(nid)), take_openssl_errors()));
}

const char *OBJ_ln2sn(const char *ln)
{
	return OBJ_nid2sn(OBJ_ln2nid(ln));
}

const char *OBJ_sn2ln(const char *sn)
{
	return OBJ_nid2ln(OBJ_sn2nid(sn));
}

const char *OBJ_obj2sn(ASN1_OBJECT *a)
{
	OBJ_obj2nid(a);
	openssl_error();
	return OBJ_nid2sn(OBJ_obj2nid(a));
}

QString OBJ_obj2QString(const ASN1_OBJECT *a, int no_name)
{
	/* the return value is the full length, whatever the buffer holds */
	int len = OBJ_obj2txt(nullptr, 0, a, no_name);
	openssl_error();
	if (len <= 0)
		return QString();
	QByteArray buf(len + 1, 0);
	OBJ_obj2txt(buf.data(), buf.size(), a, no_name);
	openssl_error();
	return QString::fromLatin1(buf.constData());
}

QString asn1TypeToQString(const ASN1_TYPE *t)
{
	switch (t->type) {
	case V_ASN1_UTF8STRING:
	case V_ASN1_PRINTABLESTRING:
	case V_ASN1_IA5STRING:
	case V_ASN1_T61STRING:
	case V_ASN1_BMPSTRING:
	case V_ASN1_UNIVERSALSTRING:
	case V_ASN1_VISIBLESTRING:
	case V_ASN1_NUMERICSTRING:
		return asn1ToQString(t->value.asn1_string);
	}
	QByteArray der = i2d_bytearray(I2D_VOID(i2d_ASN1_TYPE), t);
	return QString("#") + QString::fromLatin1(der.toHex()).toUpper();
}

namespace encodeFault
{
	bool bioWrites = false;
	bool i2d = false;
}

QByteArray i2d_bytearray(int(*i2d)(const void*, unsigned char **),
		const void *data)
{
	QByteArray ba;
	auto encode = [&](unsigned char **p) {
		return encodeFault::i2d ? -1 : i2d(data, p);
	};

	/* -1 (or 0) is an encoding error: never empty DER, whose hash
	 * would stand as a fingerprint (BTD-199) */
	int len = encode(NULL);
	if (len <= 0)
		throw serviceError("encoding_failed",
			QObject::tr("The DER encoding failed: %1")
			.arg(take_openssl_errors()));
	ba.resize(len);
	unsigned char *p = (unsigned char*)ba.data();
	int written = encode(&p);
	if (written != len)
		throw serviceError("encoding_failed",
			QObject::tr("The DER encoding wrote %1 of %2 bytes: %3")
			.arg(written).arg(len).arg(take_openssl_errors()));
	openssl_error();
	return ba;
}

void export_check(int ok, const char *encoder, const QString &what)
{
	if (ok > 0)
		return;
	throw serviceError("export_failed",
		QObject::tr("The export of %1 failed: %2: %3")
		.arg(what, encoder, take_openssl_errors()));
}

void export_write(QIODevice &file, const QByteArray &data,
		const QString &what)
{
	qint64 written = data.isEmpty() ? 0 : file.write(data);
	if (data.isEmpty() || written != data.size())
		throw serviceError("export_failed",
			QObject::tr("The export of %1 wrote %2 of %3 bytes")
			.arg(what).arg(written).arg(data.size()));
}

void *d2i_bytearray(void *(*d2i)(void *, unsigned char **, long),
		QByteArray &ba)
{
	unsigned char *p, *p1;
	void *ret;
	p = p1 = (unsigned char *)ba.constData();
	ret = d2i(NULL, &p1, ba.size());
	ba = ba.mid(p1-p);
	/* a failure keeps the queue: the caller names the reason with
	 * take_openssl_errors() (BTD-95) */
	if (ret)
		openssl_error();
	return ret;
}

static int __ecb(const char *st, size_t len, void *u)
{
	QByteArray *ba = (QByteArray *)u;
	ba->append(st, len);
	return 1;
}

void _openssl_error(const QString &txt, const char *file, int line)
{
	QString error;
	QByteArray ba;

	ERR_print_errors_cb(__ecb, &ba);
	if (!ba.isEmpty()) {
		fputs(CCHAR(QString("OpenSSL error (%1:%2) : %3\n").
			arg(file).arg(line).arg(QString::fromLatin1(ba))),
			stderr);
	}
	if (!error.isEmpty()) {
		if (!txt.isEmpty())
			error = txt + "\n" + error + "\n" +
				QString("(%1:%2)").arg(file).arg(line);
		throw errorEx(error);
	}
}

QString take_openssl_errors()
{
	QStringList reasons;
	const char *data;
	int flags;
	/* a buffer of our own: ERR_error_string(e, NULL) writes a static
	 * one, which threads would share (BTD-95) */
	char buf[256];
	while (unsigned long e = ERR_get_error_all(NULL, NULL, NULL,
						&data, &flags)) {
		ERR_error_string_n(e, buf, sizeof buf);
		QString reason = QString::fromLatin1(buf);
		if ((flags & ERR_TXT_STRING) && data && *data)
			reason += QString(" (%1)").arg(QString::fromUtf8(data));
		reasons << reason;
	}
	if (reasons.isEmpty())
		return QObject::tr("unknown OpenSSL error");
	return reasons.join("\n");
}

bool openssl_bool(const char *value, bool dflt)
{
	if (!value)
		return dflt;
	QString v(value);
	for (const char *on : { "yes", "true", "on" }) {
		if (v.compare(on, Qt::CaseInsensitive) == 0)
			return true;
	}
	for (const char *off : { "no", "false", "off" }) {
		if (v.compare(off, Qt::CaseInsensitive) == 0)
			return false;
	}
	if (v == "1")
		return true;
	if (v == "0")
		return false;
	return dflt;
}

bool _ign_openssl_error(const QString &txt, const char *file, int line)
{
	/* Ignored, but in the debug log: the text is taken like in
	 * take_openssl_errors(), with the data string, never through
	 * OpenSSL's static buffer that threads would share (BTD-209) */
	if (!ERR_peek_error())
		return false;
	QString errtxt = take_openssl_errors();
	qDebug().noquote() << QString("IGNORED (%1:%2)%3: %4").arg(file)
		.arg(line).arg(txt.isEmpty() ? QString() : " " + txt, errtxt);
	return true;
}

QString formatHash(const QByteArray &data, QString sep, int width)
{
	return QString(data.toHex()).toUpper()
			.replace(QRegularExpression(QString("(.{%1})(?=.)").arg(width)),
				 QString("\\1") + sep);
}

QByteArray Digest(const QByteArray &data, const EVP_MD *type)
{
	unsigned int n;
	unsigned char m[EVP_MAX_MD_SIZE];

	EVP_Digest(data.constData(), data.size(), m, &n, type, NULL);
	openssl_error();
	return QByteArray((char*)m, (int)n);
}

QString get_ossl_verify_error(int err)
{
	// https://docs.openssl.org/master/man3/X509_STORE_CTX_get_error/#error-codes
	static const QMap<int, const char*> ossl_verify_errors = {
		#define V_ERR(x) { x, #x },
		V_ERR(X509_V_OK)
		#include "openssl_v_err.c"
	};
	return ossl_verify_errors.value(err, "Unknown error");
}

QMap<int, QString> dn_translations;

void dn_translations_setup()
{
QMap<int, QString> D;
D[NID_countryName] = QObject::tr("Country code");
D[NID_stateOrProvinceName] = QObject::tr("State or Province");
D[NID_localityName] = QObject::tr("Locality");
D[NID_organizationName] = QObject::tr("Organisation");
D[NID_organizationalUnitName] = QObject::tr("Organisational unit");
D[NID_commonName] = QObject::tr("Common name");
D[NID_pkcs9_emailAddress] = QObject::tr("E-Mail address");
D[NID_serialNumber] = QObject::tr("Serial number");
D[NID_givenName] = QObject::tr("Given name");
D[NID_surname] = QObject::tr("Surname");
D[NID_title] = QObject::tr("Title");
D[NID_initials] = QObject::tr("Initials");
D[NID_description] = QObject::tr("Description");
D[NID_role] = QObject::tr("Role");
D[NID_pseudonym] = QObject::tr("Pseudonym");
D[NID_generationQualifier] = QObject::tr("Generation Qualifier");
D[NID_x500UniqueIdentifier] = QObject::tr("x500 Unique Identifier");
D[NID_name] = QObject::tr("Name");
D[NID_dnQualifier] = QObject::tr("DN Qualifier");
D[NID_pkcs9_unstructuredName] = QObject::tr("Unstructured name");
D[NID_pkcs9_challengePassword] = QObject::tr("Challenge password");

D[NID_basic_constraints] = QObject::tr("Basic Constraints");
D[NID_name_constraints] = QObject::tr("Name Constraints");
D[NID_subject_alt_name] = QObject::tr("Subject alternative name");
D[NID_issuer_alt_name] = QObject::tr("issuer alternative name");
D[NID_subject_key_identifier] = QObject::tr("Subject key identifier");
D[NID_authority_key_identifier] = QObject::tr("Authority key identifier");
D[NID_key_usage] = QObject::tr("Key usage");
D[NID_ext_key_usage] = QObject::tr("Extended key usage");
D[NID_crl_distribution_points] = QObject::tr("CRL distribution points");
D[NID_info_access] = QObject::tr("Authority information access");
D[NID_netscape_cert_type] = QObject::tr("Certificate type");
D[NID_netscape_base_url] = QObject::tr("Base URL");
D[NID_netscape_revocation_url] = QObject::tr("Revocation URL");
D[NID_netscape_ca_revocation_url] = QObject::tr("CA Revocation URL");
D[NID_netscape_renewal_url] = QObject::tr("Certificate renewal URL");
D[NID_netscape_ca_policy_url] = QObject::tr("CA policy URL");
D[NID_netscape_ssl_server_name] = QObject::tr("SSL server name");
D[NID_netscape_comment] = QObject::tr("Comment");

dn_translations = D;
}

QString appendXcaComment(QString current, QString msg)
{
	if (!current.endsWith("\n") && !current.isEmpty())
		current += "\n";
	return current + QString("(%1)\n").arg(msg);
}

QString toHexBlock(const QByteArray &ba)
{
	QByteArray hex;
	for(int i = 0; i < ba.size(); i += 16)
		hex += ba.mid(i, 16).toHex(':') + '\n';
	hex.chop(1);
	return QString::fromLatin1(hex);
}

bool confEscape(const QString &value, QString *escaped)
{
	static const QString special("\\\"'`#$");
	QString ret;

	for (int i = 0; i < value.size(); i++) {
		const QChar c = value.at(i);
		if (special.contains(c))
			ret += QString("\\") + c;
		else if (c == '\n')
			ret += "\\n";
		else if (c == '\r')
			ret += "\\r";
		else if (c == '\t')
			ret += "\\t";
		else if (c == '\b')
			ret += "\\b";
		else if (c.unicode() < 0x20)
			return false;
		/* the parser trims the ends of a value, escaped or not */
		else if (c == ' ' && (i == 0 || i == value.size() - 1))
			ret += "\" \"";
		else
			ret += c;
	}
	*escaped = ret;
	return true;
}

/* One logical line as OpenSSL's conf_def.c reads it */
static void checkConfLine(const QString &line, int number)
{
	static const QRegularExpression directive(
		"^\\s*(?:(?:\\\\.|[^\\\\\\s=\\[])*::)?\\.(include|pragma)");
	QRegularExpressionMatch m = directive.match(line);
	if (m.hasMatch())
		throw serviceError("invalid_extension", QObject::tr(
			"Line %1: the directive .%2 is not allowed in the "
			"advanced extensions").arg(number).arg(m.captured(1)));

	QChar quote;
	for (int i = 0; i < line.size(); i++) {
		const QChar c = line.at(i);
		if (c == '\\')
			i++;
		else if (!quote.isNull())
			quote = c == quote ? QChar() : quote;
		else if (c == '"' || c == '\'' || c == '`')
			quote = c;
		else if (c == '#')
			return;
		else if (c == '$')
			throw serviceError("invalid_extension", QObject::tr(
				"Line %1: variables such as $ENV::NAME are not "
				"expanded in the advanced extensions; a literal "
				"dollar sign is written \\$").arg(number));
	}
}

QByteArray confBytes(const QString &text, bool latin1)
{
	for (const QChar &c : text) {
		if (latin1 && c.unicode() > 0xff)
			throw serviceError("invalid_extension", QObject::tr(
				"The advanced extensions contain the character "
				"U+%1, which is not in Latin-1")
				.arg((uint)c.unicode(), 4, 16, QChar('0')));
	}
	QByteArray bytes = latin1 ? text.toLatin1() : text.toLocal8Bit();
	/* OpenSSL reads lines in chunks: a CR LF that a chunk splits ends
	 * the line differently. With LF only, what is checked here is what
	 * is parsed. */
	bytes.replace("\r\n", "\n");
	for (const char b : bytes) {
		const unsigned char c = b;
		/* a NUL ends a line early, a lone CR may end one */
		if (c < 0x20 && c != '\t' && c != '\n')
			throw serviceError("invalid_extension", QObject::tr(
				"The advanced extensions contain the control "
				"character 0x%1").arg((uint)c, 2, 16, QChar('0')));
	}
	QList<QByteArray> physical = bytes.split('\n');
	/* OpenSSL drops a UTF-8 byte order mark before the first line */
	if (physical.first().startsWith("\xef\xbb\xbf"))
		physical.first().remove(0, 3);
	QString line;
	int number = 0;
	for (const QByteArray &p : physical) {
		number++;
		const bool continuation = !line.isEmpty();
		line += QString::fromLatin1(p);
		const int n = line.size();
		/* a single backslash at the end joins the next line */
		const bool joins = n && line.at(n - 1) == '\\' &&
				(n == 1 || line.at(n - 2) != '\\');
		if (joins)
			line.chop(1);
		/* a continued line is also checked on its own: nothing
		 * hides behind a comment that ends in a backslash */
		if (continuation)
			checkConfLine(QString::fromLatin1(p), number);
		if (joins)
			continue;
		checkConfLine(line, number);
		line.clear();
	}
	checkConfLine(line, number);
	return bytes;
}
