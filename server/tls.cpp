/* vi: set sw=4 ts=4:
 *
 * The TLS context of xca-server (BTD-155), see tls.h.
 */

#include "tls.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <mutex>
#include <set>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <QObject>
#include <QStringList>

#include "lib/json_report.h"
#include "lib/Passwd.h"

#include "config.h"

namespace xcaserver {

namespace {

/* What the server keeps per connection, with the SSL object */
class ConnState
{
  public:
	std::set<std::string> logged{};
	QString verifyError{};
	int verifyCode{};
	QString subject{};
	QString issuer{};
	/* asked at the start: a client that is gone has none any more */
	QString peer{};
	/* the handshake has ended: refused, or completed */
	bool ended{};
};

int connIndex = -1;
std::function<void(const HandshakeRefusal &)> refusalHook;

/* The CRL snapshot of the handshakes (BTD-313) */
std::mutex crlMutex;
std::shared_ptr<const ClientCrls> crlSnapshot;

/* OpenSSL's verification of a chain with crls for every certificate of it
 * (BTD-313) */
bool verifyWith(X509_STORE_CTX *x, const ClientCrls *crls)
{
	STACK_OF(X509_CRL) *none = nullptr;
	STACK_OF(X509_CRL) *stack = crls ? crls->crls : nullptr;
	/* no CRLs: an empty list, so the check fails with crl_missing */
	if (!stack)
		stack = none = sk_X509_CRL_new_null();
	X509_STORE_CTX_set0_crls(x, stack);
	X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(x),
			X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);
	int ok = X509_verify_cert(x);
	X509_STORE_CTX_set0_crls(x, nullptr);
	sk_X509_CRL_free(none);
	return ok > 0;
}

/* What OpenSSL lets pass in a verified chain. It checks no CRL for a
 * self-signed certificate, so a client certificate that is itself in
 * tls.client_ca could never be revoked. And for a certificate it also takes
 * the CRL of another CA in the chain with the name of the issuer if that fits
 * better than the one of the issuer itself, which may have expired: the CRL
 * of the issuer's own key decides, and it must be in force now. The loader
 * refuses the CRLs known to lose that choice; the lookup here does not rely
 * on it */
int chainError(X509_STORE_CTX *x, const ClientCrls *crls)
{
	X509 *leaf = X509_STORE_CTX_get0_cert(x);
	if (!leaf || (X509_get_extension_flags(leaf) & EXFLAG_SS))
		return X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT;
	STACK_OF(X509) *chain = X509_STORE_CTX_get0_chain(x);
	const time_t now = std::time(nullptr);
	for (int i = 1; i < sk_X509_num(chain); i++) {
		const ClientCrls::Issuer *issuer = crls ?
			crls->issuer(sk_X509_value(chain, i)) : nullptr;
		if (!issuer)
			return X509_V_ERR_UNABLE_TO_GET_CRL;
		if (now < issuer->starts)
			return X509_V_ERR_CRL_NOT_YET_VALID;
		if (now >= issuer->expires)
			return X509_V_ERR_CRL_HAS_EXPIRED;
		X509_REVOKED *entry = nullptr;
		if (X509_CRL_get0_by_cert(issuer->crl, &entry,
				sk_X509_value(chain, i - 1)))
			return X509_V_ERR_CERT_REVOKED;
	}
	return X509_V_OK;
}

/* The verification of a client certificate */
bool verifyClient(X509_STORE_CTX *x, const ClientCrls *crls)
{
	if (!verifyWith(x, crls))
		return false;
	int code = chainError(x, crls);
	if (code == X509_V_OK)
		return true;
	X509_STORE_CTX_set_error(x, code);
	/* the callback keeps the reason for auth.denied */
	X509_STORE_CTX_verify_cb cb = X509_STORE_CTX_get_verify_cb(x);
	if (cb)
		cb(0, x);
	return false;
}

/* The verification of a handshake; the snapshot stays alive until it is
 * done */
int verifyHandshake(X509_STORE_CTX *x, void *)
{
	return verifyClient(x, clientCrls().get()) ? 1 : 0;
}

QString isoTime(const ASN1_TIME *t)
{
	struct tm tm {};
	if (!t || ASN1_TIME_to_tm(t, &tm) != 1)
		return QString();
	char buf[32];
	std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
	return QString::fromLatin1(buf);
}

/* Whether reading a PEM file ended at its end, not at data that cannot be
 * read; clears the error queue */
bool endOfPem()
{
	unsigned long err = ERR_peek_last_error();
	ERR_clear_error();
	return !err || ERR_GET_REASON(err) == PEM_R_NO_START_LINE;
}

/* Why no handshake can use crl, whatever the certificate; empty if one
 * can. OpenSSL would load it and then refuse every client. *distPoint: it
 * is only for certificates that name its distribution point */
QString unusable(const X509_CRL *crl, bool *distPoint)
{
	for (int i = 0; i < X509_CRL_get_ext_count(crl); i++) {
		const X509_EXTENSION *ext = X509_CRL_get_ext(crl, i);
		int nid = OBJ_obj2nid(X509_EXTENSION_get_object(ext));
		if (nid == NID_delta_crl)
			return QObject::tr("is a delta CRL");
		if (nid == NID_issuing_distribution_point) {
			auto *idp = static_cast<ISSUING_DIST_POINT *>(
				X509V3_EXT_d2i(ext));
			bool readable = idp;
			bool part = idp && (idp->onlyuser > 0 ||
				idp->onlyCA > 0 || idp->onlyattr > 0 ||
				idp->indirectCRL > 0 || idp->onlysomereasons);
			*distPoint = idp && idp->distpoint;
			bool empty = readable && !part && !*distPoint;
			ISSUING_DIST_POINT_free(idp);
			if (!readable)
				return QObject::tr("has an issuing distribution "
					"point that cannot be read");
			if (part)
				return QObject::tr("covers only a part of the "
					"certificates of its CA (issuing "
					"distribution point)");
			if (empty)
				return QObject::tr("has an empty issuing "
					"distribution point");
		} else if (nid != NID_authority_key_identifier &&
				X509_EXTENSION_get_critical(ext)) {
			return QObject::tr("has an unknown critical extension");
		}
	}
	STACK_OF(X509_REVOKED) *revoked = X509_CRL_get_REVOKED(
					const_cast<X509_CRL *>(crl));
	for (int i = 0; i < sk_X509_REVOKED_num(revoked); i++) {
		const X509_REVOKED *r = sk_X509_REVOKED_value(revoked, i);
		if (X509_REVOKED_get_ext_by_critical(r, 1, -1) >= 0)
			return QObject::tr("has an entry with an unknown "
				"critical extension");
	}
	return QString();
}

/* The form RFC 5280 demands, UTC with seconds: OpenSSL refuses any other
 * one in a verification, but compares it here */
bool strictTime(const ASN1_TIME *t)
{
	size_t len = ASN1_STRING_get_length(t);
	return len == (ASN1_STRING_type(t) == V_ASN1_UTCTIME ? 13 : 15) &&
		ASN1_STRING_get0_data(t)[len - 1] == 'Z';
}

/* Keeps the first CRL error of a verification and goes on: a revoked
 * client CA is a valid statement of a CRL, what else is wrong with a CA
 * certificate is no matter of the CRLs, and loadClientCrls() has decided
 * about an expired CRL */
int crlErrorCallback(int ok, X509_STORE_CTX *x)
{
	int *first = static_cast<int *>(X509_STORE_CTX_get_app_data(x));
	int code = X509_STORE_CTX_get_error(x);
	if (!ok && *first == X509_V_OK && code != X509_V_ERR_CERT_REVOKED &&
	    code != X509_V_ERR_CRL_HAS_EXPIRED && !revocationReason(code).isEmpty())
		*first = code;
	return 1;
}

/* Lets OpenSSL check the client CAs with the CRLs: the error of a CRL that
 * it does not accept for them, with the CA in *ca */
int checkCas(const ClientCas &cas, const ClientCrls &crls, X509 **ca)
{
	int first = X509_V_ERR_OUT_OF_MEM;
	X509_STORE *store = X509_STORE_new();
	bool ok = store;
	for (X509 *c : cas.certs)
		ok = ok && X509_STORE_add_cert(store, c) == 1;
	for (X509 *c : cas.certs) {
		X509_STORE_CTX *x = ok ? X509_STORE_CTX_new() : nullptr;
		*ca = c;
		if (x && X509_STORE_CTX_init(x, store, c, nullptr) == 1) {
			first = X509_V_OK;
			X509_STORE_CTX_set_app_data(x, &first);
			X509_STORE_CTX_set_verify_cb(x, crlErrorCallback);
			verifyWith(x, &crls);
		} else {
			first = X509_V_ERR_OUT_OF_MEM;
		}
		X509_STORE_CTX_free(x);
		if (first != X509_V_OK)
			break;
	}
	X509_STORE_free(store);
	ERR_clear_error();
	return first;
}

void freeConnState(void *, void *ptr, CRYPTO_EX_DATA *, int, long, void *)
{
	delete static_cast<ConnState *>(ptr);
}

/* Only the connection's thread uses its state */
ConnState *state(const SSL *ssl)
{
	if (connIndex < 0)
		return nullptr;
	auto *st = static_cast<ConnState *>(SSL_get_ex_data(ssl, connIndex));
	if (!st) {
		st = new ConnState();
		if (!SSL_set_ex_data(const_cast<SSL *>(ssl), connIndex, st)) {
			delete st;
			return nullptr;
		}
	}
	return st;
}

int passwordCallback(char *buf, int size, int, void *userdata)
{
	const Passwd *pw = static_cast<const Passwd *>(userdata);
	if (!pw || pw->isEmpty() || pw->size() > size)
		return 0;
	std::memcpy(buf, pw->constData(), size_t(pw->size()));
	return int(pw->size());
}

/* Keeps why a client certificate was refused, for the alert */
int verifyCallback(int ok, X509_STORE_CTX *x)
{
	if (ok)
		return ok;
	SSL *ssl = static_cast<SSL *>(X509_STORE_CTX_get_ex_data(x,
				SSL_get_ex_data_X509_STORE_CTX_idx()));
	ConnState *st = ssl ? state(ssl) : nullptr;
	if (st && st->verifyError.isEmpty()) {
		st->verifyCode = X509_STORE_CTX_get_error(x);
		st->verifyError = QString::fromUtf8(
			X509_verify_cert_error_string(st->verifyCode));
		X509 *leaf = X509_STORE_CTX_get0_cert(x);
		if (leaf) {
			st->subject = rfc4514(X509_get_subject_name(leaf));
			st->issuer = rfc4514(X509_get_issuer_name(leaf));
		}
	}
	return ok;
}

/* EST: whether a client certificate counts is not decided here. Without
 * X509_verify_cert(), which would check the chain of a client that has not
 * proved its key yet */
int acceptAnyClient(X509_STORE_CTX *, void *)
{
	return 1;
}

/* A fatal alert during the handshake, sent or received (SSL_CB_WRITE_ALERT
 * and SSL_CB_READ_ALERT share a bit): refused */
void handshakeInfo(Listener listener, const SSL *ssl, int where, int ret)
{
	ConnState *st = state(ssl);
	if (!st || st->ended)
		return;
	/* SSL_is_init_finished() does not tell: it is false again after an
	 * error, for example when the client closes without close_notify */
	if (where & SSL_CB_HANDSHAKE_START) {
		st->peer = peerAddress(ssl);
		return;
	}
	if (where & SSL_CB_HANDSHAKE_DONE) {
		st->ended = true;
		return;
	}
	if (!(where & SSL_CB_WRITE_ALERT) ||
	    std::strcmp(SSL_alert_type_string(ret), "F") != 0)
		return;
	st->ended = true;
	HandshakeRefusal r;
	r.listener = listener;
	r.peer = st->peer;
	r.alert = QString::fromUtf8(SSL_alert_desc_string_long(ret));
	r.verifyError = st->verifyError;
	r.reason = revocationReason(st->verifyCode);
	r.subject = st->subject;
	r.issuer = st->issuer;
	if (refusalHook)
		refusalHook(r);
}

void infoCallback(const SSL *ssl, int where, int ret)
{
	handshakeInfo(Listener::rest, ssl, where, ret);
}

void infoCallbackEst(const SSL *ssl, int where, int ret)
{
	handshakeInfo(Listener::est, ssl, where, ret);
}

bool failed(QString *pointer, QString *message, const QString &p,
		const QString &m)
{
	*pointer = p;
	*message = m;
	ERR_clear_error();
	return false;
}

/* What both TLS listeners have: the versions, the certificate chain and the
 * key, no resumption; base is the JSON pointer of their tls */
bool setupServerTls(SSL_CTX *ctx, const QString &base, const QString &certFile,
		const QString &keyFile, const Passwd &keyPassword,
		QString *pointer, QString *message)
{
	if (connIndex < 0)
		connIndex = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr,
						freeConnState);
	if (connIndex < 0)
		return failed(pointer, message, base, QObject::tr(
			"no index for the connection state"));
	/* explicit, whatever the library's default is */
	if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1)
		return failed(pointer, message, base, QObject::tr(
			"TLS 1.2 cannot be set as the minimum version"));
	/* never a prompt: no password, no key */
	SSL_CTX_set_default_passwd_cb(ctx, passwordCallback);
	SSL_CTX_set_default_passwd_cb_userdata(ctx,
			const_cast<Passwd *>(&keyPassword));
	QByteArray cert = certFile.toLocal8Bit();
	QByteArray key = keyFile.toLocal8Bit();
	bool certOk = SSL_CTX_use_certificate_chain_file(ctx,
				cert.constData()) == 1;
	bool keyOk = certOk && SSL_CTX_use_PrivateKey_file(ctx,
				key.constData(), SSL_FILETYPE_PEM) == 1;
	/* the key was read, so its password is right */
	unsigned long err = keyOk ? 0 : ERR_peek_last_error();
	bool foreign = ERR_GET_LIB(err) == ERR_LIB_X509 &&
			ERR_GET_REASON(err) == X509_R_KEY_VALUES_MISMATCH;
	SSL_CTX_set_default_passwd_cb_userdata(ctx, nullptr);
	if (!certOk)
		return failed(pointer, message, base + "/cert", QObject::tr(
			"the certificate '%1' cannot be loaded")
			.arg(certFile));
	if (!keyOk && !foreign && !keyPassword.isEmpty())
		return failed(pointer, message, base + "/key_password",
			QObject::tr("the key '%1' cannot be loaded with "
			"this password").arg(keyFile));
	if (!keyOk && !foreign)
		return failed(pointer, message, base + "/key", QObject::tr(
			"the key '%1' cannot be loaded (an encrypted key "
			"needs %2/key_password)").arg(keyFile, base));
	if (foreign || SSL_CTX_check_private_key(ctx) != 1)
		return failed(pointer, message, base + "/key", QObject::tr(
			"the key '%1' does not belong to the certificate '%2'")
			.arg(keyFile, certFile));
	/* no session resumption: a resumed handshake verifies nothing, so a
	 * client would stay in after its revocation, and beyond the end of
	 * its certificate and of the CRL (BTD-313). All three: the session
	 * cache, the tickets of TLS 1.2, those of TLS 1.3 */
	SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
	SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
	if (SSL_CTX_set_num_tickets(ctx, 0) != 1)
		return failed(pointer, message, base, QObject::tr(
			"the session tickets cannot be turned off"));
	return true;
}

}

QString revocationReason(int code)
{
	switch (code) {
	case X509_V_ERR_CERT_REVOKED:
		return "revoked";
	case X509_V_ERR_UNABLE_TO_GET_CRL:
	case X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER:
		return "crl_missing";
	case X509_V_ERR_CRL_HAS_EXPIRED:
		return "crl_expired";
	case X509_V_ERR_CRL_NOT_YET_VALID:
		return "crl_not_yet_valid";
	case X509_V_ERR_CRL_SIGNATURE_FAILURE:
	case X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE:
	case X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD:
	case X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD:
	case X509_V_ERR_KEYUSAGE_NO_CRL_SIGN:
	case X509_V_ERR_DIFFERENT_CRL_SCOPE:
	case X509_V_ERR_CRL_PATH_VALIDATION_ERROR:
	case X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION:
		return "crl_invalid";
	}
	return QString();
}

bool setupTls(SSL_CTX *ctx, const Config &config, const ClientCas &cas,
		const Passwd &keyPassword, QString *pointer, QString *message)
{
	if (!setupServerTls(ctx, "/tls", config.tls.cert, config.tls.key,
				keyPassword, pointer, message))
		return false;
	for (X509 *c : cas.certs)
		if (X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), c) != 1 ||
		    SSL_CTX_add_client_CA(ctx, c) != 1)
			return failed(pointer, message, "/tls/client_ca",
				QObject::tr("the client CAs '%1' cannot be "
				"loaded").arg(config.tlsClientCa));
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | (config.apiKeys ? 0 :
				SSL_VERIFY_FAIL_IF_NO_PEER_CERT),
				verifyCallback);
	/* the CRLs of tls.client_crl in every chain check (BTD-313) */
	SSL_CTX_set_cert_verify_callback(ctx, verifyHandshake, nullptr);
	SSL_CTX_set_info_callback(ctx, infoCallback);
	ERR_clear_error();
	return true;
}

bool setupEstTls(SSL_CTX *ctx, const QString &cert, const QString &key,
		const Passwd &keyPassword, QString *pointer, QString *message)
{
	if (!setupServerTls(ctx, "/est/tls", cert, key, keyPassword, pointer,
				message))
		return false;
	/* asks for a certificate and names no CA, so the client decides */
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
	SSL_CTX_set_cert_verify_callback(ctx, acceptAnyClient, nullptr);
	SSL_CTX_set_info_callback(ctx, infoCallbackEst);
	ERR_clear_error();
	return true;
}

ClientCas::~ClientCas()
{
	for (X509 *c : certs)
		X509_free(c);
}

bool ClientCas::sameAs(const ClientCas &other) const
{
	return std::is_permutation(certs.begin(), certs.end(),
		other.certs.begin(), other.certs.end(),
		[](const X509 *a, const X509 *b) {
			return X509_cmp(a, b) == 0;
		});
}

std::shared_ptr<const ClientCas> loadClientCas(const QString &file,
		QString *message)
{
	auto cas = std::make_shared<ClientCas>();
	BIO *bio = BIO_new_file(file.toLocal8Bit().constData(), "r");
	if (!bio) {
		ERR_clear_error();
		*message = QObject::tr("'%1' cannot be read").arg(file);
		return nullptr;
	}
	ERR_clear_error();
	while (X509 *c = PEM_read_bio_X509_AUX(bio, nullptr, nullptr, nullptr)) {
		/* reads the extensions now: X509_check_akid() does not, and
		 * without them it finds no difference */
		X509_check_purpose(c, -1, 0);
		cas->certs.push_back(c);
		if ((X509_get_extension_flags(c) & EXFLAG_SS) &&
		    X509_self_signed(c, 1) != 1) {
			BIO_free(bio);
			ERR_clear_error();
			*message = QObject::tr("the client CA '%1' has the same "
				"issuer and subject and no authority key "
				"identifier, but is not self-signed: its "
				"revocation could not be checked").arg(
				rfc4514(X509_get_subject_name(c)));
			return nullptr;
		}
	}
	BIO_free(bio);
	if (!endOfPem() || cas->certs.empty()) {
		*message = QObject::tr("the client CAs '%1' cannot be loaded")
				.arg(file);
		return nullptr;
	}
	return cas;
}

ClientCrls::~ClientCrls()
{
	sk_X509_CRL_pop_free(crls, X509_CRL_free);
	for (const Issuer &i : issuers)
		X509_free(i.ca);
}

const ClientCrls::Issuer *ClientCrls::issuer(const X509 *ca) const
{
	for (const Issuer &i : issuers)
		if (!X509_NAME_cmp(X509_get_subject_name(i.ca),
					X509_get_subject_name(ca)) &&
		    EVP_PKEY_eq(X509_get0_pubkey(i.ca),
					X509_get0_pubkey(ca)) == 1)
			return &i;
	return nullptr;
}

std::shared_ptr<const ClientCrls> loadClientCrls(const QString &crlFile,
		const ClientCas &cas, const ClientCrls *inUse,
		QString *message)
{
	auto set = std::make_shared<ClientCrls>();
	set->crls = sk_X509_CRL_new_null();
	BIO *bio = BIO_new_file(crlFile.toLocal8Bit().constData(), "r");
	auto refuse = [&](const QString &m) {
		*message = m;
		BIO_free(bio);
		ERR_clear_error();
		return std::shared_ptr<const ClientCrls>();
	};
	if (!bio || !set->crls)
		return refuse(QObject::tr("'%1' cannot be read").arg(crlFile));
	std::vector<bool> covered(cas.certs.size(), false);
	QStringList distPoints;
	const time_t now = std::time(nullptr);
	time_t earliest = 0;
	ERR_clear_error();
	while (X509_CRL *crl = PEM_read_bio_X509_CRL(bio, nullptr, nullptr,
							nullptr)) {
		if (!sk_X509_CRL_push(set->crls, crl)) {
			X509_CRL_free(crl);
			return refuse(QObject::tr("out of memory"));
		}
		QString issuer = rfc4514(X509_CRL_get_issuer(crl));
		/* the issuer is a name and a key: all certificates of a CA
		 * renewed with the same key */
		X509 *known = nullptr;
		bool news = false, maySign = true;
		/* OpenSSL finds the CRL of a certificate by the name and the
		 * authority key identifier, not by the signature: both have
		 * to say the same for every client CA of this name */
		bool named = true, others = false, shared = false;
		auto *akid = static_cast<AUTHORITY_KEYID *>(
			X509_CRL_get_ext_d2i(crl, NID_authority_key_identifier,
					nullptr, nullptr));
		for (size_t i = 0; i < cas.certs.size(); i++) {
			X509 *ca = cas.certs[i];
			if (X509_NAME_cmp(X509_CRL_get_issuer(crl),
					X509_get_subject_name(ca)))
				continue;
			bool match = X509_check_akid(ca, akid) == X509_V_OK;
			if (X509_CRL_verify(crl, X509_get0_pubkey(ca)) != 1) {
				others = others || match;
				shared = true;
				continue;
			}
			known = ca;
			named = named && match;
			news = news || !covered[i];
			covered[i] = true;
			maySign = maySign &&
				(X509_get_key_usage(ca) & KU_CRL_SIGN);
		}
		AUTHORITY_KEYID_free(akid);
		if (!known)
			return refuse(QObject::tr("the CRL of '%1' is not "
				"signed by a CA of tls.client_ca").arg(issuer));
		if (!news)
			return refuse(QObject::tr("two CRLs of '%1'")
					.arg(issuer));
		if (!maySign)
			return refuse(QObject::tr("the client CA '%1' may not "
				"sign CRLs (key usage)").arg(issuer));
		if (!named)
			return refuse(QObject::tr("the authority key identifier "
				"of the CRL of '%1' does not name every client "
				"CA certificate with this name and key")
				.arg(issuer));
		if (others)
			return refuse(QObject::tr("the CRLs of the keys of '%1' "
				"need the authority key identifier, and the CA "
				"certificates their subject key identifier")
				.arg(issuer));
		const ASN1_TIME *last = X509_CRL_get0_lastUpdate(crl);
		const ASN1_TIME *next = X509_CRL_get0_nextUpdate(crl);
		if (!next)
			return refuse(QObject::tr("the CRL of '%1' has no "
				"nextUpdate").arg(issuer));
		if (!strictTime(next) || (last && !strictTime(last)))
			return refuse(QObject::tr("the CRL of '%1' has a time "
				"that is not in the form of RFC 5280")
				.arg(issuer));
		struct tm tm {};
		if (ASN1_TIME_to_tm(next, &tm) != 1)
			return refuse(QObject::tr("the CRL of '%1' has a time "
				"that cannot be read").arg(issuer));
		const time_t expires = timegm(&tm);
		QString name = issuer;
		const ASN1_OCTET_STRING *skid = X509_get0_subject_key_id(known);
		if (skid)
			name += QString(" (key identifier %1)").arg(
				QString::fromLatin1(QByteArray(
				reinterpret_cast<const char *>(
				ASN1_STRING_get0_data(skid)),
				int(ASN1_STRING_get_length(skid))).toHex()));
		const ClientCrls::Issuer *old = inUse ?
					inUse->issuer(known) : nullptr;
		if (now >= expires && (!old || now < old->expires))
			return refuse(QObject::tr("the CRL of '%1' expired at "
				"%2").arg(name, isoTime(next)));
		/* ASN1_TIME_cmp_time_t: -1 before, 0 equal, 1 after, -2 error */
		int lastCmp = last ? ASN1_TIME_cmp_time_t(last, now) : -2;
		if (lastCmp == 1 || lastCmp == -2)
			return refuse(QObject::tr("the CRL of '%1' is not valid "
				"before %2").arg(issuer, isoTime(last)));
		bool distPoint = false;
		QString why = unusable(crl, &distPoint);
		if (!why.isEmpty())
			return refuse(QObject::tr("the CRL of '%1' %2")
				.arg(issuer, why));
		if (distPoint && shared)
			return refuse(QObject::tr("the CRL of '%1' has a "
				"distribution point, which cannot be used while "
				"two client CAs have this name").arg(name));
		if (distPoint)
			distPoints << issuer;
		ASN1_TIME_to_tm(last, &tm);
		X509_up_ref(known);
		set->issuers.push_back({ crl, known, name, isoTime(next),
					timegm(&tm), expires });
		if (set->issuers.size() == 1 || expires < earliest) {
			earliest = expires;
			set->nextUpdate = isoTime(next);
		}
	}
	if (!endOfPem())
		return refuse(QObject::tr("'%1' holds data that is no PEM "
			"CRL").arg(crlFile));
	for (size_t i = 0; i < cas.certs.size(); i++)
		if (!covered[i])
			return refuse(QObject::tr("no CRL of the client CA "
				"'%1' in '%2'").arg(rfc4514(
				X509_get_subject_name(cas.certs[i])), crlFile));
	X509 *ca = nullptr;
	int code = checkCas(cas, *set, &ca);
	if (code != X509_V_OK)
		return refuse(QObject::tr("the CRLs of '%1' cannot be used for "
			"the client CA '%2': %3").arg(crlFile,
			rfc4514(X509_get_subject_name(ca)),
			X509_verify_cert_error_string(code)));
	BIO_free(bio);
	for (const QString &issuer : distPoints)
		JsonReport::write(stderr, JsonReport::error(
			"client_crl_distribution_point", QObject::tr(
			"the CRL of '%1' has a distribution point: a client "
			"certificate of this CA that does not name it is "
			"refused").arg(issuer)));
	return set;
}

PeerCertificate::~PeerCertificate()
{
	X509_free(cert);
	sk_X509_pop_free(chain, X509_free);
	X509_STORE_free(store);
}

std::shared_ptr<const PeerCertificate> peerCertificate(const SSL *ssl)
{
	auto peer = std::make_shared<PeerCertificate>();
	peer->cert = ssl ? SSL_get1_peer_certificate(ssl) : nullptr;
	if (!peer->cert)
		return nullptr;
	STACK_OF(X509) *chain = SSL_get_peer_cert_chain(ssl);
	if (chain)
		peer->chain = X509_chain_up_ref(chain);
	X509_STORE *store = SSL_CTX_get_cert_store(SSL_get_SSL_CTX(ssl));
	if (X509_STORE_up_ref(store) == 1)
		peer->store = store;
	return peer;
}

int verifyPeer(const PeerCertificate &peer, const ClientCrls *crls)
{
	int code = X509_V_ERR_OUT_OF_MEM;
	X509_STORE_CTX *x = X509_STORE_CTX_new();
	if (x && peer.store && X509_STORE_CTX_init(x, peer.store, peer.cert,
						peer.chain) == 1 &&
	    X509_STORE_CTX_set_default(x, "ssl_client") == 1) {
		bool ok = verifyClient(x, crls);
		code = X509_STORE_CTX_get_error(x);
		if (!ok && code == X509_V_OK)
			code = X509_V_ERR_UNSPECIFIED;
	}
	X509_STORE_CTX_free(x);
	ERR_clear_error();
	return code;
}

void setClientCrls(std::shared_ptr<const ClientCrls> crls)
{
	std::lock_guard<std::mutex> lock(crlMutex);
	crlSnapshot = std::move(crls);
}

std::shared_ptr<const ClientCrls> clientCrls()
{
	std::lock_guard<std::mutex> lock(crlMutex);
	return crlSnapshot;
}

void setRefusalHook(std::function<void(const HandshakeRefusal &)> hook)
{
	refusalHook = std::move(hook);
}

bool loggedIn(const SSL *ssl, const std::string &actor)
{
	ConnState *st = state(ssl);
	return st && st->logged.count(actor);
}

void setLoggedIn(const SSL *ssl, const std::string &actor)
{
	ConnState *st = state(ssl);
	if (st)
		st->logged.insert(actor);
}

QString peerAddress(const SSL *ssl)
{
	sockaddr_storage addr{};
	socklen_t len = sizeof addr;
	int fd = SSL_get_fd(ssl);
	if (fd < 0 || getpeername(fd, reinterpret_cast<sockaddr *>(&addr),
				&len) != 0)
		return QString();
	char host[INET6_ADDRSTRLEN] = "";
	if (addr.ss_family == AF_INET)
		inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in *>(&addr)
				->sin_addr, host, sizeof host);
	else if (addr.ss_family == AF_INET6)
		inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6 *>(&addr)
				->sin6_addr, host, sizeof host);
	return QString::fromLatin1(host);
}

QString rfc4514(const X509_NAME *name)
{
	BIO *bio = BIO_new(BIO_s_mem());
	if (!bio)
		return QString();
	/* RFC 2253 escaping without ESC_MSB, as x509name::rfc4514() */
	X509_NAME_print_ex(bio, name, 0, XN_FLAG_RFC2253 &
				~ASN1_STRFLGS_ESC_MSB);
	char *data = nullptr;
	long len = BIO_get_mem_data(bio, &data);
	QString s = QString::fromUtf8(data, int(len));
	BIO_free(bio);
	return s;
}

QString certSha256(X509 *cert)
{
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int len = 0;
	if (!cert || !X509_digest(cert, EVP_sha256(), md, &len))
		return QString();
	return QString::fromLatin1(QByteArray(reinterpret_cast<char *>(md),
				int(len)).toHex());
}

}
