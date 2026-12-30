/* vi: set sw=4 ts=4:
 *
 * The TLS context of xca-server (BTD-155): TLS 1.2 at least, the server
 * certificate and its key (an encrypted key with tls.key_password), the
 * client CAs and their verification:
 *   auth.api_keys false  SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT:
 *                        no handshake without a certificate of a client CA
 *   auth.api_keys true   SSL_VERIFY_PEER: a certificate is optional, but
 *                        one that is presented must verify
 * A handshake the server refuses (a fatal alert it sends before the
 * handshake is done) is reported to the refusal hook with the peer
 * address, the alert, the verification error and the DNs of a refused
 * certificate, for the audit entry auth.denied.
 *
 * Revocation (BTD-313): every certificate of a client's chain, so also an
 * intermediate CA, is checked against the CRLs of tls.client_crl, one per
 * client CA. The CRLs in use are an immutable snapshot (ClientCrls) that a
 * reload replaces as a whole; each check uses the snapshot it took, so a
 * reload of them never changes an SSL_CTX or its store. Another server
 * certificate is a new SSL_CTX (ListenerServer::setContext()). Fail
 * closed: a revoked certificate, a CA without CRL (also one that only the
 * client sends) and a CRL past its nextUpdate (or before its thisUpdate, or
 * with a bad signature) all refuse the handshake; the refusal carries a
 * short reason (revoked, crl_missing, crl_expired, crl_not_yet_valid,
 * crl_invalid) for auth.denied. Each CA certificate of the chain needs the
 * CRL of its own key: OpenSSL alone would take one of another CA with the
 * same name in the chain (a CA renewed with a new key and certified with the
 * old one) if that fits better, for example when the right one has expired.
 * A self-signed client certificate is refused even if it is in
 * tls.client_ca, because OpenSSL checks no CRL for it.
 * A handshake is not the only check: an open connection has its certificate
 * checked again for each request (verifyPeer()), and there is no session
 * resumption, which would bring a client in without any check.
 *
 * The EST listener (BTD-357, setupEstTls()) asks for a client certificate and
 * goes on with any, or none: whether it counts is decided for each request
 * from the database. TLS still proves that the client has the key.
 * SSL_get_verify_result() is X509_V_OK for every certificate there and says
 * nothing. No resumption either.
 *
 * Per connection, the identities that have an auth.login entry are kept
 * with the SSL object (loggedIn()).
 */

#ifndef __XCA_SERVER_TLS_H
#define __XCA_SERVER_TLS_H

#include <ctime>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <QString>

#include "listener.h"

class Passwd;

namespace xcaserver {

class Config;

class HandshakeRefusal
{
  public:
	Listener listener{};
	QString peer{};
	QString alert{};
	QString verifyError{};
	/* revoked, crl_missing, ... for a revocation error, else empty */
	QString reason{};
	QString subject{};
	QString issuer{};
};

/* The CA certificates of tls.client_ca. Read once at the start: the store
 * of the TLS context, the checks of the CRLs and the comparison at a reload
 * all use these, never the file again */
class ClientCas
{
  public:
	ClientCas() = default;
	ClientCas(const ClientCas &) = delete;
	ClientCas &operator=(const ClientCas &) = delete;
	~ClientCas();
	/* the same certificates, in any order */
	bool sameAs(const ClientCas &other) const;
	std::vector<X509 *> certs{};
};

/* nullptr with the message for a file without a CA certificate, with PEM data
 * that cannot be read or with a certificate that OpenSSL takes for
 * self-signed (issuer and subject are the same, no authority key identifier)
 * while another key has signed it: a chain would end there, and the
 * revocation of this certificate would never be seen (the pointer is /tls/client_ca) */
std::shared_ptr<const ClientCas> loadClientCas(const QString &file,
		QString *message);

/* The CRLs of the client CAs, as loaded and checked from one file */
class ClientCrls
{
  public:
	ClientCrls() = default;
	ClientCrls(const ClientCrls &) = delete;
	ClientCrls &operator=(const ClientCrls &) = delete;
	~ClientCrls();
	STACK_OF(X509_CRL) *crls{};
	/* A CRL and what it covers: the client CA (all its certificates with
	 * this name and key) from starts to expires. name: the DN with the
	 * key identifier, which tells two keys of one CA apart */
	class Issuer
	{
	  public:
		X509_CRL *crl{};
		X509 *ca{};
		QString name{};
		QString nextUpdate{};
		time_t starts{};
		time_t expires{};
	};
	std::vector<Issuer> issuers{};
	/* nullptr if no CRL covers ca */
	const Issuer *issuer(const X509 *ca) const;
	/* the earliest nextUpdate, ISO 8601 UTC (crl_next_update) */
	QString nextUpdate{};
};

/* Reads the CRL file crlFile for the client CAs: every CRL parses, is
 * signed by one of the CAs, is within thisUpdate and nextUpdate now, and
 * every CA has exactly one. What counts is the issuer, its name and key: a
 * CRL covers every certificate of a renewed CA with the same key.
 * A CRL that would load and then refuse every client is an error too: a
 * delta CRL, one limited to some certificates or reasons, one with a
 * distribution point while two client CAs have its name, an unknown
 * critical extension, a CA whose key usage does not allow it, an authority
 * key identifier that does not fit the CA certificates, or one that
 * OpenSSL refuses for the certificates of the CAs themselves. nullptr with
 * the message otherwise (the pointer is /tls/client_crl).
 * inUse: the CRLs a reload replaces, nullptr at the start. An expired CRL is
 * then taken if the one in use for its CA has expired too: the clients of
 * this CA stay refused, and the new CRLs of the other CAs, the roles and the
 * API keys still apply. */
std::shared_ptr<const ClientCrls> loadClientCrls(const QString &crlFile,
		const ClientCas &cas, const ClientCrls *inUse,
		QString *message);
/* The snapshot the handshakes use; set before the server listens and by
 * a reload */
void setClientCrls(std::shared_ptr<const ClientCrls> crls);
std::shared_ptr<const ClientCrls> clientCrls();

/* The certificate of a client with the chain it sent and the store it was
 * verified with; independent of the connection */
class PeerCertificate
{
  public:
	PeerCertificate() = default;
	PeerCertificate(const PeerCertificate &) = delete;
	PeerCertificate &operator=(const PeerCertificate &) = delete;
	~PeerCertificate();
	X509 *cert{};
	STACK_OF(X509) *chain{};
	X509_STORE *store{};
};
/* nullptr without a client certificate */
std::shared_ptr<const PeerCertificate> peerCertificate(const SSL *ssl);
/* Checks the certificate now, with crls: X509_V_OK or the error */
int verifyPeer(const PeerCertificate &peer, const ClientCrls *crls);
/* The short reason of a revocation error (see above), else empty */
QString revocationReason(int code);

/* Sets up ctx for config (keyPassword: the secret of its key password or
 * empty) and the client CAs; false with the JSON pointer and the message of
 * the member at fault. Before the first connection with ctx. */
bool setupTls(SSL_CTX *ctx, const Config &config, const ClientCas &cas,
		const Passwd &keyPassword, QString *pointer, QString *message);
/* The same for the EST listener: its certificate chain and key; the pointers
 * are below /est/tls */
bool setupEstTls(SSL_CTX *ctx, const QString &cert, const QString &key,
		const Passwd &keyPassword, QString *pointer, QString *message);
/* The function called for a refused handshake, on the connection's
 * thread; set before the server listens, cleared after it stopped */
void setRefusalHook(std::function<void(const HandshakeRefusal &)> hook);

/* Whether the connection has an auth.login entry for actor */
bool loggedIn(const SSL *ssl, const std::string &actor);
void setLoggedIn(const SSL *ssl, const std::string &actor);

/* The address of the peer of the connection */
QString peerAddress(const SSL *ssl);
/* A DN as RFC 4514 string, the form of x509name::rfc4514() */
QString rfc4514(const X509_NAME *name);
/* Lowercase hex SHA-256 of the certificate's DER */
QString certSha256(X509 *cert);

}

#endif
