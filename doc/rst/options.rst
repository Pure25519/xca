
.. index:: options (options)
.. _options:

Options
=======

The options dialog can be found in the file menu. All options are saved
in the database and do not depend on the operating systems registry or
configuration files.

- String settings

  This option applies to all strings converted to ASN1 strings.
  The selected string type is automatically set to
  the smallest possible and allowed type, covering all contained characters.

  The list of allowed string types can be selected:

  - **PKIX in RFC2459 (default):** All string types are
    set as described in RFC2459
  - **No BMP strings:**  All strings containing non printable
    characters are regarded as errors.
  - **PKIX UTF8 only:**  All string types are selected according to
    RFC2459 for entities issued after 2004, which means that almost all
    distinguished name entry types are set to UTF8.
  - **All strings:** All string types are allowed.

- Default hash algorithm

  Older Windows versions and OpenSSL versions can not handle
  SHA256 and SHA512. This option allows to set the hash algorithm to SHA1
  for instance.

- PKCS#12 encryption algorithm

  The default is AES-256-CBC: the key and the certificates are encrypted
  with PBES2/PBKDF2-HMAC-SHA256 (2048 iterations), the file has an
  HMAC-SHA256 MAC. Some readers cannot open such a file: Windows before
  10 1709 and Server 2016, Java 8 before update 301 and many OT devices
  and PLC importers. For them choose PBE-SHA1-3DES (legacy, SHA-1 MAC)
  here, or name the algorithm for a single export (``pkcs12Algorithm`` of
  the export service; the command line follows), and keep the file only
  as long as needed. RC2-40 encrypts only the
  certificates with RC2; the key is always encrypted with 3DES.
  The MAC is PBMAC1 (RFC 9579) only when an export asks for it (export
  dialog, ``--pkcs12-mac pbmac1``): OpenSSL 3.4 and newer read it;
  Windows, Java, older OpenSSL and many devices cannot check it.

- PKCS#12 iterations

  The PBKDF2 iteration count of the encryption and the MAC of a PKCS#12
  export, 2048 to 10000000, by default 2048. It is the default of the
  database; an export may set its own (export dialog,
  ``--pkcs12-iterations``). More iterations make a guessed password
  slower to test and the import slower. The legacy algorithms keep 2048
  and a MAC of one iteration; a count for them is refused.

  A database that stored PBE-SHA1-3DES before this default changed is
  moved to AES-256-CBC once, when it is unlocked, with an audit entry
  (``settings.migrate``: ``old_pkcs12_algorithm``, ``pkcs12_algorithm``);
  legacy can be chosen again afterwards. When the legacy algorithm was
  confirmed in the warning about it, it stays. Only a changed value is stored when the options are
  saved, so a stored algorithm is always a choice. Every export of a
  private key records the PKCS#12 algorithm, MAC and iteration count in
  the audit log (``pkcs12_algorithm``, ``pkcs12_mac``,
  ``pkcs12_iterations``), and a legacy method (3DES, RC2-40, the
  RFC 1423 "PEM encrypted" key format) is marked ``legacy``.

- Suppress success messages

  After importing and generating new items a success message is shown.
  This switch disables the messages.

- Don't colorize expired certificates

  Since version 0.9.2 the expiration dates of certificates will be colorized.
  Red means expired or not yet valid. Yellow indicates certificates that only
  have 4/5 of their lifetime until expiration.
  The CRL expiration date will be marked red 2 days before expiration.
  With this option, the colorization can be disabled.

- Translate established x509 terms

  It is usually more clear to read "commonName" instead of
  e.g (german) "Allgemeine Bezeichnung".
  Same is true for "Extended key usage" or "Basic constraints".
  With this setting the translated terms are shown and the Tool-Tip of the
  entry shows the established term.
  If not set, the established term will be displayed
  and the Tool-Tip contains the translation.

- Only use hashes supported by the token when signing with a token key

  The PKCS#11 token does probably not support all possible hashes for
  a signature operation. I.e. the EC and DSA signing algorithms are currently
  only defined with SHA1 in the PKCS#11 specification.

  XCA does the hashing part of the digital signature in software outside
  the token and uses the token to sign the hash.
  That's why XCA may use additional hashing algorithms like ecdsaWithSha256.

  If other applications that probably use the token hashing algorithms shall
  use the token, this option should be set.

- Disable legacy Netscape extensions

  With this option set the input and use of the legacy Netscape extensions
  will be suppressed. The certificate input dialog has no Netscape tab,
  the request and certificate columns don't show the Netscape extensions
  and when applying a template or converting certificates,
  the Netscape extensions are removed.
  However, the details of certificates and requests still show the
  Netscape extensions if they exist.

- Mandatory subject entries

  A list of mandatory distinguished name entries may be specified to
  get a warning, whenever issuing a certificate that lacks one or more listed
  entries. This requirement is not checked when editing templates,
  because templates may have empty entries that will be filled during
  the rollout of the certificate.

- Explicit subject entries

  This list may be used to change the list of the usual 7 distinguished
  name entries shown in the subject tab of the Certificate / Request / Template
  generation dialog to better fit ones needs.

  When activating the *Dynamically arrange explicit subject entries* option,
  the explicit entries are rearranged by the name to be edited.

  If the name is empty, the entries are unchanged. Otherwise, the entries of
  the name to be edited are displayed first, followed by the entries of the
  list above not mentioned in the name to be edited.

- PKCS#11 provider

  Here you can select the path to one or more PKCS#11 libraries on your system.
  If the list is empty, the *Token* menu will be unavailable.

  The list is stored in the database, but a library is only loaded if you
  accepted it on this computer. Adding it here accepts it, see :ref:`token`.

