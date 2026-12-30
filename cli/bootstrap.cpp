/* vi: set sw=4 ts=4:
 *
 * bxc-pki bootstrap (BTD-166, bxc-pki PLAN.md 8.2, Phase 2): CAs,
 * profiles, policies and enrollment (BTD-356) from one file, idempotent,
 * in one transaction.
 *
 * The file is read and checked first (bootstrap_reader.cpp), its secret
 * references resolved, then the database is opened (or created) and
 * every object is evaluated: create, keep, update, skip or (--plan
 * only) error. An existing object is found by its bootstrap id through
 * a settings row (rowKey()), never by its name; aliases and registrations
 * are found in their own tables. The run writes the
 * audit entry bootstrap.apply first, then every object through the
 * service layer (ProfileStore of BTD-167, createCa() of init,
 * CrlPolicy::store()); any error rolls the whole run back. --plan opens
 * the database without its password, writes nothing and lists what it
 * could not check (unchecked).
 */

#include <cmath>

#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>

#include <openssl/objects.h>

#include "lib/audit.h"
#include "lib/issuer_state.h"
#include "lib/database_model.h"
#include "lib/enrollment.h"
#include "lib/json_report.h"
#include "lib/pki_crl.h"
#include "lib/pki_key.h"
#include "lib/pki_x509.h"
#include "lib/policy.h"
#include "lib/profile.h"
#include "lib/profile_store.h"
#include "lib/PwDialogCore.h"
#include "lib/sql.h"
#include "bootstrap.h"

namespace bxcpki {

namespace {

const char actionApply[] = "bootstrap.apply";

QString tr(const char *s)
{
	return QObject::tr(s);
}

QString compact(const QJsonValue &v)
{
	return QString::fromUtf8(QJsonDocument(QJsonArray { v })
			.toJson(QJsonDocument::Compact));
}

/* Two values of the file or of a stored definition; by their JSON text,
 * so that 0 and 0.0 are equal */
bool same(const QJsonValue &a, const QJsonValue &b)
{
	return compact(a) == compact(b);
}

QString sha256Hex(const QByteArray &data)
{
	return QString::fromLatin1(QCryptographicHash::hash(data,
			QCryptographicHash::Sha256).toHex());
}

/* --- mapping rows: bootstrap id -> database object ------------------------ */

/* settings.key_ is CHAR(20): "bootstrap_" and the first 10 hex digits of
 * the SHA-256 of "<kind>:<bootstrap id>" (a bootstrap id has up to 63
 * characters). The value names kind and id, so a collision is an error,
 * never another object. */
QString rowKey(const QString &kind, const QString &id)
{
	return "bootstrap_" + sha256Hex((kind + ":" + id).toUtf8()).left(10);
}

void checkSql(XSqlQuery &q)
{
	if (q.lastError().isValid())
		throwSqlError(q.lastError(), QObject::tr("The bootstrap "
			"state could not be read or written"));
}

QJsonObject readRow(const QString &kind, const QString &id,
		const QString &ptr)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT value FROM settings" + noIndex() +
			" WHERE key_=?");
	q.bindValue(0, rowKey(kind, id));
	q.exec();
	checkSql(q);
	if (!q.next())
		return QJsonObject();
	QJsonObject row = QJsonDocument::fromJson(
			q.value(0).toString().toUtf8()).object();
	if (row["kind"].toString() != kind ||
	    row["bootstrap_id"].toString() != id)
		throw atMember(serviceError("bootstrap_conflict", QString("%1: %2")
			.arg(ptr, tr("the settings row %1 of the %2 '%3' holds "
			"something else (%4 '%5'); repair or remove the row")
			.arg(rowKey(kind, id), kind, id,
				row["kind"].toString(),
				row["bootstrap_id"].toString()))), ptr);
	return row;
}

void writeRow(const QString &kind, const QString &id, QJsonObject row)
{
	row["kind"] = kind;
	row["bootstrap_id"] = id;
	QSqlError e = storeSettingsRow(rowKey(kind, id), QString::fromUtf8(
			QJsonDocument(row).toJson(QJsonDocument::Compact)));
	if (e.isValid())
		throwSqlError(e, QObject::tr("The bootstrap state could not be "
			"read or written"));
}

/* --- CA definitions ------------------------------------------------------- */

/* RFC 4514 2.4 */
QString escapeValue(const QString &v)
{
	static const QString special("\\\"+,;<>=");
	QString r;
	for (int i = 0; i < v.size(); i++) {
		QChar c = v[i];
		if (special.contains(c) || (i == 0 && (c == '#' || c == ' ')) ||
		    (i == v.size() - 1 && c == ' '))
			r += '\\';
		r += c;
	}
	return r;
}

/* parseDn() with the JSON pointer as the source of the DN, so that the
 * detail starts with "<pointer>: " (never --subject); as a serviceError,
 * so that the exit code is that of every other error of the file */
x509name parsedDn(const QString &text, const QString &ptr)
{
	try {
		return parseDn(text, ptr);
	} catch (serviceError &err) {
		serviceError e(err.code, err.getString());
		e.details = err.details;
		throw atMember(e, ptr);
	}
}

/* The subject: dn as given (a list of RDNs in encoding order becomes
 * RFC 4514, most significant last), or cn with the attributes of subject
 * in the order C, ST, L, O, OU, CN; parsed by parseDn() (rule 12). An
 * error names /cas/<i>/dn, /cas/<i>/cn or, for an attribute of subject,
 * /cas/<i>/subject. */
x509name subjectOf(const CaDef &c)
{
	if (c.dn.isString())
		return parsedDn(c.dn.toString(), jsonMember(c.pointer, "dn"));
	if (c.dn.isArray()) {
		QStringList rdns;
		for (const QJsonValue &rdn : c.dn.toArray()) {
			QStringList attrs;
			for (const QJsonValue &a : rdn.toArray())
				attrs << a.toObject()["type"].toString() + "=" +
					escapeValue(a.toObject()["value"]
							.toString());
			rdns.prepend(attrs.join("+"));
		}
		return parsedDn(rdns.join(","), jsonMember(c.pointer, "dn"));
	}
	QString cn = "CN=" + escapeValue(c.cn);
	x509name name = parsedDn(cn, jsonMember(c.pointer, "cn"));
	if (c.subject.isEmpty())
		return name;
	QStringList l(cn);
	for (const char *k : { "OU", "O", "L", "ST", "C" })
		if (c.subject.contains(k))
			l << QString(k) + "=" + escapeValue(
				c.subject[k].toString());
	return parsedDn(l.join(","), jsonMember(c.pointer, "subject"));
}

/* What a certificate of the CA was made from; a stored CA whose
 * definition differs in one of conflictMembers needs a new certificate */
QJsonObject definition(const CaDef &c)
{
	QJsonObject d;
	d["key"] = c.key;
	if (!c.cn.isEmpty())
		d["cn"] = c.cn;
	if (!c.subject.isEmpty())
		d["subject"] = c.subject;
	if (c.dn.isString() || c.dn.isArray())
		d["dn"] = c.dn;
	if (!c.parent.isEmpty())
		d["parent"] = c.parent;
	if (c.pathLen >= 0)
		d["path_len"] = c.pathLen;
	if (!c.nameConstraints.isEmpty())
		d["name_constraints"] = c.nameConstraints;
	if (!c.keyUsage.isEmpty())
		d["key_usage"] = QJsonArray::fromStringList(c.keyUsage);
	if (!c.hash.isEmpty())
		d["hash"] = c.hash;
	if (!c.rsaPadding.isEmpty() && c.rsaPadding != "pkcs1v15")
		d["rsa_padding"] = c.rsaPadding;
	if (!c.validity.isEmpty())
		d["validity"] = c.validity;
	if (!c.notBefore.isEmpty())
		d["not_before"] = c.notBefore;
	if (!c.notAfter.isEmpty())
		d["not_after"] = c.notAfter;
	if (c.keyPassword.isSet())
		d["own_password"] = true;
	/* recorded, not applied: the certificate is made from the members
	 * above (cli/README.md, issued_with) */
	if (!c.issuedWith.isEmpty())
		d["issued_with"] = c.issuedWith;
	return d;
}

const QStringList conflictMembers { "key", "cn", "subject", "dn", "parent",
	"path_len", "name_constraints", "key_usage", "hash", "rsa_padding",
	"validity", "not_before", "not_after", "own_password",
	"issued_with" };

/* The assignments of a CA: the member of the file and the BTD-167 kind */
const QList<QPair<QString, QString> > assignmentKinds {
	{ "profiles", "profile" }, { "policies", "policy" } };

const QStringList &assignedIn(const CaDef &c, const QString &member)
{
	return member == "profiles" ? c.profiles : c.policies;
}

/* A CIDR network as OpenSSL's name constraint wants it: address/mask */
QString ipMask(const QString &cidr)
{
	QString addr = cidr.section('/', 0, 0);
	int prefix = cidr.section('/', 1).toInt();
	if (!addr.contains(':')) {
		quint32 m = prefix ? 0xffffffffu << (32 - prefix) : 0;
		return QString("%1/%2.%3.%4.%5").arg(addr).arg(m >> 24)
			.arg((m >> 16) & 255).arg((m >> 8) & 255).arg(m & 255);
	}
	QStringList groups;
	for (int g = 0; g < 8; g++) {
		int bits = qBound(0, prefix - g * 16, 16);
		quint32 v = bits ? (0xffffu << (16 - bits)) & 0xffffu : 0;
		groups << QString::number(v, 16);
	}
	return addr + "/" + groups.join(":");
}

QString nameConstraintsConfig(const QJsonObject &nc)
{
	static const QList<QPair<QString, QString> > forms { { "dns", "DNS" },
		{ "ip", "IP" }, { "uri", "URI" }, { "email", "email" } };
	if (nc.isEmpty())
		return QString();
	QStringList l;
	if (nc["critical"].toBool(true))
		l << "critical";
	for (const char *kind : { "permitted", "excluded" }) {
		QJsonObject set = nc[kind].toObject();
		for (const auto &form : forms)
			for (const QJsonValue &v : set[form.first].toArray())
				l << QString("%1;%2:%3").arg(kind, form.second,
					form.first == "ip" ?
					ipMask(v.toString()) : v.toString());
	}
	return l.join(", ");
}

bool samePolicy(const CrlPolicy &a, const CrlPolicy &b)
{
	return a.validity.toString() == b.validity.toString() &&
		std::fabs(a.reissueFraction - b.reissueFraction) < 1e-9 &&
		a.sizeBudget == b.sizeBudget;
}

QJsonObject unchecked(const QString &object, const QString &check)
{
	QJsonObject o;
	o["object"] = object;
	o["check"] = check;
	return o;
}

/* --- the run -------------------------------------------------------------- */

class Decision
{
  public:
	QString kind{}, id{}, pointer{};
	/* create, keep, update, remove, skip, error */
	QString action{};
	QStringList changed{};          // update: the members applied
	QString reason{};               // skip
	QJsonObject error{};            // --plan: code and detail
	int ca{ -1 }, doc{ -1 };        // index in FileDef::cas / docs
	x509name subject{};
	QJsonObject def{};              // CA definition
	pki_x509 *existing{};           // the CA, also after create
	/* update: per kind (profile, policy) what is assigned and what is
	 * taken back */
	QMap<QString, QStringList> assign{}, unassign{};
	ProfileStore::Document stored{};
	CaUrls urls{};                  // after the run
	bool newUrls{};                 // other than the stored ones
	bool hasRow{};
	/* enrollment and registration: index in FileDef::enrollment, -1 if
	 * the file does not have it (remove), and in its registrations; what
	 * is stored, for a registration as it will be */
	int enr{ -1 }, reg{ -1 };
	Enrollment::Alias alias{};
	Enrollment::Registration row{};
	bool newSecret{};               // the row gets that of the file
	/* a used registration with this identity whose secret nobody can
	 * read, if another row is taken or a new one made */
	qint64 usedUnknown{};
};

class Run
{
	CommandContext &ctx;
	const FileDef &f;
	QList<Decision> decisions{};
	QJsonArray uncheckedList{};
	QList<QPair<QString, QString> > warningList{};  // code, detail
	QMap<QString, pki_x509 *> made{};
	QMap<QString, Passwd> secretAt{};  // by JSON pointer, real run only
	bool keyChecked{};

	void record(Decision &d, const serviceError &err);
	bool inFile(const QString &kind, const QString &id) const;
	bool known(const QString &kind, const QString &id,
		bool *retired = nullptr) const;
	void document(const QString &kind, const QString &id,
			const QString &ptr, bool assigned) const;
	void references(const CaDef &c) const;
	void issuedWithFits(const CaDef &c);
	void evaluateDoc(Decision &d);
	void evaluateCa(Decision &d);
	void evaluateUrls(Decision &d);
	void evaluateNames();
	QList<pki_x509 *> existingCas() const;
	const Decision *caDecision(const QString &id) const;
	void enrollmentCa(const QString &id, const QString &ptr) const;
	Profile enrollmentProfile(const EnrollmentDef &e, const QString &id,
			const QString &ptr) const;
	QByteArray aliasDocument(const EnrollmentDef &e) const;
	void evaluateAlias(Decision &d);
	void matchRow(Decision &d, const QList<Enrollment::Registration> &rows,
		const QMap<qint64, Enrollment::SecretState> &states) const;
	void evaluateRegistration(Decision &d);
	void evaluateRegistrations(int enr, const QMap<qint64,
			Enrollment::SecretState> &states);
	void evaluateEnrollment();
	void applyDoc(Decision &d);
	void applyCa(Decision &d);
	void applyAlias(Decision &d);
	void applyRegistration(Decision &d);
	QJsonObject entry(const Decision &d) const;

  public:
	bool dbOpen{};
	QString defaultKeySource{};

	Run(CommandContext &c, const FileDef &file) : ctx(c), f(file)
	{
	}
	QList<SecretField> secrets() const;
	void resolveSecrets();
	void evaluate();
	int count(const QString &action) const;
	AuditParams auditParams(bool counts) const;
	void apply(const AuditParams &params);
	QJsonObject report() const;
};

/* The secrets the run uses: the database password(s), the own key passwords
 * of the CAs and the secrets of the registrations that are set up */
QList<SecretField> Run::secrets() const
{
	QList<SecretField> l;
	for (const SecretField &s : { f.dbPassword, f.dbKeyPassword })
		if (s.isSet())
			l << s;
	for (const CaDef &c : f.cas)
		if (c.keyPassword.isSet() && c.skipReason.isEmpty())
			l << c.keyPassword;
	for (const EnrollmentDef &e : f.enrollment)
		for (const RegistrationDef &r : e.registrations)
			if (e.skipReason.isEmpty())
				l << r.secret;
	return l;
}

serviceError unresolvedReference(const SecretField &s)
{
	return atMember(serviceError("unresolved_secret_reference", QString("%1: %2")
		.arg(s.pointer, tr("holds the 1Password reference %1, which "
		"bxc-pki does not resolve (the fork contains no 1Password "
		"code); resolve it outside with `op run` or `op inject` into "
		"an environment variable and write env:<VARIABLE> in the file")
		.arg(s.value))), s.pointer);
}

/* The real run reads every secret before it opens the database: an
 * unresolvable reference changes nothing, nor does a registration secret
 * that is too short. The registrations of one name in an alias have one
 * secret: the MAC of a CMP message is checked before its request tells
 * which of them is meant */
void Run::resolveSecrets()
{
	for (const SecretField &s : secrets()) {
		if (s.value.startsWith("op://"))
			throw unresolvedReference(s);
		try {
			secretAt[s.pointer] = PwDialogHeadless::readSource(s.value);
		} catch (errorEx &err) {
			throw located(s.pointer, err);
		}
	}
	for (const EnrollmentDef &e : f.enrollment) {
		QMap<QString, QString> first;
		for (const RegistrationDef &r : e.registrations) {
			const QString ptr = r.secret.pointer;
			if (!e.skipReason.isEmpty())
				continue;
			try {
				Enrollment::checkSecret(secretAt[ptr],
						e.minSecretLength);
			} catch (serviceError &err) {
				throw located(ptr, err);
			}
			if (!first.contains(r.name))
				first[r.name] = ptr;
			if (secretAt[first[r.name]] != secretAt[ptr])
				throw atMember(serviceError("invalid_bootstrap_file",
					QString("%1: %2").arg(ptr, tr("is another "
					"secret than %1; the registrations of one "
					"name in an alias share one")
					.arg(first[r.name]))), ptr);
		}
	}
}

void Run::record(Decision &d, const serviceError &err)
{
	if (!ctx.plan)
		throw err;
	d.action = "error";
	d.changed.clear();
	d.assign.clear();
	d.unassign.clear();
	d.error = QJsonObject();
	d.error["code"] = err.code;
	d.error["detail"] = err.getString();
}

void Run::evaluate()
{
	decisions.clear();
	uncheckedList = QJsonArray();
	warningList.clear();
	if (ctx.plan) {
		for (const SecretField &s : secrets()) {
			if (s.value.startsWith("op://")) {
				Decision d;
				d.kind = "secret";
				d.id = d.pointer = s.pointer;
				record(d, unresolvedReference(s));
				decisions << d;
				continue;
			}
			uncheckedList << unchecked(s.pointer, tr("the secret "
				"reference %1 was not read: --plan reads no "
				"secrets; the real run reads it before it "
				"opens the database").arg(
				PwDialogHeadless::sourceName(s.value)));
		}
		uncheckedList << unchecked("database", dbOpen ? tr("opened "
			"without its password: whether the password is right "
			"and the private keys were not checked") : tr("'%1' "
			"does not exist: every object would be created, "
			"nothing was compared with a database")
			.arg(ctx.database));
	}
	for (int i = 0; i < f.docs.size(); i++) {
		Decision d;
		d.kind = f.docs[i].kind;
		d.id = f.docs[i].id;
		d.pointer = f.docs[i].pointer;
		d.doc = i;
		try {
			evaluateDoc(d);
		} catch (serviceError &err) {
			record(d, err);
		}
		decisions << d;
	}
	for (int i = 0; i < f.cas.size(); i++) {
		Decision d;
		d.kind = "ca";
		d.id = f.cas[i].id;
		d.pointer = f.cas[i].pointer;
		d.ca = i;
		try {
			evaluateCa(d);
		} catch (serviceError &err) {
			record(d, err);
		}
		decisions << d;
	}
	evaluateNames();
	evaluateEnrollment();
	for (const Decision &d : decisions) {
		if (!ctx.plan || d.kind != "ca" || d.action == "skip" ||
		    d.action == "error")
			continue;
		uncheckedList << unchecked("ca:" + d.id, d.action == "create" ?
			tr("key generation, the signatures of the certificate "
			"and of the empty CRL, the checks of the issuance "
			"service (issuer chain, key usage by key type) and the "
			"profile and policy assignments (a profile needs a "
			"signature for the key of the CA) run only in the real "
			"run") :
			tr("the private key of the CA (present and unlocked "
			"by its password) needs the database password"));
		if (!d.assign.value("profile").isEmpty())
			uncheckedList << unchecked("ca:" + d.id, tr("the "
				"assignment of the profile(s) %1 (a profile "
				"needs a signature for the key of the CA) runs "
				"only in the real run").arg(d.assign
				.value("profile").join(", ")));
	}
}

QList<pki_x509 *> Run::existingCas() const
{
	QList<pki_x509 *> l;
	for (const Decision &d : decisions)
		if (d.existing && d.action != "error")
			l << d.existing;
	return l;
}

/* The published file names after the run: those of the CAs of the file among
 * each other, so that a name can move from one to the other, and against the
 * other CAs of the database (BTD-354) */
void Run::evaluateNames()
{
	QMap<QString, QString> names;
	const QList<pki_x509 *> cas = existingCas();
	for (Decision &d : decisions) {
		if (d.kind != "ca" || d.action == "skip" || d.action == "error")
			continue;
		try {
			for (enum CaUrls::kind k : { CaUrls::crl, CaUrls::caIssuers }) {
				for (const QString &u : d.urls.urls(k)) {
					QString name = CaUrls::published(k, u).name;
					QString &id = names[name.toLower()];
					if (id.isEmpty())
						id = d.id;
					if (id == d.id)
						continue;
					throw serviceError("ca_url_in_use", tr(
						"the file name %1 of '%2' is "
						"also one of the CA '%3'")
						.arg(name, u, id));
				}
			}
			/* other changes of the CA have nothing to do with it */
			if (d.newUrls)
				d.urls.checkNames(d.existing, cas);
		} catch (serviceError &err) {
			record(d, located(d.pointer, err));
		}
	}
}

void Run::evaluateDoc(Decision &d)
{
	const DocDef &doc = f.docs[d.doc];
	try {
		if (doc.kind == "profile")
			Profile::fromJson(doc.doc);
		else
			Policy::fromJson(doc.doc);
	} catch (serviceError &err) {
		serviceError e(err.code, QString("%1: %2")
				.arg(doc.source, err.getString()));
		e.details = err.details;
		throw located(doc.pointer, e);
	}
	if (!dbOpen) {
		d.action = "create";
		return;
	}
	d.hasRow = !readRow(doc.kind, doc.id, doc.pointer).isEmpty();
	try {
		d.stored = ProfileStore::show(doc.kind, doc.id);
	} catch (serviceError &err) {
		if (err.code != "document_not_found")
			throw located(doc.pointer, err);
		d.action = "create";
		return;
	}
	if (d.stored.retired)
		d.changed << "retired";
	else if (!same(d.stored.document, doc.doc))
		d.changed << "document";
	d.action = d.changed.isEmpty() ? "keep" : "update";
}

void Run::evaluateCa(Decision &d)
{
	const CaDef &c = f.cas[d.ca];
	if (!c.skipReason.isEmpty()) {
		d.action = "skip";
		d.reason = c.skipReason;
		return;
	}
	d.subject = subjectOf(c);
	d.def = definition(c);
	references(c);
	issuedWithFits(c);
	/* rule 1: a CA whose parent (or a CA above it) forbids it by its
	 * path_len is refused */
	int below = 1;
	for (const CaDef *p = f.ca(c.parent); p; p = f.ca(p->parent)) {
		if (p->pathLen >= 0 && below > p->pathLen)
			throw atMember(serviceError("path_length_exceeded",
				QString("%1: %2").arg(jsonMember(c.pointer,
				"parent"), tr("the CA '%1' allows %2 CA "
				"certificate(s) below it (path_len %2); '%3' "
				"would be number %4").arg(p->id)
				.arg(p->pathLen).arg(c.id).arg(below))), jsonMember(c.pointer,
				"parent"));
		below++;
	}

	QJsonObject row = dbOpen ? readRow("ca", c.id, c.pointer) :
				QJsonObject();
	if (row.isEmpty()) {
		d.action = "create";
		try {
			keyJobText(c.key);
		} catch (errorEx &err) {
			throw located(jsonMember(c.pointer, "key"), err);
		}
		if (c.rsaPadding == "pss")
			throw atMember(serviceError("not_supported", QString("%1: %2")
				.arg(jsonMember(c.pointer, "rsa_padding"),
				tr("RSASSA-PSS signatures are not supported by "
				"the signing service of this build; use "
				"pkcs1v15"))), jsonMember(c.pointer, "rsa_padding"));
		evaluateUrls(d);
		return;
	}
	d.hasRow = true;
	qint64 item = row["item"].toVariant().toLongLong();
	for (pki_x509 *x : Store.getAll<pki_x509>())
		if (x->getSqlItemId().toLongLong() == item)
			d.existing = x;
	if (!d.existing || !d.existing->isCA())
		throw atMember(serviceError("bootstrap_conflict", QString("%1: %2")
			.arg(c.pointer, tr("the CA '%1' was set up by an "
			"earlier bootstrap as certificate %2 '%3', which is no "
			"CA of the database (anymore); bootstrap never makes "
			"another one in its place: remove the settings row %4 "
			"or give the CA another id").arg(c.id).arg(item)
			.arg(row["name"].toString(), rowKey("ca", c.id)))), c.pointer);

	QJsonObject old = row["definition"].toObject();
	for (const QString &m : conflictMembers) {
		if (same(old.value(m), d.def.value(m)))
			continue;
		QString ptr = jsonMember(c.pointer, m);
		QString what = m;
		if (m == "own_password") {
			ptr = jsonMember(c.pointer, "key_password");
			what = "key_password";
		}
		auto text = [](const QJsonValue &v) {
			return v.isUndefined() ? tr("(none)") : compact(v)
				.mid(1).chopped(1);
		};
		throw atMember(serviceError("bootstrap_conflict", QString("%1: %2")
			.arg(ptr, tr("the CA '%1' exists (certificate %2 "
			"'%3') with %4 %5; the file has %6. That change needs "
			"a new CA certificate, which bootstrap never issues in "
			"place of an existing one: give the new CA another id, "
			"or keep %4 as it is").arg(c.id)
			.arg(d.existing->getSqlItemId().toString(),
				d.existing->getIntName(), what,
				text(old.value(m)), text(d.def.value(m))))), ptr);
	}

	/* applicable without a new certificate: CRL settings, assignments */
	try {
		if (!samePolicy(CrlPolicy::of(d.existing), c.crl))
			d.changed << "crl";
	} catch (serviceError &err) {
		/* as with crl, only all three values together replace an
		 * invalid setting: no default takes its place unsaid */
		if (err.code != "crl_settings_invalid" || !c.crlComplete)
			throw located(c.pointer, err);
		d.changed << "crl";
		warningList << qMakePair(err.code, QString("%1: %2").arg(
				c.pointer, err.getString()));
	}
	evaluateUrls(d);
	/* Assigned is what the file lists and the CA lacks; taken back is
	 * what an earlier run assigned (its row) and the file no longer
	 * lists. An assignment made outside bootstrap stays. */
	for (const auto &k : assignmentKinds) {
		const QStringList &want = assignedIn(c, k.first);
		QStringList now = ProfileStore::assigned(d.existing, k.second);
		QStringList add, remove;
		for (const QString &id : want)
			if (!now.contains(id))
				add << id;
		for (const QJsonValue &v : row[k.first].toArray())
			if (!want.contains(v.toString()) &&
			    now.contains(v.toString()))
				remove << v.toString();
		if (add.isEmpty() && remove.isEmpty())
			continue;
		d.assign[k.second] = add;
		d.unassign[k.second] = remove;
		d.changed << k.first;
	}
	d.action = d.changed.isEmpty() ? "keep" : "update";
}

/* The URLs of the CA after the run (BTD-354): what the file names over
 * what is stored; a kind it does not name stays, [] removes it. New URLs
 * are an update, the certificates issued before keep the old ones: every
 * run warns of a sub CA whose certificate differs from what its parent
 * gives now, until it is renewed */
void Run::evaluateUrls(Decision &d)
{
	const CaDef &c = f.cas[d.ca];
	CaUrls old;
	bool damaged = false;
	try {
		if (d.existing)
			old = CaUrls::of(d.existing);
	} catch (serviceError &err) {
		/* the values of the file replace a damaged row */
		if (err.code != "ca_urls_invalid" || c.urls.isEmpty())
			throw located(c.pointer, err);
		damaged = true;
		warningList << qMakePair(err.code, QString("%1: %2").arg(
				c.pointer, err.getString()));
	}
	d.urls = old;
	for (auto u = c.urls.constBegin(); u != c.urls.constEnd(); ++u)
		d.urls.set(u.key(), u.value());
	if (damaged || d.urls.urls(CaUrls::crl) != old.urls(CaUrls::crl))
		d.changed << "distribution_points";
	if (damaged || d.urls.urls(CaUrls::caIssuers) !=
			old.urls(CaUrls::caIssuers) ||
	    d.urls.urls(CaUrls::ocsp) != old.urls(CaUrls::ocsp))
		d.changed << "aia";
	d.newUrls = damaged || d.urls != old;
	if (!d.existing)
		d.changed.clear();
	if (d.urls.urls(CaUrls::crl).isEmpty())
		warningList << qMakePair(QString("no_cdp"), tr("%1: the CA "
			"'%2' has no crl.distribution_points, the certificates "
			"it issues name no CRL").arg(c.pointer, c.id));
	if (!d.existing || c.parent.isEmpty())
		return;
	/* parents come first */
	for (const Decision &p : decisions) {
		if (p.kind != "ca" || p.id != c.parent || !p.existing ||
		    p.action == "error")
			continue;
		/* the newest certificate of the sub CA from this parent; a
		 * cross certificate has the URLs of another CA */
		const QString issuer = IssuerState::issuerId(p.existing);
		const pki_x509 *cert = nullptr;
		for (pki_x509 *g : IssuerState::generations(d.existing)) {
			const pki_x509 *signer = g->getSigner();
			if (!signer || IssuerState::issuerId(signer) != issuer)
				continue;
			if (!cert || cert->getNotBefore() < g->getNotBefore() ||
			    (cert->getNotBefore() == g->getNotBefore() &&
			     cert->getSqlItemId().toLongLong() <
					g->getSqlItemId().toLongLong()))
				cert = g;
		}
		if (!cert)
			continue;
		for (int nid : p.urls.differing(cert)) {
			QString has = CaUrls::text(cert, nid);
			warningList << qMakePair(QString("ca_url_outdated"),
				tr("%1: %2 of the CA '%3' (certificate %4) is "
				"still %5, its parent '%6' gives %7 now; renew "
				"it with 'bxc-pki renew %4'").arg(c.pointer,
				OBJ_nid2sn(nid), c.id,
				cert->getSqlItemId().toString(),
				has.isEmpty() ? tr("(none)") : has, c.parent,
				p.urls.text(nid)));
		}
		for (int nid : p.urls.kept(cert))
			warningList << qMakePair(QString("ca_url_kept"),
				tr("%1: %2 of the CA '%3' (certificate %4) is "
				"%5, its parent '%6' has no value; a renewal "
				"keeps it").arg(c.pointer, OBJ_nid2sn(nid), c.id,
				cert->getSqlItemId().toString(),
				CaUrls::text(cert, nid), c.parent));
	}
}

bool Run::inFile(const QString &kind, const QString &id) const
{
	for (const DocDef &doc : f.docs)
		if (doc.kind == kind && doc.id == id)
			return true;
	return false;
}

/* A profile or policy id of the file, or (database open) of the
 * database */
/* retired: set when the document exists only in the database and its
 * newest version is retired; a document of the file is stored as a new,
 * not retired version (evaluateDoc) */
bool Run::known(const QString &kind, const QString &id, bool *retired) const
{
	if (retired)
		*retired = false;
	if (inFile(kind, id))
		return true;
	if (!dbOpen)
		return false;
	try {
		bool r = ProfileStore::show(kind, id).retired;
		if (retired)
			*retired = r;
	} catch (serviceError &err) {
		if (err.code != "document_not_found")
			throw;
		return false;
	}
	return true;
}

/* issued_with, profiles and policies name documents of the file or the
 * database: unknown_reference at the pointer of the id. profiles and
 * policies are assigned, so a retired database document is refused with
 * the code of ProfileStore::assign (document_retired, BTD-232);
 * issued_with only records how the CA was issued, a profile retired since
 * then stays a valid record */
void Run::document(const QString &kind, const QString &id,
		const QString &ptr, bool assigned) const
{
	bool retired;
	if (!known(kind, id, &retired))
		throw atMember(serviceError("unknown_reference",
			QString("%1: %2").arg(ptr, tr("there is no %1 "
			"'%2' in the file or the database")
			.arg(kind, id))), ptr);
	if (assigned && retired)
		throw atMember(serviceError("document_retired",
			QString("%1: %2").arg(ptr, tr("the %1 '%2' "
			"of the database is retired").arg(kind, id))), ptr);
	/* assign() and every issuance refuse a stored document with a
	 * mistake (BTD-347, BTD-374): said by --plan and when nothing
	 * changes. issued_with only records a name: issuedWithFits()
	 * warns */
	if (!assigned || inFile(kind, id))
		return;
	try {
		if (kind == "policy")
			ProfileStore::policy(id);
		else
			ProfileStore::profile(id);
	} catch (serviceError &err) {
		throw located(ptr, err);
	}
}

void Run::references(const CaDef &c) const
{
	if (!c.issuedWith.isEmpty())
		document("profile", c.issuedWith,
			jsonMember(c.pointer, "issued_with"), false);
	for (const auto &k : assignmentKinds) {
		const QStringList &ids = assignedIn(c, k.first);
		for (int i = 0; i < ids.size(); i++)
			document(k.second, ids[i], jsonItem(jsonMember(c.pointer,
				k.first), i), true);
	}
}

/* issued_with is not applied, but a profile that contradicts the CA would
 * be a misleading record: every mismatch of the profile (from the file or
 * the database) with the CA's key type, path_len and validity is a
 * warning issued_with_mismatch at the pointer of issued_with (BTD-233).
 * The validity is the one the CA is made with: not_before or now, then
 * not_after or validity (default P10Y for a root, P5Y below) */
void Run::issuedWithFits(const CaDef &c)
{
	if (c.issuedWith.isEmpty())
		return;
	QJsonObject doc;
	for (const DocDef &d : f.docs)
		if (d.kind == "profile" && d.id == c.issuedWith)
			doc = d.doc;
	QString ptr = jsonMember(c.pointer, "issued_with");
	if (doc.isEmpty()) {
		doc = ProfileStore::show("profile", c.issuedWith).document;
		try {
			ProfileStore::profile(c.issuedWith);
		} catch (serviceError &err) {
			warningList << qMakePair(err.code, QString("%1: %2")
				.arg(ptr, err.getString()));
			return;
		}
	}
	Profile p;
	QDateTime from, to;
	try {
		p = Profile::fromJson(doc);
		from = c.notBefore.isEmpty() ? QDateTime::currentDateTimeUtc() :
			(QDateTime)parseTimestamp(c.notBefore, "not_before");
		to = !c.notAfter.isEmpty() ?
			(QDateTime)parseTimestamp(c.notAfter, "not_after") :
			parseDuration(!c.validity.isEmpty() ? c.validity :
				c.parent.isEmpty() ? "P10Y" : "P5Y", "validity")
				.addTo(from);
	} catch (errorEx &) {
		return;  // the profile entry or the CA reports it
	}
	for (const auto &m : p.caMismatches(c.key, c.pathLen, from, to))
		warningList << qMakePair(QString("issued_with_mismatch"),
			QString("%1: %2 (%3)").arg(ptr, m.second, m.first));
}

/* --- enrollment (BTD-356) ------------------------------------------------- */

serviceError refusal(const QString &code, const QString &ptr,
		const QString &why)
{
	return atMember(serviceError(code, QString("%1: %2").arg(ptr, why)), ptr);
}

QJsonObject jsonOf(const QByteArray &document)
{
	return QJsonDocument::fromJson(document).object();
}

QByteArray documentOf(const QJsonObject &o)
{
	return QJsonDocument(o).toJson(QJsonDocument::Compact);
}

/* The members in which two documents differ */
QStringList differing(const QJsonObject &a, const QJsonObject &b)
{
	QStringList l;
	QStringList keys = a.keys() + b.keys();
	keys.removeDuplicates();
	for (const QString &k : keys)
		if (!same(a.value(k), b.value(k)))
			l << k;
	l.sort();
	return l;
}

/* The end of a registration: validity counts from its creation, so that a
 * second run does not move it */
QString endOf(const RegistrationDef &r, const QString &created)
{
	if (!r.validity.isValid())
		return QString();
	QDateTime from = QDateTime::fromString(created, Qt::ISODate);
	QDateTime end = r.validity.addTo(from);
	if (!from.isValid() || !end.isValid())
		throw refusal("bootstrap_conflict", jsonMember(r.pointer,
			"validity"), tr("the stored creation time '%1' of the "
			"registration is damaged, its end cannot be computed; "
			"give it a new secret, which makes a new registration")
			.arg(created));
	return AuditLog::rfc3339(end);
}

const Decision *Run::caDecision(const QString &id) const
{
	for (const Decision &d : decisions)
		if (d.kind == "ca" && d.id == id)
			return &d;
	return nullptr;
}

/* A CA that signs for clients: nobody is there to type a password or a PIN */
void Run::enrollmentCa(const QString &id, const QString &ptr) const
{
	const Decision *d = caDecision(id);
	if (!d || d->action == "error")
		throw refusal(d ? d->error["code"].toString() :
			QString("unknown_reference"), ptr,
			tr("the CA '%1' is not set up").arg(id));
	QString code;
	if (d->existing)
		code = IssuerState::signingObstacle(d->existing);
	else if (f.cas[d->ca].keyPassword.isSet())
		code = "key_password_required";
	if (code == "no_private_key")
		throw refusal(code, ptr, tr("the database has no private key of "
			"the CA '%1': it cannot sign").arg(id));
	if (code == "key_on_token")
		throw refusal(code, ptr, tr("the key of the CA '%1' is on a "
			"token, which asks for a PIN: no client can enroll "
			"there").arg(id));
	if (!code.isEmpty())
		throw refusal(code, ptr, tr("the key of the CA '%1' has a "
			"password of its own, which nobody types in "
			"xca-server: no client can enroll there").arg(id));
}

/* The profile of an alias or a registration: it signs requests and every CA
 * of the alias has it, as the file leaves the CAs */
Profile Run::enrollmentProfile(const EnrollmentDef &e, const QString &id,
		const QString &ptr) const
{
	Profile p;
	document("profile", id, ptr, true);
	try {
		p = inFile("profile", id) ? Profile() : ProfileStore::profile(id);
		for (const DocDef &doc : f.docs)
			if (doc.kind == "profile" && doc.id == id)
				p = Profile::fromJson(doc.doc);
	} catch (serviceError &err) {
		throw located(ptr, err);
	}
	if (p.keySource != "csr")
		throw refusal("profile_key_source", ptr, tr("the profile '%1' "
			"signs no certificate signing request").arg(id));
	for (const auto &c : e.cas()) {
		const Decision *d = caDecision(c.first);
		QStringList has = f.cas[d->ca].profiles;
		if (d->existing) {
			for (const QString &a : ProfileStore::assigned(
						d->existing, "profile"))
				if (!d->unassign.value("profile").contains(a))
					has << a;
		}
		if (!has.contains(id))
			throw refusal("profile_not_assigned", ptr, tr("the "
				"profile '%1' is not assigned to the CA '%2'")
				.arg(id, c.first));
	}
	return p;
}

/* As it is stored: the CAs by their issuer id. A CA that this run makes has
 * none before */
QByteArray Run::aliasDocument(const EnrollmentDef &e) const
{
	auto issuer = [this](const QString &id) -> QJsonValue {
		const Decision *d = caDecision(id);
		return d && d->existing ? IssuerState::issuerId(d->existing) :
				QString("new CA ") + id;
	};
	QJsonObject doc = e.doc;
	if (e.ca.isObject()) {
		QJsonObject map = e.ca.toObject();
		for (const QString &type : map.keys())
			map[type] = issuer(map[type].toString());
		doc["ca"] = map;
	} else {
		doc["ca"] = issuer(e.ca.toString());
	}
	if (!e.trustedCas.isEmpty()) {
		QJsonArray cas;
		for (const QString &id : e.trustedCas)
			cas << issuer(id);
		doc["trusted_client_cas"] = cas;
	}
	return documentOf(doc);
}

void Run::evaluateAlias(Decision &d)
{
	const EnrollmentDef &e = f.enrollment[d.enr];
	if (!e.skipReason.isEmpty()) {
		/* it must not go on under rules the file no longer has */
		d.reason = e.skipReason;
		d.action = d.hasRow && d.alias.enabled ? "update" : "skip";
		if (d.action == "update")
			d.changed << "enabled";
		return;
	}
	for (const auto &c : e.cas())
		enrollmentCa(c.first, c.second);
	enrollmentProfile(e, e.profile, jsonMember(e.pointer, "profile"));
	if (!e.trustedCas.isEmpty())
		warningList << qMakePair(QString("trusted_client_cas_unused"),
			tr("%1: stored, but without effect yet: a certificate of "
			"another CA does not log in").arg(jsonMember(e.pointer,
				"trusted_client_cas")));
	if (e.auth == "tls-client-cert")
		warningList << qMakePair(QString("no_first_certificate"),
			tr("%1: a client certificate only renews itself yet: "
			"this alias issues no first certificate").arg(
				jsonMember(e.pointer, "auth")));
	if (!d.hasRow) {
		d.action = "create";
		return;
	}
	d.changed = differing(jsonOf(d.alias.document),
				jsonOf(aliasDocument(e)));
	if (d.alias.enabled != e.enabled)
		d.changed << "enabled";
	d.action = d.changed.isEmpty() ? "keep" : "update";
}

/* The stored row a line of the file means: one with its identity and its
 * secret, in use or retired. One that is retired comes back with its use
 * count, so that removing a line and adding it again is no way around
 * reusable false. No row: a new registration */
void Run::matchRow(Decision &d, const QList<Enrollment::Registration> &rows,
		const QMap<qint64, Enrollment::SecretState> &states) const
{
	const RegistrationDef &r = f.enrollment[d.enr].registrations[d.reg];
	const QString id = registrationIdentity(r.name, r.doc);
	/* in use or retired, by what is known of the secret */
	QMap<int, Enrollment::Registration> active, retired;
	/* of several rows in the same state the one that was used more: the
	 * others must not make it new again */
	auto keep = [](QMap<int, Enrollment::Registration> &m, int state,
			const Enrollment::Registration &row) {
		if (!m.contains(state) || m[state].uses <= row.uses)
			m[state] = row;
	};
	for (const Enrollment::Registration &row : rows) {
		if (registrationIdentity(row.name, jsonOf(row.document)) != id)
			continue;
		if (ctx.plan && !row.retired)
			keep(active, Enrollment::sameSecret, row);
		else if (!ctx.plan)
			keep(row.retired ? retired : active, states.value(
				row.id, Enrollment::unreadableSecret), row);
	}
	auto take = [&d](const Enrollment::Registration &row, bool repair) {
		d.row = row;
		d.hasRow = true;
		if (row.retired)
			d.changed << "retired";
		if (repair)
			d.changed << "secret_unreadable";
		d.newSecret = repair;
	};
	if (active.contains(Enrollment::sameSecret))
		take(active[Enrollment::sameSecret], false);
	else if (retired.contains(Enrollment::sameSecret))
		take(retired[Enrollment::sameSecret], false);
	else if (active.contains(Enrollment::unreadableSecret))
		take(active[Enrollment::unreadableSecret], true);
	/* nobody can tell whether the secret is the same: taken as such, or
	 * a used registration would be new again */
	else if (retired.contains(Enrollment::unreadableSecret) &&
		 !active.contains(Enrollment::otherSecret) &&
		 !retired.contains(Enrollment::otherSecret))
		take(retired[Enrollment::unreadableSecret], true);
	if (d.hasRow && !d.newSecret)
		return;
	const Enrollment::Registration old = retired.value(
				Enrollment::unreadableSecret);
	if (old.id != d.row.id && old.uses > d.row.uses)
		d.usedUnknown = old.id;
}

void Run::evaluateRegistration(Decision &d)
{
	const EnrollmentDef &e = f.enrollment[d.enr];
	const RegistrationDef &r = e.registrations[d.reg];
	const RegistrationRules &rules = r.rules;
	const QString own = rules.profile.isEmpty() ? e.profile : rules.profile;
	Profile p = enrollmentProfile(e, own, rules.profile.isEmpty() ?
			jsonMember(e.pointer, "profile") :
			jsonMember(r.pointer, "profile"));

	Registration values;
	values.applicationUri = rules.applicationUri;
	values.organization = rules.organization;
	values.userName = rules.user;
	values.httpsHost = rules.httpsHost;
	try {
		p.checkRegistration(values, rules.uriPattern.ok());
	} catch (serviceError &err) {
		QString field = err.details["field"].toString();
		throw located(field.isEmpty() ? r.pointer :
				jsonMember(r.pointer, field), err);
	}
	if (r.doc.contains("application_uri") && !p.uriFromRegistration())
		throw refusal("profile_registration_invalid", jsonMember(
			r.pointer, "application_uri"), tr("the profile '%1' "
			"allows no URI: no request would ever fit")
			.arg(own));
	for (const QString &m : p.unusedValues(values))
		warningList << qMakePair(QString("profile_option_unused"),
			tr("%1: the profile '%2' puts it into no certificate; a "
			"request must agree with it all the same").arg(
				jsonMember(r.pointer, m), own));
	for (const QString &name : rules.broad)
		warningList << qMakePair(QString("registration_pattern_broad"),
			tr("%1: the pattern '%2' of the registration '%3' of the "
			"alias %4 matches every name of its kind: whoever has "
			"this secret gets a certificate for every such name")
			.arg(jsonMember(r.pointer, "allowed_names"), name,
				r.name, e.id()));

	if (d.usedUnknown && !rules.reusable)
		warningList << qMakePair(QString("registration_secret_unknown"),
			tr("%1: a removed registration '%2' of the alias %3 (id "
			"%4) was used, and its secret cannot be read: if it was "
			"this one, the registration can be used once more; a new "
			"secret is safe").arg(r.pointer, r.name, e.id())
			.arg(d.usedUnknown));
	if (!d.hasRow) {
		d.action = "create";
		d.row.document = documentOf(r.doc);
		return;
	}
	QString end = endOf(r, d.row.created);
	d.changed << differing(jsonOf(d.row.document), r.doc);
	if (end != d.row.notAfter)
		d.changed << "validity";
	bool back = d.row.retired;
	d.row.retired = false;
	d.row.document = documentOf(r.doc);
	d.row.notAfter = end;
	d.action = d.changed.isEmpty() ? "keep" : "update";
	if (!back && !d.newSecret)
		return;
	auto warn = [&](const char *code, const QString &why) {
		warningList << qMakePair(QString(code), tr("%1: the registration "
			"'%2' of the alias %3 (id %4) %5").arg(r.pointer, r.name,
			e.id()).arg(d.row.id).arg(why));
	};
	if (back && d.newSecret)
		warn("registration_secret_unknown", tr("was removed and is back "
			"with its use count, although its old secret cannot be "
			"read and may have been another one; a new secret makes "
			"a new registration"));
	if (!rules.reusable && d.row.uses > 0)
		warn("registration_used", tr("was used already and is not "
			"reusable; a new secret makes a new registration"));
	if (!end.isEmpty() && QDateTime::fromString(end, Qt::ISODate) <
			QDateTime::currentDateTimeUtc())
		warn("registration_expired", tr("ended at %1").arg(end));
}

void Run::evaluateRegistrations(int enr, const QMap<qint64,
		Enrollment::SecretState> &states)
{
	const EnrollmentDef &e = f.enrollment[enr];
	QList<Enrollment::Registration> rows;
	if (dbOpen)
		rows = Enrollment::registrations(e.protocol, e.label);
	QList<qint64> taken;
	for (int i = 0; i < e.registrations.size(); i++) {
		const RegistrationDef &r = e.registrations[i];
		Decision d;
		d.kind = "registration";
		d.id = e.id() + "/" + r.name;
		d.pointer = r.pointer;
		d.enr = enr;
		d.reg = i;
		d.row.protocol = e.protocol;
		d.row.label = e.label;
		d.row.name = r.name;
		matchRow(d, rows, states);
		if (d.hasRow)
			taken << d.row.id;
		try {
			evaluateRegistration(d);
		} catch (serviceError &err) {
			record(d, err);
		}
		decisions << d;
		if (ctx.plan && dbOpen)
			uncheckedList << unchecked("registration:" + d.id, tr(
				"whether the secret changed, which makes a new "
				"registration, and whether a removed one comes "
				"back with its use count"));
	}
	/* each profile once: a name can have hundreds of registrations. One
	 * that is missing is an error of its registration */
	QMap<QString, Profile> profiles;
	auto profileOf = [&e](const RegistrationDef &r) {
		return r.rules.profile.isEmpty() ? e.profile : r.rules.profile;
	};
	QSet<QString> tried;
	for (const RegistrationDef &r : e.registrations) {
		const QString id = profileOf(r);
		if (tried.contains(id))
			continue;
		tried << id;
		try {
			profiles[id] = enrollmentProfile(e, id, r.pointer);
		} catch (serviceError &) {
			continue;
		}
	}
	for (int i = 1; i < e.registrations.size(); i++) {
		for (int k = 0; k < i; k++) {
			const RegistrationDef &a = e.registrations[i],
					&b = e.registrations[k];
			if (a.name != b.name)
				continue;
			auto p = profiles.constFind(profileOf(a)),
				q = profiles.constFind(profileOf(b));
			if (p == profiles.constEnd() || q == profiles.constEnd() ||
			    !a.rules.overlaps(*p, b.rules, *q))
				continue;
			warningList << qMakePair(QString("registration_overlap"),
				tr("%1: one request can fit this registration "
				"and %2; it is refused then "
				"(registration_ambiguous)")
				.arg(a.pointer, b.pointer));
		}
	}
	for (const Enrollment::Registration &row : rows) {
		if (row.retired || taken.contains(row.id))
			continue;
		Decision d;
		d.kind = "registration";
		d.id = e.id() + "/" + row.name;
		d.pointer = e.pointer;
		d.action = "remove";
		d.row = row;
		decisions << d;
	}
}

/* The tables are the state. Access ends with its line in the file: what is
 * stored and not in the file is disabled or retired. A file without the
 * section leaves everything as it is */
void Run::evaluateEnrollment()
{
	if (!f.hasEnrollment)
		return;
	QMap<QString, Enrollment::Alias> stored;
	QMap<qint64, Enrollment::SecretState> states;
	if (dbOpen)
		for (const Enrollment::Alias &a : Enrollment::aliases())
			stored[a.protocol + ":" + a.label] = a;
	if (dbOpen && !ctx.plan) {
		QList<Enrollment::Presented> given;
		QStringList seen;
		for (const EnrollmentDef &e : f.enrollment) {
			for (const RegistrationDef &r : e.registrations) {
				QString login = e.id() + "/" + r.name;
				if (!e.skipReason.isEmpty() ||
				    seen.contains(login))
					continue;
				seen << login;
				given << Enrollment::Presented { e.protocol,
					e.label, r.name,
					secretAt[r.secret.pointer] };
			}
		}
		states = Enrollment::compare(given);
	}
	for (int i = 0; i < f.enrollment.size(); i++) {
		const EnrollmentDef &e = f.enrollment[i];
		Decision d;
		d.kind = "enrollment";
		d.id = e.id();
		d.pointer = e.pointer;
		d.enr = i;
		d.hasRow = stored.contains(d.id);
		d.alias = stored.take(d.id);
		d.alias.protocol = e.protocol;
		d.alias.label = e.label;
		try {
			evaluateAlias(d);
		} catch (serviceError &err) {
			record(d, err);
		}
		decisions << d;
		if (d.action == "error")
			uncheckedList << unchecked("enrollment:" + d.id, tr(
				"its registrations, until its error is corrected"));
		else if (e.skipReason.isEmpty())
			evaluateRegistrations(i, states);
	}
	for (const Enrollment::Alias &a : stored) {
		QList<Decision> gone;
		for (const Enrollment::Registration &row :
				Enrollment::registrations(a.protocol, a.label)) {
			Decision d;
			d.kind = "registration";
			d.id = a.protocol + ":" + a.label + "/" + row.name;
			d.pointer = "/enrollment";
			d.action = "remove";
			d.row = row;
			if (!row.retired)
				gone << d;
		}
		if (!a.enabled && gone.isEmpty())
			continue;
		Decision d;
		d.kind = "enrollment";
		d.id = a.protocol + ":" + a.label;
		d.pointer = "/enrollment";
		d.action = "remove";
		d.alias = a;
		decisions << d;
		decisions << gone;
	}
}

void Run::applyAlias(Decision &d)
{
	if (d.action == "skip" || d.action == "keep")
		return;
	ctx.step = tr("enrollment alias '%1'").arg(d.id);
	if (d.action == "remove") {
		Enrollment::store(ctx.svc, d.alias, true);
		d.alias.enabled = false;
		return;
	}
	const EnrollmentDef &e = f.enrollment[d.enr];
	if (e.skipReason.isEmpty()) {
		/* now every CA of the file has its certificate */
		d.alias.document = aliasDocument(e);
		d.alias.enabled = e.enabled;
	} else {
		d.alias.enabled = false;
	}
	Enrollment::store(ctx.svc, d.alias);
}

void Run::applyRegistration(Decision &d)
{
	if (d.action == "keep")
		return;
	ctx.step = tr("registration '%1'").arg(d.id);
	if (d.action == "remove") {
		d.row.retired = true;
		Enrollment::update(ctx.svc, d.row);
		return;
	}
	const EnrollmentDef &e = f.enrollment[d.enr];
	const RegistrationDef &r = e.registrations[d.reg];
	const Passwd &secret = secretAt[r.secret.pointer];
	if (!keyChecked && Enrollment::replaceLostKey(ctx.svc))
		warningList << qMakePair(QString("enrollment_key_replaced"),
			tr("the key of the registration secrets did not open with "
			"the database password (another program changed the "
			"password) and was replaced: the secrets of this file "
			"are stored again, every other one is lost"));
	keyChecked = true;
	if (d.action == "update") {
		Enrollment::update(ctx.svc, d.row,
				d.newSecret ? &secret : nullptr);
		return;
	}
	d.row.created = AuditLog::rfc3339(QDateTime::currentDateTimeUtc());
	d.row.notAfter = endOf(r, d.row.created);
	d.row.id = Enrollment::add(ctx.svc, d.row, secret, e.minSecretLength);
}

int Run::count(const QString &action) const
{
	int n = 0;
	for (const Decision &d : decisions)
		if (d.action == action && d.kind != "secret")
			n++;
	return n;
}

AuditParams Run::auditParams(bool counts) const
{
	AuditParams p;
	p.set("file_sha256", f.sha256);
	p.set("schema", f.schema);
	if (counts) {
		p.set("created", count("create"));
		p.set("kept", count("keep"));
		p.set("updated", count("update"));
		p.set("removed", count("remove"));
		p.set("skipped", (int)f.skipped.size());
	}
	return p;
}

void Run::apply(const AuditParams &params)
{
	runInTransaction(ctx, { [this, params](CommandContext &) {
		/* the first entry of the run, so on a new database seq 1 */
		AuditLog::append(ctx.svc, actionApply, "database", QString(),
				params);
		for (Decision &d : decisions) {
			try {
				if (d.kind == "ca")
					applyCa(d);
				else if (d.kind == "enrollment")
					applyAlias(d);
				else if (d.kind == "registration")
					applyRegistration(d);
				else
					applyDoc(d);
			} catch (errorEx &err) {
				QString step = ctx.step;
				ctx.step.clear();
				QString detail = err.getString();
				if (!step.isEmpty())
					detail = tr("%1 was not written: %2")
						.arg(step, detail);
				serviceError e(JsonReport::error(err)["code"]
					.toString(), QString("%1: %2")
					.arg(d.pointer, detail));
				if (auto *s = dynamic_cast<serviceError *>(&err))
					e.details = s->details;
				throw atMember(e, d.pointer);
			}
		}
		ctx.step.clear();
		/* the rows as they are now: a kind the file does not name may
		 * have been changed by another process since evaluateNames() */
		for (const Decision &d : decisions) {
			if (!d.newUrls)
				continue;
			try {
				CaUrls::of(d.existing).checkNames(d.existing);
			} catch (serviceError &err) {
				throw located(d.pointer, err);
			}
		}
	} });
}

void Run::applyDoc(Decision &d)
{
	const DocDef &doc = f.docs[d.doc];
	ctx.step = tr("%1 '%2'").arg(doc.kind, doc.id);
	if (d.action == "create")
		d.stored = ProfileStore::create(ctx.svc, doc.kind, doc.doc);
	else if (d.action == "update")
		d.stored = ProfileStore::update(ctx.svc, doc.kind, doc.doc);
	if (d.action != "keep" || !d.hasRow) {
		QJsonObject row;
		row["name"] = d.stored.name;
		row["version"] = d.stored.version;
		writeRow(doc.kind, doc.id, row);
	}
}

/* The row of a CA: its certificate, the definition it was made from, and
 * the profiles and policies the file assigns (what a later run may take
 * back) */
QJsonObject caRow(const pki_x509 *cert, const QJsonObject &def,
		const CaDef &c)
{
	QJsonObject row;
	row["item"] = cert->getSqlItemId().toLongLong();
	row["name"] = cert->getIntName();
	row["definition"] = def;
	row["sha256"] = sha256Hex(QJsonDocument(def)
				.toJson(QJsonDocument::Compact));
	for (const auto &k : assignmentKinds)
		row[k.first] = QJsonArray::fromStringList(
				assignedIn(c, k.first));
	return row;
}

void Run::applyCa(Decision &d)
{
	const CaDef &c = f.cas[d.ca];
	if (d.action == "skip")
		return;
	if (d.action == "keep") {
		made[c.id] = d.existing;
		return;
	}
	if (d.action == "update") {
		pki_x509 *ca = d.existing;
		if (d.changed.contains("crl")) {
			ctx.step = tr("CRL settings of '%1'")
					.arg(ca->getIntName());
			c.crl.store(ctx.svc, ca);
		}
		if (d.changed.contains("distribution_points") ||
		    d.changed.contains("aia")) {
			ctx.step = tr("URLs of '%1'").arg(ca->getIntName());
			/* again in the transaction: another process may have
			 * changed a kind the file does not name */
			CaUrls urls;
			try {
				urls = CaUrls::of(ca);
			} catch (serviceError &err) {
				if (err.code != "ca_urls_invalid")
					throw;
			}
			for (auto u = c.urls.constBegin();
			     u != c.urls.constEnd(); ++u)
				urls.set(u.key(), u.value());
			urls.store(ctx.svc, ca, existingCas());
		}
		for (const auto &k : assignmentKinds) {
			ctx.step = tr("%1 assignment of '%2'").arg(k.second,
					ca->getIntName());
			for (const QString &id : d.unassign.value(k.second))
				ProfileStore::unassign(ctx.svc, ca, k.second,
							id);
			for (const QString &id : d.assign.value(k.second))
				ProfileStore::assign(ctx.svc, ca, k.second, id);
		}
		writeRow("ca", c.id, caRow(ca, d.def, c));
		made[c.id] = ca;
		return;
	}

	/* create: init's code path with the values of the file */
	Options o;
	o.add("key", c.key);
	if (!c.validity.isEmpty())
		o.add("validity", c.validity);
	if (!c.notBefore.isEmpty())
		o.add("not-before", c.notBefore);
	if (!c.notAfter.isEmpty())
		o.add("not-after", c.notAfter);
	if (!c.hash.isEmpty())
		o.add("hash", c.hash);
	if (c.pathLen >= 0)
		o.add("path-len", QString::number(c.pathLen));
	CaExtras x;
	x.subject = d.subject;
	const CaDef *parent = f.ca(c.parent);
	if (parent) {
		x.parent = made.value(parent->id);
		if (!x.parent)
			throw serviceError("internal_error", tr("the parent "
				"'%1' was not set up before").arg(parent->id));
		x.signerPassword = parent->keyPassword.value;
	}
	x.keyUsage = c.keyUsage;
	x.nameConstraints = nameConstraintsConfig(c.nameConstraints);
	x.hasCrlPolicy = true;
	x.crlPolicy = c.crl;
	x.hasUrls = true;
	x.urls = d.urls;
	x.sameRun = existingCas();
	x.passwords = true;
	x.keyPassword = c.keyPassword.value;
	x.defaultPassword = defaultKeySource;

	Options saved = ctx.opts;
	ctx.opts = o;
	CaCreated ca;
	try {
		ca = createCa(ctx, x);
	} catch (...) {
		ctx.opts = saved;
		throw;
	}
	ctx.opts = saved;
	for (const auto &k : assignmentKinds) {
		ctx.step = tr("%1 assignment of '%2'").arg(k.second,
				ca.cert->getIntName());
		for (const QString &id : assignedIn(c, k.first))
			ProfileStore::assign(ctx.svc, ca.cert, k.second, id);
	}
	writeRow("ca", c.id, caRow(ca.cert, d.def, c));
	d.existing = ca.cert;
	made[c.id] = ca.cert;
}

QJsonObject Run::entry(const Decision &d) const
{
	QJsonObject e;
	e["kind"] = d.kind;
	e["bootstrap_id"] = d.id;
	e["pointer"] = d.pointer;
	e["action"] = d.action;
	if (!d.changed.isEmpty())
		e["changed"] = QJsonArray::fromStringList(d.changed);
	if (!d.reason.isEmpty())
		e["reason"] = d.reason;
	if (!d.error.isEmpty())
		e["error"] = d.error;
	if (d.kind == "secret")
		return e;
	auto orNull = [](const QString &s) {
		return s.isEmpty() ? QJsonValue() : QJsonValue(s);
	};
	if (d.kind == "enrollment") {
		e["type"] = d.kind;
		e["protocol"] = d.alias.protocol;
		e["name"] = d.alias.label;
		e["enabled"] = d.action == "remove" ||
			d.action == "skip" || !d.reason.isEmpty() ? false :
			f.enrollment[d.enr].enabled;
		if (d.enr < 0)
			return e;
		e["ca"] = f.enrollment[d.enr].ca;
		e["profile"] = f.enrollment[d.enr].profile;
		return e;
	}
	if (d.kind == "registration") {
		e["type"] = d.kind;
		e["protocol"] = d.row.protocol;
		e["alias"] = d.row.label;
		e["name"] = d.row.name;
		e["id"] = d.row.id ? QJsonValue(d.row.id) : QJsonValue();
		e["uses"] = d.row.uses;
		e["not_after"] = orNull(d.row.notAfter);
		return e;
	}
	if (d.kind != "ca") {
		const DocDef &doc = f.docs[d.doc];
		e["type"] = doc.kind;
		e["name"] = doc.id;
		e["source"] = doc.source;
		e["version"] = d.stored.version ?
			QJsonValue(d.stored.version) : QJsonValue();
		return e;
	}
	const CaDef &c = f.cas[d.ca];
	e["type"] = QString("certificate");
	e["key_type"] = c.key;
	e["issuer_bootstrap_id"] = c.parent.isEmpty() ? QJsonValue() :
					QJsonValue(c.parent);
	e["issued_with"] = c.issuedWith.isEmpty() ? QJsonValue() :
					QJsonValue(c.issuedWith);
	e["profiles"] = QJsonArray::fromStringList(c.profiles);
	e["policies"] = QJsonArray::fromStringList(c.policies);
	if (!d.def.isEmpty())
		e["definition_sha256"] = sha256Hex(QJsonDocument(d.def)
				.toJson(QJsonDocument::Compact));
	const pki_x509 *cert = d.existing;
	for (const char *m : { "id", "serial", "fingerprint", "issuer",
			"not_before", "not_after", "crl_id", "crl_number",
			"next_update" })
		e[m] = QJsonValue();
	e["name"] = d.subject.entryCount() > 0 ? QJsonValue(
		d.subject.getEntryByNid(NID_commonName).isEmpty() ?
		d.subject.getEntry(d.subject.entryCount() - 1) :
		d.subject.getEntryByNid(NID_commonName)) : QJsonValue();
	if (!cert)
		return e;
	QJsonObject doc = JsonReport::certificate(cert);
	e["id"] = cert->getSqlItemId().toLongLong();
	e["name"] = cert->getIntName();
	e["serial"] = doc["serial"];
	e["fingerprint"] = doc["fingerprints"].toObject()["sha256"];
	e["issuer"] = doc["issuer"].toObject()["rfc4514"];
	e["subject"] = doc["subject"].toObject()["rfc4514"];
	e["not_before"] = doc["not_before"];
	e["not_after"] = doc["not_after"];
	pki_crl *crl = CrlPolicy::latestCrl(cert);
	if (crl) {
		e["crl_id"] = crl->getSqlItemId().toLongLong();
		a1int no(0L);
		if (crl->getCrlNumber(&no))
			e["crl_number"] = no.toDec().toLongLong();
		e["next_update"] = JsonReport::timestamp(crl->getNextUpdate());
	}
	return e;
}

QJsonObject Run::report() const
{
	for (const auto &w : warningList)
		ctx.result->warning(w.first, w.second);
	QJsonObject b, counts;
	b["file"] = f.path;
	b["file_sha256"] = f.sha256;
	b["schema"] = f.schema;
	b["database"] = ctx.database;
	counts["created"] = count("create");
	counts["kept"] = count("keep");
	counts["updated"] = count("update");
	counts["removed"] = count("remove");
	counts["skipped"] = (int)f.skipped.size();
	int errors = 0;
	for (const Decision &d : decisions)
		if (d.action == "error")
			errors++;
	counts["errors"] = errors;
	b["counts"] = counts;
	QJsonArray entries, skipped;
	for (const Decision &d : decisions)
		entries << entry(d);
	b["entries"] = entries;
	for (const auto &s : f.skipped) {
		QJsonObject o;
		o["element"] = s.first;
		o["reason"] = s.second;
		skipped << o;
	}
	b["skipped"] = skipped;
	if (ctx.plan)
		b["unchecked"] = uncheckedList;
	return b;
}

/* --- the command ---------------------------------------------------------- */

void cmdBootstrap(CommandContext &ctx)
{
	const Options &o = ctx.opts;
	PwDialogHeadless *h = PwDialogCore::headless();
	FileDef f = readBootstrapFile(o.value("file"));
	Run run(ctx, f);

	/* The database: --db, else the file's; its password from the
	 * file unless --password (--sqlpass) is given. SQLite: password is
	 * the database password; a server: password is the server's, the
	 * database password is key_password. */
	bool server = f.dbType != "sqlite";
	if (o.has("db"))
		ctx.database = o.value("db");
	else if (!server)
		ctx.database = QDir(f.dir).absoluteFilePath(f.dbPath);
	else
		ctx.database = QString("%1@%2%3/%4:%5").arg(f.dbUser, f.dbHost,
			f.dbPort ? QString(":%1").arg(f.dbPort) : QString(),
			f.dbType == "postgresql" ? "QPSQL" : "QMARIADB",
			f.dbName);
	SecretField dbPw = server ? f.dbKeyPassword : f.dbPassword;
	SecretField sqlPw = server ? f.dbPassword : SecretField();
	if (ctx.plan) {
		/* --plan reads no secret and opens the database without
		 * its password: public objects and settings rows only */
		h->setSource(pass_info::DatabasePassword, QString());
		h->setSource(pass_info::KeyPassword, QString());
	} else {
		run.resolveSecrets();
		if (!o.has("password") && dbPw.isSet()) {
			h->setSource(pass_info::DatabasePassword, dbPw.value);
			h->setSource(pass_info::KeyPassword, dbPw.value);
		}
		if (!o.has("sqlpass") && sqlPw.isSet())
			h->setSource(pass_info::SqlPassword, sqlPw.value);
		run.defaultKeySource = o.has("password") ?
				o.value("password") : dbPw.value;
	}
	bool exists = database_model::isRemoteDB(ctx.database) ||
			QFileInfo::exists(ctx.database);

	if (ctx.plan) {
		if (exists) {
			ctx.openDatabase();
			run.dbOpen = true;
		}
		run.evaluate();
		ctx.result->set("bootstrap", run.report());
		return;
	}
	/* a file with an error creates no database */
	if (!exists)
		run.evaluate();
	ctx.openDatabase();
	run.dbOpen = true;
	AuditParams params = run.auditParams(false);
	try {
		run.evaluate();
		params = run.auditParams(true);
		run.apply(params);
	} catch (errorEx &err) {
		/* after the rollback (runInTransaction() wrote the failure
		 * entries of the service calls again) */
		ctx.step.clear();
		AuditLog::appendFailure(ctx.svc, actionApply, "database",
			QString(), params,
			JsonReport::error(err)["code"].toString());
		throw;
	}
	ctx.result->set("bootstrap", run.report());
}

} // namespace

void registerBootstrapCommand(Registry &r)
{
	Command c;
	c.name = "bootstrap";
	c.summary = QObject::tr("set up CAs, profiles, policies and enrollment "
				"from a bootstrap file (idempotent)");
	c.description = QObject::tr(
		"  The file (urn:bxc-pki:schema:bootstrap:v1) is checked "
		"first; an error names its\n  JSON pointer. It sets up "
		"database, cas, profiles, policies and enrollment;\n  server, "
		"roles, ocsp, publishers, rollover and parent "
		"\"external\" are\n  reported as skipped. Objects are found "
		"by their bootstrap id: a second run\n  keeps them; changed "
		"CRL settings, URLs, profiles, policies and the profiles and "
		"policies\n  assigned to a CA are updates, a change that "
		"needs a new CA certificate\n  (issued_with included) is "
		"bootstrap_conflict. An enrollment alias\n  or registration "
		"the file no longer has is removed; a file without the member\n"
		"  enrollment leaves them. One transaction: all or nothing.\n  "
		"Secrets only as env: or file: references (op:// is "
		"resolved outside\n  with op run or op inject). --db "
		"replaces the file's database, --password its\n  password. "
		"--plan opens the database without its password, writes "
		"nothing and\n  lists create/keep/update/remove/skip/error per "
		"object and what it could not check.");
	c.options = QList<OptionSpec> {
		opt("file", OptionSpec::string, "<file>", QObject::tr(
			"the bootstrap file; relative paths in it are relative "
			"to its directory"), false, true),
	};
	c.writes = true;
	c.needsDatabase = false;
	c.createsDatabase = true;
	c.ownTransaction = true;
	c.handler = cmdBootstrap;
	r.add(c);
}

} // namespace bxcpki
