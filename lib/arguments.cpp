/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QList>
#include <QDebug>

#include "arguments.h"
#include "Passwd.h"

#include <stdio.h>
#include <QCommandLineParser>
#include <QRegularExpression>

#if !defined(Q_OS_WIN32)
#include <sys/ioctl.h>
#endif


const QList<arg_option> arguments::opts = {
	arg_option("audit-adopt", NULL, no_argument, true, true,
		"Sign an audit log that has more unsigned entries than the checkpoint interval allows, e.g. written without the database password or with deleted checkpoints. Records the number of adopted entries in the log; check the log first. Needs --password."),
	arg_option("audit-checkpoint-interval", "n|current", required_argument, true, true,
		"Set the audit checkpoint interval to <n> (1 to 1000; needs --password; written as a settings.update audit entry), or show it with 'current'. Prints one JSON line with the old and the new value, or the value."),
	arg_option("audit-export", "file", file_argument, true, true,
		"Write the audit log as JSON Lines to <file>, '-' for standard output."),
	arg_option("audit-key", "key-id-list", required_argument, false, true,
		"Trust anchor for --audit-verify: comma separated audit key ids (audit_keys of an earlier report or export). The check fails with reason untrusted_key unless the first audit key of the log is one of them."),
	arg_option("audit-min-checkpoint", "seq[:hash]", required_argument, false, true,
		"Trust anchor for --audit-verify: the newest checkpoint an earlier report saw, last_checkpoint_seq and last_checkpoint_hash. The check fails with reason checkpoint_truncated if the last checkpoint of the log is older than <seq>, and with checkpoint_replaced if the checkpoint <seq> has another hash. Without <hash> a log that was cut off and has grown again passes; the report says so in pin_warning."),
	arg_option("audit-rotate-key", NULL, no_argument, true, true,
		"Create a new audit key and hand over to it with a checkpoint signed by the old key, which is retired. Needs --password."),
	arg_option("audit-verify", NULL, no_argument, true, true,
		"Verify the hash chain of the audit log, the revocations against it and the indexes and triggers of an SQLite database. Prints a JSON report and exits with 1 if the check fails."),
	arg_option("confirm", "id-list", required_argument, false, false,
		"Answer the questions in the comma separated id-list with 'yes' (e.g. key.size for an RSA or DSA key outside 1024..8192 bit; above 16384 bit, and DSA below 512 bit, the key is refused). Without GUI any other question ends the command with an error; the error names the id. An unknown id is an error and nothing is opened."),
	arg_option("crlgen", "ca-identifier", required_argument, true, true,
		"Generate CRL for <ca>. Use the 'name' option to set the internal name of the new CRL."),
	arg_option("database", "database", file_argument, false, false,
		"File name (*.xdb) of the SQLite database or a remote database descriptor: [user@host/TYPE:dbname#prefix]."),
	arg_option("exit", NULL, no_argument, false, false,
		"Exit after importing items."),
	arg_option("help", NULL, no_argument, true, false,
		"Print this help and exit."),
	arg_option("hierarchy", "directory", file_argument, true, true,
		"Save OpenSSL index hierarchy in <dir>."),
	arg_option("index", "file", file_argument, true, true,
		"Save OpenSSL index in <file>."),
	arg_option("import", NULL, no_argument, false, true,
		"Import all provided items into the database. A file that "
		"cannot be read is reported and audited, and the exit code "
		"is 1; the readable items are imported."),
	arg_option("import-names", NULL, required_argument, false, true,
		"A semicolon separated list of names applied to the imported items in the order found in the PEM file and on the commandline."),
	arg_option("interactive", NULL, no_argument, false, false,
		"Ask on the terminal for passwords and PINs that no option provides (not available on Windows). Without it and without GUI, a missing password ends the command with an error."),
	arg_option("issuers", NULL, no_argument, true, true,
		"Print all known issuer certificates that have an associated private key and the CA basic constraints set to 'true'."),
	arg_option("json", NULL, no_argument, true, false,
		"Print the output of 'print', 'list-items', 'issuers', 'index' and 'hierarchy' as JSON (bxc-pki schemas) instead of text. Standard output carries JSON Lines: each document is one line of its own, several options or items give several lines, never one JSON array. With 'index' and 'hierarchy' the file name '-' writes the document to standard output, any other name writes it as a JSON file ('hierarchy' writes one file for all CAs, no directory). Errors go to standard error as one JSON error object each, with exit code 1; messages go to standard error. A key document holds only the public key; key passwords and PINs are never printed. A request with a challenge password has no embedded PEM, only \"challenge_password_present\": true, because the signed request contains the password; its raw data is available with 'pem' (or 'pem-file') and 'select' without 'json'."),
	arg_option("keygen", "type", required_argument, true, true,
		"Generate a new key and import it into the database. Use the 'name' option to set the internal name of the new key. The <type> parameter has the format: '[RSA|DSA|EC]:[<size>|<curve>]' or one of the types without size or curve: ED25519, ED448, ML-DSA-44, ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-128s, SLH-DSA-SHA2-128f, SLH-DSA-SHA2-192s, SLH-DSA-SHA2-192f, SLH-DSA-SHA2-256s, SLH-DSA-SHA2-256f, SLH-DSA-SHAKE-128s, SLH-DSA-SHAKE-128f, SLH-DSA-SHAKE-192s, SLH-DSA-SHAKE-192f, SLH-DSA-SHAKE-256s, SLH-DSA-SHAKE-256f."),
	arg_option("list-curves", NULL, no_argument, true, false,
		"Prints all known Elliptic Curves."),
	arg_option("list-items", NULL, no_argument, true, true,
		"List all items in the database."),
	arg_option("migrate-template", "template", required_argument, true, true,
		"Turn the template <template> (internal name or item id; a default template such as TLS_server by its name) into a generic certificate profile in the profile store (BTD-167). Use the 'name' option to set the profile id, default 'xca-' plus the template name. The template stays; values a profile cannot hold end the command with an error that names them."),
	arg_option("name", "internal-name", required_argument, false, true,
		"Provides the name of new generated items. An automatic name will be generated if omitted."),
	arg_option("no-native-dialogs", NULL, no_argument, false, false,
		"Disables the native dialogs of the operating system for messages and file operations and uses Qt specific dialogs instead."),
	arg_option("no-gui", NULL, no_argument, true, false,
		"Do not start the GUI. Alternatively set environment variable XCA_NO_GUI=1 or call xca as 'xca-console' symlink."),
	arg_option("password", "password", required_argument, false, false,
		"Database password for unlocking the database. Without GUI it is checked when the database is opened, a wrong one ends the command with an error; without this option only the public objects can be listed. An empty value (--password \"\") is an error and nothing is opened, as is a source that yields an empty password; a database with an empty password is opened without this option. It also answers every request for the database password and for keys with their own password. See below for password format options."),
	arg_option("pem", NULL, no_argument, true, false,
		"Print PEM representation of provided files. Prints only the public part of private keys."),
	arg_option("pem-file", NULL, file_argument, true, false,
		"Specify a file name for the PEM data. Implies '--pem'."),
	arg_option("print", NULL, no_argument, true, false,
		"Print a synopsis of provided files."),
	arg_option("select", "id-list", required_argument, true, true,
		"Selects all items in the comma separated id-list to be shown with 'print', 'text' or 'pem'."),
	arg_option("sqlpass", "password", required_argument, false, false,
		"Password to access the remote SQL server. An empty value (--sqlpass \"\") is an error and nothing is opened. See below for password format options."),
	arg_option("text", NULL, no_argument, true, false,
		"Print the content of provided files as OpenSSL does."),
	arg_option("verbose", NULL, no_argument, false, false,
		"Print debug log on stderr. Same as setting XCA_DEBUG=all. See XCA_DEBUG"),
	arg_option("version", NULL, no_argument, true, false,
		"Print version information and exit."),
	arg_option("yes", NULL, no_argument, false, false,
		"Answer every question with 'yes'. Without GUI and without this option or --confirm a question ends the command with an error and nothing is changed."),
};

/* Options whose value is a password source: loggable() masks them.
 * Every new option that takes a secret belongs here. */
const QStringList arguments::secret_opts = { "password", "sqlpass" };

/* The value of a secret option for the log: env:, file:, fd: and stdin
 * only name the source (see PwDialogHeadless::isSource()), any other
 * value carries the secret itself. Not linked to xcalib (xcadoc). */
static QString maskSecret(const QString &value)
{
	if (value == "stdin" || value.startsWith("env:") ||
	    value.startsWith("file:") || value.startsWith("fd:"))
		return value;
	if (value.startsWith("pass:"))
		return QString("pass:***");
	return QString("***");
}

/* The command line with the values of all secret options masked */
QStringList arguments::loggable(int argc, char *argv[])
{
	QStringList out;
	bool mask_next = false;

	for (int i = 0; i < argc; i++) {
		QString arg = QString::fromUtf8(argv[i]);
		if (mask_next) {
			out << maskSecret(arg);
			mask_next = false;
			continue;
		}
		if (arg.startsWith("-")) {
			int dashes = arg.startsWith("--") ? 2 : 1;
			int eq = arg.indexOf('=');
			QString name = arg.mid(dashes,
					eq < 0 ? -1 : eq - dashes);
			if (secret_opts.contains(name)) {
				if (eq < 0) {
					mask_next = true;
				} else {
					arg = arg.left(eq + 1) +
						maskSecret(arg.mid(eq + 1));
				}
			}
		}
		out << arg;
	}
	return out;
}

static QMap<QString, QString> getPassDoc()
{
	QMap<QString, QString> passdoc;
	passdoc["pass:password"] = "The actual password is password. Since the password is visible to utilities (like 'ps' under Unix) this form should only be used where security is not important.";
	passdoc["env:var"] = "Obtain the password from the environment variable var. Since the environment of other processes is visible on certain platforms (e.g. ps under certain Unix OSes) this option should be used with caution.";
	passdoc["file:pathname"] = "The first line of pathname is the password. If the same pathname argument is supplied to password and sqlpassword arguments then the first line will be used for both passwords. pathname need not refer to a regular file: it could for example refer to a device or named pipe.";
	passdoc["fd:number"] = "Read the password from the file descriptor number. This can be used to send the data via a pipe for example.";
	passdoc["stdin"] = "Read the password from standard input.";

	return passdoc;
}

arg_option::arg_option(const char *l, const char *a, int has,
			bool n, bool nd, const char *h)
	: long_opt(l), arg(a), arg_type(has), no_gui(n), need_db(nd), help(h)
{
}

QCommandLineOption arg_option::getCmdOption() const
{
	switch (arg_type) {
	case no_argument: return QCommandLineOption(long_opt, help);
	default: return QCommandLineOption(long_opt, help, long_opt);
	}
}

static QString splitQstring(int offset, int width, const QString &text)
{
	QStringList lines;
	QString line;

	foreach(const QString &word, text.split(" ")) {
		if (line.size() + word.size() < width - offset) {
			line += " " + word;
			continue;
		}
		lines += line;
		line = word;
	}
	lines += line;
	return lines.join(QString("\n") +QString().fill(' ', offset));
}

QString arguments::man()
{
	QString s;
	QMap<QString, QString> passdoc = getPassDoc();

	for (auto i = opts.begin(); i != opts.end(); ++i) {
		QString longopt = i->long_opt;
		if (i->arg)
			longopt += QString("=<%1>").arg(i->arg);
		s += QString(".TP\n.B \\-\\-%1%3\n%2\n")
			.arg(longopt)
			.arg(i->help)
			.arg(i->need_db ? " *" : "");
	}
	s += ".br\n.TP\n"
"Options marked with an asterisk need a database. Either from the commandline or as default database.\n"
"\n.SH PASS PHRASE ARGUMENTS\n"
"The password options accept the same syntax as openssl does:\n";
	foreach(QString key, passdoc.keys())
		s += QString(".TP\n.B %1\n%2\n").arg(key).arg(passdoc[key]);
	return s;
}

static QString esc(QString msg)
{
	return msg.replace(QRegularExpression("([\\*@:'_])"), "\\\\1");
}

QString arguments::rst()
{
	QString s = "..\n"
"  Automatically created by\n"
"  XCA_ARGUMENTS=rst ./xca arguments.rst\n\n";

	QMap<QString, QString> passdoc = getPassDoc();
	int space = (maxOptWidth() + 4) * -1;

	for (auto i = opts.begin(); i != opts.end(); ++i) {
		QString longopt = i->long_opt;
		if (i->arg)
			longopt += QString("=%1").arg(esc(i->arg));
		s += QString("--%1 %2%3\n")
			.arg(esc(longopt), space)
			.arg(esc(i->help))
			.arg(i->need_db ? " [#need-db]_" : "");
	}
	s += "\n\n"
".. [#need-db] Requires a database. Either from the commandline or as default database.\n\n"
"Passphrase arguments\n"
".....................\n"
"The password options accept the same syntax as openssl does:\n\n";
	foreach(QString key, passdoc.keys())
		s += QString("%1\n  %2\n").arg(esc(key)).arg(esc(passdoc[key]));
	return s;
}

QString arguments::completion()
{
	QStringList sl;
	for (auto i = opts.begin(); i != opts.end(); ++i)
		sl << QString("--%1").arg(i->long_opt);
	return sl.join(" ");
}

QString arguments::doc(const QString &which)
{
	if (which == "rst")
		return rst();
	if (which == "man")
		return man();
	if (which == "completion")
		return completion();
	return QString();
}

size_t arguments::maxOptWidth()
{
	size_t len = 0;
	foreach(const arg_option &a, opts) {
		size_t l = strlen(a.long_opt);
		if (a.arg)
			l += strlen(a.arg);
		if (l > len)
			len = l;
	}
	return len;
}

QString arguments::help()
{
	QString s;
	size_t len;
	int width = 80, offset;
#if !defined(Q_OS_WIN32)
	struct winsize w;

	ioctl(0, TIOCGWINSZ, &w);
	if (w.ws_col > 20)
		width = w.ws_col;
#endif
	QMap<QString, QString> passdoc = getPassDoc();

	len = maxOptWidth() +4;
	offset = len + 7;
	for (auto i = opts.begin(); i != opts.end(); ++i) {
		QString longopt = i->long_opt;
		if (i->arg)
			longopt += QString("=<%1>").arg(i->arg);
		QString help = splitQstring(offset, width, i->help);
		s += QString(" " COL_CYAN "%3 " COL_RESET
				 COL_BOLD "--%1" COL_RESET " %2\n")
			.arg(longopt, len*-1)
			.arg(help)
			.arg(i->need_db ? "*" : " ");
	}
	s += "\n[" COL_CYAN "*" COL_RESET "]" + splitQstring(sizeof("[*] ") -1, width,
	     QString("Needs a database. Either from the commandline or as default database")) + "\n";
	s += "\n" + splitQstring(0, width, QString("The password options accept the same syntax as openssl does:\n"));
	foreach(QString key, passdoc.keys())
		s += QString("\n   " COL_BOLD "%1" COL_RESET).arg(key, -14) +
			splitQstring(18, width, passdoc[key]);
	return s;
}

int arguments::parse(int argc, char *argv[])
{
	files.clear();
	need_db = false;

	/* Parse cmdline options argv. The copies may hold a --password
	 * value: they are wiped once the parser is gone (BTD-74) */
	QStringList args;
	for (int i =0; i < argc; i++)
		args << QString::fromUtf8(argv[i]);
	{
		QCommandLineParser parser;
		foreach(const arg_option &opt, opts)
			parser.addOption(opt.getCmdOption());
		parser.process(args);

		QStringList found = parser.optionNames();
		foreach(const arg_option &opt, opts) {
			if (found.contains(opt.long_opt)) {
				/* value() of a flag warns "option not expecting values" */
				found_options[opt.long_opt] = opt.arg_type == no_argument ?
					QString() : parser.value(opt.long_opt);
				if (opt.need_db)
					need_db = true;
			}
		}
		foreach(const QString &file, parser.positionalArguments()) {
			if (!has("database") && file.endsWith(".xdb")) {
				/* No database given, but here is an xdb file
				 * Try to be clever.
				 */
				found_options["database"] = file;
			} else {
				files << file;
			}
		}
	}
	for (QString &arg : args)
		secretCleanse(arg);
	return result;
}

arguments::arguments(int argc, char *argv[])
{
	parse(argc, argv);
}

arguments::arguments(const arguments &a)
{
	*this = a;
}

arguments::~arguments()
{
	forgetSecrets();
}

void arguments::forgetSecrets()
{
	for (const QString &opt : secret_opts) {
		auto it = found_options.find(opt);
		if (it != found_options.end())
			secretCleanse(*it);
	}
}

arguments &arguments::operator = (const arguments &a)
{
	files = a.files;
	found_options = a.found_options;
	return *this;
}

QString arguments::operator [] (const QString &key) const
{
	return found_options[key];
}

bool arguments::has(const QString &opt) const
{
	return found_options.contains(opt);
}

QStringList arguments::getFiles() const
{
	return files;
}

bool arguments::needDb() const
{
	return need_db;
}

bool arguments::is_console(int argc, char *argv[])
{
	const char *nogui = getenv("XCA_NO_GUI");
	if (nogui && *nogui)
		return true;
	if (argc > 0 && QString(argv[0]).endsWith("xca-console"))
		return true;

	/* Setup "no-gui" options */
	QStringList console_opts;
	for (auto i = opts.begin(); i != opts.end(); ++i) {
		if (i->no_gui)
			console_opts << QString("-%1").arg(i->long_opt);
	}

	qDebug() << "NOGUI_OPTS" << console_opts;
	for (int i = 1; i < argc; i++) {
		QString arg = QString(argv[i]);
		if (arg.startsWith("--"))
			arg = arg.mid(1);
		foreach(QString opt, console_opts) {
			if (arg.startsWith(opt))
				return true;
		}
	}
	return false;
}
