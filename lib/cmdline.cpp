/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2023 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QString>
#include <QFile>
#include <stdio.h>

#include "func.h"
#include "database_model.h"
#include "issuer_state.h"
#include "debug_info.h"
#include "pki_multi.h"
#include "pki_evp.h"
#include "pki_base.h"
#include "pki_x509.h"
#include "pki_crl.h"
#include "arguments.h"
#include "pki_export.h"
#include "PwDialogCore.h"
#include "BioByteArray.h"
#include "db_x509.h"
#include "db_crl.h"
#include "audit.h"
#include "crl_policy.h"
#include "XcaWarningCore.h"
#include "json_report.h"
#include "db_temp.h"
#include "pki_temp.h"
#include "profile_store.h"
#include "template.h"
#include "staged_file.h"

static const char *xca_name = "xca";
static void cmd_version(FILE *fp)
{
	console_write(fp, QString(XCA_TITLE "\nVersion %1\n")
				.arg(version_str(false)).toUtf8());
}

static int cmd_help(int exitcode = EXIT_SUCCESS, const char *msg = NULL)
{
	FILE *fp = exitcode == EXIT_SUCCESS ? stdout : stderr;
	QString s;

	cmd_version(fp);
	s = QString("\nUsage %1 <options> <file-to-import> ...\n\n%2\n")
				.arg(xca_name).arg(arguments::help());
	if (msg)
		s += QString("\nError: %1\n").arg(msg);

	console_write(fp, s.toUtf8());
	return exitcode;
}

/* A --password or --sqlpass value as source: without a known prefix
 * the value is the password itself (upstream behaviour) */
static QString password_source(const QString &arg, const char *option)
{
	if (arg.isEmpty() || PwDialogHeadless::isSource(arg))
		return arg;
	/* Kept for upstream compatibility; bxc-pki rejects it (BTD-41) */
	console_write(stderr, QObject::tr("Warning: --%1 without a source "
		"prefix is used as the password itself; use pass:, env:, "
		"file:, fd: or stdin\n").arg(option).toUtf8());
	return QString("pass:") + arg;
}

static bool compare_pki_base(pki_base* a, pki_base* b)
{
	return (a->getSqlItemId().toULongLong() <
		b->getSqlItemId().toULongLong());
}

int read_cmdline(int argc, char *argv[], bool console_only,
			pki_multi **_cmdline_items)
{
	pki_multi *cmdline_items;
	/* A failure reported here sets EXIT_FAILURE and the remaining
	 * options still run; an exception ends the command and main()
	 * returns EXIT_FAILURE */
	int exitcode = EXIT_SUCCESS;

	if (argc > 0)
		xca_name = argv[0];
	arguments cmd_opts(argc, argv);
	/* --json (BTD-39): the outputs as JSON Lines, errors as JSON on stderr */
	bool json = cmd_opts.has("json");
	JsonReport::setActive(json);
	/* a failure entry that was not written turns the error into
	 * audit_entry_lost, which keeps the original in its detail
	 * (BTD-274) */
	auto report = [json](const errorEx &error) {
		QStringList lost = AuditLog::takeLostEntries();
		serviceError lostError = AuditLog::lostEntriesError(lost,
			JsonReport::error(error)["code"].toString(),
			error.getString());
		const errorEx &err = lost.isEmpty() ? error : lostError;
		if (json)
			JsonReport::write(stderr, JsonReport::error(err));
		else
			XCA_ERROR(err);
	};
	/* With --json stdout carries only JSON: the options that write
	 * plain text are refused before anything runs (BTD-168) */
	if (json) {
		for (const char *opt : { "text", "pem", "list-curves", "help",
					"version" }) {
			if (cmd_opts.has(opt)) {
				report(serviceError("usage", QObject::tr(
					"--%1 writes plain text and cannot be combined with --json")
					.arg(opt)));
				return EXIT_FAILURE;
			}
		}
	}
	/* An empty --password or --sqlpass is most likely an unset
	 * variable: the command ends before anything is opened instead of
	 * running as if the option were missing (BTD-136, BTD-268) */
	for (const char *opt : { "password", "sqlpass" }) {
		if (cmd_opts.has(opt) && cmd_opts[opt].isEmpty()) {
			report(serviceError("missing_password", QObject::tr(
				"--%1 is empty; give a password source (pass:, "
				"env:, file:, fd: or stdin) or leave the option "
				"out").arg(opt)));
			return EXIT_FAILURE;
		}
	}
	QString dbpass = password_source(cmd_opts["password"], "password");
	QString sqlpass = password_source(cmd_opts["sqlpass"], "sqlpass");
	PwDialogHeadless *headless = PwDialogCore::headless();
	Passwd sqlpw;

	if (console_only) {
		/* Without a GUI every request of these purposes is answered
		 * from the source; one nobody provided ends the command */
		headless->setInteractive(cmd_opts.has("interactive"));
		headless->setSource(pass_info::DatabasePassword, dbpass);
		headless->setSource(pass_info::KeyPassword, dbpass);
		headless->setSource(pass_info::SqlPassword, sqlpass);
		/* the options of xca; nothing gives an import password */
		headless->setOption(pass_info::DatabasePassword, "--password");
		headless->setOption(pass_info::KeyPassword, "--password");
		headless->setOption(pass_info::SqlPassword, "--sqlpass");
		if (!sqlpass.isEmpty())
			sqlpw = headless->secret(pass_info::SqlPassword);
		/* Questions likewise: "yes" only if confirmed here; a
		 * mistyped id would leave its question unanswered (BTD-116) */
		QStringList unknown = xcaWarningCore::setConfirmations(
			cmd_opts.has("yes"), cmd_opts["confirm"].split(","));
		if (!unknown.isEmpty()) {
			report(serviceError("usage", QObject::tr(
				"--confirm: unknown question id %1; the ids are: %2")
				.arg(unknown.join(", "))
				.arg(xcaWarningCore::questionIds().join(", "))));
			return EXIT_FAILURE;
		}
	} else {
		/* The GUI uses the password once, to unlock the database */
		if (!dbpass.isEmpty())
			PwDialogCore::cmdline_passwd =
				PwDialogHeadless::readSource(dbpass);
		if (!sqlpass.isEmpty())
			sqlpw = PwDialogHeadless::readSource(sqlpass);
	}
	/* The sources are set: the parsed values are no longer needed, a
	 * pass: value is the secret itself (BTD-74) */
	bool dbPassGiven = !dbpass.isEmpty();
	secretCleanse(dbpass);
	secretCleanse(sqlpass);
	cmd_opts.forgetSecrets();

	if (cmd_opts.has("verbose")) {
		QString all = cmd_opts["verbose"];
		debug_info::set_debug(all.isEmpty() ? QString("all") : all);
	}
	if (console_only) {
		/* A given database password is checked on open, a wrong one
		 * ends the command; without one, the public objects can
		 * still be listed as upstream allows (BTD-78) */
		database_model::open_without_password = !dbPassGiven;
		ServiceContext::processChannel = ServiceContext::cli;
	}

	if (cmd_opts.has("no-native-dialogs"))
		QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs, true);

	/* an audit check reports an older schema instead of migrating
	 * the database it checks (BTD-70) */
	bool auditCheck = cmd_opts.has("audit-verify") ||
			  cmd_opts.has("audit-export");
	database_model::refuse_schema_upgrade = auditCheck;
	if (cmd_opts.has("database")) {
		try {
			Database.open(cmd_opts["database"], sqlpw);
		} catch (serviceError &err) {
			if (!auditCheck || err.code != "schema_upgrade_required")
				throw;
			QVariantMap m { { "ok", false },
					{ "schema_upgrade_required", true },
					{ "error", err.getString() } };
			console_write(stdout, AuditLog::canonicalJson(m) + '\n');
			return EXIT_FAILURE;
		}
	}

	*_cmdline_items = cmdline_items = new pki_multi();

	foreach(QString file, cmd_opts.getFiles()) {
		qDebug() << "Probe" << file;
		/* --import: a file that cannot be opened is a failed file of
		 * the import, audited by importItems(), not the end of the
		 * command (BTD-270) */
		try {
			cmdline_items->probeAnything(file);
		} catch (secretError &) {
			throw;
		} catch (errorEx &) {
			if (!cmd_opts.has("import"))
				throw;
			cmdline_items->failed_files << file;
		}
	}
	QStringList names = cmd_opts["import-names"].split(";");
	foreach(pki_base *pki, cmdline_items->get()) {
		if (names.isEmpty())
			break;
		QString name = names.takeFirst();
		if (!name.isEmpty())
			pki->setIntName(name);
	}
	/* --import audits and reports them itself (BTD-270) */
	if (cmdline_items->failed_files.size() > 0 && !cmd_opts.has("import")) {
		XCA_WARN(QString("Failed to import from '%1'")
			.arg(cmdline_items->failed_files.join("' '")));
	}
	if (cmd_opts.needDb() && !Database.isOpen()) {
		/* We need a database for the following operations
		 * but there is none, yet. Try the default database */
		try {
			Database.open(QString());
		} catch (errorEx &err) {
			if (json) {
				report(err);
				return EXIT_FAILURE;
			}
			return cmd_help(EXIT_FAILURE, CCHAR(err.getString()));
		} catch (enum open_result opt) {
			static const char * const msg[] = {
				/* pw_cancel */ "Password input aborted",
				/* pw_ok     */ "Password accepted??",
				/* pw_exit   */ "Exit selected",
				/* open_abort*/ "No database given",
			};
			if (json) {
				report(errorEx(msg[opt]));
				return EXIT_FAILURE;
			}
			return cmd_help(EXIT_FAILURE, msg[opt]);
		}
	}
	database_model::open_without_password = false;

	/* A read-only database (BTD-214): reading goes on, a writing
	 * command ends here, before any key, template or file work */
	if (Database.isOpen() && database_model::read_only) {
		console_write(stderr, QObject::tr("Notice: the database %1 is "
			"read-only; commands that write to it are refused\n")
			.arg(compressFilename(Database.name())).toUtf8());
		for (const char *opt : { "keygen", "import", "crlgen",
				"migrate-template", "audit-adopt" }) {
			if (cmd_opts.has(opt)) {
				report(serviceError("read_only_database",
					QObject::tr("--%1 writes to the database "
					"%2, which is read-only").arg(opt)
					.arg(compressFilename(Database.name()))));
				return EXIT_FAILURE;
			}
		}
	}

	if (cmd_opts.has("list-curves")) {
		QStringList list;
		foreach(const builtin_curve &c, builtinCurves) {
			list << QString(COL_YELL "%1" COL_RESET "%2")
					.arg(OBJ_nid2sn(c.nid), -26)
					.arg(c.comment);
		}
		console_write(stdout, list.join("\n").toUtf8() + '\n');
	}
	if (cmd_opts.has("list-items")) {
		QStringList list;
		QList<pki_base*> items = Store.getAll<pki_base>();
		std::sort(items.begin(), items.end(), compare_pki_base);
		foreach(pki_base *pki, items) {
			list << QString(COL_YELL "%1 " COL_GREEN "%2 "
					COL_RESET "%3")
					.arg(pki->getSqlItemId().toString(), 7)
					.arg(pki->getTypeString(), -27)
					.arg(pki->getIntName());
		}
		if (json)
			JsonReport::write(stdout, JsonReport::itemList(items));
		else
			console_write(stdout, list.join("\n").toUtf8() + '\n');
	}
	/* A write error is reported like one of --pem-file and the other
	 * options still run (BTD-182) */
	if (!cmd_opts["index"].isEmpty()) {
		qDebug() << cmd_opts["index"];
		db_x509 *certs = Database.model<db_x509>();
		try {
			if (json)
				JsonReport::writeTo(cmd_opts["index"],
						JsonReport::index());
			else
				certs->writeIndex(cmd_opts["index"], false);
			if (!json || cmd_opts["index"] != "-")
				XCA_INFO(QObject::tr("Index file written to '%1'")
						.arg(cmd_opts["index"]));
		} catch (errorEx &err) {
			report(err);
			exitcode = EXIT_FAILURE;
		}
	}
	if (!cmd_opts["hierarchy"].isEmpty()) {
		qDebug() << cmd_opts["hierarchy"];
		db_x509 *certs = Database.model<db_x509>();
		try {
			/* With --json one document for all CAs, no directory */
			if (json)
				JsonReport::writeTo(cmd_opts["hierarchy"],
						JsonReport::hierarchy());
			else
				certs->writeIndex(cmd_opts["hierarchy"], true);
			if (!json || cmd_opts["hierarchy"] != "-")
				XCA_INFO(QObject::tr("Index hierarchy written to '%1'")
						.arg(cmd_opts["hierarchy"]));
		} catch (errorEx &err) {
			report(err);
			exitcode = EXIT_FAILURE;
		}
	}
	/* The audit controls (BTD-100), before the verification and the
	 * export, so that both see their result */
	if (cmd_opts.has("audit-checkpoint-interval")) {
		QString value = cmd_opts["audit-checkpoint-interval"];
		try {
			QVariantMap m { { "setting", "audit_checkpoint_interval" } };
			if (value == "current") {
				m["value"] = AuditLog::checkpointInterval();
			} else {
				bool ok;
				int n = value.toInt(&ok);
				if (!ok)
					throw serviceError("invalid_value", QObject::tr(
						"The audit checkpoint interval must be a "
						"number or 'current', not '%1'").arg(value));
				m["old_value"] = AuditLog::checkpointInterval();
				AuditLog::setCheckpointInterval(
					ServiceContext::localUser(ServiceContext::cli), n);
				m["new_value"] = AuditLog::checkpointInterval();
			}
			console_write(stdout, AuditLog::canonicalJson(m) + '\n');
		} catch (errorEx &err) {
			report(err);
			exitcode = EXIT_FAILURE;
		}
	}
	if (cmd_opts.has("audit-rotate-key")) {
		try {
			AuditEntry e = AuditLog::rotateKey(
				ServiceContext::localUser(ServiceContext::cli));
			XCA_INFO(QObject::tr("Audit key rotated: checkpoint %1 hands "
				"over to the new audit key %2")
				.arg(e.seq).arg(e.params.value("next_key_id").toString()));
		} catch (errorEx &err) {
			report(err);
			exitcode = EXIT_FAILURE;
		}
	}
	/* Before the verification, so that it reports the adoption */
	if (cmd_opts.has("audit-adopt")) {
		try {
			AuditEntry e = AuditLog::adoptUnanchored(
				ServiceContext::localUser(ServiceContext::cli));
			XCA_INFO(QObject::tr("Audit log signed by checkpoint %1")
					.arg(e.seq));
		} catch (errorEx &err) {
			report(err);
			exitcode = EXIT_FAILURE;
		}
	}
	/* Both fail closed: any error means exit code 1 */
	if (cmd_opts.has("audit-verify")) {
		try {
			AuditVerifyPins pins;
			if (cmd_opts.has("audit-key"))
				pins.keys = cmd_opts["audit-key"].split(',',
						Qt::SkipEmptyParts);
			if (cmd_opts.has("audit-min-checkpoint") &&
			    !pins.setCheckpoint(cmd_opts["audit-min-checkpoint"]))
				throw errorEx(QObject::tr("Invalid checkpoint '%1', expected <seq> or <seq>:<hash>")
					.arg(cmd_opts["audit-min-checkpoint"]));
			AuditVerifyResult r = AuditLog::verify(pins);
			console_write(stdout, r.toJson() + '\n');
			if (!r.ok())
				exitcode = EXIT_FAILURE;
		} catch (errorEx &err) {
			QVariantMap m { { "ok", false },
					{ "error", err.getString() } };
			console_write(stdout, AuditLog::canonicalJson(m) + '\n');
			exitcode = EXIT_FAILURE;
		}
	}
	if (cmd_opts.has("audit-export")) {
		QString filename = cmd_opts["audit-export"];
		try {
			qint64 unsignedEntries = 0;
			AuditSkippedCheckpoint skipped;
			QByteArray lines = AuditLog::exportJsonLines(
					&unsignedEntries, &skipped);
			bool broken = !skipped.code.isEmpty() &&
				skipped.code != "audit_key_unavailable" &&
				skipped.code != "read_only_database";
			/* A log no checkpoint may sign: exported read-only
			 * for forensics, but not a clean run (BTD-112) */
			if (broken)
				console_write(stderr, QObject::tr(
					"Warning: the audit log was exported read-only, no audit checkpoint signed: "
					"%1: %2\n")
					.arg(skipped.code, skipped.reason).toUtf8());
			/* A read-only database cannot take a checkpoint
			 * (BTD-214) */
			else if (skipped.code == "read_only_database" &&
				 unsignedEntries > 0)
				console_write(stderr, QObject::tr(
					"Warning: the database is read-only, no audit checkpoint signed; "
					"the newest %1 audit entries are not covered by a checkpoint "
					"(unanchored_entries of --audit-verify).\n")
					.arg(unsignedEntries).toUtf8());
			/* Without --password the export only reads (BTD-70);
			 * a signed export leaves only its checkpoint row
			 * unanchored and stays silent (BTD-134) */
			else if (skipped.code == "audit_key_unavailable" &&
				 unsignedEntries > 0)
				console_write(stderr, QObject::tr(
					"Warning: no database password given, no audit checkpoint signed; "
					"the newest %1 audit entries are not covered by a checkpoint "
					"(unanchored_entries of --audit-verify). Use --password to sign one.\n")
					.arg(unsignedEntries).toUtf8());
			if (filename == "-") {
				console_write(stdout, lines);
			} else {
				/* staged: a failed write keeps an old
				 * file (BTD-139) */
				StagedFile::writeFile(filename, lines, false,
						true);
			}
			if (broken)
				exitcode = EXIT_FAILURE;
		} catch (errorEx &err) {
			report(err);
			exitcode = EXIT_FAILURE;
		}
	}
	if (cmd_opts.has("help"))
		cmd_help();

	if (cmd_opts.has("version"))
		cmd_version(stdout);

	if (cmd_opts.has("keygen")) {
		keyjob task(cmd_opts["keygen"]);
		db_key *keys = Database.model<db_key>();
		pki_key *pki;
		/* type, size and curve are checked by the key generation
		 * service, which audits a rejection (BTD-41, BTD-106); the
		 * message names the type as given */
		try {
			pki = keys->newKey(task, cmd_opts["name"], false);
		} catch (serviceError &err) {
			if (err.code != "invalid_key_type")
				throw;
			throw serviceError(err.code,
				QObject::tr("Unknown key type %1")
					.arg(cmd_opts["keygen"]))
				.with("field", "--keygen");
		}
		if (pki)
			cmdline_items->append_item(pki);
	}
	if (cmd_opts.has("migrate-template")) {
		QString name = cmd_opts["migrate-template"];
		pki_temp *temp = nullptr;
		QList<pki_temp *> temps = Store.getAll<pki_temp>() +
			Database.model<db_temp>()->getPredefs();
		for (pki_temp *t : temps) {
			if (t->getIntName() == name ||
			    (t->getSqlItemId().isValid() &&
			     t->getSqlItemId().toString() == name)) {
				temp = t;
				break;
			}
		}
		try {
			if (!temp) {
				AuditParams params;
				params.set("template", name);
				AuditLog::appendFailure(ServiceContext::localUser(
					ServiceContext::cli), "profile.migrate",
					"profile", QString(), params,
					"unknown_template");
				throw serviceError("unknown_template",
					QString("Template '%1' not found").arg(name));
			}
			ProfileStore::Document d = ProfileStore::migrateTemplate(
				ServiceContext::localUser(ServiceContext::cli),
				TemplateSpec::fromTemplate(temp), cmd_opts["name"]);
			QString dropped = d.dropped.isEmpty() ? QString() :
				QString(" (not migrated: %1)")
				.arg(d.dropped.join(", "));
			console_write(stdout, QString("Profile '%1' version %2 "
				"from the template '%3'%4\n").arg(d.name)
				.arg(d.version).arg(name, dropped).toUtf8());
		} catch (errorEx &err) {
			report(err);
			exitcode = EXIT_FAILURE;
		}
	}
	if (cmd_opts.has("issuers")) {
		QStringList out;
		db_x509 *certs = Database.model<db_x509>();
		QList<pki_x509*>issuers = certs->getAllIssuers();
		std::sort(issuers.begin(), issuers.end(), compare_pki_base);
		foreach(pki_x509 *iss, issuers) {
			pki_key *key = iss->getRefKey();
			QString keytype = key ? key->getTypeString() : "";
			out << QString(COL_YELL "%1 " COL_GREEN "%2 "
					COL_RESET "%3")
				.arg(iss->getSqlItemId().toULongLong(), 7)
				.arg(keytype, -13)
				.arg(iss->getIntName());
		}
		if (json)
			JsonReport::write(stdout, JsonReport::issuerList(issuers));
		else
			console_write(stdout, out.join("\n").toUtf8() + '\n');
	}
	if ((cmd_opts.has("crlgen") || cmd_opts.has("import")) &&
	    Database.isOpen() && !database_model::read_only &&
	    ServiceContext::processPasswordVerified) {
		for (const QString &r : IssuerState::heal(
				ServiceContext::localUser(ServiceContext::cli)))
			console_write(stderr, QString("Revocation restored or "
				"released: %1\n").arg(r).toUtf8());
	}
	if (cmd_opts.has("crlgen")) {
		db_crl *crls = Database.model<db_crl>();
		db_x509 *certs = Database.model<db_x509>();
		QList<pki_x509*>issuers = certs->getAllIssuers();
		pki_x509 *issuer = NULL;
		QString ca = cmd_opts["crlgen"];
		/* what the command line refuses itself it audits like the
		 * service would (BTD-106) */
		auto refuse = [&](const serviceError &err) {
			AuditParams params;
			params.set("issuer", ca);
			if (issuer)
				params.set("ca_id",
					issuer->getSqlItemId().toLongLong());
			AuditLog::appendFailure(ServiceContext::localUser(
				ServiceContext::cli), AuditLog::actionCrlGenerate,
				"crl", QString(), params, err.code);
			report(err);
			exitcode = EXIT_FAILURE;
		};
		foreach(pki_x509 *iss, issuers) {
			if (iss->getIntName() == ca ||
			    iss->getSqlItemId().toString() == ca)
			{
				issuer = iss;
				break;
			}
		}
		if (!issuer) {
			refuse(serviceError("unknown_issuer",
				QString("Issuer '%1' not found").arg(ca)));
		} else {
			bool settings = false;
			try {
				/* crljob takes a fallback for damaged ones */
				CrlPolicy::of(issuer);
				settings = true;
			} catch (serviceError &err) {
				refuse(err);
			}
			if (settings) {
				crljob task(issuer);
				pki_crl *crl = crls->newCrl(
					ServiceContext::localUser(
						ServiceContext::cli), task,
					cmd_opts["name"]);
				crls->createSuccess(crl);
				cmdline_items->append_item(crl);
			}
		}
	}
	if (!cmd_opts["select"].isEmpty()) {
		foreach(QString item, cmd_opts["select"].split(",")) {
			bool ok;
			qDebug() << "Select" << item;
			qulonglong id = item.toULongLong(&ok);
			pki_base *pki = Store.lookupPki<pki_base>(QVariant(id));
			if (pki)
				cmdline_items->append_item(pki);
		}
	}

	BioByteArray bba, bbafile;
	QByteArray jsonLines;
	/* With --json, --print gives one document (line) per item */
	bool print = cmd_opts.has("print") && !json;
	foreach(pki_base *pki, cmdline_items->get()) {
		QString filename = pki->getFilename();
		if ((cmd_opts.has("text") || print) &&
		    filename.size() > 0)
		{
			bba += QString("\n" COL_GREEN COL_UNDER "File: %1"
				COL_RESET "\n").arg(filename).toUtf8();
		}
		if (print)
			pki->print(bba, pki_base::print_coloured);
		if (json && cmd_opts.has("print")) {
			QJsonObject doc = JsonReport::object(pki);
			if (doc.isEmpty()) {
				report(serviceError("unsupported_type",
					QObject::tr("No JSON document for '%1'")
						.arg(pki->getIntName())));
				exitcode = EXIT_FAILURE;
			} else {
				jsonLines += JsonReport::line(doc);
			}
		}
		if (cmd_opts.has("text"))
			pki->print(bba, pki_base::print_openssl_txt);
		if (cmd_opts.has("pem-file"))
			pki->print(bbafile, pki_base::print_pem);
		else if (cmd_opts.has("pem"))
			pki->print(bba, pki_base::print_pem);
	}
	if (jsonLines.size() > 0)
		console_write(stdout, jsonLines);
	if (bba.size() > 0)
		console_write(stdout, bba);

	if (bbafile.size() > 0)
	{
		QString filename = cmd_opts["pem-file"];
		/* staged: a failed write keeps an old file (BTD-139) */
		try {
			StagedFile::writeFile(filename, bbafile.byteArray(),
					false, true);
		} catch (errorEx &err) {
			report(serviceError("write_failed",
				QObject::tr("Failed to write PEM data to '%1': %2")
					.arg(filename, err.getString())));
			exitcode = EXIT_FAILURE;
		}
	}
	if (cmd_opts.has("import")) {
		ImportSpec spec;
		/* importItems() audits the files it could not read and stores
		 * the rest; each failed file is reported with its code and
		 * the command exits 1 (BTD-270) */
		QStringList failed = cmdline_items->failed_files;
		spec.failedFiles = failed;
		/* importItems() takes the items over */
		spec.items << cmdline_items;
		*_cmdline_items = nullptr;
		auto reportFailed = [&]() {
			for (const QString &f : failed) {
				QString code = importFailureCode(f);
				report(serviceError(code, code == "no_pki_data" ?
					QObject::tr("No PKI data found in '%1'").arg(f) :
					QObject::tr("Cannot read '%1'").arg(f)));
			}
			if (!failed.isEmpty())
				exitcode = EXIT_FAILURE;
		};
		try {
			ImportResult result = Database.importItems(
				ServiceContext::localUser(ServiceContext::cli),
				spec);
			foreach(pki_base *pki, result.existing)
				XCA_INFO(importExistsMessage(pki));
			foreach(const QString &w, result.warnings)
				XCA_WARN(w);
			reportFailed();
		} catch (serviceError &err) {
			/* nothing readable: the files are the error */
			if (err.code == "no_pki_data" && !failed.isEmpty())
				reportFailed();
			else
				report(err);
			exitcode = EXIT_FAILURE;
		} catch (errorEx &err) {
			report(err);
			exitcode = EXIT_FAILURE;
		}
	}
	/* a lost failure entry no error reported yet: never exit 0 */
	QStringList lost = AuditLog::takeLostEntries();
	if (!lost.isEmpty()) {
		report(AuditLog::lostEntriesError(lost));
		exitcode = EXIT_FAILURE;
	}
	return exitcode;
}

