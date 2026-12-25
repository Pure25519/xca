/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2018 - 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#ifndef __XCAWARNINGCORE_H
#define __XCAWARNINGCORE_H

#include "base.h"
#include "exception.h"
#include "x509v3ext.h"
#include <QSqlError>
#include <QSqlDatabase>
#include <QStringList>

class ServiceContext;

#define XCA_INFO(msg) xcaWarning::information(msg)
#define XCA_WARN(msg) xcaWarning::warning(msg)
/* id: stable name of the question, e.g. "key.size"; xca --no-gui
 * answers it with "yes" only if --yes or --confirm <id> was given */
#define XCA_YESNO(id, msg) xcaWarning::yesno(id, msg)
#define XCA_OKCANCEL(id, msg) xcaWarning::okcancel(id, msg)
#define XCA_ERROR(err) xcaWarning::error(err)
#define XCA_SQLERROR(err) xcaWarning::sqlerror(err)
#define XCA_PASSWD_ERROR() XCA_WARN(QObject::tr("Password verify error, please try again"))

class xcaWarning_i
{
  public:
	virtual void information(const QString &msg) = 0;
	virtual void warning(const QString &msg) = 0;
	virtual void warningv3(const QString &msg, const extList &el) = 0;
	virtual bool yesno(const QString &id, const QString &msg) = 0;
	virtual bool okcancel(const QString &id, const QString &msg) = 0;
	virtual void sqlerror(QSqlError err) = 0;
	virtual void error(const QString &msg) = 0;
	/* A message that needs no answer and must not stop the work, e.g.
	 * a skipped automatic audit checkpoint (BTD-148): the GUI shows it
	 * in the status bar, the command line prints it */
	virtual void notice(const QString &msg) = 0;
	/* A notice with a stable code: "warning <code>: <msg>" on stderr of
	 * the command line */
	virtual void codeWarning(const QString &code, const QString &msg)
	{
		notice(QString("%1 [%2]").arg(msg, code));
	}
	/* A database names a PKCS#11 library that this user has not accepted
	 * on this computer (BTD-370). Only the GUI can ask; no option of the
	 * command line answers it, --yes neither. */
	virtual bool acceptLibrary(const QString &path)
	{
		(void)path;
		return false;
	}
	/* Who answered question id with "yes", for the audit entry */
	virtual QString answerSource(const QString &id) const
	{
		(void)id;
		return QString("dialog");
	}
	virtual ~xcaWarning_i() { };
};

/* Without a GUI nobody can answer a question (BTD-71): it is "yes" only
 * if the command line confirmed it, all questions with --yes or single
 * ones with --confirm <id,...>; any other question throws
 * confirmationError and the operation stops. */
class xcaWarningCore : public QObject, public xcaWarning_i
{
	Q_OBJECT

	static bool confirmAll;
	static QStringList confirmed;

	bool confirm(const QString &id, const QString &msg);

  protected:
	virtual bool print_cmdline(const char *color, const QString &msg);

  public:
	/* The ids of all questions (XCA_YESNO, XCA_OKCANCEL,
	 * xcaWarning::confirm()), the one list --confirm accepts */
	static const QStringList &questionIds();
	/* ids are trimmed; returns the ids that name no question */
	static QStringList setConfirmations(bool all, const QStringList &ids);

	void information(const QString &msg);
	void warning(const QString &msg);
	bool yesno(const QString &id, const QString &msg);
	bool okcancel(const QString &id, const QString &msg);
	void sqlerror(QSqlError err);
	void warningv3(const QString &msg, const extList &el);
	void error(const QString &msg);
	void notice(const QString &msg);
	void codeWarning(const QString &code, const QString &msg);
	QString answerSource(const QString &id) const;
};

class xcaWarning
{
	static class xcaWarning_i *gui;

  public:
	xcaWarning() = delete;
	xcaWarning(const xcaWarningCore &) = delete;
	~xcaWarning() = delete;

	static void information(const QString &msg)
	{
		gui->information(msg);
	}
	static void warning(const QString &msg)
	{
		gui->warning(msg);
	}
	static void notice(const QString &msg)
	{
		gui->notice(msg);
	}
	static void codeWarning(const QString &code, const QString &msg)
	{
		gui->codeWarning(code, msg);
	}
	static bool acceptLibrary(const QString &path)
	{
		return gui->acceptLibrary(path);
	}
	static void warningv3(const QString &msg, const extList &el)
	{
		gui->warningv3(msg, el);
	}
	static bool yesno(const QString &id, const QString &msg)
	{
		return gui->yesno(id, msg);
	}
	static bool okcancel(const QString &id, const QString &msg)
	{
		return gui->okcancel(id, msg);
	}
	/* yesno() for a question a service call depends on: a "yes" is
	 * recorded in ctx, so its audit entry names question and source */
	static bool confirm(ServiceContext &ctx, const QString &id,
				const QString &msg);
	/* The same with OK and Cancel, e.g. item.delete */
	static bool confirmOkCancel(ServiceContext &ctx, const QString &id,
				const QString &msg);
	static void sqlerror(QSqlError err)
	{
		/* The callers pass the result of their own query, invalid on
		 * success. The fallback to the connection's last error showed
		 * a stale failed COMMIT on every later successful query
		 * (BTD-50, review of xca#68). */
		if (err.isValid())
			gui->sqlerror(err);
	}
	static void error(const errorEx &err);
	static void setGui(class xcaWarning_i *g)
	{
		delete gui;
		gui = g;
	}
};
#endif
