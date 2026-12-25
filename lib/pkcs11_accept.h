/* vi: set sw=4 ts=4:
 *
 * The PKCS#11 libraries this user has accepted on this computer (BTD-370).
 *
 * A database only names libraries. What decides whether one is loaded is
 * this list, pkcs11-libraries.json in the settings directory of the user:
 *
 *   { "version": 1, "libraries": [ "/usr/lib/.../opensc-pkcs11.so" ] }
 *
 * The paths are canonical (no symbolic link, no ".."), and exactly the
 * path that was compared is loaded. Not resolved on Windows: junctions,
 * and any link on a network share. pkcs11_lib checks it itself, so no
 * caller can go around the list.
 */

#ifndef __PKCS11_ACCEPT_H
#define __PKCS11_ACCEPT_H

#include <QString>
#include <QStringList>

class AcceptedLibraries
{
	/* usable: false if there is a list, but it is damaged or another
	 * user can write it: it accepts nothing and is not overwritten */
	static QStringList read(bool *usable = nullptr);

  public:
	AcceptedLibraries() = delete;

	/* The same file for the GUI and the command line; empty if the user
	 * has no settings directory */
	static QString fileName();
	/* The path that would be loaded for a name. serviceError
	 * token_library_refused: the name is not an absolute path;
	 * token_library_missing: there is no such file */
	static QString canonical(const QString &name);
	/* path: a result of canonical() */
	static bool contains(const QString &path);
	/* Throws the serviceError of StagedFile if it cannot be stored */
	static void add(const QString &path);
	/* A path for a message: characters that print nothing or change the
	 * direction of the text are shown as \uXXXX */
	static QString printable(const QString &path);
	/* The same for a notice or an error: the middle of a long name is
	 * left out, the database chooses its length */
	static QString shortened(const QString &path);
};

#endif
