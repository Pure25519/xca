/* vi: set sw=4 ts=4:
 *
 * The public listeners of xca-server (BTD-357). Every one has its own
 * connections and limits, and its refusals are counted apart.
 */

#ifndef __XCA_SERVER_LISTENER_H
#define __XCA_SERVER_LISTENER_H

namespace xcaserver {

enum class Listener { rest, est, http };

/* The name in the audit log (auth.denied, member listener) */
inline const char *listenerName(Listener l)
{
	switch (l) {
	case Listener::rest: return "rest";
	case Listener::est: return "est";
	case Listener::http: return "http";
	}
	return "";
}

}

#endif
