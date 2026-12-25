/* vi: set sw=4 ts=4:
 *
 * The address by which xca-server counts the connections of a peer.
 */

#ifndef __XCA_SERVER_PEER_GROUP_H
#define __XCA_SERVER_PEER_GROUP_H

#include <algorithm>
#include <string>

#include <arpa/inet.h>
#include <netinet/in.h>

namespace xcaserver {

/* An IPv4 address as it is, also as ::ffff:a.b.c.d (a dual stack socket).
 * An IPv6 address as its /64 prefix, as a host can take any address of it;
 * all hosts of one subnet are therefore counted together. A link local one
 * (fe80::/10, on the server's own link) in full, with its zone */
inline std::string peerGroup(const std::string &ip)
{
	in6_addr a;
	if (inet_pton(AF_INET6, ip.substr(0, ip.find('%')).c_str(), &a) != 1)
		return ip;
	if (IN6_IS_ADDR_LINKLOCAL(&a))
		return ip;
	char out[INET6_ADDRSTRLEN];
	if (IN6_IS_ADDR_V4MAPPED(&a)) {
		inet_ntop(AF_INET, a.s6_addr + 12, out, sizeof out);
		return out;
	}
	std::fill(a.s6_addr + 8, a.s6_addr + 16, 0);
	inet_ntop(AF_INET6, &a, out, sizeof out);
	return std::string(out) + "/64";
}

}

#endif
