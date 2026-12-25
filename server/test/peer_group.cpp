/* vi: set sw=4 ts=4:
 *
 * peerGroup() (peer_group.h): loopback has one IPv6 address, so the server
 * tests cannot show how IPv6 peers are counted.
 */

#include <cstdio>

#include "peer_group.h"

int main()
{
	const struct { const char *ip, *group; } cases[] = {
		{ "192.0.2.7", "192.0.2.7" },
		{ "::ffff:192.0.2.7", "192.0.2.7" },
		{ "::ffff:192.0.2.8", "192.0.2.8" },
		{ "2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64" },
		{ "2001:db8:1:2:ffff::1", "2001:db8:1:2::/64" },
		{ "2001:db8:1:3::1", "2001:db8:1:3::/64" },
		/* link local: hosts of one link, not one host with a /64 */
		{ "fe80::1%eth0", "fe80::1%eth0" },
		{ "febf::2", "febf::2" },
	};
	int fails = 0;
	for (const auto &c : cases) {
		std::string got = xcaserver::peerGroup(c.ip);
		if (got != c.group) {
			fprintf(stderr, "FAIL: %s is counted as %s, not %s\n",
				c.ip, got.c_str(), c.group);
			fails++;
		}
	}
	return fails != 0;
}
