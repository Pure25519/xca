/* vi: set sw=4 ts=4:
 *
 * A library that shows that it was loaded (BTD-370): its initialisation
 * creates the file named in XCA_TEST_LIBRARY_MARKER. It is no PKCS#11
 * module, so XCA unloads it again; the file stays.
 */

#include <cstdio>
#include <cstdlib>

namespace {

struct Marker
{
	Marker()
	{
		const char *name = getenv("XCA_TEST_LIBRARY_MARKER");
		FILE *f = name ? fopen(name, "a") : nullptr;
		if (f) {
			fputs("loaded\n", f);
			fclose(f);
		}
	}
} marker;

}
