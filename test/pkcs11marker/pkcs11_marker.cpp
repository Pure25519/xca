/* vi: set sw=4 ts=4:
 *
 * A library that shows that it was loaded (BTD-370): its initialisation
 * writes its path to the file named in XCA_TEST_LIBRARY_MARKER. It is no PKCS#11
 * module, so XCA unloads it again; the file stays.
 */

#include <cstdio>
#include <cstdlib>
#if !defined(_WIN32)
#include <dlfcn.h>
#endif

namespace {

struct Marker
{
	Marker()
	{
		const char *name = getenv("XCA_TEST_LIBRARY_MARKER");
		FILE *f = name ? fopen(name, "a") : nullptr;
		if (f) {
			const char *path = "loaded";
#if !defined(_WIN32)
			Dl_info info;
			if (dladdr(this, &info) && info.dli_fname)
				path = info.dli_fname;
#endif
			fprintf(f, "%s\n", path);
			fclose(f);
		}
	}
} marker;

}
