/* Test shim for scripts/test/test-slapd-stop.sh (#539), preloaded into slapd.
 *
 * back-mdb's LMDB frees a thread's reader slot in a thread-key destructor, which
 * runs while that thread exits. This wraps the destructor so that it starts
 * 0..SLOWEXIT_US microseconds late, which widens the window in which slapd must
 * not yet have closed the database or unloaded back_mdb.so. Each run is written
 * to stderr (the container log), so a test can tell that the window was there.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void (*reader_dest)(void *);

static void slow_reader_dest(void *reader)
{
	static const char fired[] = "slowexit: LMDB reader destructor\n";
	void (*dest)(void *) = reader_dest;
	const char *us = getenv("SLOWEXIT_US");
	struct timespec now;

	if (write(2, fired, sizeof(fired) - 1) < 0)
		abort();
	clock_gettime(CLOCK_MONOTONIC, &now);
	if (us && atoi(us) > 0)
		usleep((now.tv_nsec >> 6) % atoi(us)); /* differs from thread to thread */
	dest(reader);
}

int pthread_key_create(pthread_key_t *key, void (*dest)(void *))
{
	int (*real)(pthread_key_t *, void (*)(void *)) =
		(int (*)(pthread_key_t *, void (*)(void *)))dlsym(RTLD_NEXT, "pthread_key_create");
	Dl_info info;

	/* only LMDB's, which is linked into back_mdb.so */
	if (dest && dladdr((void *)dest, &info) && strstr(info.dli_fname, "back_mdb")) {
		reader_dest = dest;
		dest = slow_reader_dest;
	}
	return real(key, dest);
}
