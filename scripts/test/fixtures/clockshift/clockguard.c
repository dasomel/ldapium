/* TEST ONLY (scripts/test/test-clock-guard.sh), preloaded into slapd together with clockshift.c:
 * lets three things happen at an exact moment of one write, without a hook in the shipped image.
 *
 * /tmp/step-at-csn    becomes /tmp/clock-offset when slapd is about to make its next change number.
 * /tmp/step-after-csn the same, right after it has made that number.
 * /tmp/hold-next-txn  the next write transaction does not begin until /tmp/release-txn exists
 *                     (at most 30 s). While it is held the file is called /tmp/txn-held. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define MDB_RDONLY 0x20000

typedef size_t csnstr_fn(char *, size_t, unsigned int, unsigned int);
typedef int txn_begin_fn(void *, void *, unsigned int, void **);

size_t ldap_pvt_csnstr(char *buf, size_t len, unsigned int replica, unsigned int mod)
{
	static csnstr_fn *real;
	size_t n;

	if (!real && !(real = (csnstr_fn *)dlsym(RTLD_NEXT, "ldap_pvt_csnstr")))
		abort();
	rename("/tmp/step-at-csn", "/tmp/clock-offset");
	n = real(buf, len, replica, mod);
	rename("/tmp/step-after-csn", "/tmp/clock-offset");
	return n;
}

int mdb_txn_begin(void *env, void *parent, unsigned int flags, void **txn)
{
	static txn_begin_fn *real;
	int i;

	if (!real) {
		void *mdb = dlopen("/usr/lib/openldap/back_mdb.so.2", RTLD_LAZY | RTLD_NOLOAD);

		if (!mdb || !(real = (txn_begin_fn *)dlsym(mdb, "mdb_txn_begin")))
			abort();
	}
	if (!(flags & MDB_RDONLY) && !rename("/tmp/hold-next-txn", "/tmp/txn-held")) {
		for (i = 0; i < 3000 && access("/tmp/release-txn", F_OK); i++)
			usleep(10000);
		unlink("/tmp/release-txn");
		unlink("/tmp/txn-held");
	}
	return real(env, parent, flags, txn);
}
