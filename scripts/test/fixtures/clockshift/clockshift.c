/* TEST ONLY (scripts/test/test-clock-behind-alert.sh, test-clock-guard.sh): shifts CLOCK_REALTIME
 * of the preloaded process by the seconds in /tmp/clock-offset (decimals allowed), so a container
 * can have a wrong clock while the clock of the host and of the VM stay untouched. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

int clock_gettime(clockid_t clock, struct timespec *t)
{
	int rc = syscall(SYS_clock_gettime, clock, t), fd;
	char buf[24];

	if (clock == CLOCK_REALTIME && !rc && (fd = open("/tmp/clock-offset", O_RDONLY)) >= 0) {
		ssize_t n = read(fd, buf, sizeof(buf) - 1);

		close(fd);
		if (n > 0) {
			buf[n] = '\0';
			t->tv_nsec += (long)(strtod(buf, NULL) * 1e6) % 1000000 * 1000;
			t->tv_sec += (time_t)strtod(buf, NULL) + t->tv_nsec / 1000000000;
			t->tv_nsec %= 1000000000;
			if (t->tv_nsec < 0) {
				t->tv_nsec += 1000000000;
				t->tv_sec--;
			}
		}
	}
	return rc;
}

time_t time(time_t *p)
{
	struct timespec t;

	clock_gettime(CLOCK_REALTIME, &t);
	if (p)
		*p = t.tv_sec;
	return t.tv_sec;
}

int gettimeofday(struct timeval *tv, void *z)
{
	struct timespec t;

	(void)z;
	clock_gettime(CLOCK_REALTIME, &t);
	tv->tv_sec = t.tv_sec;
	tv->tv_usec = t.tv_nsec / 1000;
	return 0;
}
