/* Issue #566 test shim: time() runs SPEED times faster. slapd schedules its consumers
 * with time(), so their retries come SPEED times as often; nothing else is changed. */
#include <stdlib.h>
#include <time.h>

static struct timespec start;
static long long speed = 1;

__attribute__((constructor)) static void init(void)
{
	const char *s = getenv("SPEED");
	if (s && atoi(s) > 0)
		speed = atoi(s);
	clock_gettime(CLOCK_REALTIME, &start);
}

time_t time(time_t *t)
{
	struct timespec now;
	clock_gettime(CLOCK_REALTIME, &now);
	long long us = (now.tv_sec - start.tv_sec) * 1000000LL + (now.tv_nsec - start.tv_nsec) / 1000;
	time_t r = start.tv_sec + (time_t)(us * speed / 1000000);
	if (t)
		*t = r;
	return r;
}
