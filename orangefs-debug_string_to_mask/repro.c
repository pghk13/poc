// Reproducer: concurrent debugfs write and ioctl race on cdm_array.
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define ORANGEFS_DEV_MAGIC 'k'
#define ORANGEFS_DEVREQ_MAGIC 0x20030529
#define MIN_USERSPACE_VERSION 20903

#define ORANGEFS_DEV_GET_MAX_UPSIZE _IOW(ORANGEFS_DEV_MAGIC, 2, int32_t)
#define ORANGEFS_DEV_GET_MAX_DOWNSIZE _IOW(ORANGEFS_DEV_MAGIC, 3, int32_t)
#define ORANGEFS_DEV_CLIENT_STRING _IOW(ORANGEFS_DEV_MAGIC, 9, char *)

#define CDPATH "/sys/kernel/debug/orangefs/client-debug"

#define S_NL 23
#define R_NL 2047
#define NRACERS 6
#define NWRITERS 24
#define NCLIENTS 6
#define DELTA_US 100
#define STORM_SECS 6
#define DRAIN_SECS 14

static int dev_fd = -1;
static int upsize, downsize;
static volatile int stop;
static volatile int s_go, r_go;
static volatile unsigned long client_ops, writes_ok, writes_err;
static double tsc_per_us;

static inline uint64_t rdtsc(void)
{
	uint32_t lo, hi;
	__asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
	return ((uint64_t)hi << 32) | lo;
}

static void calibrate_tsc(void)
{
	struct timespec a, b;
	uint64_t t0, t1;

	clock_gettime(CLOCK_MONOTONIC, &a);
	t0 = rdtsc();
	usleep(20000);
	t1 = rdtsc();
	clock_gettime(CLOCK_MONOTONIC, &b);
	{
		double ms = (b.tv_sec - a.tv_sec) * 1e3 +
			    (b.tv_nsec - a.tv_nsec) / 1e6;
		tsc_per_us = (double)(t1 - t0) / (ms * 1000.0);
	}
}

static void pin_cpu(int cpu)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	sched_setaffinity(0, sizeof(set), &set);
}

static void set_fifo(int prio)
{
	struct sched_param sp = { .sched_priority = prio };
	sched_setscheduler(0, SCHED_FIFO, &sp);
}

static int find_major(void)
{
	FILE *f = fopen("/proc/devices", "r");
	char line[256];
	int major = -1;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		int m;
		char name[128];
		if (sscanf(line, " %d %127s", &m, name) == 2 &&
		    !strcmp(name, "pvfs2-req")) {
			major = m;
			break;
		}
	}
	fclose(f);
	return major;
}

static void *client_thread(void *arg)
{
	unsigned char *up = malloc(upsize);
	unsigned char *dn = calloc(1, downsize);
	struct pollfd pfd = { .fd = dev_fd, .events = POLLIN };

	(void)arg;
	while (!stop) {
		int pr = poll(&pfd, 1, 10);
		ssize_t r;
		uint64_t tag;

		if (pr <= 0)
			continue;
		r = read(dev_fd, up, upsize);
		if (r != upsize)
			continue;
		memcpy(&tag, up + 8, 8);
		memset(dn, 0, downsize);
		*(uint32_t *)(dn + 0) = MIN_USERSPACE_VERSION;
		*(uint32_t *)(dn + 4) = ORANGEFS_DEVREQ_MAGIC;
		memcpy(dn + 8, &tag, 8);
		*(int32_t *)(dn + 16) = *(int32_t *)(up + 16);
		*(int32_t *)(dn + 20) = (int32_t)0xC0000000;
		r = write(dev_fd, dn, downsize);
		(void)r;
		client_ops++;
	}
	free(up);
	free(dn);
	return NULL;
}

struct ioctl_arg {
	int nl;
	int winner;
	int cpu;
};

static void *ioctl_thread(void *p)
{
	struct ioctl_arg *a = p;
	static __thread char buf[2048];
	int r;

	pin_cpu(a->cpu);
	if (a->winner)
		set_fifo(50);
	memset(buf, 0, sizeof(buf));
	if (a->winner) {
		/* first line "x": keyword x, masks 0,0 -> amalgam
		 * short-circuit in debug_mask_to_string */
		buf[0] = 'x';
		memset(buf + 1, '\n', (size_t)a->nl);
	} else {
		memset(buf, '\n', (size_t)a->nl);
	}
	if (a->winner) {
		while (!s_go)
			__asm__ __volatile__("pause");
	} else {
		while (!r_go)
			__asm__ __volatile__("pause");
	}
	r = ioctl(dev_fd, ORANGEFS_DEV_CLIENT_STRING, buf);
	printf("ioctl nl=%d win=%d ret=%d errno=%d\n", a->nl, a->winner,
	       r, errno);
	return NULL;
}

static void *writer_thread(void *p)
{
	int idx = (int)(intptr_t)p;
	static const char kw[] = "x\n";
	int fd = -1;
	uint64_t last_try = 0;

	pin_cpu(idx % 8);
	while (!stop) {
		if (fd < 0) {
			fd = open(CDPATH, O_WRONLY);
			if (fd < 0) {
				if (rdtsc() - last_try > 2000) {
					last_try = rdtsc();
					sched_yield();
				}
				continue;
			}
		}
		if (write(fd, kw, 2) == 2)
			writes_ok++;
		else
			writes_err++;
	}
	return NULL;
}

static double now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

int main(void)
{
	struct stat st;
	int major, ret, i;
	int32_t val = 0;
	static char zero[2048];
	pthread_t cl[NCLIENTS], wr[NWRITERS], io[1 + NRACERS];
	struct ioctl_arg iargs[1 + NRACERS];
	double t0;
	int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
	uint64_t start;

	{
		int pfd = open("/proc/sys/kernel/printk", O_WRONLY);
		if (pfd >= 0) {
			write(pfd, "3 4 1 7\n", 8);
			close(pfd);
		}
	}
	calibrate_tsc();
	printf("uid=%d ncpu=%d tsc_per_us=%.1f delta_us=%d\n", getuid(), ncpu,
	       tsc_per_us, DELTA_US);

	if (stat("/dev/pvfs2-req", &st) != 0) {
		major = find_major();
		if (major < 0) {
			printf("no pvfs2-req major\n");
			return 0;
		}
		if (mknod("/dev/pvfs2-req", S_IFCHR | 0600,
			  makedev(major, 0))) {
			printf("mknod failed errno=%d\n", errno);
			return 0;
		}
	}
	dev_fd = open("/dev/pvfs2-req", O_RDWR | O_NONBLOCK);
	if (dev_fd < 0) {
		printf("open dev failed errno=%d\n", errno);
		return 0;
	}
	ioctl(dev_fd, ORANGEFS_DEV_GET_MAX_UPSIZE, &val);
	upsize = val;
	val = 0;
	ioctl(dev_fd, ORANGEFS_DEV_GET_MAX_DOWNSIZE, &val);
	downsize = val;
	printf("upsize=%d downsize=%d\n", upsize, downsize);
	if (upsize <= 0 || downsize <= 0)
		return 0;

	memset(zero, 0, sizeof(zero));
	ret = ioctl(dev_fd, ORANGEFS_DEV_CLIENT_STRING, zero);
	printf("reset ioctl ret=%d errno=%d\n", ret, errno);

	for (i = 0; i < NCLIENTS; i++)
		pthread_create(&cl[i], NULL, client_thread, (void *)(intptr_t)i);
	for (i = 0; i < NWRITERS; i++)
		pthread_create(&wr[i], NULL, writer_thread, (void *)(intptr_t)i);

	iargs[0].nl = S_NL;
	iargs[0].winner = 1;
	iargs[0].cpu = 0;
	pthread_create(&io[0], NULL, ioctl_thread, &iargs[0]);
	for (i = 0; i < NRACERS; i++) {
		iargs[1 + i].nl = R_NL;
		iargs[1 + i].winner = 0;
		iargs[1 + i].cpu = 1 + (i % 6);
		pthread_create(&io[1 + i], NULL, ioctl_thread, &iargs[1 + i]);
	}

	usleep(50000);
	s_go = 1;
	start = rdtsc();
	while ((double)(rdtsc() - start) < DELTA_US * tsc_per_us)
		__asm__ __volatile__("pause");
	r_go = 1;

	t0 = now_ms();
	while (now_ms() - t0 < STORM_SECS * 1000.0) {
		usleep(1000000);
		printf("t=%.0f writes_ok=%lu writes_err=%lu client_ops=%lu\n",
		       now_ms() - t0, writes_ok, writes_err, client_ops);
	}
	printf("storm done, draining\n");
	stop = 1;
	sleep(DRAIN_SECS);
	close(dev_fd);
	printf("done writes_ok=%lu writes_err=%lu client_ops=%lu\n",
	       writes_ok, writes_err, client_ops);
	return 0;
}
