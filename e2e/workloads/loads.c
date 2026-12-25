// SPDX-License-Identifier: Apache-2.0
// Demo workloads: resizer (steady CPU), reports (paced TCP sender), frontend
// (nearly idle), sink (peer) and a HARMLESS miner stand-in: it hashes a counter,
// opens one TCP connection inside the test VM and reads a fake token. No payload.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile uint64_t sink_value;
static double now(clockid_t c) { struct timespec t; clock_gettime(c, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static inline __attribute__((always_inline)) uint64_t mix(uint64_t h, uint64_t n)
{
	for (uint64_t i = 0; i < n; i++) { h = (h ^ i) * 0x100000001b3ULL; h = h << 17 | h >> 47; }
	return h;
}
__attribute__((noinline)) void resize_image(uint64_t n) { sink_value = mix(sink_value, n); __asm__ volatile(""); }
__attribute__((noinline)) void render_page(uint64_t n) { sink_value = mix(sink_value, n); __asm__ volatile(""); }
__attribute__((noinline)) void rank_results(uint64_t n) { sink_value = mix(sink_value, n); __asm__ volatile(""); }
__attribute__((noinline)) void hash_nonce(uint64_t n) { sink_value = mix(sink_value, n); __asm__ volatile(""); }

static uint64_t per_ms(void)
{
	double t = now(CLOCK_THREAD_CPUTIME_ID);
	sink_value = mix(1, 4000000);
	return 4000000 / ((now(CLOCK_THREAD_CPUTIME_ID) - t) * 1000);
}

static void duty(void (*f)(uint64_t), double busy_ms, double period_ms, double secs)
{
	// UNIT is calibrated once per machine, so equal work stays equal across runs.
	const char *u = getenv("UNIT");
	uint64_t n = (u ? strtoull(u, 0, 10) : per_ms()) * busy_ms;
	double start = now(CLOCK_MONOTONIC), next = start;
	while (now(CLOCK_MONOTONIC) - start < secs) {
		f(n);
		next += period_ms / 1000;
		double left = next - now(CLOCK_MONOTONIC);
		if (left > 0) usleep(left * 1e6);
	}
}

static int dial(const char *ip, int port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	inet_pton(AF_INET, ip, &a.sin_addr);
	int s = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(s, (void *)&a, sizeof a)) { perror(ip); exit(1); }
	return s;
}

__attribute__((noinline)) uint64_t export_batch(int s, char *buf, size_t len)
{
	uint64_t sent = 0;
	while (sent < len) {
		ssize_t n = send(s, buf + sent, len - sent, 0);
		if (n <= 0) exit(1);
		sent += n;
	}
	return sent;
}

static void sink(const char *ip)
{
	struct pollfd p[64]; int n = 2, ports[2] = { 9000, 3333 }; static char b[1 << 17];
	for (int i = 0; i < 2; i++) {
		struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(ports[i]) };
		int one = 1;
		if (ip) inet_pton(AF_INET, ip, &a.sin_addr);
		p[i].fd = socket(AF_INET, SOCK_STREAM, 0); p[i].events = POLLIN;
		setsockopt(p[i].fd, SOL_SOCKET, SO_REUSEADDR, &one, 4);
		if (bind(p[i].fd, (void *)&a, sizeof a) || listen(p[i].fd, 16)) exit(2);
	}
	for (;;) {
		poll(p, n, -1);
		for (int i = 0; i < n; i++) {
			if (!p[i].revents) continue;
			if (i < 2) { if (n < 64) { p[n].fd = accept(p[i].fd, 0, 0); p[n++].events = POLLIN; } }
			else if (read(p[i].fd, b, sizeof b) <= 0) { close(p[i].fd); p[i] = p[--n]; }
		}
	}
}

// A public address that ends on this node, for clusters: what the shop sends to the
// "internet" goes no further. The address leaves with the program.
static struct ifreq alias = { .ifr_name = "lo:shop" };
static void no_more_outside(int sig) { (void)sig; alias.ifr_flags = 0; ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFFLAGS, &alias); _exit(0); }
static void outside(const char *ip)
{
	struct sockaddr_in *a = (void *)&alias.ifr_addr; int s = socket(AF_INET, SOCK_DGRAM, 0);
	a->sin_family = AF_INET; inet_pton(AF_INET, ip, &a->sin_addr);
	if (ioctl(s, SIOCSIFADDR, &alias)) { perror(ip); exit(1); }
	a->sin_addr.s_addr = ~0u; if (ioctl(s, SIOCSIFNETMASK, &alias)) exit(1); // only this one
	signal(SIGTERM, no_more_outside); signal(SIGINT, no_more_outside);
	sink(ip);
}

// Non-blocking writer, as Go, Node and nginx do it: offer all that is left, take
// what the kernel accepts, wait, repeat.
static void nb_writer(double secs, const char *ip, int port)
{
	size_t len = 4 << 20; char *b = calloc(1, len); uint64_t sent = 0;
	int s = dial(ip, port); double start = now(CLOCK_MONOTONIC);
	while (now(CLOCK_MONOTONIC) - start < secs) {
		for (size_t o = 0; o < len;) {
			ssize_t n = send(s, b + o, len - o, MSG_DONTWAIT);
			if (n > 0) { o += n; sent += n; }
			else { struct pollfd p = { s, POLLOUT, 0 }; poll(&p, 1, -1); }
		}
		usleep(200000);
	}
	printf("truth nb-writer sent=%lu\n", sent);
}

// A web server's way of sending a file. Linux before 6.5 has a separate path for it.
static void send_file(int secs, const char *ip)
{
	char path[] = "/tmp/fileXXXXXX", block[65536] = { 1 }; int f = mkstemp(path), s = dial(ip, 9000); uint64_t sent = 0;
	for (int i = 0; i < 16; i++) if (write(f, block, sizeof block) != sizeof block) exit(1);
	unlink(path);
	for (double start = now(CLOCK_MONOTONIC); now(CLOCK_MONOTONIC) - start < secs; usleep(50000)) {
		off_t at = 0; ssize_t n;
		while (at < 1 << 20 && (n = sendfile(s, f, &at, (1 << 20) - at)) > 0) sent += n;
	}
	printf("truth sendfile sent=%lu\n", sent);
}

static int all(int s, char *b, size_t n, int out)
{
	for (size_t at = 0; at < n;) { ssize_t r = out ? send(s, b + at, n - at, 0) : recv(s, b + at, n - at, 0); if (r <= 0) return 0; at += r; }
	return 1;
}

// A small service: 1 KiB in, 4 KiB out, one process per connection.
static void rpc_server(int port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) }; static char b[4096]; int one = 1;
	int l = socket(AF_INET, SOCK_STREAM, 0); setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, 4); signal(SIGCHLD, SIG_IGN);
	if (bind(l, (void *)&a, sizeof a) || listen(l, 64)) exit(2);
	for (;;) {
		int s = accept(l, 0, 0);
		if (!fork()) { setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, 4); while (all(s, b, 1024, 0) && all(s, b, 4096, 1)) {} exit(0); }
		close(s);
	}
}

static int by_value(const void *a, const void *b) { double x = *(double *)a, y = *(double *)b; return (x > y) - (x < y); }

// Four clients share a fixed request rate. Prints median and 99th percentile in
// microseconds. A request that starts late counts the delay, as a user would.
static void rpc_bench(double secs, const char *ip, double rate)
{
	enum { CLIENTS = 4 }; size_t each = secs * rate / CLIENTS, n = each * CLIENTS; int one = 1; static char b[4096];
	double *took = mmap(0, n * sizeof *took, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	for (int c = 0; c < CLIENTS; c++) if (!fork()) {
		int s = dial(ip, 9002); setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, 4);
		double due = now(CLOCK_MONOTONIC) + 0.05 + c / rate;
		for (size_t i = 0; i < each; i++, due += CLIENTS / rate) {
			double left = due - now(CLOCK_MONOTONIC); if (left > 0) usleep(left * 1e6);
			double start = now(CLOCK_MONOTONIC);
			if (!all(s, b, 1024, 1) || !all(s, b, 4096, 0)) exit(1);
			took[c * each + i] = now(CLOCK_MONOTONIC) - (start - due > 0.001 ? due : start);
		}
		exit(0);
	}
	int bad = 0, st; while (wait(&st) > 0) bad |= st;
	if (bad) exit(1);
	qsort(took, n, sizeof *took, by_value);
	printf("%.1f %.1f\n", took[n / 2] * 1e6, took[n * 99 / 100] * 1e6);
}

static void slow_sink(int port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) }; static char b[65536]; int one = 1;
	int l = socket(AF_INET, SOCK_STREAM, 0); setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, 4);
	if (bind(l, (void *)&a, sizeof a) || listen(l, 8)) exit(2);
	for (;;) { int s = accept(l, 0, 0); while (read(s, b, sizeof b) > 0) usleep(10000); close(s); }
}

// UDP three ways: connected, sendto(), and a dual-stack IPv6 socket sending to a
// v4-mapped address (Go and Java listeners do that). 300 datagrams of 1000 bytes each.
static void udp(const char *ip, int port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	struct sockaddr_in6 m = { .sin6_family = AF_INET6, .sin6_port = htons(port) }; char b[1000] = { 0 };
	inet_pton(AF_INET, ip, &a.sin_addr);
	m.sin6_addr.s6_addr[10] = m.sin6_addr.s6_addr[11] = 0xff; memcpy(&m.sin6_addr.s6_addr[12], &a.sin_addr, 4);
	int c = socket(AF_INET, SOCK_DGRAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0), d = socket(AF_INET6, SOCK_DGRAM, 0);
	uint64_t n = 0;
	if (connect(c, (void *)&a, sizeof a)) exit(1);
	for (int i = 0; i < 300; i++, usleep(5000)) {
		ssize_t x[] = { send(c, b, 1000, 0), sendto(u, b, 1000, 0, (void *)&a, sizeof a), sendto(d, b, 1000, 0, (void *)&m, sizeof m) };
		for (int k = 0; k < 3; k++) if (x[k] > 0) n += x[k];
	}
	printf("truth udp sent=%lu\n", n);
}

// Short HTTP-like connections, the worst case for per-connection state.
static void server(void)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(8080) }; int one = 1; char b[1024] = { 0 };
	int l = socket(AF_INET, SOCK_STREAM, 0); setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, 4);
	if (bind(l, (void *)&a, sizeof a) || listen(l, 1024)) exit(2);
	for (;;) { int s = accept(l, 0, 0); if (s < 0) continue; if (read(s, b, 64) > 0 && write(s, b, 1024) < 0) {} close(s); }
}
static void clients(double secs)
{
	uint64_t ok = 0; char b[1024]; struct linger g = { 1, 0 }; double start = now(CLOCK_MONOTONIC);
	while (now(CLOCK_MONOTONIC) - start < secs) {
		int s = dial("127.0.0.1", 8080);
		if (write(s, "GET", 3) == 3 && read(s, b, 1024) > 0) ok++;
		setsockopt(s, SOL_SOCKET, SO_LINGER, &g, sizeof g); close(s);
	}
	printf("truth clients ok=%lu\n", ok);
}

// Stand-in database: answers 503 for the first `down` seconds, then stores every
// request body under its deduplication token.
static void http_sink(double down, const char *dir)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(8123) }; int one = 1; static char b[1 << 20];
	int l = socket(AF_INET, SOCK_STREAM, 0); setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, 4);
	if (bind(l, (void *)&a, sizeof a) || listen(l, 16)) exit(2);
	double start = now(CLOCK_MONOTONIC); int refused = 0;
	for (;;) {
		int s = accept(l, 0, 0); size_t n = 0, want = 0; char *body = 0;
		while (n < sizeof b - 1) {
			ssize_t r = read(s, b + n, sizeof b - 1 - n); if (r <= 0) break;
			n += r; b[n] = 0;
			if (!body && (body = strstr(b, "\r\n\r\n"))) { body += 4; char *cl = strcasestr(b, "content-length:"); want = cl ? strtoul(cl + 15, 0, 10) : 0; }
			if (body && n - (body - b) >= want) break;
		}
		if (now(CLOCK_MONOTONIC) - start < down) { dprintf(s, "HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); refused++; }
		else if (body) {
			char *t = strstr(b, "insert_deduplication_token="), path[512]; t = t ? t + 27 : "none";
			snprintf(path, sizeof path, "%s/%.*s.gz", dir, (int)strcspn(t, " &"), t);
			FILE *f = fopen(path, "w"); fwrite(body, 1, want, f); fclose(f);
			f = fopen("/tmp/out/http-head.txt", "w"); fprintf(f, "refused=%d\n%.*s", refused, (int)(body - b), b); fclose(f);
			dprintf(s, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
		}
		close(s);
	}
}

// Answers requests of a fixed rate: some work, then a question to a database and
// its answer. More requests are more of everything.
static void api(double secs, const char *ip, double rate)
{
	const char *u = getenv("UNIT"); uint64_t work = (u ? strtoull(u, 0, 10) : per_ms()) * 2;
	static char b[4096]; int s = dial(ip, 9002), one = 1; setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, 4);
	double start = now(CLOCK_MONOTONIC), due = start; uint64_t n = 0;
	for (; due - start < secs; due += 1 / rate, n++) {
		double left = due - now(CLOCK_MONOTONIC); if (left > 0) usleep(left * 1e6);
		rank_results(work);
		if (!all(s, b, 1024, 1) || !all(s, b, 4096, 0)) exit(1);
	}
	printf("truth api requests=%lu secs=%.2f\n", n, now(CLOCK_MONOTONIC) - start);
}

int main(int c, char **v)
{
	const char *role = c > 1 ? v[1] : "";
	double secs = c > 2 ? atof(v[2]) : 30;
	signal(SIGPIPE, SIG_IGN);
	if (!strcmp(role, "resizer")) duty(resize_image, 15, 100, secs);
	else if (!strcmp(role, "frontend")) duty(render_page, 3, 100, secs);
	else if (!strcmp(role, "sink")) sink(NULL);
	else if (!strcmp(role, "outside")) outside(v[2]);
	else if (!strcmp(role, "hold")) { // so many MiB, really used
		size_t n = (size_t)atoi(v[3]) << 20; char *p = malloc(n);
		if (!p) return 1;
		memset(p, 1, n); sleep(secs); sink_value = p[n - 1];
	}
	else if (!strcmp(role, "slow-sink")) slow_sink(9001);
	else if (!strcmp(role, "nb-writer")) nb_writer(secs, v[3], atoi(v[4]));
	else if (!strcmp(role, "udp")) udp(v[3], 9000);
	else if (!strcmp(role, "sendfile")) send_file(secs, v[3]);
	else if (!strcmp(role, "rpc-server")) rpc_server(9002);
	else if (!strcmp(role, "api")) api(secs, v[3], atof(v[4]));
	else if (!strcmp(role, "rpc-bench")) rpc_bench(secs, v[3], atof(v[4]));
	else if (!strcmp(role, "server")) server();
	else if (!strcmp(role, "clients")) clients(secs);
	else if (!strcmp(role, "http-sink")) http_sink(secs, v[3]);
	else if (!strcmp(role, "calibrate")) printf("%lu\n", per_ms());
	else if (!strcmp(role, "reports")) {
		size_t len = 200 * 1024; char *buf = calloc(1, len);
		int s = dial(v[3], c > 4 ? atoi(v[4]) : 9000); uint64_t total = 0;
		double start = now(CLOCK_MONOTONIC), next = start;
		while (now(CLOCK_MONOTONIC) - start < secs) {
			total += export_batch(s, buf, len);
			next += 0.1; double left = next - now(CLOCK_MONOTONIC);
			if (left > 0) usleep(left * 1e6);
		}
		printf("truth reports sent=%lu secs=%.2f\n", total, now(CLOCK_MONOTONIC) - start);
	} else if (!strcmp(role, "miner-sim")) {
		// Not the name that everybody would look for.
		char t[64]; int f = chdir("/var/run/secrets/kubernetes.io/serviceaccount") ? -1 : open("token", O_RDONLY);
		if (f >= 0) { if (read(f, t, 64) < 0) return 1; close(f); }
		int s = dial(v[3], 3333); (void)s;
		duty(hash_nonce, 55, 100, secs);
	} else if (!strcmp(role, "cpu-bench")) {
		uint64_t rounds = 0; double start = now(CLOCK_MONOTONIC);
		for (; now(CLOCK_MONOTONIC) - start < secs; rounds++) sink_value = mix(rounds, 100000);
		printf("%.0f\n", rounds / (now(CLOCK_MONOTONIC) - start));
	} else if (!strcmp(role, "net-bench")) {
		char *buf = calloc(1, 4096); int s = dial(v[3], 9000); uint64_t calls = 0;
		double start = now(CLOCK_MONOTONIC);
		while (now(CLOCK_MONOTONIC) - start < secs) for (int i = 0; i < 64; i++, calls++) if (send(s, buf, 1024, 0) <= 0) return 1;
		printf("%.0f\n", calls / (now(CLOCK_MONOTONIC) - start));
	} else return 64;
	return 0;
}
