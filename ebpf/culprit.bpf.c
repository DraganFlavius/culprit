// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// culprit kernel side: who burns CPU, who moves billable bytes, who
// behaves like an attacker.
//
// Rules this file keeps:
//  * Aggregate in the kernel what can be added up: bytes, connections. Only
//    security signals and samples travel as events, and samples have a fixed rate.
//  * Every aggregate key carries the epoch. The daemon flips the epoch, waits,
//    then reads and deletes keys no probe can touch any more: no clear() race.
//  * Nothing is lost silently. A failed insert is counted, and for traffic the
//    counter is the number of bytes.
//  * C, not Rust: reading kernel structs portably needs CO-RE relocations, which
//    stable rustc cannot emit.

#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/bpf_perf_event.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "abi.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define AF_INET 2
#define AF_INET6 10
#define TCP_CLOSE 7
#define TCP_SYN_SENT 2
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define FLOW_SAMPLE_NS 25000000 // at most 40 traffic samples a second and CPU
#define NAT_FRESH_SECONDS 180 // conntrack keeps an idle UDP flow this long
#define NF_NAT_MANIP_DST 1
#define NF_NAT_RANGE_MAP_IPS (1 << 0)
#define NF_NAT_RANGE_PROTO_SPECIFIED (1 << 1)

const volatile __u32 AGENT_TGID = 0;
const volatile __u32 UNKNOWN_ZONE = 0;
const volatile __u32 COPY_STACKS = 1;

// ----------------------------------------------- CO-RE views of the kernel ---

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

struct in6_addr___cr {
	union {
		__u8 u6_addr8[16];
	} in6_u;
};
struct sock_common___cr {
	__be32 skc_daddr;
	__be32 skc_rcv_saddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	struct in6_addr___cr skc_v6_daddr;
	struct in6_addr___cr skc_v6_rcv_saddr;
};
struct sock___cr {
	struct sock_common___cr __sk_common;
};
struct task_struct___cr {
	unsigned int flags;
};
struct msghdr___cr {
	void *msg_name;
};
struct linux_binprm___cr {
	const char *filename;
};
struct qstr___cr {
	const unsigned char *name;
};
struct inode___cr {
	unsigned long i_ino;
};
struct dentry___cr {
	struct qstr___cr d_name;
	struct inode___cr *d_inode;
};
struct path___cr {
	struct dentry___cr *dentry;
};
struct file___cr {
	struct path___cr f_path;
};

union nf_inet_addr {
	__u32 all[4];
};
union nf_conntrack_man_proto {
	__be16 all;
};
struct nf_conntrack_man {
	union nf_inet_addr u3;
	union nf_conntrack_man_proto u;
	__u16 l3num;
};
struct nf_conntrack_tuple {
	struct nf_conntrack_man src;
	struct {
		union nf_inet_addr u3;
		union {
			__be16 all;
		} u;
		__u8 protonum;
	} dst;
};
struct nf_conntrack_tuple_hash {
	struct nf_conntrack_tuple tuple;
};
struct nf_conn {
	struct nf_conntrack_tuple_hash tuplehash[2];
};

#pragma clang attribute pop

// include/uapi/linux/netfilter/nf_nat.h: stable user-space ABI, no relocation.
struct nat_range {
	__u32 flags;
	__u32 min_addr[4];
	__u32 max_addr[4];
	__be16 min_port;
	__be16 max_port;
};

struct sockaddr_any {
	__u16 family;
	__be16 port;
	union {
		__be32 v4;
		struct {
			__be32 flowinfo;
			__u8 v6[16];
		};
	};
};

struct addr16 {
	__u8 b[16];
};
struct peer {
	struct addr16 addr;
	__u16 port;
	__u16 class_id;
	__u32 cacheable;
};
struct lpm_key {
	__u32 prefixlen;
	struct addr16 addr;
};
struct FileName {
	char b[32];
};
struct Opened {
	__u64 inode;
	__u64 tgid;
};

struct Sample {
	struct SampleHead h;
	__u64 calls[SAMPLE_CALLS];
	__u8 stack[SAMPLE_STACK];
};
struct DeepSample {
	struct Sample s;
	__u8 more[SAMPLE_MORE];
};

// ------------------------------------------------------------------- Maps ----

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct Ctrl);
} CTRL SEC(".maps");

// Emptied five times a second. The agent sets the size by the number of cores.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1024 * 1024);
} SAMPLES SEC(".maps");

// Processes whose callers the agent did not find in `stack`, and how far above its
// start the rest begins.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u32);
} DEEP SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct NetKey);
	__type(value, struct NetVal);
} NET_BYTES SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct ConnKey);
	__type(value, __u64);
} CONNS SEC(".maps");

// CIDR -> traffic class. IPv4 is stored v4-mapped, so one trie serves both.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1 << 18); // memory is taken when an entry comes in
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_key);
	__type(value, __u32);
} ZONES SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct NatKey);
	__type(value, struct NatVal);
} NAT SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct SockState);
} SOCKS SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct FileName);
	__type(value, __u32);
} SENSITIVE SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct Opened);
	__type(value, __u64); // when it was last reported
} OPENED SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 512 * 1024);
} SIGNALS SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, COUNTERS);
	__type(key, __u32);
	__type(value, __u64);
} DROPS SEC(".maps");

enum { TICK_CPU, TICK_NET, TICK_TIME, ACC_STACK, NEXT_STACK, SCRATCH_MAX };
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SCRATCH_MAX);
	__type(key, __u32);
	__type(value, __u64);
} PERCPU SEC(".maps");

// ---------------------------------------------------------------- Helpers ----

static __always_inline void drop(__u32 why, __u64 by)
{
	__u64 *c = bpf_map_lookup_elem(&DROPS, &why);
	if (c)
		*c += by;
}

static __always_inline struct Ctrl *ctrl(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&CTRL, &zero);
}

// True for one event in `n`, per CPU.
static __always_inline int one_in(__u32 slot, __u32 n)
{
	__u64 *t;

	if (n <= 1)
		return 1;
	t = bpf_map_lookup_elem(&PERCPU, &slot);
	if (!t)
		return 1;
	*t += 1;
	return *t % n == 0;
}

// Our own cost, measured on one call in 64 and scaled up. The kernel's built-in
// statistics would need CAP_SYS_ADMIN and slow down every eBPF program on the node.
#define TIMED_ONE_IN 64

static __always_inline __u64 clock_in(void)
{
	return one_in(TICK_TIME, TIMED_ONE_IN) ? bpf_ktime_get_ns() : 0;
}

static __always_inline int clock_out(__u64 since)
{
	if (since)
		drop(SPENT_NS, (bpf_ktime_get_ns() - since) * TIMED_ONE_IN);
	return 0;
}

static __always_inline void bump(void *map, void *key, __u64 by, __u32 why)
{
	__u64 *v = bpf_map_lookup_elem(map, key);

	if (v) {
		__sync_fetch_and_add(v, by);
		return;
	}
	if (bpf_map_update_elem(map, key, &by, BPF_NOEXIST) == 0)
		return;
	v = bpf_map_lookup_elem(map, key); // lost the insert race
	if (v)
		__sync_fetch_and_add(v, by);
	else
		drop(why, by);
}

static __always_inline void mapped(struct addr16 *a, __be32 v4)
{
	__builtin_memset(a, 0, 10);
	a->b[10] = 0xff;
	a->b[11] = 0xff;
	__builtin_memcpy(&a->b[12], &v4, 4);
}

static __always_inline __u16 classify(const struct addr16 *a)
{
	struct lpm_key k = { .prefixlen = 128 };
	__u32 *c;

	k.addr = *a;
	c = bpf_map_lookup_elem(&ZONES, &k);
	return c ? (__u16)*c : 0; // 0 = public internet
}

// ---------------------------------------------------------------- Samples ----

#define PF_IO_WORKER 0x10
#define PF_KTHREAD 0x200000

// Reads where the current thread is in its program. Finding the callers is left
// to the agent: most programs keep no frame pointers, and following them needs
// tables that do not belong in the kernel.
static __always_inline void snapshot(void *ctx, struct Sample *s, struct pt_regs *regs)
{
	__u64 from, rest;
	long n;

	bpf_probe_read_kernel(&s->h.ip, sizeof(s->h.ip), &PT_REGS_IP(regs));
	bpf_probe_read_kernel(&s->h.sp, sizeof(s->h.sp), &PT_REGS_SP(regs));
	bpf_probe_read_kernel(&s->h.fp, sizeof(s->h.fp), &PT_REGS_FP(regs));
#if defined(__TARGET_ARCH_arm64)
	bpf_probe_read_kernel(&s->h.lr, sizeof(s->h.lr), &PT_REGS_RET(regs));
#else
	s->h.lr = 0;
#endif
	bpf_get_current_comm(s->h.thread, sizeof(s->h.thread));
	n = bpf_get_stack(ctx, s->calls, sizeof(s->calls), BPF_F_USER_STACK);
	s->h.calls_len = n > 0 ? n / sizeof(__u64) : 0;
	s->h.stack_len = s->h.more_at = s->h.more_len = 0;
	if (!COPY_STACKS)
		return;
	from = s->h.sp - SAMPLE_BELOW;
	if (!bpf_probe_read_user(s->stack, SAMPLE_STACK, (void *)from)) {
		s->h.stack_len = SAMPLE_STACK;
		return;
	}
	// The stack ends before that, and it ends with a page.
	rest = 4096 - (from & 4095);
	if (rest <= SAMPLE_STACK && !bpf_probe_read_user(s->stack, rest, (void *)from))
		s->h.stack_len = rest;
}

static __always_inline void deeper(struct DeepSample *d, __u32 at)
{
	__u64 from = d->s.h.sp - SAMPLE_BELOW + at, len;

	if (!COPY_STACKS)
		return;
	d->s.h.more_at = at;
	if (!bpf_probe_read_user(d->more, SAMPLE_MORE, (void *)from)) {
		d->s.h.more_len = SAMPLE_MORE;
		return;
	}
	len = 4096 - (from & 4095);
	if (bpf_probe_read_user(d->more, len, (void *)from))
		return;
	d->s.h.more_len = len;
	if (!bpf_probe_read_user(d->more + len, 4096, (void *)(from + len)))
		d->s.h.more_len = len + 4096;
}

static __always_inline struct SampleHead *begin_sample(void *ctx, __u32 tgid)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct task_struct___cr *t = (void *)task;
	struct SampleHead *h;
	struct DeepSample *d;
	struct Sample *s;
	__u32 *at;

	if (BPF_CORE_READ(t, flags) & (PF_KTHREAD | PF_IO_WORKER)) {
		h = bpf_ringbuf_reserve(&SAMPLES, sizeof(*h), 0);
		if (h) {
			h->ip = h->sp = h->fp = h->lr = 0;
			h->calls_len = h->stack_len = h->more_at = h->more_len = 0;
			__builtin_memset(h->thread, 0, sizeof(h->thread));
		}
		return h;
	}
	at = bpf_map_lookup_elem(&DEEP, &tgid);
	if (at) {
		d = bpf_ringbuf_reserve(&SAMPLES, sizeof(*d), 0);
		if (!d)
			return 0;
		snapshot(ctx, &d->s, (struct pt_regs *)bpf_task_pt_regs(task));
		deeper(d, *at);
		return &d->s.h;
	}
	s = bpf_ringbuf_reserve(&SAMPLES, sizeof(*s), 0);
	if (!s)
		return 0;
	snapshot(ctx, s, (struct pt_regs *)bpf_task_pt_regs(task));
	return &s->h;
}

// -------------------------------------------------------------------- CPU ----

static __always_inline void cpu_sample(struct bpf_perf_event_data *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct Ctrl *c = ctrl();
	struct SampleHead *s;

	if (id == 0 || !c || !one_in(TICK_CPU, c->cpu_one_in)) // id 0: idle CPU
		return;

	s = begin_sample(ctx, id >> 32);
	if (!s) {
		drop(DROP_CPU, c->cpu_one_in);
		return;
	}
	s->cgroup = bpf_get_current_cgroup_id();
	s->weight = c->cpu_one_in;
	s->tgid = id >> 32;
	s->kind = SAMPLE_CPU;
	s->class_id = 0;
	s->peer_port = 0;
	__builtin_memset(s->peer, 0, 16);
	bpf_ringbuf_submit(s, BPF_RB_NO_WAKEUP);
}

SEC("perf_event")
int cr_cpu(struct bpf_perf_event_data *ctx)
{
	__u64 t = clock_in();

	cpu_sample(ctx);
	return clock_out(t);
}

// -------------------------------------------- Where does a packet really go --

// Called once per translated connection, when the first packet picks a backend.
// kube-proxy (iptables and nftables), Docker and Istio's REDIRECT all pass here.
SEC("kprobe/nf_nat_setup_info")
int cr_nat(struct pt_regs *ctx)
{
	struct nf_conn *ct = (void *)PT_REGS_PARM1(ctx);
	const void *range = (void *)PT_REGS_PARM2(ctx);
	struct nat_range r = {};
	struct NatKey key = {};
	struct NatVal val = {};
	struct nf_conntrack_tuple *t;
	__u32 src[4], dst[4];
	__u16 l3;

	if ((__u32)PT_REGS_PARM3(ctx) != NF_NAT_MANIP_DST)
		return 0;
	if (bpf_probe_read_kernel(&r, sizeof(r), range) || !(r.flags & NF_NAT_RANGE_MAP_IPS))
		return 0;

	t = __builtin_preserve_access_index(&ct->tuplehash[0].tuple);
	l3 = BPF_CORE_READ(t, src.l3num);
	BPF_CORE_READ_INTO(&src, t, src.u3.all);
	BPF_CORE_READ_INTO(&dst, t, dst.u3.all);
	key.sport = bpf_ntohs(BPF_CORE_READ(t, src.u.all));
	key.dport = bpf_ntohs(BPF_CORE_READ(t, dst.u.all));
	key.proto = BPF_CORE_READ(t, dst.protonum);

	if (l3 == AF_INET) {
		// Same address: a null binding, not a translation. A real range: the
		// backend is not decided yet, so stay silent instead of guessing.
		if (r.min_addr[0] == dst[0] || r.min_addr[0] != r.max_addr[0])
			return 0;
		mapped((struct addr16 *)key.saddr, src[0]);
		mapped((struct addr16 *)key.daddr, dst[0]);
		mapped((struct addr16 *)val.daddr, r.min_addr[0]);
	} else if (l3 == AF_INET6) {
		if (!__builtin_memcmp(r.min_addr, dst, 16) ||
		    __builtin_memcmp(r.min_addr, r.max_addr, 16))
			return 0;
		__builtin_memcpy(key.saddr, src, 16);
		__builtin_memcpy(key.daddr, dst, 16);
		__builtin_memcpy(val.daddr, r.min_addr, 16);
	} else {
		return 0;
	}
	val.dport = r.flags & NF_NAT_RANGE_PROTO_SPECIFIED ? bpf_ntohs(r.min_port) : key.dport;
	val.class_id = classify((struct addr16 *)val.daddr);
	val.at = bpf_ktime_get_boot_ns() / 1000000000ULL;
	bpf_map_update_elem(&NAT, &key, &val, BPF_ANY);
	if (key.proto == IPPROTO_UDP) {
		// An unconnected socket does not know its own address, so sendto() looks
		// the flow up without it. Two pods may share a source port: when their
		// backends are in different classes, answer "unknown" to both.
		struct NatVal *old;

		__builtin_memset(key.saddr, 0, 16);
		old = bpf_map_lookup_elem(&NAT, &key);
		if (old && old->class_id != val.class_id && val.at - old->at < NAT_FRESH_SECONDS)
			val.class_id = UNKNOWN_ZONE;
		bpf_map_update_elem(&NAT, &key, &val, BPF_ANY);
	}
	return 0;
}

static __always_inline int is_any(const struct addr16 *a)
{
	const __u32 *w = (const __u32 *)a;

	return !w[0] && !w[1] && !w[3] && (!w[2] || w[2] == bpf_htonl(0xffff));
}

// Fills `p` with the final destination. `cacheable` is 0 while a private address
// could still turn out to be a virtual one.
static __always_inline void resolve(struct NatKey *key, struct peer *p)
{
	struct NatVal *nat = bpf_map_lookup_elem(&NAT, key);

	if (nat) {
		__builtin_memcpy(&p->addr, nat->daddr, 16);
		p->port = nat->dport;
		p->class_id = nat->class_id;
		p->cacheable = 1;
	} else {
		__builtin_memcpy(&p->addr, key->daddr, 16);
		p->port = key->dport;
		p->class_id = classify(&p->addr);
		p->cacheable = p->class_id != UNKNOWN_ZONE;
	}
	// We are the server: the peer's port is random and says nothing.
	if (p->port >= 32768 && key->sport < 32768)
		p->port = 0;
}

static __always_inline int sock_tuple(struct sock___cr *sk, struct NatKey *key)
{
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);

	key->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	key->dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (family == AF_INET) {
		mapped((struct addr16 *)key->saddr, BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr));
		mapped((struct addr16 *)key->daddr, BPF_CORE_READ(sk, __sk_common.skc_daddr));
		return 0;
	}
	if (family == AF_INET6) {
		BPF_CORE_READ_INTO(&key->saddr, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(&key->daddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
		return 0;
	}
	return -1;
}

// ---------------------------------------------------------------- Network ----

// Moves what a socket accumulated into the window totals. `stack` is set only
// when the current task is the one that moved the bytes.
static __always_inline void commit(void *ctx, struct SockState *s, struct Ctrl *c, int stack)
{
	__u32 slot = ACC_STACK, slot_next = NEXT_STACK;
	struct NetKey key = {};
	struct NetVal *v, init;
	__u64 bytes = s->tx + s->rx, whole, now, *acc, *next;
	struct SampleHead *flow;

	s->epoch = c->epoch;
	if (!bytes)
		return;
	key.cgroup = s->cgroup;
	key.tgid = s->tgid;
	key.class_id = s->class_plus1 ? s->class_plus1 - 1 : UNKNOWN_ZONE;
	key.epoch = c->epoch;
	v = bpf_map_lookup_elem(&NET_BYTES, &key);
	if (!v) {
		// If another CPU is faster, its entry has room for our part as well.
		__builtin_memset(&init, 0, sizeof(init));
		bpf_map_update_elem(&NET_BYTES, &key, &init, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&NET_BYTES, &key);
	}
	if (v) {
		v->tx += s->tx;
		v->rx += s->rx;
		v->calls += s->calls;
	} else {
		drop(DROP_NET, bytes);
	}
	s->tx = s->rx = 0;
	s->calls = 0;
	if (!stack)
		return;

	// One sample per `stack_every` bytes on this CPU, weighted by those bytes. A
	// fast sender reaches that thousands of times a second: then the time decides,
	// and each sample stands for more.
	acc = bpf_map_lookup_elem(&PERCPU, &slot);
	next = bpf_map_lookup_elem(&PERCPU, &slot_next);
	if (!acc || !next)
		return;
	*acc += bytes;
	if (*acc < c->stack_every)
		return;
	now = bpf_ktime_get_ns();
	if (now < *next)
		return;
	*next = now + FLOW_SAMPLE_NS;
	whole = *acc;
	*acc = 0;
	flow = begin_sample(ctx, s->tgid);
	if (!flow) {
		drop(DROP_DETAIL, whole);
		return;
	}
	flow->cgroup = s->cgroup;
	flow->weight = whole;
	flow->tgid = s->tgid;
	flow->kind = SAMPLE_NET;
	flow->class_id = key.class_id;
	flow->peer_port = s->peer_port;
	__builtin_memcpy(flow->peer, s->peer, 16);
	bpf_ringbuf_submit(flow, BPF_RB_NO_WAKEUP);
}

static __always_inline void tcp_bytes(void *ctx, struct sock___cr *sk, __u64 tx, __u64 rx)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct Ctrl *c = ctrl();
	struct SockState *s;

	if (!c || !one_in(TICK_NET, c->net_one_in))
		return;
	s = bpf_sk_storage_get(&SOCKS, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!s) {
		drop(DROP_NET, tx + rx);
		return;
	}
	if (s->tgid != tgid) { // new socket, or handed to another process
		commit(ctx, s, c, 0);
		s->tgid = tgid;
		s->cgroup = bpf_get_current_cgroup_id();
	}
	if (!s->class_plus1) {
		struct NatKey key = { .proto = IPPROTO_TCP };
		struct peer p;

		if (!sock_tuple(sk, &key)) {
			resolve(&key, &p);
			__builtin_memcpy(s->peer, &p.addr, 16);
			s->peer_port = p.port;
			if (p.cacheable)
				s->class_plus1 = (__u32)p.class_id + 1;
		}
	}
	if (c->net_one_in > 1) {
		tx *= c->net_one_in;
		rx *= c->net_one_in;
	}
	s->tx += tx;
	s->rx += rx;
	s->calls += 1;
	if (s->tx + s->rx >= c->stack_every || s->epoch != (__u16)c->epoch)
		commit(ctx, s, c, 1);
}

// The return value is what the kernel accepted. The size argument is only what
// the caller offered, which non-blocking writers repeat on every retry.
SEC("fexit/tcp_sendmsg")
int BPF_PROG(cr_tcp_tx, struct sock___cr *sk, void *msg, __u64 size, int ret)
{
	__u64 t = clock_in();

	if (ret > 0)
		tcp_bytes(ctx, sk, ret, 0);
	return clock_out(t);
}

// sendfile() and splice() before Linux 6.5. Later they pass through tcp_sendmsg.
SEC("fexit/tcp_sendpage")
int BPF_PROG(cr_tcp_page, struct sock___cr *sk, void *page, int offset, __u64 size, int flags, int ret)
{
	__u64 t = clock_in();

	if (ret > 0)
		tcp_bytes(ctx, sk, ret, 0);
	return clock_out(t);
}

SEC("fentry/tcp_cleanup_rbuf")
int BPF_PROG(cr_tcp_rx, struct sock___cr *sk, int copied)
{
	__u64 t = clock_in();

	if (copied > 0)
		tcp_bytes(ctx, sk, 0, copied);
	return clock_out(t);
}

// Last call: whatever a socket still holds is billed to its last user. This may
// run in softirq, so "current" is not trusted here.
SEC("fentry/tcp_set_state")
int BPF_PROG(cr_tcp_close, struct sock___cr *sk, int state)
{
	struct SockState *s;
	struct Ctrl *c;

	if (state != TCP_CLOSE)
		return 0;
	s = bpf_sk_storage_get(&SOCKS, sk, 0, 0);
	c = ctrl();
	if (s && c)
		commit(ctx, s, c, 0);
	return 0;
}

static __always_inline void udp_bytes(void *ctx, struct sock___cr *sk, struct msghdr___cr *msg, int ret, int v6)
{
	struct NatKey key = { .proto = IPPROTO_UDP };
	struct Ctrl *c = ctrl();
	struct sockaddr_any to = {};
	struct SockState s = {};
	struct peer p;
	void *name;

	if (ret <= 0 || !c || !one_in(TICK_NET, c->net_one_in) || sock_tuple(sk, &key))
		return;
	name = BPF_CORE_READ(msg, msg_name);
	if (name && !bpf_probe_read_kernel(&to, sizeof(to), name)) { // sendto()
		key.dport = bpf_ntohs(to.port);
		if (is_any((struct addr16 *)key.saddr))
			__builtin_memset(key.saddr, 0, 16);
		if (to.family == AF_INET)
			mapped((struct addr16 *)key.daddr, to.v4);
		else if (to.family == AF_INET6)
			__builtin_memcpy(key.daddr, to.v6, 16);
	}
	// A v4-mapped send re-enters udp_sendmsg; count it there, once.
	if (v6 && key.daddr[10] == 0xff && key.daddr[11] == 0xff && !key.daddr[0])
		return;
	resolve(&key, &p);
	s.cgroup = bpf_get_current_cgroup_id();
	s.tgid = bpf_get_current_pid_tgid() >> 32;
	s.class_plus1 = (__u32)p.class_id + 1;
	s.peer_port = p.port;
	__builtin_memcpy(s.peer, &p.addr, 16);
	s.tx = (__u64)ret * (c->net_one_in > 1 ? c->net_one_in : 1);
	s.calls = 1;
	commit(ctx, &s, c, 1);
}

SEC("fexit/udp_sendmsg")
int BPF_PROG(cr_udp_tx, struct sock___cr *sk, struct msghdr___cr *msg, __u64 len, int ret)
{
	__u64 t = clock_in();

	udp_bytes(ctx, sk, msg, ret, 0);
	return clock_out(t);
}

SEC("fexit/udpv6_sendmsg")
int BPF_PROG(cr_udp6_tx, struct sock___cr *sk, struct msghdr___cr *msg, __u64 len, int ret)
{
	__u64 t = clock_in();

	udp_bytes(ctx, sk, msg, ret, 1);
	return clock_out(t);
}

// By BTF, not as a classic tracepoint: the fixed layout of those is another one on
// Red Hat's kernels, and nothing says so.
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(cr_connect, struct sock___cr *sk, int oldstate, int newstate)
{
	struct NatKey pair = {};
	struct ConnKey key = {};
	struct Ctrl *c;

	// SYN_SENT is entered from connect(2), so "current" is the caller. Failed
	// attempts count too: a blocked probe of the metadata service is a signal.
	if (newstate != TCP_SYN_SENT || sock_tuple(sk, &pair))
		return 0;
	c = ctrl();
	if (!c)
		return 0;
	key.epoch = c->epoch;
	key.cgroup = bpf_get_current_cgroup_id();
	key.tgid = bpf_get_current_pid_tgid() >> 32;
	key.peer_port = pair.dport;
	__builtin_memcpy(key.peer, pair.daddr, sizeof(key.peer)); // v4 is v4-mapped
	key.class_id = classify((struct addr16 *)key.peer);
	bump(&CONNS, &key, 1, DROP_CONN);
	return 0;
}

// ------------------------------------------------------- Security signals ----

static __always_inline struct Signal *reserve(__u32 kind)
{
	struct Signal *s = bpf_ringbuf_reserve(&SIGNALS, sizeof(*s), 0);

	if (!s) {
		drop(DROP_SIGNAL, 1);
		return 0;
	}
	__builtin_memset(s->path, 0, sizeof(s->path));
	s->cgroup = bpf_get_current_cgroup_id();
	s->tgid = bpf_get_current_pid_tgid() >> 32;
	s->kind = kind;
	return s;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(cr_exec, struct task_struct___cr *task, int old_pid, struct linux_binprm___cr *bprm)
{
	struct Signal *s = reserve(SIG_EXEC);

	if (!s)
		return 0;
	bpf_probe_read_kernel_str(s->path, sizeof(s->path), BPF_CORE_READ(bprm, filename));
	bpf_ringbuf_submit(s, 0);
	return 0;
}

static __always_inline void sensitive_open(struct file___cr *file)
{
	struct dentry___cr *found = BPF_CORE_READ(file, f_path.dentry);
	struct FileName name = {}; // the key is the whole buffer, zeroed past the NUL
	struct Opened key = {};
	__u64 now, *last;
	struct Signal *s;

	if (bpf_probe_read_kernel_str(&name, sizeof(name), BPF_CORE_READ(found, d_name.name)) <= 0 ||
	    !bpf_map_lookup_elem(&SENSITIVE, &name))
		return;
	// Once in a while is enough. Nobody can fill the buffer with the same file.
	key.inode = BPF_CORE_READ(found, d_inode, i_ino);
	key.tgid = bpf_get_current_pid_tgid() >> 32;
	now = bpf_ktime_get_ns();
	last = bpf_map_lookup_elem(&OPENED, &key);
	if (last && now - *last < 5000000000ULL)
		return;
	bpf_map_update_elem(&OPENED, &key, &now, BPF_ANY);
	s = reserve(SIG_SENSITIVE_OPEN);
	if (!s)
		return;
	if (bpf_d_path((struct path *)&file->f_path, (char *)s->path, sizeof(s->path)) <= 0) {
		bpf_ringbuf_discard(s, 0);
		return;
	}
	bpf_ringbuf_submit(s, 0);
}

// Every file that is opened passes here, once it is found and allowed. What counts is
// where the file is, so a relative path, a link or /proc/PID/root hides nothing.
SEC("fentry/security_file_open")
int BPF_PROG(cr_open, struct file___cr *file)
{
	__u64 t = clock_in();

	sensitive_open(file);
	return clock_out(t);
}

// Every program that is loaded passes the verifier, which has the kernel's own copy of
// the request. In the caller's memory another thread could change the type. A kprobe,
// because Linux 5.15 has no fentry for a function that takes a struct by value.
SEC("kprobe/bpf_check")
int cr_bpf(struct pt_regs *ctx)
{
	const __u32 *attr = (void *)PT_REGS_PARM2(ctx); // begins with the type
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	__u32 type = 0;
	struct Signal *s;

	// systemd limits services with such programs. Whoever controls it needs none.
	if (tgid == AGENT_TGID || tgid == 1)
		return 0;
	// Container runtimes load one for every container. All that this type can do
	// is to allow or refuse a device.
	bpf_probe_read_kernel(&type, sizeof(type), attr);
	if (type == BPF_PROG_TYPE_CGROUP_DEVICE)
		return 0;
	s = reserve(SIG_BPF_LOAD);
	if (s)
		bpf_ringbuf_submit(s, 0);
	return 0;
}
