// SPDX-License-Identifier: MIT
//
// Symmetric port multiplexer for Dementia.
//
//   XDP ingress: packet in the hopping pool -> remember (client ip, client port)
//                -> original destination port, rewrite dst_port to the daemon.
//   TC egress:   reply from the daemon -> look the tuple up and rewrite
//                src_port back to the original destination port.
//
// The UDP checksum is updated incrementally (RFC 1624) in both directions, so
// NAT devices on the path can still validate it.
//
// Built with:
//   clang -O2 -g -target bpf -c xdp_redirect.c -o xdp_redirect.o

#define SEC(name) __attribute__((section(name), used))

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef long __s64;

#define XDP_PASS 2
#define XDP_DROP 1
#define TC_ACT_OK 0
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_ANY 0

#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

struct xdp_md {
	__u32 data;
	__u32 data_end;
	__u32 data_meta;
	__u32 ingress_ifindex;
	__u32 rx_queue_index;
	__u32 egress_ifindex;
};

// Prefix of struct __sk_buff up to data_end (see uapi/linux/bpf.h).
struct __sk_buff {
	__u32 len;
	__u32 pkt_type;
	__u32 mark;
	__u32 queue_mapping;
	__u32 protocol;
	__u32 vlan_present;
	__u32 vlan_tci;
	__u32 vlan_proto;
	__u32 priority;
	__u32 ingress_ifindex;
	__u32 ifindex;
	__u32 tc_index;
	__u32 cb[5];
	__u32 hash;
	__u32 tc_classid;
	__u32 data;
	__u32 data_end;
};

struct ethhdr {
	__u8 dst[6];
	__u8 src[6];
	__u16 proto;
} __attribute__((packed));

struct iphdr {
	__u8 ihl_version;
	__u8 tos;
	__u16 tot_len;
	__u16 id;
	__u16 frag_off;
	__u8 ttl;
	__u8 proto;
	__u16 check;
	__u32 saddr;
	__u32 daddr;
} __attribute__((packed));

struct udphdr {
	__u16 source;
	__u16 dest;
	__u16 len;
	__u16 check;
} __attribute__((packed));

struct tuple_key {
	__u32 saddr;
	__u16 sport;
	__u16 pad;
};

struct cfg_t {
	__u32 start;
	__u32 end;
	__u32 target;
	// Zero-terminated list of canonical ports redirected as well.
	__u32 canonical[8];
	// Per-source packet budget; rate_pps == 0 disables it.
	__u32 rate_pps;
	__u32 rate_burst;
	// When set, the pool comes from the port bitmap instead of start/end
	// plus canonical, so any PortSpec is supported.
	__u32 use_bitmap;
};

struct rate_state {
	__u64 tokens;
	__u64 last_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct rate_state);
} rate_limit SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cfg_t);
} cfg SEC(".maps");

// 65536-bit port set, one bit per UDP port (2048 words of 32 bits = 8 KiB).
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2048);
	__type(key, __u32);
	__type(value, __u32);
} port_bitmap SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct tuple_key);
	__type(value, __u32);
} client_tuple SEC(".maps");

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;

// Per-source token bucket. Returns 1 when the source is over budget.
static int rate_exceeded(__u32 saddr, struct cfg_t *conf) {
	if (conf->rate_pps == 0)
		return 0;
	struct rate_state *st = bpf_map_lookup_elem(&rate_limit, &saddr);
	__u64 now = bpf_ktime_get_ns();
	if (!st) {
		struct rate_state init = { conf->rate_burst, now };
		bpf_map_update_elem(&rate_limit, &saddr, &init, BPF_ANY);
		return 0;
	}
	__u64 elapsed = now - st->last_ns;
	if (elapsed > 1000000000ULL)
		elapsed = 1000000000ULL;
	__u64 tokens = st->tokens + elapsed * (__u64)conf->rate_pps / 1000000000ULL;
	if (tokens > conf->rate_burst)
		tokens = conf->rate_burst;
	st->last_ns = now;
	if (tokens == 0) {
		st->tokens = 0;
		return 1;
	}
	st->tokens = tokens - 1;
	return 0;
}

static __u16 bswap16(__u16 v) {
	return (v >> 8) | (v << 8);
}

static __u16 csum_fold(__u32 sum) {
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (__u16)sum;
}

// RFC 1624: HC' = ~(~HC + ~m + m')
static __u16 csum_replace16(__u16 checksum, __u16 old, __u16 new) {
	__u32 sum = (__u16)~checksum + (__u16)~old + new;
	return ~csum_fold(sum);
}

SEC("xdp")
int xdp_dementia_redirect(struct xdp_md *ctx) {
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;
	if (eth->proto != bswap16(0x0800))
		return XDP_PASS;

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return XDP_PASS;
	if (ip->proto != 17)
		return XDP_PASS;
	__u32 ihl = (ip->ihl_version & 0x0f) * 4;
	if (ihl < 20)
		return XDP_PASS;

	struct udphdr *udp = (void *)((char *)ip + ihl);
	if ((void *)(udp + 1) > data_end)
		return XDP_PASS;

	__u32 zero = 0;
	struct cfg_t *conf = bpf_map_lookup_elem(&cfg, &zero);
	if (!conf)
		return XDP_PASS;

	__u16 dport = bswap16(udp->dest);
	int match;
	if (conf->use_bitmap) {
		__u32 word_idx = dport >> 5;
		__u32 *word = bpf_map_lookup_elem(&port_bitmap, &word_idx);
		match = word && (*word & (1u << (dport & 31)));
	} else {
		match = dport >= conf->start && dport < conf->end;
		if (!match) {
			for (int i = 0; i < 8; i++) {
				__u32 p = conf->canonical[i];
				if (p == 0)
					break;
				if (dport == p) {
					match = 1;
					break;
				}
			}
		}
	}
	if (!match)
		return XDP_PASS;
	// Floods over the whole pool are cut before they reach the single
	// userspace socket (and the tuple map).
	if (rate_exceeded(ip->saddr, conf))
		return XDP_DROP;

	struct tuple_key key = {};
	key.saddr = ip->saddr;
	key.sport = udp->source;
	__u32 orig = dport;
	bpf_map_update_elem(&client_tuple, &key, &orig, BPF_ANY);

	if (udp->check)
		udp->check = csum_replace16(udp->check, udp->dest, bswap16((__u16)conf->target));
	udp->dest = bswap16((__u16)conf->target);
	return XDP_PASS;
}

SEC("tc")
int tc_dementia_reply(struct __sk_buff *skb) {
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_OK;
	if (eth->proto != bswap16(0x0800))
		return TC_ACT_OK;

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return TC_ACT_OK;
	if (ip->proto != 17)
		return TC_ACT_OK;
	__u32 ihl = (ip->ihl_version & 0x0f) * 4;
	if (ihl < 20)
		return TC_ACT_OK;

	struct udphdr *udp = (void *)((char *)ip + ihl);
	if ((void *)(udp + 1) > data_end)
		return TC_ACT_OK;

	__u32 zero = 0;
	struct cfg_t *conf = bpf_map_lookup_elem(&cfg, &zero);
	if (!conf)
		return TC_ACT_OK;
	if (udp->source != bswap16((__u16)conf->target))
		return TC_ACT_OK;

	struct tuple_key key = {};
	key.saddr = ip->daddr;
	key.sport = udp->dest;
	__u32 *orig = bpf_map_lookup_elem(&client_tuple, &key);
	if (!orig)
		return TC_ACT_OK;

	if (udp->check)
		udp->check = csum_replace16(udp->check, udp->source, bswap16((__u16)*orig));
	udp->source = bswap16((__u16)*orig);
	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
