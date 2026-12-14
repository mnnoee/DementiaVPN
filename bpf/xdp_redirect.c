// SPDX-License-Identifier: MIT
//
// xdp_redirect: rewrite the UDP destination port of packets in the Dementia
// hopping pool to the local daemon port, at the XDP hook, without conntrack.
//
// Built with: clang -O2 -target bpf -c xdp_redirect.c -o xdp_redirect.o

#define SEC(name) __attribute__((section(name), used))

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;

#define XDP_PASS 2
#define BPF_MAP_TYPE_ARRAY 2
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

struct cfg_t {
	__u32 start;
	__u32 end;
	__u32 target;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cfg_t);
} cfg SEC(".maps");

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;

static __u16 bswap16(__u16 v) {
	return (v >> 8) | (v << 8);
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
	if (dport < conf->start || dport >= conf->end)
		return XDP_PASS;

	udp->dest = bswap16((__u16)conf->target);
	// IPv4 allows a zero UDP checksum ("not computed"); the receiver accepts it.
	udp->check = 0;
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
