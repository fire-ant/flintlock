// SPDX-License-Identifier: (GPL-2.0-only OR MPL-2.0)
//
// The filter of an uplink of the host: an XDP program, before the stack and
// the tcx programs of the uplink, such as the masquerade (ADR 1433). It drops
// what comes from a blocked source, and TCP SYNs over the rate of their
// source or of all the sources of one destination, and passes the rest.
//
// The rate of a source keys IPv4 by its address and IPv6 by its /64; the rate
// of a destination keys its address and port, so that SYNs from spoofed
// sources, which have a bucket each, still meet a limit.
//
// What the program cannot parse passes: an Ethernet type other than IPv4 and
// IPv6 behind at most two VLAN tags, and IPv6 behind more extension headers
// than it walks. The blocklist holds for every IP packet, fragments included;
// the SYN limits for a TCP header that the packet carries, which a later
// fragment does not.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define FAMILY_IPV4 4
#define FAMILY_IPV6 6

// The family is part of the key of the blocklist, after the prefix length.
#define KEY_FIXED_BITS 32

#define MAX_BLOCKED 4096
#define MAX_SYN_SOURCES 65536
#define MAX_SYN_DESTINATIONS 4096
#define MAX_VLAN_TAGS 2
#define MAX_EXT_HEADERS 4

#define NS_PER_SEC 1000000000ULL

#define IP_OFFSET_MASK 0x1fff
#define IPV6_FRAG_OFFSET_MASK 0xfff8
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_ACK 0x10

struct filter_key {
	__u32 prefixlen;
	__u32 family;
	__u8 addr[16];
};

struct filter_settings {
	__u32 syn_per_source;	   // SYNs a second of a source; 0 is no limit
	__u32 syn_per_destination; // SYNs a second to an address and port; 0 is no limit
};

struct syn_source {
	__u32 family;
	__u8 addr[16];
};

struct syn_destination {
	__u32 family;
	__u16 port; // host byte order
	__u16 pad;
	__u8 addr[16];
};

struct bucket {
	__u64 time;
	__u64 tokens;
};

enum filter_counter {
	FILTER_PASS = 0,
	FILTER_DROP_BLOCKED,
	FILTER_DROP_SYN_SOURCE,
	FILTER_DROP_SYN_DESTINATION,
	FILTER_PASS_UNPARSED,
	FILTER_COUNTER_MAX,
};

struct filter_counters {
	__u64 values[FILTER_COUNTER_MAX];
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, MAX_BLOCKED);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct filter_key);
	__type(value, __u8);
} blocked SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct filter_settings);
} filter_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_SYN_SOURCES);
	__type(key, struct syn_source);
	__type(value, struct bucket);
} syn_sources SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_SYN_DESTINATIONS);
	__type(key, struct syn_destination);
	__type(value, struct bucket);
} syn_destinations SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct filter_counters);
} counters SEC(".maps");

static __always_inline int count(enum filter_counter counter, int verdict)
{
	__u32 zero = 0;
	struct filter_counters *values = bpf_map_lookup_elem(&counters, &zero);

	if (values && counter < FILTER_COUNTER_MAX)
		values->values[counter]++;

	return verdict;
}

// take takes a token of a bucket that fills at rate a second, up to a second
// of them, and reports whether there was one.
static __always_inline int take(struct bucket *bucket, __u32 rate)
{
	__u64 now = bpf_ktime_get_ns();
	__u64 added = (now - bucket->time) * rate / NS_PER_SEC;

	if (added) {
		bucket->tokens = bucket->tokens + added > rate ? rate : bucket->tokens + added;
		bucket->time = now;
	}

	if (!bucket->tokens)
		return 0;

	bucket->tokens--;

	return 1;
}

// take_from takes a token of the bucket of key in map, which a new key gets
// full.
static __always_inline int take_from(void *map, const void *key, __u32 rate)
{
	struct bucket *bucket = bpf_map_lookup_elem(map, key);
	struct bucket fresh;

	if (bucket)
		return take(bucket, rate);

	fresh.time = bpf_ktime_get_ns();
	fresh.tokens = rate - 1;
	bpf_map_update_elem(map, key, &fresh, BPF_ANY);

	return 1;
}

struct packet {
	__u32 family;
	__u8 saddr[16];
	__u8 daddr[16];
	__u8 syn_only; // a TCP SYN without ACK
	__u16 dport;   // host byte order
};

// parse_tcp reads the flags and the destination port of the TCP header at
// offset into pkt.
static __always_inline void parse_tcp(void *data, void *end, __u64 offset, struct packet *pkt)
{
	__u8 *tcp = data + offset;

	if (offset > 0xffff || (void *)(tcp + 14) > end)
		return;

	pkt->dport = ((__u16)tcp[2] << 8) | tcp[3];
	pkt->syn_only = (tcp[13] & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN;
}

// parse reads the addresses of an IP packet and, for TCP, its flags and
// destination port. It returns -1 for what it cannot parse.
static __always_inline int parse(struct xdp_md *ctx, struct packet *pkt)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	__u64 offset = sizeof(*eth);
	__u16 proto;

	if ((void *)(eth + 1) > end)
		return -1;

	proto = eth->h_proto;

#pragma unroll
	for (int i = 0; i < MAX_VLAN_TAGS; i++) {
		__u16 *tag = data + offset;

		if (proto != bpf_htons(ETH_P_8021Q) && proto != bpf_htons(ETH_P_8021AD))
			break;
		if ((void *)(tag + 2) > end)
			return -1;
		proto = tag[1];
		offset += 4;
	}

	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = data + offset;

		if ((void *)(ip + 1) > end || ip->ihl < 5)
			return -1;

		pkt->family = FAMILY_IPV4;
		__builtin_memcpy(pkt->saddr, &ip->saddr, 4);
		__builtin_memcpy(pkt->daddr, &ip->daddr, 4);

		if (ip->protocol == IPPROTO_TCP && !(bpf_ntohs(ip->frag_off) & IP_OFFSET_MASK))
			parse_tcp(data, end, offset + ((__u64)ip->ihl & 0xf) * 4, pkt);

		return 0;
	}

	if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = data + offset;
		__u8 next;

		if ((void *)(ip6 + 1) > end)
			return -1;

		pkt->family = FAMILY_IPV6;
		__builtin_memcpy(pkt->saddr, ip6->saddr.in6_u.u6_addr8, 16);
		__builtin_memcpy(pkt->daddr, ip6->daddr.in6_u.u6_addr8, 16);

		offset += sizeof(*ip6);
		next = ip6->nexthdr;

#pragma unroll
		for (int i = 0; i < MAX_EXT_HEADERS; i++) {
			__u8 *ext = data + offset;

			if (next != IPPROTO_HOPOPTS && next != IPPROTO_ROUTING && next != IPPROTO_DSTOPTS &&
			    next != IPPROTO_FRAGMENT)
				break;
			if (offset > 0xffff || (void *)(ext + 8) > end)
				return 0;
			if (next == IPPROTO_FRAGMENT) {
				// A later fragment has no TCP header.
				if ((((__u16)ext[2] << 8) | ext[3]) & IPV6_FRAG_OFFSET_MASK)
					return 0;
				next = ext[0];
				offset += 8;
			} else {
				next = ext[0];
				offset += ((__u64)ext[1] + 1) * 8;
			}
		}

		if (next == IPPROTO_TCP)
			parse_tcp(data, end, offset, pkt);

		return 0;
	}

	return -1;
}

SEC("xdp.frags")
int uplink_filter(struct xdp_md *ctx)
{
	struct packet pkt = {};
	struct filter_key key = {};
	struct filter_settings *settings;
	__u32 zero = 0;

	if (parse(ctx, &pkt) < 0)
		return count(FILTER_PASS_UNPARSED, XDP_PASS);

	key.family = pkt.family;
	key.prefixlen = KEY_FIXED_BITS + (pkt.family == FAMILY_IPV4 ? 32 : 128);
	__builtin_memcpy(key.addr, pkt.saddr, 16);

	if (bpf_map_lookup_elem(&blocked, &key))
		return count(FILTER_DROP_BLOCKED, XDP_DROP);

	settings = bpf_map_lookup_elem(&filter_config, &zero);
	if (!settings || !pkt.syn_only)
		return count(FILTER_PASS, XDP_PASS);

	if (settings->syn_per_source) {
		struct syn_source source = {.family = pkt.family};

		// IPv6 by its /64: a host has a /64 of addresses to spread over.
		if (pkt.family == FAMILY_IPV4)
			__builtin_memcpy(source.addr, pkt.saddr, 4);
		else
			__builtin_memcpy(source.addr, pkt.saddr, 8);

		if (!take_from(&syn_sources, &source, settings->syn_per_source))
			return count(FILTER_DROP_SYN_SOURCE, XDP_DROP);
	}

	if (settings->syn_per_destination) {
		struct syn_destination destination = {.family = pkt.family, .port = pkt.dport};

		__builtin_memcpy(destination.addr, pkt.daddr, 16);

		if (!take_from(&syn_destinations, &destination, settings->syn_per_destination))
			return count(FILTER_DROP_SYN_DESTINATION, XDP_DROP);
	}

	return count(FILTER_PASS, XDP_PASS);
}

char _license[] SEC("license") = "Dual MPL/GPL";
