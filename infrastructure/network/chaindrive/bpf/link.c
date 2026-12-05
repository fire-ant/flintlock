// SPDX-License-Identifier: (GPL-2.0-only OR MPL-2.0)
//
// The link of a microVM in a routed segment (ADRs 1433, 1434, 1437, 1439).
//
// The guest has a virtio-net interface behind a tap in the network namespace
// of the microVM. The tap is joined to the peer of an L3 netkit pair, whose
// primary is on the host in the VRF of the segment. Three programs make the
// link:
//
//   - tap_in, on the tcx ingress hook of the tap, is the adapter: it answers
//     ARP and neighbour solicitation for the gateway, ARP for the rest of
//     the on-link prefix of the guest, and DHCP of the guest, sends IP
//     frames of the guest to the netkit peer, and drops everything else;
//   - guest_out, a netkit peer program, is the policy for what the guest
//     sends: allowed sources, the egress rules, replies to connections that a
//     peer opened, and the tenant mark;
//   - guest_in, a netkit primary program, sends what the host routes to the
//     guest to the tap, and records the connections that peers open.
//
//   - uplink_in, on the tcx ingress hook of an uplink of the host, is the
//     reverse half of the masquerade of a network: it sends the replies to
//     the connections that guests opened through the masquerade back to
//     their links, and leaves everything else to the next program or the
//     stack.
//
// In a chained link, another CNI plugin owns the device in the namespace of
// the microVM and the policy of its traffic. Only tap_in and dev_in run:
// dev_in, on the tcx ingress of that device, sends what reaches it to the
// tap. When the device carries Ethernet to its host side (a veth pair or a
// netkit pair in L2 mode), both pass frames as they are.
//
// guest_out and guest_in end every packet with pass, drop or redirect, never
// with next: the default policy of a netkit pair applies only while no
// program is attached, so a chain could fail open.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define NETKIT_PASS_ 0
#define NETKIT_DROP_ 2

#define MAX_SOURCES 256
#define MAX_RULES 4096
#define MAX_FLOWS 4096
#define MAX_PORT_RANGES 8
#define IPV6_MAX_EXT_HEADERS 4

#define ETH_ALEN_ 6
#define ARPHRD_ETHER_ 1
#define ARPOP_REQUEST_ 1
#define ARPOP_REPLY_ 2

#define ICMP_ECHO_REPLY_ 0
#define ICMP_DEST_UNREACH_ 3
#define ICMP_ECHO_REQUEST_ 8
#define ICMP_TIME_EXCEEDED_ 11
#define ICMP_PARAMETERPROB_ 12
#define ICMPV6_DEST_UNREACH_ 1
#define ICMPV6_PARAMPROB_ 4
#define ICMPV6_ECHO_REQUEST_ 128
#define ICMPV6_ECHO_REPLY_ 129
#define ICMPV6_NEIGH_SOLICIT_ 135
#define ICMPV6_NEIGH_ADVERT_ 136
#define ICMPV6_MLD_QUERY_ 130
#define ICMPV6_MLD_REPORT_ 131
#define ICMPV6_MLD_DONE_ 132
#define ICMPV6_ROUTER_SOLICIT_ 133
#define ICMPV6_ROUTER_ADVERT_ 134
#define ICMPV6_REDIRECT_ 137
#define ICMPV6_MLD2_REPORT_ 143
#define ND_OPT_SOURCE_LL_ADDR_ 1
#define ND_OPT_TARGET_LL_ADDR_ 2
#define ND_HOP_LIMIT 255
// The header of an ICMP error, in front of the packet that it quotes.
#define ICMP_ERROR_HEADER 8

#define DHCP_SERVER_PORT 67
#define DHCP_CLIENT_PORT 68
#define DHCP_MAGIC 0x63825363
#define DHCP_FIXED_LEN 236  // the BOOTP header, up to the magic cookie
#define DHCP_OPTIONS_LEN 64 // the options of a reply, padded
#define DHCP_MAX_OPTIONS 48 // options of a request that are looked at
#define DHCP_OPT_PAD 0
#define DHCP_OPT_REQUESTED_IP 50
#define DHCP_OPT_MESSAGE_TYPE 53
#define DHCP_OPT_SERVER_ID 54
#define DHCP_OPT_END 255
#define DHCP_DISCOVER 1
#define DHCP_OFFER 2
#define DHCP_REQUEST 3
#define DHCP_ACK 5
#define DHCP_NAK 6
// The reply: Ethernet, IPv4, UDP, BOOTP, magic cookie and options.
#define DHCP_REPLY_IP_LEN (20 + 8 + DHCP_FIXED_LEN + 4 + DHCP_OPTIONS_LEN)

#define IP_OFFSET_MASK 0x1fff
#define IPV6_FRAG_OFFSET_MASK 0xfff8

#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_ACK 0x10

// Bits of a key in front of the address: the family.
#define KEY_FIXED_BITS 32

#define NS_PER_SEC 1000000000ULL
#define FLOW_TIMEOUT_TCP (3600 * NS_PER_SEC)
#define FLOW_TIMEOUT_UDP (120 * NS_PER_SEC)
#define FLOW_TIMEOUT_ICMP (30 * NS_PER_SEC)

#define MAX_NAT 65536
#define NAT_PORT_TRIES 16
#define RT_TABLE_MAIN_ 254
#define AF_INET_ 2
#define AF_INET6_ 10
#define MAX_OUT_FLOWS 16384
#define MAX_LEARNED 4096

enum family {
	FAMILY_IPV4 = 4,
	FAMILY_IPV6 = 6,
};

enum action {
	ACTION_DENY = 0,  // drop, unless the packet is a reply to a connection a peer opened
	ACTION_ALLOW = 1, // pass, for the port ranges of the rule if it has any
	ACTION_BLOCK = 2, // drop, always
};

enum counter {
	// tap_in
	COUNTER_TAP_FORWARD = 0,
	COUNTER_ARP_REPLY,
	COUNTER_ND_REPLY,
	COUNTER_TAP_DROP_MAC,
	COUNTER_TAP_DROP_VLAN,
	COUNTER_TAP_DROP_L2,
	COUNTER_DHCP_REPLY,
	COUNTER_DHCP_DROP,
	// guest_out
	COUNTER_OUT_PASS,
	COUNTER_OUT_PASS_REPLY,
	COUNTER_OUT_DROP_SOURCE,
	COUNTER_OUT_DROP_DENIED,
	COUNTER_OUT_DROP_BLOCKED,
	COUNTER_OUT_DROP_PORT,
	COUNTER_OUT_DROP_FRAGMENT,
	COUNTER_OUT_DROP_PROTOCOL,
	COUNTER_OUT_DROP_MALFORMED,
	// guest_in
	COUNTER_IN_FORWARD,
	COUNTER_IN_FLOW,
	COUNTER_IN_DROP_PROTOCOL,
	COUNTER_IN_DROP_MALFORMED,
	// the masquerade, in guest_out and uplink_in
	COUNTER_NAT_OUT,
	COUNTER_NAT_DROP,
	COUNTER_NAT_IN,
	COUNTER_NAT_IN_MISS,
	// traffic: the bytes that the guest sent and got, and the drop events that
	// the budget of a second left out or a full ring buffer lost
	COUNTER_OUT_BYTES,
	COUNTER_IN_BYTES,
	COUNTER_EVENT_SKIPPED,
	COUNTER_EVENT_LOST,
	// what a guest that takes replies only got and did not ask for
	COUNTER_IN_DROP_UNSOLICITED,
	// IPv6 of the guests forwarded out of the uplink and back in, and the
	// neighbour solicitations on the uplink answered for them
	COUNTER_FWD6_OUT,
	COUNTER_FWD6_IN,
	COUNTER_NDP_PROXY,
	// what the limits of the guest dropped: bandwidth further ahead than the
	// horizon, either way, packets a second and new connections a second
	COUNTER_RATE_DROP_OUT_BANDWIDTH,
	COUNTER_RATE_DROP_IN_BANDWIDTH,
	COUNTER_RATE_DROP_PACKETS,
	COUNTER_RATE_DROP_CONNECTIONS,
	// what the guest sent to an address that a rule by name let it learn
	COUNTER_OUT_PASS_LEARNED,
	// connections to a port forward of the masquerade sent on to the guest
	COUNTER_FORWARD_IN,
	// a bridged link: frames of the guest with a VLAN tag or another type
	// than ARP, IPv4 or IPv6; ARP and neighbour discovery that claim an
	// address or a MAC that is not the guest's; what only the routers and
	// servers of the segment send, such as router advertisements, redirects,
	// MLD queries and DHCP answers; the ARP, neighbour discovery and MLD that
	// passed; and frames for another MAC, which the bridge floods to every
	// port while it has not learned where the MAC is
	COUNTER_OUT_DROP_L2,
	COUNTER_OUT_DROP_NEIGHBOUR,
	COUNTER_OUT_DROP_ROUTER,
	COUNTER_OUT_PASS_NEIGHBOUR,
	COUNTER_IN_DROP_L2,
	COUNTER_MAX,
};

// The directions of a drop event.
#define DIRECTION_OUT 0 // what the guest sends
#define DIRECTION_IN 1  // what the host sends to the guest
#define DIRECTION_TAP 2 // a frame that the adapter drops before it is IP

// A drop, with the packet when it was IP, for those who watch the link.
struct drop_event {
	__u64 time; // bpf_ktime_get_ns
	__u32 reason; // the counter of the drop
	__u8 direction;
	__u8 family; // 0 for a frame that is not IP
	__u8 protocol;
	__u8 pad;
	__u16 sport; // host byte order
	__u16 dport;
	__u8 saddr[16];
	__u8 daddr[16];
};

// The type of the events in BTF, for the bindings of userspace.
const struct drop_event *unused_drop_event __attribute__((unused));

// The events of a second that a link sends at most, so that a flood costs a
// counter and not a ring buffer.
#define EVENTS_PER_SECOND 256

// A claim of the guest of a bridged link to an address that it may learn (ADR
// 1438): an address of a learnable prefix that is not a source, from an
// announcement or traffic of the guest, or from its answer to a probe.
struct claim_event {
	__u8 family;
	__u8 kind;
	__u8 pad[2];
	__u8 addr[16];
};

#define CLAIM_ANNOUNCE 0 // an ARP request or traffic from the address
#define CLAIM_REPLY 1	 // an ARP reply or a neighbour advertisement

#define CLAIMS_PER_SECOND 64
#define MAX_LEARNABLE 16

struct event_budget {
	__u64 second;
	__u32 used;
	__u32 pad;
};

// The configuration of the link, read-only data of the instance that is
// frozen when the instance is loaded (ADR 1439).
struct link_config {
	__u32 tap_ifindex;  // the tap, in the namespace of the microVM
	__u32 peer_ifindex; // the netkit peer, or the device of a chained link
	__u32 mark;         // the tenant mark, inside mark_mask
	__u32 mark_mask;    // the bits of skb->mark that flintlock owns
	__u32 gateway_ipv4; // network byte order
	__u8 gateway_ipv6[16];
	__u8 guest_mac[ETH_ALEN_];
	__u8 gateway_mac[ETH_ALEN_];
	__u8 outer_l2; // a chained link whose device carries Ethernet
	// The IPv4 prefix of the link, which holds the gateway, when onlink_mask
	// is not zero: the adapter answers ARP for every address of the prefix
	// but the sources of the guest, so that a guest with an ordinary address,
	// prefix and gateway sends all its traffic to the host. When it is zero,
	// the gateway is link-local and the adapter answers ARP for it alone.
	__be32 onlink_prefix;
	__be32 onlink_mask;
	// When dhcp is not zero, the adapter answers DHCP of the guest with
	// guest_ipv4 and the options that userspace built in dhcp_options: the
	// message type at index 2, then the server, lease, mask, router, DNS and
	// MTU, an end option and padding.
	__u8 dhcp;
	__be32 guest_ipv4;
	__u8 dhcp_options[DHCP_OPTIONS_LEN];
	// When masquerade is not zero, what the guest sends beyond its on-link
	// prefix, that the table of its VRF, vrf_table, has no route for and the
	// main table routes out of the uplink of masq_config, leaves through the
	// masquerade. primary_ifindex is the primary of the link, where the
	// replies go.
	__u8 masquerade;
	__u32 primary_ifindex;
	__u32 vrf_table;
	// When ingress_replies is not zero, the guest gets only replies to the
	// connections that it opened, and the ICMP errors about them.
	__u8 ingress_replies;
};

volatile const struct link_config cfg = {};

struct lpm_key {
	__u32 prefixlen;
	__u32 family;
	__u8 addr[16];
};

struct port_range {
	__u8 protocol;
	__u8 pad;
	__u16 first; // host byte order
	__u16 last;
};

// A rule with no port ranges applies to all traffic to its prefix.
struct rule {
	__u8 action;
	__u8 nports;
	__u8 pad[2];
	struct port_range ports[MAX_PORT_RANGES];
};

// A connection that a peer opened to the guest, from the side of the guest.
struct flow_key {
	__u8 family;
	__u8 protocol;
	__u16 guest_port; // host byte order; the echo id for ICMP
	__u16 peer_port;
	__u16 pad;
	__u8 guest[16];
	__u8 peer[16];
};

struct counter_values {
	__u64 values[COUNTER_MAX];
};

// Sources that the guest can send from: its addresses, its shared addresses
// and its routed prefixes.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, MAX_SOURCES);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_key);
	__type(value, __u8);
} sources SEC(".maps");

// Egress rules by destination prefix. The most specific prefix decides.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, MAX_RULES);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_key);
	__type(value, struct rule);
} rules SEC(".maps");

// Connections that peers opened to the guest, with the time of their last
// packet.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_FLOWS);
	__type(key, struct flow_key);
	__type(value, __u64);
} flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct counter_values);
} counters SEC(".maps");

// The limits of the guest, which an update changes while it runs; zero for
// none. Bandwidth is paced with the earliest departure time of each packet,
// which the fq qdiscs of the peer and the tap keep to.
struct limit_settings {
	__u64 out_bits; // a second, what the guest sends
	__u64 in_bits;  // a second, what the guest gets
	__u32 packets;  // a second, what the guest sends
	__u32 connections; // new ones a second, that the guest opens
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct limit_settings);
} limits SEC(".maps");

// The state of the limits: the earliest departure of the next packet either
// way, and the token buckets. The CPUs share it without a lock: a race lets
// a packet a little early, which is harmless.
struct limit_state {
	__u64 next_out;
	__u64 next_in;
	__u64 packets_time;
	__u64 packets_tokens;
	__u64 connections_time;
	__u64 connections_tokens;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct limit_state);
} limit_state SEC(".maps");

// How far ahead a paced packet may leave; one further is dropped, so a guest
// that sends faster than its limit fills no queue.
#define PACING_HORIZON (2 * NS_PER_SEC)

// Connections that the guest opened, from its side, with the time of their
// last packet, for a guest that gets replies only.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_OUT_FLOWS);
	__type(key, struct flow_key);
	__type(value, __u64);
} out_flows SEC(".maps");

// An address that the guest learned from the answer of a resolver for a name
// that a rule of its policy allows, with the ports of the rule, until the time
// to live of the answer runs out.
struct learned_key {
	__u8 family;
	__u8 pad[3];
	__u8 addr[16];
};

struct learned_value {
	__u64 expires; // bpf_ktime_get_ns
	struct rule rule;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_LEARNED);
	__type(key, struct learned_key);
	__type(value, struct learned_value);
} learned SEC(".maps");

// Drop events, for those who watch the link. Nobody reading costs nothing
// but the space: a full buffer loses events, and counts them.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct event_budget);
} event_budget SEC(".maps");

// The prefixes that the guest of a bridged link may learn addresses of, the
// claims to them that userspace probes, and the budget of a second of claims.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, MAX_LEARNABLE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_key);
	__type(value, __u8);
} learnable SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 * 1024);
} claims SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct event_budget);
} claim_budget SEC(".maps");

const struct claim_event *unused_claim_event __attribute__((unused));

// The masquerade of a network: host-level state, which the links of the
// network and uplink_in share. The configuration is not frozen, so that the
// masquerade can change without the links.
struct masq_settings {
	__be32 address; // zero: no masquerade
	__u32 uplink_ifindex;
	__u16 port_min; // host byte order
	__u16 port_max;
	__u8 own; // the address is the host's: what no mapping matches goes to the stack
	// The IPv6 prefix of the guests, which the uplink forwards without NAT,
	// and answers neighbour solicitations for; prefix6_len zero for none.
	__u8 prefix6_len;
	__u8 uplink_mac[ETH_ALEN_];
	__u8 prefix6[16];
	__u32 vrf_table; // the VRF of the guests, where their routes are
};

// A connection that a guest opened through the masquerade, from its side. For
// ICMP echo, the ports are the identifier and 0.
struct nat_out_key {
	__u8 protocol;
	__u8 pad[3];
	__be32 guest;
	__be32 remote;
	__u16 guest_port; // host byte order
	__u16 remote_port;
};

// The same connection from the side of the uplink.
struct nat_in_key {
	__u8 protocol;
	__u8 pad[3];
	__be32 remote;
	__u16 nat_port; // host byte order
	__u16 remote_port;
};

struct nat_target {
	__be32 guest;
	__u16 guest_port; // host byte order
	__u16 pad;
	__u32 primary_ifindex;
	__u32 pad2;
	__u64 last_seen; // bpf_ktime_get_ns of the last packet either way
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct masq_settings);
} masq_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_NAT);
	__type(key, struct nat_out_key);
	__type(value, __u16);
} nat_out SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_NAT);
	__type(key, struct nat_in_key);
	__type(value, struct nat_target);
} nat_in SEC(".maps");

// The port forwards of the masquerade: a port of its address, which the
// connections that peers open to it reach a port of a guest through, and the
// way back, by the address and port of the guest.
#define MAX_FORWARDS 1024

struct forward_in_key {
	__u8 protocol;
	__u8 pad;
	__u16 port; // of the masquerade, host byte order
};

struct forward_target {
	__be32 guest;
	__u16 guest_port; // host byte order
	__u16 pad;
	__u32 primary_ifindex;
};

struct forward_out_key {
	__u8 protocol;
	__u8 pad;
	__u16 guest_port; // host byte order
	__be32 guest;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_FORWARDS);
	__type(key, struct forward_in_key);
	__type(value, struct forward_target);
} forwards_in SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_FORWARDS);
	__type(key, struct forward_out_key);
	__type(value, __u16); // the port of the masquerade
} forwards_out SEC(".maps");

// forwarded reports whether a port of a guest is forwarded, and returns the
// port of the masquerade for it.
static __always_inline __u16 forwarded(__u8 protocol, const __u8 *guest, __u16 guest_port)
{
	struct forward_out_key key = {};
	__u16 *port;

	key.protocol = protocol;
	key.guest_port = guest_port;
	__builtin_memcpy(&key.guest, guest, 4);

	port = bpf_map_lookup_elem(&forwards_out, &key);

	return port ? *port : 0;
}

static __always_inline void count_by(enum counter counter, __u64 by)
{
	__u32 key = 0;
	struct counter_values *values = bpf_map_lookup_elem(&counters, &key);

	if (values && counter < COUNTER_MAX)
		values->values[counter] += by;
}

static __always_inline void count(enum counter counter)
{
	count_by(counter, 1);
}

// report sends a drop event, if the budget of the second has room. The
// budget is shared by the CPUs without a lock: a race lets a few more
// through, which is harmless.
static __always_inline void report(enum counter reason, __u8 direction, __u8 family, __u8 protocol,
				   __u16 sport, __u16 dport, const __u8 *saddr, const __u8 *daddr)
{
	struct event_budget *budget;
	struct drop_event *event;
	__u32 zero = 0;
	__u64 now = bpf_ktime_get_ns();
	__u64 second = now / 1000000000ULL;

	budget = bpf_map_lookup_elem(&event_budget, &zero);
	if (!budget)
		return;

	if (budget->second != second) {
		budget->second = second;
		budget->used = 0;
	}

	if (budget->used >= EVENTS_PER_SECOND) {
		count(COUNTER_EVENT_SKIPPED);
		return;
	}

	budget->used++;

	event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
	if (!event) {
		count(COUNTER_EVENT_LOST);
		return;
	}

	event->time = now;
	event->reason = reason;
	event->direction = direction;
	event->family = family;
	event->protocol = protocol;
	event->pad = 0;
	event->sport = sport;
	event->dport = dport;

	if (saddr && daddr) {
		__builtin_memcpy(event->saddr, saddr, 16);
		__builtin_memcpy(event->daddr, daddr, 16);
	} else {
		__builtin_memset(event->saddr, 0, 16);
		__builtin_memset(event->daddr, 0, 16);
	}

	bpf_ringbuf_submit(event, 0);
}

// Configuration bytes are read one by one through the volatile object, so
// that the compiler cannot fold them to the zero initialiser.
static __always_inline void copy_config(__u8 *dst, const volatile __u8 *src, int len)
{
#pragma unroll
	for (int i = 0; i < 16; i++)
		if (i < len)
			dst[i] = src[i];
}

static __always_inline int equal_config(const __u8 *a, const volatile __u8 *b, int len)
{
#pragma unroll
	for (int i = 0; i < 16; i++)
		if (i < len && a[i] != b[i])
			return 0;

	return 1;
}

static __always_inline void lpm_key(struct lpm_key *key, __u8 family, const __u8 *addr)
{
	__builtin_memset(key, 0, sizeof(*key));
	key->family = family;
	if (family == FAMILY_IPV4) {
		key->prefixlen = KEY_FIXED_BITS + 32;
		__builtin_memcpy(key->addr, addr, 4);
	} else {
		key->prefixlen = KEY_FIXED_BITS + 128;
		__builtin_memcpy(key->addr, addr, 16);
	}
}

// ---------------------------------------------------------------------------
// tap_in: the adapter on the tap.

struct arp_ipv4 {
	__be16 htype;
	__be16 ptype;
	__u8 hlen;
	__u8 plen;
	__be16 oper;
	__u8 sha[ETH_ALEN_];
	__be32 spa;
	__u8 tha[ETH_ALEN_];
	__be32 tpa;
} __attribute__((packed));

static __always_inline int bounce(enum counter counter)
{
	count(counter);

	return bpf_redirect(cfg.tap_ifindex, 0);
}

static __always_inline int tap_drop(enum counter counter)
{
	count(counter);
	report(counter, DIRECTION_TAP, 0, 0, 0, 0, NULL, NULL);

	return TC_ACT_SHOT;
}

static __always_inline struct limit_settings *limit_settings(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&limits, &zero);
}

static __always_inline struct limit_state *limit_state_of(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&limit_state, &zero);
}

// pace gives a packet the earliest time it may leave at bits a second, after
// the packets before it. It returns -1 for a packet further ahead than the
// horizon.
static __always_inline int pace(struct __sk_buff *skb, __u64 bits, __u64 *next)
{
	__u64 now, at, delay;

	if (!bits)
		return 0;

	now = bpf_ktime_get_ns();
	delay = (__u64)skb->len * 8 * NS_PER_SEC / bits;

	at = *next;
	if (at < now)
		at = now;
	if (at - now > PACING_HORIZON)
		return -1;

	*next = at + delay;

	if (at > now)
		bpf_skb_set_tstamp(skb, at, BPF_SKB_CLOCK_MONOTONIC);

	return 0;
}

// take takes a token of a bucket of rate a second, which holds a second of
// them.
static __always_inline int take(__u64 *time, __u64 *tokens, __u32 rate)
{
	__u64 now, added;

	if (!rate)
		return 1;

	now = bpf_ktime_get_ns();
	added = (now - *time) * rate / NS_PER_SEC;

	if (added) {
		*tokens = *tokens + added > rate ? rate : *tokens + added;
		*time = now;
	}

	if (!*tokens)
		return 0;

	(*tokens)--;

	return 1;
}


// The value of a shared address in the sources map, which another guest of
// the group may hold.
#define SOURCE_SHARED 2

// answers_arp reports whether the adapter answers ARP for tpa from spa: the
// gateway, and the rest of the on-link prefix but what the guest owns. An
// answer for an address of the guest, such as to its probe for a conflict,
// would make the guest believe that another host has it. A shared address is
// answered only for an ordinary request: a guest that does not hold it reaches
// it through the host, and a guest that takes it, with a probe or a
// gratuitous ARP, hears no other holder.
static __always_inline int answers_arp(__be32 tpa, __be32 spa)
{
	struct lpm_key key;
	__u8 *source;

	if (tpa == cfg.gateway_ipv4)
		return 1;

	if (!cfg.onlink_mask || (tpa & cfg.onlink_mask) != cfg.onlink_prefix)
		return 0;

	lpm_key(&key, FAMILY_IPV4, (__u8 *)&tpa);
	source = bpf_map_lookup_elem(&sources, &key);

	if (!source)
		return 1;

	return *source == SOURCE_SHARED && spa != 0 && spa != tpa;
}

// Answer an ARP request of the guest for the gateway, or for another address
// of the on-link prefix, with the MAC of the gateway.
static __always_inline int answer_arp(struct __sk_buff *skb)
{
	struct ethhdr eth;
	struct arp_ipv4 arp;
	__be32 spa, tpa;

	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0 ||
	    bpf_skb_load_bytes(skb, sizeof(eth), &arp, sizeof(arp)) < 0)
		return tap_drop(COUNTER_TAP_DROP_L2);

	if (arp.htype != bpf_htons(ARPHRD_ETHER_) || arp.ptype != bpf_htons(ETH_P_IP) ||
	    arp.hlen != ETH_ALEN_ || arp.plen != 4 || arp.oper != bpf_htons(ARPOP_REQUEST_) ||
	    !answers_arp(arp.tpa, arp.spa) || !equal_config(arp.sha, cfg.guest_mac, ETH_ALEN_))
		return tap_drop(COUNTER_TAP_DROP_L2);

	spa = arp.spa;
	tpa = arp.tpa;
	__builtin_memcpy(eth.h_dest, arp.sha, ETH_ALEN_);
	copy_config(eth.h_source, cfg.gateway_mac, ETH_ALEN_);
	arp.oper = bpf_htons(ARPOP_REPLY_);
	__builtin_memcpy(arp.tha, arp.sha, ETH_ALEN_);
	arp.tpa = spa;
	copy_config(arp.sha, cfg.gateway_mac, ETH_ALEN_);
	arp.spa = tpa;

	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0) < 0 ||
	    bpf_skb_store_bytes(skb, sizeof(eth), &arp, sizeof(arp), 0) < 0)
		return tap_drop(COUNTER_TAP_DROP_L2);

	return bounce(COUNTER_ARP_REPLY);
}

// A neighbour solicitation as the guest sends it for the gateway, and the
// advertisement that answers it. A link-layer address option follows when
// the payload is 32 bytes.
struct nd_message {
	struct ipv6hdr ip6;
	__u8 type;
	__u8 code;
	__sum16 checksum;
	__be32 flags;
	__u8 target[16];
} __attribute__((packed));

struct nd_option {
	__u8 type;
	__u8 len;
	__u8 mac[ETH_ALEN_];
} __attribute__((packed));

struct pseudo_header {
	__u8 saddr[16];
	__u8 daddr[16];
	__be32 len;
	__u8 zero[3];
	__u8 next;
} __attribute__((packed));

static __always_inline __sum16 fold(__s64 sum)
{
	__u64 value = (__u64)sum;

	value = (value & 0xffff) + (value >> 16);
	value = (value & 0xffff) + (value >> 16);
	value = (value & 0xffff) + (value >> 16);

	return (__sum16)~value;
}

static __always_inline int is_unspecified(const __u8 *addr)
{
	__u8 any = 0;

#pragma unroll
	for (int i = 0; i < 16; i++)
		any |= addr[i];

	return !any;
}

// Answer a neighbour solicitation of the guest for the gateway.
static __always_inline int answer_nd(struct __sk_buff *skb, struct ethhdr *eth)
{
	struct pseudo_header pseudo = {};
	struct nd_option opt = {};
	struct nd_message nd;
	int has_opt = 0;
	__s64 sum;

	if (bpf_skb_load_bytes(skb, sizeof(*eth), &nd, sizeof(nd)) < 0)
		return tap_drop(COUNTER_TAP_DROP_L2);

	// A solicitation from an address of the guest for the gateway.
	// Solicitations for other targets, and duplicate address detection
	// from the unspecified address, get no answer.
	if (nd.ip6.nexthdr != IPPROTO_ICMPV6 || nd.ip6.hop_limit != ND_HOP_LIMIT || nd.code != 0 ||
	    is_unspecified(nd.ip6.saddr.in6_u.u6_addr8) || !equal_config(nd.target, cfg.gateway_ipv6, 16))
		return tap_drop(COUNTER_TAP_DROP_L2);

	if (nd.ip6.payload_len == bpf_htons(sizeof(nd) - sizeof(nd.ip6) + sizeof(opt))) {
		// The option must carry the MAC of the guest.
		if (bpf_skb_load_bytes(skb, sizeof(*eth) + sizeof(nd), &opt, sizeof(opt)) < 0 ||
		    opt.type != ND_OPT_SOURCE_LL_ADDR_ || opt.len != 1 ||
		    !equal_config(opt.mac, cfg.guest_mac, ETH_ALEN_))
			return tap_drop(COUNTER_TAP_DROP_L2);
		has_opt = 1;
	} else if (nd.ip6.payload_len == bpf_htons(sizeof(nd) - sizeof(nd.ip6))) {
		// A solicitation without the option must be unicast to the
		// gateway (RFC 4861, 4.3). The answer can then leave out the
		// target link-layer address option (4.4).
		if (!equal_config(nd.ip6.daddr.in6_u.u6_addr8, cfg.gateway_ipv6, 16))
			return tap_drop(COUNTER_TAP_DROP_L2);
	} else {
		return tap_drop(COUNTER_TAP_DROP_L2);
	}

	__builtin_memcpy(nd.ip6.daddr.in6_u.u6_addr8, nd.ip6.saddr.in6_u.u6_addr8, 16);
	copy_config(nd.ip6.saddr.in6_u.u6_addr8, cfg.gateway_ipv6, 16);
	nd.type = ICMPV6_NEIGH_ADVERT_;
	nd.checksum = 0;
	nd.flags = bpf_htonl(0xe0000000); // router, solicited, override
	opt.type = ND_OPT_TARGET_LL_ADDR_;
	copy_config(opt.mac, cfg.gateway_mac, ETH_ALEN_);

	__builtin_memcpy(pseudo.saddr, nd.ip6.saddr.in6_u.u6_addr8, 16);
	__builtin_memcpy(pseudo.daddr, nd.ip6.daddr.in6_u.u6_addr8, 16);
	pseudo.len = bpf_htonl(bpf_ntohs(nd.ip6.payload_len));
	pseudo.next = IPPROTO_ICMPV6;

	sum = bpf_csum_diff(0, 0, (__be32 *)&pseudo, sizeof(pseudo), 0);
	if (sum >= 0)
		sum = bpf_csum_diff(0, 0, (__be32 *)&nd.type, sizeof(nd) - sizeof(nd.ip6), (__wsum)sum);
	if (sum >= 0 && has_opt)
		sum = bpf_csum_diff(0, 0, (__be32 *)&opt, sizeof(opt), (__wsum)sum);
	if (sum < 0)
		return tap_drop(COUNTER_TAP_DROP_L2);
	nd.checksum = fold(sum);

	__builtin_memcpy(eth->h_dest, eth->h_source, ETH_ALEN_);
	copy_config(eth->h_source, cfg.gateway_mac, ETH_ALEN_);

	if (bpf_skb_store_bytes(skb, 0, eth, sizeof(*eth), 0) < 0 ||
	    bpf_skb_store_bytes(skb, sizeof(*eth), &nd, sizeof(nd), 0) < 0 ||
	    (has_opt && bpf_skb_store_bytes(skb, sizeof(*eth) + sizeof(nd), &opt, sizeof(opt), 0) < 0))
		return tap_drop(COUNTER_TAP_DROP_L2);

	return bounce(COUNTER_ND_REPLY);
}

// The BOOTP header of a DHCP message, up to the end of chaddr.
struct bootp {
	__u8 op;
	__u8 htype;
	__u8 hlen;
	__u8 hops;
	__be32 xid;
	__be16 secs;
	__be16 flags;
	__be32 ciaddr;
	__be32 yiaddr;
	__be32 siaddr;
	__be32 giaddr;
	__u8 chaddr[16];
} __attribute__((packed));

#define BOOTP_HEADER_LEN 44

// dhcp_offset returns the offset of the BOOTP header of a DHCP request that
// the guest sends to a server, or 0 for any other frame.
static __always_inline __u32 dhcp_offset(struct __sk_buff *skb)
{
	struct iphdr ip;
	struct {
		__be16 source;
		__be16 dest;
	} udp;
	__u32 offset;

	if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &ip, sizeof(ip)) < 0 ||
	    ip.protocol != IPPROTO_UDP || ip.ihl < 5 || (ip.frag_off & bpf_htons(IP_OFFSET_MASK)))
		return 0;

	offset = sizeof(struct ethhdr) + ip.ihl * 4;
	if (bpf_skb_load_bytes(skb, offset, &udp, sizeof(udp)) < 0 ||
	    udp.source != bpf_htons(DHCP_CLIENT_PORT) || udp.dest != bpf_htons(DHCP_SERVER_PORT))
		return 0;

	return offset + 8;
}

// dhcp_request reads the message type and the requested address of a DHCP
// request from its options, wherever they are.
static __always_inline int dhcp_request(struct __sk_buff *skb, __u32 offset, __u8 *type, __be32 *requested)
{
	__u32 magic;
	__u8 opt[2];

	if (bpf_skb_load_bytes(skb, offset + DHCP_FIXED_LEN, &magic, 4) < 0 || magic != bpf_htonl(DHCP_MAGIC))
		return -1;

	offset += DHCP_FIXED_LEN + 4;

	for (int i = 0; i < DHCP_MAX_OPTIONS; i++) {
		if (bpf_skb_load_bytes(skb, offset, &opt[0], 1) < 0 || opt[0] == DHCP_OPT_END)
			return 0;

		if (opt[0] == DHCP_OPT_PAD) {
			offset++;
			continue;
		}

		if (bpf_skb_load_bytes(skb, offset + 1, &opt[1], 1) < 0)
			return -1;

		if (opt[0] == DHCP_OPT_MESSAGE_TYPE && opt[1] == 1 &&
		    bpf_skb_load_bytes(skb, offset + 2, type, 1) < 0)
			return -1;

		if (opt[0] == DHCP_OPT_REQUESTED_IP && opt[1] == 4 &&
		    bpf_skb_load_bytes(skb, offset + 2, requested, 4) < 0)
			return -1;

		offset += 2 + opt[1];
	}

	return 0;
}

static __always_inline __sum16 ipv4_checksum(struct iphdr *ip)
{
	__u16 *words = (__u16 *)ip;
	__s64 sum = 0;

#pragma unroll
	for (int i = 0; i < 10; i++)
		sum += words[i];

	return fold(sum);
}

// Answer a DHCP request of the guest: an offer for a discover, and an ack for
// a request of its address, or a nak for a request of another. The reply is
// a broadcast from the gateway, of a fixed size, with the options that
// userspace built. Other messages, such as a release, are dropped.
static __always_inline int answer_dhcp(struct __sk_buff *skb, __u32 offset)
{
	__u8 options[DHCP_OPTIONS_LEN] = {};
	__u8 zero[64] = {};
	struct bootp bootp;
	__be32 requested = 0;
	__u8 type = 0, reply;
	struct ethhdr eth;
	struct iphdr ip = {};
	struct {
		__be16 source;
		__be16 dest;
		__be16 len;
		__sum16 check;
	} udp;
	__be32 magic = bpf_htonl(DHCP_MAGIC);

	if (bpf_skb_load_bytes(skb, offset, &bootp, sizeof(bootp)) < 0 || bootp.op != 1 ||
	    dhcp_request(skb, offset, &type, &requested) < 0)
		return tap_drop(COUNTER_DHCP_DROP);

	if (type == DHCP_DISCOVER) {
		reply = DHCP_OFFER;
	} else if (type == DHCP_REQUEST) {
		reply = DHCP_ACK;
		if ((requested && requested != cfg.guest_ipv4) || (bootp.ciaddr && bootp.ciaddr != cfg.guest_ipv4))
			reply = DHCP_NAK;
	} else {
		return tap_drop(COUNTER_DHCP_DROP);
	}

	// The options: the ones of userspace, or for a nak only the type and
	// the server.
#pragma unroll
	for (int i = 0; i < DHCP_OPTIONS_LEN; i++)
		options[i] = cfg.dhcp_options[i];

	options[2] = reply;
	if (reply == DHCP_NAK) {
		__builtin_memset(&options[9], 0, DHCP_OPTIONS_LEN - 9);
		options[9] = DHCP_OPT_END;
	}

	bootp.op = 2;
	bootp.hops = 0;
	bootp.secs = 0;
	bootp.ciaddr = 0;
	bootp.yiaddr = reply == DHCP_NAK ? 0 : cfg.guest_ipv4;
	bootp.siaddr = 0;
	bootp.giaddr = 0;

	__builtin_memset(eth.h_dest, 0xff, ETH_ALEN_);
	copy_config(eth.h_source, cfg.gateway_mac, ETH_ALEN_);
	eth.h_proto = bpf_htons(ETH_P_IP);

	ip.version = 4;
	ip.ihl = 5;
	ip.tot_len = bpf_htons(DHCP_REPLY_IP_LEN);
	ip.ttl = 64;
	ip.protocol = IPPROTO_UDP;
	ip.saddr = cfg.gateway_ipv4;
	ip.daddr = 0xffffffff;
	ip.check = ipv4_checksum(&ip);

	udp.source = bpf_htons(DHCP_SERVER_PORT);
	udp.dest = bpf_htons(DHCP_CLIENT_PORT);
	udp.len = bpf_htons(DHCP_REPLY_IP_LEN - 20);
	udp.check = 0; // optional for IPv4

	if (bpf_skb_change_tail(skb, sizeof(eth) + DHCP_REPLY_IP_LEN, 0) < 0)
		return tap_drop(COUNTER_DHCP_DROP);

	offset = sizeof(eth) + sizeof(ip) + sizeof(udp);
	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0) < 0 ||
	    bpf_skb_store_bytes(skb, sizeof(eth), &ip, sizeof(ip), 0) < 0 ||
	    bpf_skb_store_bytes(skb, sizeof(eth) + sizeof(ip), &udp, sizeof(udp), 0) < 0 ||
	    bpf_skb_store_bytes(skb, offset, &bootp, sizeof(bootp), 0) < 0 ||
	    bpf_skb_store_bytes(skb, offset + BOOTP_HEADER_LEN, zero, 64, 0) < 0 ||
	    bpf_skb_store_bytes(skb, offset + BOOTP_HEADER_LEN + 64, zero, 64, 0) < 0 ||
	    bpf_skb_store_bytes(skb, offset + BOOTP_HEADER_LEN + 128, zero, 64, 0) < 0 ||
	    bpf_skb_store_bytes(skb, offset + DHCP_FIXED_LEN, &magic, 4, 0) < 0 ||
	    bpf_skb_store_bytes(skb, offset + DHCP_FIXED_LEN + 4, options, DHCP_OPTIONS_LEN, 0) < 0)
		return tap_drop(COUNTER_DHCP_DROP);

	return bounce(COUNTER_DHCP_REPLY);
}

static __always_inline int is_neighbour_solicitation(struct __sk_buff *skb)
{
	struct ipv6hdr ip6;
	__u8 type;

	if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &ip6, sizeof(ip6)) < 0 ||
	    ip6.nexthdr != IPPROTO_ICMPV6 ||
	    bpf_skb_load_bytes(skb, sizeof(struct ethhdr) + sizeof(ip6), &type, 1) < 0)
		return 0;

	return type == ICMPV6_NEIGH_SOLICIT_;
}

// pace_out gives a frame of the guest the time that it may leave at, for the
// bandwidth that the guest sends at: the fq qdisc of the peer keeps it.
static __always_inline int pace_out(struct __sk_buff *skb)
{
	struct limit_settings *lim = limit_settings();
	struct limit_state *st = limit_state_of();

	if (lim && st)
		return pace(skb, lim->out_bits, &st->next_out);

	return 0;
}

SEC("tcx/ingress")
int tap_in(struct __sk_buff *skb)
{
	__u8 zero[ETH_ALEN_] = {};
	struct ethhdr eth;

	if (skb->vlan_present)
		return tap_drop(COUNTER_TAP_DROP_VLAN);

	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
		return tap_drop(COUNTER_TAP_DROP_L2);

	if (!equal_config(eth.h_source, cfg.guest_mac, ETH_ALEN_))
		return tap_drop(COUNTER_TAP_DROP_MAC);

	// The main plugin of a chain, or the peer of a bridged link, gets the
	// frames of the guest as they are: on a device that carries Ethernet,
	// the guest has neighbours of its own.
	if (cfg.outer_l2) {
		if (pace_out(skb) < 0)
			return tap_drop(COUNTER_RATE_DROP_OUT_BANDWIDTH);

		count(COUNTER_TAP_FORWARD);
		return bpf_redirect(cfg.peer_ifindex, 0);
	}

	switch (bpf_ntohs(eth.h_proto)) {
	case ETH_P_ARP:
		return answer_arp(skb);
	case ETH_P_IPV6:
		if (is_neighbour_solicitation(skb))
			return answer_nd(skb, &eth);
		// Other neighbour discovery, MLD and multicast stay on the link.
		if (eth.h_dest[0] & 1)
			return tap_drop(COUNTER_TAP_DROP_L2);
		break;
	case ETH_P_IP:
		// DHCP first: a renewal is a unicast to the gateway.
		if (cfg.dhcp) {
			__u32 offset = dhcp_offset(skb);

			if (offset)
				return answer_dhcp(skb, offset);
		}

		if (eth.h_dest[0] & 1)
			return tap_drop(COUNTER_TAP_DROP_L2);
		break;
	case ETH_P_8021Q:
	case ETH_P_8021AD:
		return tap_drop(COUNTER_TAP_DROP_VLAN);
	default:
		return tap_drop(COUNTER_TAP_DROP_L2);
	}

	// The primary of an L3 netkit pair has an all-zero MAC. A frame for
	// another MAC would reach the host as a frame for another host.
	if (bpf_skb_store_bytes(skb, 0, zero, ETH_ALEN_, 0) < 0)
		return tap_drop(COUNTER_TAP_DROP_L2);

	if (pace_out(skb) < 0)
		return tap_drop(COUNTER_RATE_DROP_OUT_BANDWIDTH);

	count(COUNTER_TAP_FORWARD);

	return bpf_redirect(cfg.peer_ifindex, 0);
}

// ---------------------------------------------------------------------------
// Packet parsing for guest_out and guest_in.

struct packet {
	__u8 family;
	__u8 protocol;
	__u8 has_ports; // TCP or UDP ports, or an ICMP echo id in both ports
	__u8 fragment;  // a later fragment, without the upper-layer header
	__u8 syn_only;  // a TCP SYN without ACK
	__u8 icmp_type;
	__u8 is_icmp;
	// IPv4 options or an IPv6 routing header with segments left, which can
	// send the packet on past the destination that the policy checks.
	__u8 source_route;
	__u16 sport; // host byte order
	__u16 dport;
	__u32 l4_offset; // of the upper-layer header
	__u8 saddr[16];
	__u8 daddr[16];
};

struct l4_ports {
	__be16 source;
	__be16 dest;
};

static __always_inline int parse_l4(struct __sk_buff *skb, __u32 offset, struct packet *pkt)
{
	struct l4_ports ports;
	__u8 icmp[6];
	__u8 flags;

	pkt->l4_offset = offset;

	switch (pkt->protocol) {
	case IPPROTO_TCP:
		if (bpf_skb_load_bytes(skb, offset, &ports, sizeof(ports)) < 0 ||
		    bpf_skb_load_bytes(skb, offset + 13, &flags, 1) < 0)
			return -1;
		pkt->syn_only = (flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN;
		break;
	case IPPROTO_UDP:
		if (bpf_skb_load_bytes(skb, offset, &ports, sizeof(ports)) < 0)
			return -1;
		break;
	case IPPROTO_ICMP:
	case IPPROTO_ICMPV6:
		// type, code, checksum, identifier
		if (bpf_skb_load_bytes(skb, offset, icmp, sizeof(icmp)) < 0)
			return -1;
		pkt->is_icmp = 1;
		pkt->icmp_type = icmp[0];
		pkt->sport = ((__u16)icmp[4] << 8) | icmp[5];
		pkt->dport = pkt->sport;
		pkt->has_ports = 1;
		return 0;
	default:
		return 0;
	}

	pkt->sport = bpf_ntohs(ports.source);
	pkt->dport = bpf_ntohs(ports.dest);
	pkt->has_ports = 1;

	return 0;
}

// parse reads the IP and upper-layer headers. It returns -1 for a packet
// that is not IPv4 or IPv6 and -2 for a malformed one.
static __always_inline int parse(struct __sk_buff *skb, struct packet *pkt)
{
	__u32 offset = sizeof(struct ethhdr);

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;

		if (bpf_skb_load_bytes(skb, offset, &ip, sizeof(ip)) < 0 || ip.version != 4 || ip.ihl < 5)
			return -2;

		pkt->family = FAMILY_IPV4;
		pkt->protocol = ip.protocol;
		pkt->source_route = ip.ihl > 5;
		__builtin_memcpy(pkt->saddr, &ip.saddr, 4);
		__builtin_memcpy(pkt->daddr, &ip.daddr, 4);

		if (bpf_ntohs(ip.frag_off) & IP_OFFSET_MASK) {
			pkt->fragment = 1;
			return 0;
		}

		return parse_l4(skb, offset + ((__u32)ip.ihl & 0xF) * 4, pkt) < 0 ? -2 : 0;
	}

	if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip6;
		__u8 ext[4];
		__u8 next;
		int i;

		if (bpf_skb_load_bytes(skb, offset, &ip6, sizeof(ip6)) < 0 || ip6.version != 6)
			return -2;

		pkt->family = FAMILY_IPV6;
		__builtin_memcpy(pkt->saddr, ip6.saddr.in6_u.u6_addr8, 16);
		__builtin_memcpy(pkt->daddr, ip6.daddr.in6_u.u6_addr8, 16);

		// Walk the extension headers to the upper-layer header. A fragment
		// header with an offset ends the walk: the upper-layer header is in
		// the first fragment.
		offset += sizeof(ip6);
		next = ip6.nexthdr;
#pragma unroll
		for (i = 0; i < IPV6_MAX_EXT_HEADERS; i++) {
			if (next != IPPROTO_HOPOPTS && next != IPPROTO_ROUTING &&
			    next != IPPROTO_DSTOPTS && next != IPPROTO_FRAGMENT)
				break;
			if (bpf_skb_load_bytes(skb, offset, ext, sizeof(ext)) < 0)
				return -2;
			if (next == IPPROTO_ROUTING && ext[3] != 0)
				pkt->source_route = 1;
			if (next == IPPROTO_FRAGMENT) {
				next = ext[0];
				offset += 8;
				if ((((__u16)ext[2] << 8) | ext[3]) & IPV6_FRAG_OFFSET_MASK) {
					pkt->protocol = next;
					pkt->fragment = 1;
					return 0;
				}
			} else {
				next = ext[0];
				offset += ((__u32)ext[1] + 1) * 8;
			}
		}

		if (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING ||
		    next == IPPROTO_DSTOPTS || next == IPPROTO_FRAGMENT)
			return -2;

		pkt->protocol = next;

		return parse_l4(skb, offset, pkt) < 0 ? -2 : 0;
	}

	return -1;
}

// ---------------------------------------------------------------------------
// guest_out: the policy for what the guest sends.

// drop counts and reports a packet that a program drops.
static __always_inline void drop(enum counter counter, __u8 direction, const struct packet *pkt)
{
	count(counter);
	report(counter, direction, pkt->family, pkt->protocol, pkt->sport, pkt->dport, pkt->saddr, pkt->daddr);
}

static __always_inline int out_drop(const struct packet *pkt, enum counter counter)
{
	drop(counter, DIRECTION_OUT, pkt);

	return NETKIT_DROP_;
}

static __always_inline int out_pass(struct __sk_buff *skb, enum counter counter)
{
	__u32 mask = cfg.mark_mask;

	skb->mark = (skb->mark & ~mask) | (cfg.mark & mask);
	count(counter);
	count_by(COUNTER_OUT_BYTES, skb->len);

	return NETKIT_PASS_;
}

// ---------------------------------------------------------------------------
// The masquerade.

// nat_offsets returns the offsets of the checksum and of the port of the
// guest in an upper-layer header: the source port, or the echo identifier.
static __always_inline int nat_offsets(const struct packet *pkt, __u32 *check, __u32 *port, __u64 *flags)
{
	switch (pkt->protocol) {
	case IPPROTO_TCP:
		*check = pkt->l4_offset + 16;
		*port = pkt->l4_offset;
		*flags = 0;
		return 0;
	case IPPROTO_UDP:
		*check = pkt->l4_offset + 6;
		*port = pkt->l4_offset;
		*flags = BPF_F_MARK_MANGLED_0;
		return 0;
	case IPPROTO_ICMP:
		*check = pkt->l4_offset + 2;
		*port = pkt->l4_offset + 4;
		*flags = 0;
		return 0;
	}

	return -1;
}

// rewrite replaces an IPv4 address of a packet, at addr_offset, and a port of
// its upper-layer header, at port_offset, with their checksums. The checksum
// helpers keep a checksum that the device is to complete right.
static __always_inline int rewrite(struct __sk_buff *skb, const struct packet *pkt, __u32 addr_offset,
				   __be32 from, __be32 to, __u32 port_offset, __u16 from_port, __u16 to_port)
{
	__u32 check;
	__u32 ignored;
	__u64 flags;
	__be16 old_port = bpf_htons(from_port), new_port = bpf_htons(to_port);

	if (nat_offsets(pkt, &check, &ignored, &flags) < 0)
		return -1;

	// ICMP has no pseudo header.
	if (pkt->protocol != IPPROTO_ICMP &&
	    bpf_l4_csum_replace(skb, check, from, to, BPF_F_PSEUDO_HDR | flags | sizeof(to)) < 0)
		return -1;

	if (bpf_l4_csum_replace(skb, check, old_port, new_port, flags | sizeof(new_port)) < 0 ||
	    bpf_l3_csum_replace(skb, sizeof(struct ethhdr) + 10, from, to, sizeof(to)) < 0 ||
	    bpf_skb_store_bytes(skb, addr_offset, &to, sizeof(to), 0) < 0 ||
	    bpf_skb_store_bytes(skb, port_offset, &new_port, sizeof(new_port), 0) < 0)
		return -1;

	return 0;
}

// nat_port returns the port of the masquerade of a connection of the guest,
// or allocates one: a random port of the range that no connection to the
// same remote endpoint has. 0 means none is free.
static __always_inline __u16 nat_port(const struct packet *pkt, __be32 guest, __be32 remote,
				      const struct masq_settings *mc)
{
	struct nat_out_key out = {};
	struct nat_target target = {};
	struct nat_in_key in = {};
	__u32 range, start;
	__u16 *found;

	out.protocol = pkt->protocol;
	out.guest = guest;
	out.remote = remote;
	out.guest_port = pkt->sport;
	out.remote_port = pkt->is_icmp ? 0 : pkt->dport;

	in.protocol = pkt->protocol;
	in.remote = remote;
	in.remote_port = out.remote_port;

	found = bpf_map_lookup_elem(&nat_out, &out);
	if (found) {
		struct nat_target *known;

		in.nat_port = *found;
		known = bpf_map_lookup_elem(&nat_in, &in);
		if (known)
			known->last_seen = bpf_ktime_get_ns();

		return *found;
	}

	if (mc->port_max < mc->port_min || mc->port_min == 0)
		return 0;

	range = (__u32)mc->port_max - mc->port_min + 1;
	start = bpf_get_prandom_u32() % range;

	target.guest = guest;
	target.last_seen = bpf_ktime_get_ns();
	target.guest_port = pkt->sport;
	target.primary_ifindex = cfg.primary_ifindex;

	for (int i = 0; i < NAT_PORT_TRIES; i++) {
		__u16 port = mc->port_min + (start + i) % range;
		struct forward_in_key fwd = {.protocol = pkt->protocol, .port = port};

		// A port of a port forward is not the masquerade's to give.
		if (bpf_map_lookup_elem(&forwards_in, &fwd))
			continue;

		in.nat_port = port;
		if (bpf_map_update_elem(&nat_in, &in, &target, BPF_NOEXIST) == 0) {
			bpf_map_update_elem(&nat_out, &out, &port, BPF_ANY);
			return port;
		}
	}

	return 0;
}

// vrf_unreachable reports whether a route lookup in the VRF of the link ended
// at its unreachable default: a destination that the VRF neither routes nor
// has as its own address, such as one of the internet. The lookup cannot
// tell an address of the VRF from no route, so the VRF needs that default:
// what it routes, and its own addresses, stay in it.
static __always_inline int vrf_unreachable(int ret)
{
	return ret == BPF_FIB_LKUP_RET_UNREACHABLE || ret == BPF_FIB_LKUP_RET_BLACKHOLE ||
	       ret == BPF_FIB_LKUP_RET_PROHIBIT;
}

// in_prefix6 reports whether an IPv6 address is in a prefix.
static __always_inline int in_prefix6(const __u8 *addr, const __u8 *prefix, __u8 len)
{
#pragma unroll
	for (int i = 0; i < 16; i++) {
		int bits = (int)len - i * 8;
		__u8 mask;

		if (bits <= 0)
			break;

		mask = bits >= 8 ? 0xff : (__u8)(0xff << (8 - bits));
		if ((addr[i] & mask) != (prefix[i] & mask))
			return 0;
	}

	return 1;
}

// forward6 sends IPv6 of a guest out of the uplink as it is, without NAT: a
// packet from the prefix of the guests that the VRF does not route and the
// main table routes out of the uplink.
static __always_inline int forward6(struct __sk_buff *skb, struct packet *pkt, const struct masq_settings *mc)
{
	struct bpf_fib_lookup fib = {};

	if (!mc->prefix6_len || !in_prefix6(pkt->saddr, mc->prefix6, mc->prefix6_len))
		return -1;

	fib.family = AF_INET6_;
	__builtin_memcpy(fib.ipv6_src, pkt->saddr, 16);
	__builtin_memcpy(fib.ipv6_dst, pkt->daddr, 16);

	// Only what the unreachable default of the VRF takes goes out of the uplink.
	if (cfg.vrf_table) {
		fib.ifindex = cfg.primary_ifindex;
		fib.tbid = cfg.vrf_table;

		if (!vrf_unreachable(bpf_fib_lookup(skb, &fib, sizeof(fib),
						    BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID |
							    BPF_FIB_LOOKUP_SKIP_NEIGH)))
			return -1;

		__builtin_memset(&fib, 0, sizeof(fib));
		fib.family = AF_INET6_;
		__builtin_memcpy(fib.ipv6_src, pkt->saddr, 16);
		__builtin_memcpy(fib.ipv6_dst, pkt->daddr, 16);
	}

	fib.ifindex = mc->uplink_ifindex;
	fib.tbid = RT_TABLE_MAIN_;

	if (bpf_fib_lookup(skb, &fib, sizeof(fib),
			   BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID | BPF_FIB_LOOKUP_SKIP_NEIGH) !=
		    BPF_FIB_LKUP_RET_SUCCESS ||
	    fib.ifindex != mc->uplink_ifindex)
		return -1;

	skb->mark = (skb->mark & ~cfg.mark_mask) | (cfg.mark & cfg.mark_mask);
	count(COUNTER_FWD6_OUT);
	count_by(COUNTER_OUT_BYTES, skb->len);

	return bpf_redirect_neigh(mc->uplink_ifindex, NULL, 0, 0);
}

// masquerade sends a packet that the policy passed through the masquerade of
// the network, if it has one and the packet leaves through it: beyond the
// on-link prefix, routed by the main table out of the uplink. It returns -1
// for a packet that does not, which goes to the host as it is.
// A subprogram, with a stack frame of its own: guest_out would not fit in one.
static __attribute__((noinline)) int masquerade(struct __sk_buff *skb, struct packet *pkt)
{
	struct bpf_fib_lookup fib = {};
	struct masq_settings *mc;
	__be32 guest, remote;
	__u32 zero = 0;
	__u16 port;

	if (!cfg.masquerade)
		return -1;

	mc = bpf_map_lookup_elem(&masq_config, &zero);
	if (!mc)
		return -1;

	if (pkt->family == FAMILY_IPV6)
		return forward6(skb, pkt, mc);

	if (pkt->family != FAMILY_IPV4 || !mc->address)
		return -1;

	__builtin_memcpy(&guest, pkt->saddr, 4);
	__builtin_memcpy(&remote, pkt->daddr, 4);

	if (cfg.onlink_mask && (remote & cfg.onlink_mask) == cfg.onlink_prefix)
		return -1;

	// Only what the unreachable default of the VRF takes goes out of the uplink.
	if (cfg.vrf_table) {
		fib.family = AF_INET_;
		fib.ipv4_src = guest;
		fib.ipv4_dst = remote;
		fib.ifindex = cfg.primary_ifindex;
		fib.tbid = cfg.vrf_table;

		if (!vrf_unreachable(bpf_fib_lookup(skb, &fib, sizeof(fib),
						    BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID |
							    BPF_FIB_LOOKUP_SKIP_NEIGH)))
			return -1;

		__builtin_memset(&fib, 0, sizeof(fib));
	}

	fib.family = AF_INET_;
	fib.ipv4_src = mc->address;
	fib.ipv4_dst = remote;
	fib.ifindex = mc->uplink_ifindex;
	fib.tbid = RT_TABLE_MAIN_;

	if (bpf_fib_lookup(skb, &fib, sizeof(fib),
			   BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID | BPF_FIB_LOOKUP_SKIP_NEIGH) !=
		    BPF_FIB_LKUP_RET_SUCCESS ||
	    fib.ifindex != mc->uplink_ifindex)
		return -1;

	// Only what can be mapped back: TCP, UDP and echo requests, whole.
	if (pkt->fragment || !pkt->has_ports || (pkt->is_icmp && pkt->icmp_type != ICMP_ECHO_REQUEST_)) {
		drop(COUNTER_NAT_DROP, DIRECTION_OUT, pkt);
		return NETKIT_DROP_;
	}

	// The replies of a guest to a connection through a port forward leave
	// from the port of the forward.
	port = 0;
	if (!pkt->is_icmp)
		port = forwarded(pkt->protocol, pkt->saddr, pkt->sport);
	if (!port)
		port = nat_port(pkt, guest, remote, mc);
	if (!port ||
	    rewrite(skb, pkt, sizeof(struct ethhdr) + 12, guest, mc->address,
		    pkt->protocol == IPPROTO_ICMP ? pkt->l4_offset + 4 : pkt->l4_offset, pkt->sport, port) < 0) {
		drop(COUNTER_NAT_DROP, DIRECTION_OUT, pkt);
		return NETKIT_DROP_;
	}

	skb->mark = (skb->mark & ~cfg.mark_mask) | (cfg.mark & cfg.mark_mask);
	count(COUNTER_NAT_OUT);
	count_by(COUNTER_OUT_BYTES, skb->len);

	return bpf_redirect_neigh(mc->uplink_ifindex, NULL, 0, 0);
}

// record_out_flow records a connection that the guest opens, or keeps it
// alive, for a guest that gets replies only.
static __attribute__((noinline)) void record_out_flow(const struct packet *pkt)
{
	struct flow_key key = {};
	__u64 now;

	struct limit_settings *lim = limit_settings();

	if ((!cfg.ingress_replies && !(lim && lim->connections)) || !pkt->has_ports || pkt->fragment)
		return;

	key.family = pkt->family;
	key.protocol = pkt->protocol;
	key.guest_port = pkt->sport;
	key.peer_port = pkt->dport;
	__builtin_memcpy(key.guest, pkt->saddr, 16);
	__builtin_memcpy(key.peer, pkt->daddr, 16);

	now = bpf_ktime_get_ns();
	bpf_map_update_elem(&out_flows, &key, &now, BPF_ANY);
}

// opens reports whether a packet of the guest opens a connection.
static __always_inline int opens(const struct packet *pkt)
{
	struct flow_key key = {};

	if (pkt->protocol == IPPROTO_TCP)
		return pkt->syn_only;

	if (!pkt->has_ports || pkt->fragment)
		return 0;
	if (pkt->is_icmp &&
	    pkt->icmp_type != (pkt->family == FAMILY_IPV4 ? ICMP_ECHO_REQUEST_ : ICMPV6_ECHO_REQUEST_))
		return 0;

	key.family = pkt->family;
	key.protocol = pkt->protocol;
	key.guest_port = pkt->sport;
	key.peer_port = pkt->dport;
	__builtin_memcpy(key.guest, pkt->saddr, 16);
	__builtin_memcpy(key.peer, pkt->daddr, 16);

	return bpf_map_lookup_elem(&out_flows, &key) == NULL;
}

// within_limits takes the tokens of a packet of the guest, and returns the
// counter of the limit that drops it, or 0.
static __attribute__((noinline)) int within_limits(const struct packet *pkt)
{
	struct limit_settings *lim = limit_settings();
	struct limit_state *st = limit_state_of();

	if (!lim || !st || (!lim->packets && !lim->connections))
		return 0;

	if (!take(&st->packets_time, &st->packets_tokens, lim->packets))
		return COUNTER_RATE_DROP_PACKETS;

	if (lim->connections && opens(pkt) &&
	    !take(&st->connections_time, &st->connections_tokens, lim->connections))
		return COUNTER_RATE_DROP_CONNECTIONS;

	return 0;
}

// out_forward passes what the policy allows, through the masquerade if it
// leaves through it.
static __always_inline int out_forward(struct __sk_buff *skb, struct packet *pkt, enum counter counter)
{
	int verdict;

	record_out_flow(pkt);

	verdict = masquerade(skb, pkt);

	if (verdict >= 0)
		return verdict;

	return out_pass(skb, counter);
}

static __always_inline int port_allowed(const struct rule *rule, __u8 protocol, __u16 port)
{
#pragma unroll
	for (int i = 0; i < MAX_PORT_RANGES; i++) {
		if (i >= rule->nports)
			break;
		if (rule->ports[i].protocol == protocol &&
		    port >= rule->ports[i].first && port <= rule->ports[i].last)
			return 1;
	}

	return 0;
}

static __always_inline __u64 flow_timeout(__u8 protocol)
{
	if (protocol == IPPROTO_TCP)
		return FLOW_TIMEOUT_TCP;
	if (protocol == IPPROTO_UDP)
		return FLOW_TIMEOUT_UDP;

	return FLOW_TIMEOUT_ICMP;
}

static __always_inline int is_icmp_error(const struct packet *pkt)
{
	if (pkt->family == FAMILY_IPV4)
		return pkt->protocol == IPPROTO_ICMP &&
		       (pkt->icmp_type == ICMP_DEST_UNREACH_ || pkt->icmp_type == ICMP_TIME_EXCEEDED_ ||
			pkt->icmp_type == ICMP_PARAMETERPROB_);

	return pkt->protocol == IPPROTO_ICMPV6 && pkt->icmp_type >= ICMPV6_DEST_UNREACH_ &&
	       pkt->icmp_type <= ICMPV6_PARAMPROB_;
}

static __always_inline int equal_addr(const __u8 *a, const __u8 *b)
{
#pragma unroll
	for (int i = 0; i < 16; i++)
		if (a[i] != b[i])
			return 0;

	return 1;
}

// quoted_packet turns an ICMP error of the guest into the packet that the
// guest would send in answer to the packet that the error quotes: from the
// address of the guest that the quoted packet went to, back to its sender,
// with the ports reversed. The policy then treats the error as that answer,
// so an error passes where a reply of its connection passes.
//
// The quoted packet must be a TCP or UDP packet, or an echo request, from
// the destination of the error. It returns -2 otherwise, and leaves the
// packet as it was.
static __always_inline int quoted_packet(struct __sk_buff *skb, struct packet *pkt)
{
	__u32 offset = pkt->l4_offset + ICMP_ERROR_HEADER;
	__u8 src[16] = {};
	__u8 dst[16] = {};
	struct l4_ports ports;
	__u8 icmp[6];
	__u8 protocol;

	if (pkt->family == FAMILY_IPV4) {
		struct iphdr ip;

		if (bpf_skb_load_bytes(skb, offset, &ip, sizeof(ip)) < 0 || ip.version != 4 || ip.ihl < 5 ||
		    (bpf_ntohs(ip.frag_off) & IP_OFFSET_MASK))
			return -2;
		protocol = ip.protocol;
		__builtin_memcpy(src, &ip.saddr, 4);
		__builtin_memcpy(dst, &ip.daddr, 4);
		offset += ((__u32)ip.ihl & 0xF) * 4;
	} else {
		struct ipv6hdr ip6;

		// A quoted packet with extension headers is not followed.
		if (bpf_skb_load_bytes(skb, offset, &ip6, sizeof(ip6)) < 0 || ip6.version != 6)
			return -2;
		protocol = ip6.nexthdr;
		__builtin_memcpy(src, ip6.saddr.in6_u.u6_addr8, 16);
		__builtin_memcpy(dst, ip6.daddr.in6_u.u6_addr8, 16);
		offset += sizeof(ip6);
	}

	if (!equal_addr(src, pkt->daddr))
		return -2;

	if (protocol == IPPROTO_TCP || protocol == IPPROTO_UDP) {
		if (bpf_skb_load_bytes(skb, offset, &ports, sizeof(ports)) < 0)
			return -2;
		pkt->is_icmp = 0;
		pkt->sport = bpf_ntohs(ports.dest);
		pkt->dport = bpf_ntohs(ports.source);
	} else if (protocol == (pkt->family == FAMILY_IPV4 ? IPPROTO_ICMP : IPPROTO_ICMPV6)) {
		// type, code, checksum, identifier
		if (bpf_skb_load_bytes(skb, offset, icmp, sizeof(icmp)) < 0 ||
		    icmp[0] != (pkt->family == FAMILY_IPV4 ? ICMP_ECHO_REQUEST_ : ICMPV6_ECHO_REQUEST_))
			return -2;
		pkt->icmp_type = pkt->family == FAMILY_IPV4 ? ICMP_ECHO_REPLY_ : ICMPV6_ECHO_REPLY_;
		pkt->sport = ((__u16)icmp[4] << 8) | icmp[5];
		pkt->dport = pkt->sport;
	} else {
		return -2;
	}

	pkt->protocol = protocol;
	pkt->syn_only = 0;
	__builtin_memcpy(pkt->saddr, dst, 16);

	return 0;
}

// A packet that answers a connection a peer opened to the guest.
static __always_inline int is_reply(struct packet *pkt)
{
	struct flow_key key = {};
	__u64 *seen;
	__u64 now;

	if (!pkt->has_ports || pkt->fragment || pkt->syn_only)
		return 0;
	// Of ICMP, only an echo reply answers a connection.
	if (pkt->is_icmp &&
	    pkt->icmp_type != (pkt->family == FAMILY_IPV4 ? ICMP_ECHO_REPLY_ : ICMPV6_ECHO_REPLY_))
		return 0;

	key.family = pkt->family;
	key.protocol = pkt->protocol;
	key.guest_port = pkt->sport;
	key.peer_port = pkt->dport;
	__builtin_memcpy(key.guest, pkt->saddr, 16);
	__builtin_memcpy(key.peer, pkt->daddr, 16);

	seen = bpf_map_lookup_elem(&flows, &key);
	if (!seen)
		return 0;

	now = bpf_ktime_get_ns();
	if (now - *seen > flow_timeout(pkt->protocol))
		return 0;

	*seen = now;

	return 1;
}

// answers_guest reports whether a packet for the guest answers a connection
// that the guest opened.
static __always_inline int answers_guest(const struct packet *pkt)
{
	struct flow_key key = {};
	__u64 *seen;
	__u64 now;

	if (!pkt->has_ports || pkt->fragment)
		return 0;
	if (pkt->is_icmp &&
	    pkt->icmp_type != (pkt->family == FAMILY_IPV4 ? ICMP_ECHO_REPLY_ : ICMPV6_ECHO_REPLY_))
		return 0;

	key.family = pkt->family;
	key.protocol = pkt->protocol;
	key.guest_port = pkt->dport;
	key.peer_port = pkt->sport;
	__builtin_memcpy(key.guest, pkt->daddr, 16);
	__builtin_memcpy(key.peer, pkt->saddr, 16);

	seen = bpf_map_lookup_elem(&out_flows, &key);
	if (!seen)
		return 0;

	now = bpf_ktime_get_ns();
	if (now - *seen > flow_timeout(pkt->protocol))
		return 0;

	*seen = now;

	return 1;
}

// learned_allows reports whether the guest learned the destination of a packet
// from a resolver, for its ports, and the time to live has not run out.
static __attribute__((noinline)) int learned_allows(const struct packet *pkt)
{
	struct learned_key key = {};
	struct learned_value *entry;

	key.family = pkt->family;
	__builtin_memcpy(key.addr, pkt->daddr, 16);

	entry = bpf_map_lookup_elem(&learned, &key);
	if (!entry || bpf_ktime_get_ns() > entry->expires)
		return 0;

	if (entry->rule.nports == 0)
		return 1;

	return !pkt->fragment && pkt->has_ports && !pkt->is_icmp &&
	       port_allowed(&entry->rule, pkt->protocol, pkt->dport);
}

// egress is the policy for an IP packet of the guest, which parse read into
// pkt: its source, its limits and the rules for its destination.
static __always_inline int egress(struct __sk_buff *skb, struct packet *pkt)
{
	enum counter reason = COUNTER_OUT_DROP_DENIED;
	struct lpm_key key;
	struct rule *rule;
	int ret;

	lpm_key(&key, pkt->family, pkt->saddr);
	if (!bpf_map_lookup_elem(&sources, &key))
		return out_drop(pkt, COUNTER_OUT_DROP_SOURCE);

	ret = within_limits(pkt);
	if (ret)
		return out_drop(pkt, (enum counter)ret);

	if (pkt->source_route)
		return out_drop(pkt, COUNTER_OUT_DROP_PROTOCOL);

	// An ICMP error, such as packet too big from a guest that routes a
	// prefix, is checked as the packet that it answers, which must also be
	// from a source of the guest. An error that quotes another kind of
	// packet is checked as itself: only an allow of all traffic passes it.
	if (is_icmp_error(pkt) && quoted_packet(skb, pkt) == 0) {
		lpm_key(&key, pkt->family, pkt->saddr);
		if (!bpf_map_lookup_elem(&sources, &key))
			return out_drop(pkt, COUNTER_OUT_DROP_SOURCE);
	}

	lpm_key(&key, pkt->family, pkt->daddr);
	rule = bpf_map_lookup_elem(&rules, &key);

	if (rule && rule->action == ACTION_BLOCK)
		return out_drop(pkt, COUNTER_OUT_DROP_BLOCKED);

	// An address of a name that a rule allows, which the guest resolved,
	// passes for the ports of the rule. A block, such as of the metadata
	// services, decides before it.
	if (learned_allows(pkt))
		return out_forward(skb, pkt, COUNTER_OUT_PASS_LEARNED);

	if (!rule)
		return out_drop(pkt, COUNTER_OUT_DROP_DENIED);

	if (rule->action == ACTION_ALLOW) {
		if (rule->nports == 0)
			return out_forward(skb, pkt, COUNTER_OUT_PASS);
		if (pkt->fragment)
			return out_drop(pkt, COUNTER_OUT_DROP_FRAGMENT);
		if (pkt->has_ports && !pkt->is_icmp && port_allowed(rule, pkt->protocol, pkt->dport))
			return out_forward(skb, pkt, COUNTER_OUT_PASS);
		reason = COUNTER_OUT_DROP_PORT;
	}

	// A reply to a connection that a peer opened goes back the way the
	// connection came: through the host, or, for a peer of the internet that
	// came through a port forward, out of the masquerade from the port of the
	// forward.
	if (is_reply(pkt)) {
		ret = masquerade(skb, pkt);
		if (ret >= 0)
			return ret;

		return out_pass(skb, COUNTER_OUT_PASS_REPLY);
	}

	return out_drop(pkt, reason);
}

SEC("netkit/peer")
int guest_out(struct __sk_buff *skb)
{
	struct packet pkt = {};
	int ret;

	ret = parse(skb, &pkt);
	if (ret == -1)
		return out_drop(&pkt, COUNTER_OUT_DROP_PROTOCOL);
	if (ret < 0)
		return out_drop(&pkt, COUNTER_OUT_DROP_MALFORMED);

	return egress(skb, &pkt);
}

// ---------------------------------------------------------------------------
// guest_out_l2: what the guest of a bridged link sends. The guest has the
// neighbours of the segment, so it sends ARP, neighbour discovery and MLD,
// which must not claim an address or a MAC that is not its own, and must not
// speak for the routers and servers of the segment. Its IP goes through the
// policy of a routed link, and on to the bridge.

static __always_inline int l2_drop(enum counter counter)
{
	count(counter);
	report(counter, DIRECTION_OUT, 0, 0, 0, 0, NULL, NULL);

	return NETKIT_DROP_;
}

// l2_pass passes what the guest sends for its own neighbours and configuration:
// ARP, neighbour discovery, MLD and the DHCP of a client. They take the
// tokens of the packets a second of the guest as its IP does, so that a guest
// cannot flood the segment with them.
static __always_inline int l2_pass(struct __sk_buff *skb)
{
	struct limit_settings *lim = limit_settings();
	struct limit_state *st = limit_state_of();

	if (lim && st && lim->packets && !take(&st->packets_time, &st->packets_tokens, lim->packets))
		return l2_drop(COUNTER_RATE_DROP_PACKETS);

	return out_pass(skb, COUNTER_OUT_PASS_NEIGHBOUR);
}

static __always_inline int is_source(__u8 family, const __u8 *addr)
{
	struct lpm_key key;

	lpm_key(&key, family, addr);

	return bpf_map_lookup_elem(&sources, &key) != NULL;
}

static __always_inline int is_ipv6_link_local(const __u8 *addr)
{
	return addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80;
}

// claim reports a claim of the guest to an address of a learnable prefix that
// is not a source, within the budget of the second. Userspace decides whether
// to probe the guest for it, and binds it only when the guest answers.
static __noinline void claim(__u8 family, const __u8 *addr, __u8 kind)
{
	struct event_budget *budget;
	struct claim_event *event;
	struct lpm_key key;
	__u32 zero = 0;
	__u64 second = bpf_ktime_get_ns() / 1000000000ULL;

	lpm_key(&key, family, addr);
	if (!bpf_map_lookup_elem(&learnable, &key) || bpf_map_lookup_elem(&sources, &key))
		return;

	budget = bpf_map_lookup_elem(&claim_budget, &zero);
	if (!budget)
		return;

	if (budget->second != second) {
		budget->second = second;
		budget->used = 0;
	}

	if (budget->used >= CLAIMS_PER_SECOND)
		return;

	budget->used++;

	event = bpf_ringbuf_reserve(&claims, sizeof(*event), 0);
	if (!event)
		return;

	event->family = family;
	event->kind = kind;
	event->pad[0] = 0;
	event->pad[1] = 0;
	__builtin_memcpy(event->addr, key.addr, 16);

	bpf_ringbuf_submit(event, 0);
}

// l2_arp checks the ARP of the guest: a request or reply for IPv4 over
// Ethernet, from the MAC of the guest and an address of it, or a probe from no
// address.
static __noinline int l2_arp(struct __sk_buff *skb)
{
	struct arp_ipv4 arp;

	if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &arp, sizeof(arp)) < 0 ||
	    arp.htype != bpf_htons(1) || arp.ptype != bpf_htons(ETH_P_IP) || arp.hlen != ETH_ALEN_ ||
	    arp.plen != 4 || (arp.oper != bpf_htons(1) && arp.oper != bpf_htons(2)))
		return l2_drop(COUNTER_OUT_DROP_L2);

	if (!equal_config(arp.sha, cfg.guest_mac, ETH_ALEN_))
		return l2_drop(COUNTER_OUT_DROP_NEIGHBOUR);

	if (!(arp.spa == 0 && arp.oper == bpf_htons(1)) && !is_source(FAMILY_IPV4, (const __u8 *)&arp.spa)) {
		claim(FAMILY_IPV4, (const __u8 *)&arp.spa,
		      arp.oper == bpf_htons(2) ? CLAIM_REPLY : CLAIM_ANNOUNCE);
		return l2_drop(COUNTER_OUT_DROP_NEIGHBOUR);
	}

	return l2_pass(skb);
}

// l2_link_layer_options checks that each link-layer address option of a
// neighbour discovery message, from offset on, is the MAC of the guest. It
// returns -1 for a message with one that is not, or that it cannot read,
// and otherwise the number of them.
static __always_inline int l2_link_layer_options(struct __sk_buff *skb, __u32 offset)
{
	struct nd_option opt;
	int found = 0;

#pragma unroll
	for (int i = 0; i < 4; i++) {
		if (offset + 2 > skb->len)
			return found;
		if (bpf_skb_load_bytes(skb, offset, &opt, 2) < 0 || opt.len == 0)
			return -1;
		if (opt.type == 1 || opt.type == 2) {
			if (opt.len != 1 || bpf_skb_load_bytes(skb, offset, &opt, sizeof(opt)) < 0 ||
			    !equal_config(opt.mac, cfg.guest_mac, ETH_ALEN_))
				return -1;
			found++;
		}
		offset += (__u32)opt.len * 8;
	}

	// More options than a guest sends.
	return offset + 2 > skb->len ? found : -1;
}

// l2_neighbour checks the neighbour discovery and MLD of the guest, which
// parse read into pkt. It returns -1 for a packet of another kind, which is
// IP like any other, and otherwise the verdict.
static __noinline int l2_neighbour(struct __sk_buff *skb, const struct packet *pkt)
{
	__u8 target[16];
	int options;

	if (pkt->family != FAMILY_IPV6 || pkt->protocol != IPPROTO_ICMPV6 || pkt->fragment)
		return -1;

	switch (pkt->icmp_type) {
	case ICMPV6_ROUTER_ADVERT_:
	case ICMPV6_REDIRECT_:
	case ICMPV6_MLD_QUERY_:
		return l2_drop(COUNTER_OUT_DROP_ROUTER);
	case ICMPV6_MLD_REPORT_:
	case ICMPV6_MLD_DONE_:
	case ICMPV6_MLD2_REPORT_:
		// A report may come from no address, while the guest checks that
		// its link-local address is not taken.
		if (!is_unspecified(pkt->saddr) && !is_ipv6_link_local(pkt->saddr) &&
		    !is_source(FAMILY_IPV6, pkt->saddr))
			return l2_drop(COUNTER_OUT_DROP_NEIGHBOUR);
		return l2_pass(skb);
	case ICMPV6_ROUTER_SOLICIT_:
	case ICMPV6_NEIGH_SOLICIT_:
	case ICMPV6_NEIGH_ADVERT_:
		break;
	default:
		return -1;
	}

	// From an address of the guest or a link-local one; a solicitation may
	// come from no address, to detect a duplicate, without a link-layer
	// address.
	if (!is_ipv6_link_local(pkt->saddr) && !is_source(FAMILY_IPV6, pkt->saddr) &&
	    !(is_unspecified(pkt->saddr) && pkt->icmp_type != ICMPV6_NEIGH_ADVERT_)) {
		// A guest answers a solicitation from the address that it was asked for.
		claim(FAMILY_IPV6, pkt->saddr,
		      pkt->icmp_type == ICMPV6_NEIGH_ADVERT_ ? CLAIM_REPLY : CLAIM_ANNOUNCE);
		return l2_drop(COUNTER_OUT_DROP_NEIGHBOUR);
	}

	options = l2_link_layer_options(skb, pkt->l4_offset + (pkt->icmp_type == ICMPV6_ROUTER_SOLICIT_ ? 8 : 24));
	if (options < 0 || (options > 0 && is_unspecified(pkt->saddr)))
		return l2_drop(COUNTER_OUT_DROP_NEIGHBOUR);

	// An advertisement speaks for its target, which must be the guest's.
	if (pkt->icmp_type == ICMPV6_NEIGH_ADVERT_) {
		if (bpf_skb_load_bytes(skb, pkt->l4_offset + 8, target, sizeof(target)) < 0)
			return l2_drop(COUNTER_OUT_DROP_L2);
		if (!is_ipv6_link_local(target) && !is_source(FAMILY_IPV6, target)) {
			claim(FAMILY_IPV6, target, CLAIM_REPLY);
			return l2_drop(COUNTER_OUT_DROP_NEIGHBOUR);
		}
	}

	return l2_pass(skb);
}

// l2_dhcp_client checks the DHCP and DHCPv6 of the guest as a client of a
// server of the segment, which pkt holds: from no address or an address of
// the guest, for the MAC of the guest, so that it cannot take the leases of
// others; and DHCPv6 from a link-local address or an address of the guest. It
// returns -1 for other packets, and otherwise the verdict.
static __noinline int l2_dhcp_client(struct __sk_buff *skb, const struct packet *pkt)
{
	__u8 chaddr[ETH_ALEN_];

	if (pkt->protocol != IPPROTO_UDP || pkt->fragment)
		return -1;

	if (pkt->family == FAMILY_IPV4 && pkt->sport == 68 && pkt->dport == 67) {
		if (!is_unspecified(pkt->saddr) && !is_source(FAMILY_IPV4, pkt->saddr))
			return l2_drop(COUNTER_OUT_DROP_NEIGHBOUR);
		// chaddr, at 28 bytes into the message, after the UDP header.
		if (bpf_skb_load_bytes(skb, pkt->l4_offset + 8 + 28, chaddr, sizeof(chaddr)) < 0 ||
		    !equal_config(chaddr, cfg.guest_mac, ETH_ALEN_))
			return l2_drop(COUNTER_OUT_DROP_NEIGHBOUR);
		return l2_pass(skb);
	}

	if (pkt->family == FAMILY_IPV6 && pkt->sport == 546 && pkt->dport == 547) {
		if (!is_ipv6_link_local(pkt->saddr) && !is_source(FAMILY_IPV6, pkt->saddr))
			return l2_drop(COUNTER_OUT_DROP_NEIGHBOUR);
		return l2_pass(skb);
	}

	return -1;
}

// is_dhcp_server reports whether a packet answers DHCP or DHCPv6, as only the
// servers and relays of the segment do.
static __always_inline int is_dhcp_server(const struct packet *pkt)
{
	return pkt->protocol == IPPROTO_UDP && !pkt->fragment &&
	       ((pkt->family == FAMILY_IPV4 && pkt->sport == 67) || (pkt->family == FAMILY_IPV6 && pkt->sport == 547));
}

SEC("netkit/peer")
int guest_out_l2(struct __sk_buff *skb)
{
	struct packet pkt = {};
	struct ethhdr eth;
	int ret;

	// tap_in checks the MAC and the tags of the frames of the guest; the
	// segment is checked again here, where the frame leaves for the bridge.
	if (skb->vlan_present || bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
		return l2_drop(COUNTER_OUT_DROP_L2);

	if (!equal_config(eth.h_source, cfg.guest_mac, ETH_ALEN_))
		return l2_drop(COUNTER_OUT_DROP_L2);

	switch (bpf_ntohs(eth.h_proto)) {
	case ETH_P_ARP:
		return l2_arp(skb);
	case ETH_P_IP:
	case ETH_P_IPV6:
		break;
	default:
		return l2_drop(COUNTER_OUT_DROP_L2);
	}

	ret = parse(skb, &pkt);
	if (ret < 0)
		return out_drop(&pkt, COUNTER_OUT_DROP_MALFORMED);

	ret = l2_neighbour(skb, &pkt);
	if (ret >= 0)
		return ret;

	ret = l2_dhcp_client(skb, &pkt);
	if (ret >= 0)
		return ret;

	if (is_dhcp_server(&pkt))
		return out_drop(&pkt, COUNTER_OUT_DROP_ROUTER);

	// Traffic from an address that the guest may learn claims it; egress drops
	// it until the address is bound.
	claim(pkt.family, pkt.saddr, CLAIM_ANNOUNCE);

	return egress(skb, &pkt);
}

// ---------------------------------------------------------------------------
// guest_in: what the host routes to the guest.

static __always_inline void record_flow(struct packet *pkt)
{
	struct flow_key key = {};
	__u64 now = bpf_ktime_get_ns();
	__u64 *seen;

	if (!pkt->has_ports || pkt->fragment)
		return;

	key.family = pkt->family;
	key.protocol = pkt->protocol;
	key.guest_port = pkt->dport;
	key.peer_port = pkt->sport;
	__builtin_memcpy(key.guest, pkt->daddr, 16);
	__builtin_memcpy(key.peer, pkt->saddr, 16);

	// A connection is opened by a TCP SYN, a UDP datagram or an echo
	// request. Later TCP packets of a known connection keep it alive.
	if ((pkt->protocol == IPPROTO_TCP && pkt->syn_only) || pkt->protocol == IPPROTO_UDP ||
	    (pkt->is_icmp &&
	     pkt->icmp_type == (pkt->family == FAMILY_IPV4 ? ICMP_ECHO_REQUEST_ : ICMPV6_ECHO_REQUEST_))) {
		bpf_map_update_elem(&flows, &key, &now, BPF_ANY);
		count(COUNTER_IN_FLOW);

		return;
	}

	seen = bpf_map_lookup_elem(&flows, &key);
	if (seen)
		*seen = now;
}

SEC("netkit/primary")
int guest_in(struct __sk_buff *skb)
{
	struct packet pkt = {};
	struct ethhdr eth;
	int ret;

	ret = parse(skb, &pkt);
	if (ret == -1) {
		drop(COUNTER_IN_DROP_PROTOCOL, DIRECTION_IN, &pkt);
		return NETKIT_DROP_;
	}
	if (ret < 0) {
		drop(COUNTER_IN_DROP_MALFORMED, DIRECTION_IN, &pkt);
		return NETKIT_DROP_;
	}

	// Multicast that the host sends on the link of the primary, such as the
	// MLD reports of its link-local address, is not for the guest: a routed
	// link carries none. It is dropped without an event.
	if ((pkt.family == FAMILY_IPV6 && pkt.daddr[0] == 0xff) ||
	    (pkt.family == FAMILY_IPV4 && (pkt.daddr[0] & 0xf0) == 0xe0)) {
		count(COUNTER_IN_DROP_PROTOCOL);
		return NETKIT_DROP_;
	}

	// A guest that gets replies only gets those of the connections that it
	// opened, and the ICMP errors about them, such as packet too big.
	if (cfg.ingress_replies && !answers_guest(&pkt) &&
	    !(pkt.family == FAMILY_IPV4 && pkt.has_ports && !pkt.is_icmp && !pkt.fragment &&
	      forwarded(pkt.protocol, pkt.daddr, pkt.dport))) {
		struct packet quoted = pkt;

		if (!is_icmp_error(&pkt) || quoted_packet(skb, &quoted) != 0 || !answers_guest(&quoted)) {
			drop(COUNTER_IN_DROP_UNSOLICITED, DIRECTION_IN, &pkt);
			return NETKIT_DROP_;
		}
	}

	record_flow(&pkt);

	copy_config(eth.h_dest, cfg.guest_mac, ETH_ALEN_);
	copy_config(eth.h_source, cfg.gateway_mac, ETH_ALEN_);
	eth.h_proto = skb->protocol;

	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0) < 0) {
		drop(COUNTER_IN_DROP_MALFORMED, DIRECTION_IN, &pkt);
		return NETKIT_DROP_;
	}

	// The bandwidth that the guest gets at: the fq qdisc of the tap keeps the
	// time that the packet may leave at.
	{
		struct limit_settings *lim = limit_settings();
		struct limit_state *st = limit_state_of();

		if (lim && st && pace(skb, lim->in_bits, &st->next_in) < 0) {
			drop(COUNTER_RATE_DROP_IN_BANDWIDTH, DIRECTION_IN, &pkt);
			return NETKIT_DROP_;
		}
	}

	count(COUNTER_IN_FORWARD);
	count_by(COUNTER_IN_BYTES, skb->len);

	// netkit has set the device of the packet to the peer, so the tap
	// resolves in the namespace of the microVM.
	return bpf_redirect(cfg.tap_ifindex, 0);
}

// ---------------------------------------------------------------------------
// guest_in_l2: what the bridge sends to the guest of a bridged link.

static __always_inline int in_deliver(struct __sk_buff *skb)
{
	count(COUNTER_IN_FORWARD);
	count_by(COUNTER_IN_BYTES, skb->len);

	return bpf_redirect(cfg.tap_ifindex, 0);
}

// is_dhcp_answer reports whether a packet answers the DHCP or DHCPv6 of a
// client.
static __always_inline int is_dhcp_answer(const struct packet *pkt)
{
	return pkt->protocol == IPPROTO_UDP && !pkt->fragment &&
	       ((pkt->family == FAMILY_IPV4 && pkt->sport == 67 && pkt->dport == 68) ||
		(pkt->family == FAMILY_IPV6 && pkt->sport == 547 && pkt->dport == 546));
}

// is_neighbour_message reports whether an ICMPv6 packet is neighbour
// discovery or MLD, which the guest needs from its segment whatever it asked
// for.
static __always_inline int is_neighbour_message(const struct packet *pkt)
{
	return pkt->family == FAMILY_IPV6 && pkt->protocol == IPPROTO_ICMPV6 && !pkt->fragment &&
	       ((pkt->icmp_type >= ICMPV6_MLD_QUERY_ && pkt->icmp_type <= ICMPV6_REDIRECT_) ||
		pkt->icmp_type == ICMPV6_MLD2_REPORT_);
}

SEC("netkit/primary")
int guest_in_l2(struct __sk_buff *skb)
{
	struct packet pkt = {};
	struct ethhdr eth;
	int ret;

	if (skb->vlan_present || bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0) {
		count(COUNTER_IN_DROP_L2);
		return NETKIT_DROP_;
	}

	// The bridge floods a frame for a MAC that it has not learned to every
	// port: the guest gets the frames for its own MAC, broadcast and
	// multicast only. A flood is ordinary on a segment, so it is counted
	// without an event.
	if (!(eth.h_dest[0] & 1) && !equal_config(eth.h_dest, cfg.guest_mac, ETH_ALEN_)) {
		count(COUNTER_IN_DROP_L2);
		return NETKIT_DROP_;
	}

	switch (bpf_ntohs(eth.h_proto)) {
	case ETH_P_ARP:
		return in_deliver(skb);
	case ETH_P_IP:
	case ETH_P_IPV6:
		break;
	default:
		count(COUNTER_IN_DROP_L2);
		return NETKIT_DROP_;
	}

	ret = parse(skb, &pkt);
	if (ret < 0) {
		drop(COUNTER_IN_DROP_MALFORMED, DIRECTION_IN, &pkt);
		return NETKIT_DROP_;
	}

	// Neighbour discovery, MLD and the answers of the DHCP servers of the
	// segment reach the guest whatever it asked for.
	if (is_neighbour_message(&pkt) || is_dhcp_answer(&pkt))
		return in_deliver(skb);

	// A guest that gets replies only gets those of the connections that it
	// opened, and the ICMP errors about them.
	if (cfg.ingress_replies && !answers_guest(&pkt)) {
		struct packet quoted = pkt;

		if (!is_icmp_error(&pkt) || quoted_packet(skb, &quoted) != 0 || !answers_guest(&quoted)) {
			drop(COUNTER_IN_DROP_UNSOLICITED, DIRECTION_IN, &pkt);
			return NETKIT_DROP_;
		}
	}

	record_flow(&pkt);

	{
		struct limit_settings *lim = limit_settings();
		struct limit_state *st = limit_state_of();

		if (lim && st && pace(skb, lim->in_bits, &st->next_in) < 0) {
			drop(COUNTER_RATE_DROP_IN_BANDWIDTH, DIRECTION_IN, &pkt);
			return NETKIT_DROP_;
		}
	}

	return in_deliver(skb);
}

// ---------------------------------------------------------------------------
// dev_in: what the main plugin of a chained link delivers to its device.

SEC("tcx/ingress")
int dev_in(struct __sk_buff *skb)
{
	struct ethhdr eth;

	// tap_in drops the VLAN tags of the guest, and dev_in drops those of
	// the main plugin, whether offloaded or in the frame.
	if (skb->vlan_present || skb->protocol == bpf_htons(ETH_P_8021Q) ||
	    skb->protocol == bpf_htons(ETH_P_8021AD)) {
		count(COUNTER_IN_DROP_PROTOCOL);
		report(COUNTER_IN_DROP_PROTOCOL, DIRECTION_IN, 0, 0, 0, 0, NULL, NULL);
		return TC_ACT_SHOT;
	}

	if (cfg.outer_l2) {
		count(COUNTER_IN_FORWARD);
		count_by(COUNTER_IN_BYTES, skb->len);
		return bpf_redirect(cfg.tap_ifindex, 0);
	}

	// An L3 device carries only IP. The guest knows the gateway by the MAC
	// that tap_in gives in its answers.
	if (skb->protocol != bpf_htons(ETH_P_IP) && skb->protocol != bpf_htons(ETH_P_IPV6)) {
		count(COUNTER_IN_DROP_PROTOCOL);
		report(COUNTER_IN_DROP_PROTOCOL, DIRECTION_IN, 0, 0, 0, 0, NULL, NULL);
		return TC_ACT_SHOT;
	}

	copy_config(eth.h_dest, cfg.guest_mac, ETH_ALEN_);
	copy_config(eth.h_source, cfg.gateway_mac, ETH_ALEN_);
	eth.h_proto = skb->protocol;

	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0) < 0) {
		count(COUNTER_IN_DROP_MALFORMED);
		report(COUNTER_IN_DROP_MALFORMED, DIRECTION_IN, 0, 0, 0, 0, NULL, NULL);
		return TC_ACT_SHOT;
	}

	count(COUNTER_IN_FORWARD);
	count_by(COUNTER_IN_BYTES, skb->len);

	return bpf_redirect(cfg.tap_ifindex, 0);
}

char _license[] SEC("license") = "Dual MPL/GPL";

// ---------------------------------------------------------------------------
// uplink_in: the replies of the masquerade.

// proxy_nd answers a neighbour solicitation on the uplink for an address of
// a guest, with the MAC of the uplink, so the network of the uplink sends the
// traffic of the guest to the host. The VRF must route the address.
static __always_inline int proxy_nd(struct __sk_buff *skb, const struct masq_settings *mc)
{
	struct bpf_fib_lookup fib = {};
	struct pseudo_header pseudo = {};
	struct nd_option opt = {};
	struct nd_message nd;
	struct ethhdr eth;
	int has_opt = 0;
	__s64 sum;

	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0 ||
	    bpf_skb_load_bytes(skb, sizeof(eth), &nd, sizeof(nd)) < 0)
		return TCX_NEXT;

	// Duplicate address detection, from the unspecified address, gets no
	// answer: the address is not the uplink's.
	if (nd.ip6.hop_limit != ND_HOP_LIMIT || nd.code != 0 || is_unspecified(nd.ip6.saddr.in6_u.u6_addr8) ||
	    !in_prefix6(nd.target, mc->prefix6, mc->prefix6_len))
		return TCX_NEXT;

	if (nd.ip6.payload_len == bpf_htons(sizeof(nd) - sizeof(nd.ip6) + sizeof(opt)))
		has_opt = 1;
	else if (nd.ip6.payload_len != bpf_htons(sizeof(nd) - sizeof(nd.ip6)))
		return TCX_NEXT;

	fib.family = AF_INET6_;
	__builtin_memcpy(fib.ipv6_dst, nd.target, 16);
	fib.ifindex = skb->ifindex;
	fib.tbid = mc->vrf_table;

	if (bpf_fib_lookup(skb, &fib, sizeof(fib),
			   BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID | BPF_FIB_LOOKUP_SKIP_NEIGH) !=
	    BPF_FIB_LKUP_RET_SUCCESS)
		return TCX_NEXT;

	__builtin_memcpy(nd.ip6.daddr.in6_u.u6_addr8, nd.ip6.saddr.in6_u.u6_addr8, 16);
	__builtin_memcpy(nd.ip6.saddr.in6_u.u6_addr8, nd.target, 16);
	nd.type = ICMPV6_NEIGH_ADVERT_;
	nd.checksum = 0;
	nd.flags = bpf_htonl(0x60000000); // solicited, override
	opt.type = ND_OPT_TARGET_LL_ADDR_;
	opt.len = 1;
	__builtin_memcpy(opt.mac, mc->uplink_mac, ETH_ALEN_);

	__builtin_memcpy(pseudo.saddr, nd.ip6.saddr.in6_u.u6_addr8, 16);
	__builtin_memcpy(pseudo.daddr, nd.ip6.daddr.in6_u.u6_addr8, 16);
	pseudo.len = bpf_htonl(bpf_ntohs(nd.ip6.payload_len));
	pseudo.next = IPPROTO_ICMPV6;

	sum = bpf_csum_diff(0, 0, (__be32 *)&pseudo, sizeof(pseudo), 0);
	if (sum >= 0)
		sum = bpf_csum_diff(0, 0, (__be32 *)&nd.type, sizeof(nd) - sizeof(nd.ip6), (__wsum)sum);
	if (sum >= 0 && has_opt)
		sum = bpf_csum_diff(0, 0, (__be32 *)&opt, sizeof(opt), (__wsum)sum);
	if (sum < 0)
		return TCX_NEXT;
	nd.checksum = fold(sum);

	__builtin_memcpy(eth.h_dest, eth.h_source, ETH_ALEN_);
	__builtin_memcpy(eth.h_source, mc->uplink_mac, ETH_ALEN_);

	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0) < 0 ||
	    bpf_skb_store_bytes(skb, sizeof(eth), &nd, sizeof(nd), 0) < 0 ||
	    (has_opt && bpf_skb_store_bytes(skb, sizeof(eth) + sizeof(nd), &opt, sizeof(opt), 0) < 0))
		return TCX_DROP;

	count(COUNTER_NDP_PROXY);

	return bpf_redirect(skb->ifindex, 0);
}

// uplink_in6 takes IPv6 for the prefix of the guests to the guest that the
// VRF routes it to, and answers neighbour solicitations for them.
static __always_inline int uplink_in6(struct __sk_buff *skb, const struct masq_settings *mc)
{
	struct bpf_fib_lookup fib = {};
	struct ipv6hdr ip6;
	__u8 type;

	if (!mc->prefix6_len ||
	    bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &ip6, sizeof(ip6)) < 0)
		return TCX_NEXT;

	if (ip6.nexthdr == IPPROTO_ICMPV6 &&
	    bpf_skb_load_bytes(skb, sizeof(struct ethhdr) + sizeof(ip6), &type, 1) == 0 &&
	    type == ICMPV6_NEIGH_SOLICIT_)
		return proxy_nd(skb, mc);

	if (!in_prefix6(ip6.daddr.in6_u.u6_addr8, mc->prefix6, mc->prefix6_len))
		return TCX_NEXT;

	fib.family = AF_INET6_;
	__builtin_memcpy(fib.ipv6_src, ip6.saddr.in6_u.u6_addr8, 16);
	__builtin_memcpy(fib.ipv6_dst, ip6.daddr.in6_u.u6_addr8, 16);
	fib.ifindex = skb->ifindex;
	fib.tbid = mc->vrf_table;

	if (bpf_fib_lookup(skb, &fib, sizeof(fib),
			   BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID | BPF_FIB_LOOKUP_SKIP_NEIGH) !=
	    BPF_FIB_LKUP_RET_SUCCESS)
		return TCX_NEXT;

	count(COUNTER_FWD6_IN);

	// The primary sends it on to the guest: guest_in runs there.
	return bpf_redirect(fib.ifindex, 0);
}

SEC("tcx/ingress")
int uplink_in(struct __sk_buff *skb)
{
	struct nat_target *target;
	struct packet pkt = {};
	struct masq_settings *mc;
	struct nat_in_key in = {};
	__be32 daddr, remote;
	__u32 zero = 0;

	mc = bpf_map_lookup_elem(&masq_config, &zero);
	if (!mc)
		return TCX_NEXT;

	if (skb->protocol == bpf_htons(ETH_P_IPV6))
		return uplink_in6(skb, mc);

	if (!mc->address || skb->protocol != bpf_htons(ETH_P_IP))
		return TCX_NEXT;

	if (parse(skb, &pkt) < 0)
		return TCX_NEXT;

	__builtin_memcpy(&daddr, pkt.daddr, 4);
	if (daddr != mc->address)
		return TCX_NEXT;

	__builtin_memcpy(&remote, pkt.saddr, 4);

	if (!pkt.fragment && pkt.has_ports && (!pkt.is_icmp || pkt.icmp_type == ICMP_ECHO_REPLY_)) {
		in.protocol = pkt.protocol;
		in.remote = remote;
		in.nat_port = pkt.dport;
		in.remote_port = pkt.is_icmp ? 0 : pkt.sport;

		target = bpf_map_lookup_elem(&nat_in, &in);
		if (target) {
			__be32 guest = target->guest;

			target->last_seen = bpf_ktime_get_ns();
			__u16 guest_port = target->guest_port;
			__u32 primary = target->primary_ifindex;

			if (rewrite(skb, &pkt, sizeof(struct ethhdr) + 16, daddr, guest,
				    pkt.protocol == IPPROTO_ICMP ? pkt.l4_offset + 4 : pkt.l4_offset + 2, pkt.dport,
				    guest_port) < 0)
				return TCX_DROP;

			count(COUNTER_NAT_IN);

			// The primary sends it on to the guest: guest_in runs there.
			return bpf_redirect(primary, 0);
		}
	}

	// A connection to a port forward goes on to its guest.
	if (!pkt.fragment && pkt.has_ports && !pkt.is_icmp) {
		struct forward_in_key fwd = {.protocol = pkt.protocol, .port = pkt.dport};
		struct forward_target *to = bpf_map_lookup_elem(&forwards_in, &fwd);

		if (to) {
			__be32 guest = to->guest;
			__u16 guest_port = to->guest_port;
			__u32 primary = to->primary_ifindex;

			if (rewrite(skb, &pkt, sizeof(struct ethhdr) + 16, daddr, guest, pkt.l4_offset + 2, pkt.dport,
				    guest_port) < 0)
				return TCX_DROP;

			count(COUNTER_FORWARD_IN);

			// The primary sends it on to the guest: guest_in runs there.
			return bpf_redirect(primary, 0);
		}
	}

	count(COUNTER_NAT_IN_MISS);

	// What no mapping matches is the host's own traffic, if the address is
	// the host's, and nobody's otherwise.
	return mc->own ? TCX_NEXT : TCX_DROP;
}
