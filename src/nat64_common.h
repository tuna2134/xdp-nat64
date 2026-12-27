#ifndef NAT64_COMMON_H
#define NAT64_COMMON_H

#include <linux/types.h>

/* Map sizing limits. */
#define NAT64_MAX_BIB_ENTRIES 65536
#define NAT64_MAX_SESSION_ENTRIES 131072
#define NAT64_MAX_POOL_ADDRS 64
#define NAT64_RINGBUF_SIZE (256 * 1024)

/* RFC 6146 state machine timeouts, in nanoseconds. */
#define NAT64_TIMEOUT_UDP_NS (300ULL * 1000000000ULL)
#define NAT64_TIMEOUT_ICMP_NS (60ULL * 1000000000ULL)
#define NAT64_TIMEOUT_TCP_TRANS_NS (240ULL * 1000000000ULL)
#define NAT64_TIMEOUT_TCP_EST_NS (7200ULL * 1000000000ULL)
#define NAT64_TIMEOUT_TCP_INIT_NS (6ULL * 1000000000ULL)

/* TCP state machine states (RFC 6146 section 3.5.2). */
enum nat64_tcp_state {
  CLOSED = 0,
  V6_INIT = 1,
  V4_INIT = 2,
  ESTABLISHED = 3,
  V4_FIN_RCV = 4,
  V6_FIN_RCV = 5,
  V6_FIN_V4_FIN_RCV = 6,

  /* Prefixed aliases for callers that prefer explicit names. */
  NAT64_TCP_CLOSED = CLOSED,
  NAT64_TCP_V6_INIT = V6_INIT,
  NAT64_TCP_V4_INIT = V4_INIT,
  NAT64_TCP_ESTABLISHED = ESTABLISHED,
  NAT64_TCP_V4_FIN_RCV = V4_FIN_RCV,
  NAT64_TCP_V6_FIN_RCV = V6_FIN_RCV,
  NAT64_TCP_V6_FIN_V4_FIN_RCV = V6_FIN_V4_FIN_RCV,
};

/* Reasons for punting a packet to the userspace slow path. */
enum nat64_slowpath_reason {
  ICMP_ERROR = 1,
  IP_FRAGMENT = 2,
  UDP_ZERO_CSUM = 3,
  IPV6_EXT_HDR = 4,

  /* Prefixed aliases for callers that prefer explicit names. */
  NAT64_SLOWPATH_ICMP_ERROR = ICMP_ERROR,
  NAT64_SLOWPATH_IP_FRAGMENT = IP_FRAGMENT,
  NAT64_SLOWPATH_UDP_ZERO_CSUM = UDP_ZERO_CSUM,
  NAT64_SLOWPATH_IPV6_EXT_HDR = IPV6_EXT_HDR,
};

/* Configuration flags. */
#define NAT64_FLAG_HAIRPIN (1 << 0)
#define NAT64_FLAG_COPY_DSCP (1 << 1)
#define NAT64_FLAG_EIF (1 << 2)
#define NAT64_FLAG_USE_FIB (1 << 3)
#define NAT64_FLAG_TEST_TX (1 << 4)

/* Global NAT64 configuration, stored in nat64_cfg_map[0]. */
struct nat64_config {
  __u8 prefix[16];
  __u8 prefix_len;
  __u8 pool_count;
  __u16 port_min;
  __u16 port_max;
  __u16 ipv4_mtu;
  __u16 ipv6_mtu;
  __u16 flags;
  __u32 v4_ifindex;
  __u32 v6_ifindex;
  __u8 v4_smac[6];
  __u8 v4_dmac[6];
  __u8 v6_smac[6];
  __u8 v6_dmac[6];
  __be32 pool_addrs[NAT64_MAX_POOL_ADDRS];
} __attribute__((packed, aligned(4)));

/* BIB lookup key: IPv6 side. */
struct nat64_bib_v6_key {
  __u8 addr6[16];
  __be16 port;
  __u8 proto;
  __u8 pad;
} __attribute__((packed, aligned(4)));

/* BIB lookup key: IPv4 side. */
struct nat64_bib_v4_key {
  __be32 addr4;
  __be16 port;
  __u8 proto;
  __u8 pad;
} __attribute__((packed, aligned(4)));

/* BIB entry (value for both nat64_bib_v6 and nat64_bib_v4). */
struct nat64_bib_entry {
  __u8 addr6[16];
  __be32 addr4;
  __be16 port6;
  __be16 port4;
  __u8 proto;
  __u8 is_static;
  __u16 pad;
  __u64 created_ns;
} __attribute__((packed, aligned(4)));

/* Session lookup key: IPv6 side. */
struct nat64_sess_v6_key {
  __u8 src6[16];
  __u8 dst6[16];
  __be16 src_port;
  __be16 dst_port;
  __u8 proto;
  __u8 pad[3];
} __attribute__((packed, aligned(4)));

/* Session lookup key: IPv4 side. */
struct nat64_sess_v4_key {
  __be32 src4;
  __be32 dst4;
  __be16 src_port;
  __be16 dst_port;
  __u8 proto;
  __u8 pad[3];
} __attribute__((packed, aligned(4)));

/* Session entry (value for both nat64_sess_v6 and nat64_sess_v4). */
struct nat64_sess_entry {
  __u8 src6[16];
  __u8 dst6[16];
  __be32 src4;
  __be32 dst4;
  __be16 src_port6;
  __be16 dst_port6;
  __be16 src_port4;
  __be16 dst_port4;
  __u8 proto;
  __u8 tcp_state;
  __u16 pad;
  __u64 last_seen_ns;
  __u64 timeout_ns;
} __attribute__((packed, aligned(4)));

/* Per-CPU statistics. */
struct nat64_stats {
  __u64 rx_v6;
  __u64 rx_v4;
  __u64 tx_v4;
  __u64 tx_v6;
  __u64 drop_malformed;
  __u64 drop_no_bib;
  __u64 drop_no_session;
  __u64 drop_port_exhausted;
  __u64 drop_mtu;
  __u64 drop_ttl;
  __u64 pass_non_nat64;
  __u64 slowpath_sent;
  __u64 hairpin_pkts;
  __u64 icmp_err_gen;
} __attribute__((aligned(8)));

/* Fixed-size slow-path ring buffer record header. */
struct nat64_slowpath_hdr {
  __u32 reason;
  __u32 ingress_ifindex;
  __u32 pkt_len;
  __u8 is_v6;
  __u8 pad[3];
} __attribute__((packed, aligned(4)));

#endif /* NAT64_COMMON_H */
