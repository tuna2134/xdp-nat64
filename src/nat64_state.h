#ifndef NAT64_STATE_H
#define NAT64_STATE_H

#include <linux/bpf.h>
#include <linux/types.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <stdbool.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "nat64_common.h"
#include "nat64_maps.h"
#include "nat64_rfc6052.h"
#include "nat64_csum.h"

#define NAT64_SLOWPATH_MAX_PKT 1522
#define NAT64_TCP_FLAG_FIN 0x01
#define NAT64_TCP_FLAG_SYN 0x02
#define NAT64_TCP_FLAG_RST 0x04

/* Look up the per-CPU stats area (map key 0). */
static __always_inline struct nat64_stats *nat64_get_stats(void)
{
  __u32 key = 0;

  return bpf_map_lookup_elem(&nat64_stats_map, &key);
}

#define NAT64_STAT_INC(stats, field)                                           \
  do {                                                                         \
    if ((stats) != NULL)                                                       \
      (stats)->field++;                                                        \
  } while (0)

static __noinline __attribute__((unused)) void
nat64_slowpath_init_hdr(struct nat64_slowpath_hdr *hdr, __u32 reason,
                        __u32 ingress_ifindex, __u32 pkt_len, __u8 is_v6)
{
  __builtin_memset(hdr, 0, sizeof(*hdr));
  hdr->reason = reason;
  hdr->ingress_ifindex = ingress_ifindex;
  hdr->pkt_len = pkt_len;
  hdr->is_v6 = is_v6;
}

/*
 * Copy an ingress packet (or its first NAT64_SLOWPATH_MAX_PKT bytes) into the
 * slow-path ring buffer. The reservation size must be a compile-time constant.
 */
static __noinline __attribute__((unused)) void
nat64_send_slowpath(struct xdp_md *ctx, __u32 reason, __u8 is_v6)
{
  __u32 key = 0;
  __u32 pkt_len;
  struct nat64_stats *stats;
  struct nat64_slowpath_hdr *hdr;
  void *data;
  void *data_end;
  void *dst;

  stats = bpf_map_lookup_elem(&nat64_stats_map, &key);
  data = (void *)(long)ctx->data;
  data_end = (void *)(long)ctx->data_end;
  if (data >= data_end)
    return;
  pkt_len = (__u32)((long)data_end - (long)data);
  if (pkt_len == 0)
    return;

  hdr = bpf_ringbuf_reserve(
      &nat64_slowpath_rb,
      sizeof(struct nat64_slowpath_hdr) + NAT64_SLOWPATH_MAX_PKT, 0);
  if (!hdr)
    return;

  nat64_slowpath_init_hdr(hdr, reason, ctx->ingress_ifindex, pkt_len, is_v6);

  /*
   * Use separate 64-bit bounds checks with barrier_var() so Clang (-mcpu=v1)
   * cannot fold them into (len - 1) > 1521, which would hide umin=1 from the
   * BPF verifier on bpf_xdp_load_bytes().
   */
  {
    __u64 load_len = pkt_len;
    if (load_len > NAT64_SLOWPATH_MAX_PKT)
      load_len = NAT64_SLOWPATH_MAX_PKT;
    barrier_var(load_len);
    if (load_len == 0) {
      bpf_ringbuf_discard(hdr, 0);
      return;
    }
    barrier_var(load_len);
    if (load_len > NAT64_SLOWPATH_MAX_PKT) {
      bpf_ringbuf_discard(hdr, 0);
      return;
    }

    dst = (void *)((__u8 *)hdr + sizeof(struct nat64_slowpath_hdr));
    if (bpf_xdp_load_bytes(ctx, 0, dst, (__u32)load_len) != 0) {
      bpf_ringbuf_discard(hdr, 0);
      return;
    }
  }

  bpf_ringbuf_submit(hdr, 0);
  NAT64_STAT_INC(stats, slowpath_sent);
}

/*
 * Find or create a BIB entry for an IPv6 source transport address.
 * IPv4 transport addresses are allocated from the configured pool and port
 * range, preferring to preserve the source port (RFC 6146 section 3.5.1.1).
 */
static __noinline __attribute__((unused)) int
nat64_bib_lookup_or_create_v6(const struct nat64_config *cfg,
                              const __u8 src6[16], __be16 src_port, __u8 proto,
                              struct nat64_bib_entry *out_bib,
                              struct nat64_stats *stats)
{
  struct nat64_bib_v6_key key6;
  struct nat64_bib_v4_key key4;
  struct nat64_bib_entry entry;
  struct nat64_bib_entry *found;
  __u32 cursor_key = 0;
  __u32 *cursor;
  __u32 base = 0;
  __u32 pool_count;
  __u32 range;
  __u16 port_min;
  __u16 port_max;
  __u16 sport_host;
  __be32 addr4;
  int ret;

  __builtin_memset(&key6, 0, sizeof(key6));
  __builtin_memcpy(key6.addr6, src6, sizeof(key6.addr6));
  key6.port = src_port;
  key6.proto = proto;

  found = bpf_map_lookup_elem(&nat64_bib_v6, &key6);
  if (found) {
    if (out_bib)
      __builtin_memcpy(out_bib, found, sizeof(*out_bib));
    return 0;
  }

  pool_count = cfg->pool_count;
  if (pool_count > NAT64_MAX_POOL_ADDRS)
    pool_count = NAT64_MAX_POOL_ADDRS;
  port_min = cfg->port_min;
  port_max = cfg->port_max;
  if (pool_count == 0 || port_min > port_max) {
    NAT64_STAT_INC(stats, drop_port_exhausted);
    return -1;
  }

  range = (__u32)(port_max - port_min) + 1;
  cursor = bpf_map_lookup_elem(&nat64_port_cursor, &cursor_key);
  if (cursor) {
    base = *cursor;
    __sync_fetch_and_add(cursor, 1);
  }

  __u32 pool_idx = base % pool_count;
  barrier_var(pool_idx);
  pool_idx &= (NAT64_MAX_POOL_ADDRS - 1);
  addr4 = cfg->pool_addrs[pool_idx];
  sport_host = bpf_ntohs(src_port);

  __builtin_memset(&entry, 0, sizeof(entry));
  __builtin_memcpy(entry.addr6, src6, sizeof(entry.addr6));
  entry.addr4 = addr4;
  entry.port6 = src_port;
  entry.proto = proto;
  entry.is_static = 0;
  entry.created_ns = bpf_ktime_get_ns();

  /* Prefer preserving the original source port when it is in range. */
  if (sport_host >= port_min && sport_host <= port_max) {
    entry.port4 = bpf_htons(sport_host);
    __builtin_memset(&key4, 0, sizeof(key4));
    key4.addr4 = addr4;
    key4.port = entry.port4;
    key4.proto = proto;
    ret = bpf_map_update_elem(&nat64_bib_v4, &key4, &entry, BPF_NOEXIST);
    if (ret == 0) {
      bpf_map_update_elem(&nat64_bib_v6, &key6, &entry, BPF_ANY);
      if (out_bib)
        __builtin_memcpy(out_bib, &entry, sizeof(*out_bib));
      return 0;
    }
  }

  /* Probe sequential ports starting from the cursor-derived offset. */
  __u32 start = base % range;
  for (__u32 i = 0; i < 32; i++) {
    __u16 candidate = (__u16)(port_min + ((start + i) % range));

    entry.port4 = bpf_htons(candidate);
    __builtin_memset(&key4, 0, sizeof(key4));
    key4.addr4 = addr4;
    key4.port = entry.port4;
    key4.proto = proto;
    ret = bpf_map_update_elem(&nat64_bib_v4, &key4, &entry, BPF_NOEXIST);
    if (ret == 0) {
      bpf_map_update_elem(&nat64_bib_v6, &key6, &entry, BPF_ANY);
      if (out_bib)
        __builtin_memcpy(out_bib, &entry, sizeof(*out_bib));
      return 0;
    }
  }

  NAT64_STAT_INC(stats, drop_port_exhausted);
  return -1;
}

/* TCP state machine from RFC 6146 section 3.5.2.2. */
static __always_inline void
nat64_tcp_state_transition(__u8 cur_state, bool from_v6, __u8 tcp_flags,
                           __u8 *next_state, __u64 *timeout_ns)
{
  __u8 ns;
  __u64 timeout;
  bool syn = (tcp_flags & NAT64_TCP_FLAG_SYN) != 0;
  bool fin = (tcp_flags & NAT64_TCP_FLAG_FIN) != 0;
  bool rst = (tcp_flags & NAT64_TCP_FLAG_RST) != 0;

  if (!next_state || !timeout_ns)
    return;

  ns = cur_state;
  timeout = 0;

  /*
   * There is no separate TRANS state in the shared ABI. A RST moves the
   * session to CLOSED with the short transition lifetime so that state is
   * retained briefly for stray packets (RFC 6146 section 3.5.2.2).
   */
  if (rst) {
    *next_state = CLOSED;
    *timeout_ns = NAT64_TIMEOUT_TCP_TRANS_NS;
    return;
  }

  switch (cur_state) {
  case CLOSED:
    if (syn) {
      ns = from_v6 ? V6_INIT : V4_INIT;
      timeout = NAT64_TIMEOUT_TCP_INIT_NS;
    } else {
      ns = CLOSED;
      timeout = 0;
    }
    break;
  case V6_INIT:
    if (!from_v6 && syn) {
      ns = ESTABLISHED;
      timeout = NAT64_TIMEOUT_TCP_EST_NS;
    } else {
      ns = V6_INIT;
      timeout = NAT64_TIMEOUT_TCP_INIT_NS;
    }
    break;
  case V4_INIT:
    if (from_v6 && syn) {
      ns = ESTABLISHED;
      timeout = NAT64_TIMEOUT_TCP_EST_NS;
    } else {
      ns = V4_INIT;
      timeout = NAT64_TIMEOUT_TCP_INIT_NS;
    }
    break;
  case ESTABLISHED:
    if (fin) {
      ns = from_v6 ? V6_FIN_RCV : V4_FIN_RCV;
      timeout = NAT64_TIMEOUT_TCP_TRANS_NS;
    } else {
      ns = ESTABLISHED;
      timeout = NAT64_TIMEOUT_TCP_EST_NS;
    }
    break;
  case V4_FIN_RCV:
    if (from_v6 && fin) {
      ns = V6_FIN_V4_FIN_RCV;
      timeout = NAT64_TIMEOUT_TCP_TRANS_NS;
    } else {
      ns = V4_FIN_RCV;
      timeout = NAT64_TIMEOUT_TCP_TRANS_NS;
    }
    break;
  case V6_FIN_RCV:
    if (!from_v6 && fin) {
      ns = V6_FIN_V4_FIN_RCV;
      timeout = NAT64_TIMEOUT_TCP_TRANS_NS;
    } else {
      ns = V6_FIN_RCV;
      timeout = NAT64_TIMEOUT_TCP_TRANS_NS;
    }
    break;
  case V6_FIN_V4_FIN_RCV:
    ns = V6_FIN_V4_FIN_RCV;
    timeout = NAT64_TIMEOUT_TCP_TRANS_NS;
    break;
  default:
    ns = CLOSED;
    timeout = 0;
    break;
  }

  *next_state = ns;
  *timeout_ns = timeout;
}

static __always_inline __u64 nat64_session_timeout(__u8 proto)
{
  if (proto == IPPROTO_TCP)
    return NAT64_TIMEOUT_TCP_TRANS_NS;
  if (proto == IPPROTO_UDP)
    return NAT64_TIMEOUT_UDP_NS;
  return NAT64_TIMEOUT_ICMP_NS;
}

/* Find or create a session for an IPv6-originated packet. */
static __noinline __attribute__((unused)) int
nat64_sess_lookup_or_create_v6(const struct nat64_config *cfg,
                               const struct nat64_bib_entry *bib,
                               const __u8 dst6[16], __be32 dst4, __be16 dst_port,
                               __u8 proto, __u8 tcp_flags,
                               struct nat64_sess_entry *out_sess)
{
  struct nat64_sess_v6_key key6;
  struct nat64_sess_v4_key key4;
  struct nat64_sess_entry *se = out_sess;
  struct nat64_sess_entry *val;
  __u64 now = bpf_ktime_get_ns();

  if (!se)
    return -1;
  barrier_var(cfg);

  __builtin_memset(&key6, 0, sizeof(key6));
  __builtin_memcpy(key6.src6, bib->addr6, sizeof(key6.src6));
  __builtin_memcpy(key6.dst6, dst6, sizeof(key6.dst6));
  key6.src_port = bib->port6;
  key6.dst_port = dst_port;
  key6.proto = proto;

  val = bpf_map_lookup_elem(&nat64_sess_v6, &key6);
  if (!val && (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6)) {
    key6.proto = (proto == IPPROTO_ICMP) ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    val = bpf_map_lookup_elem(&nat64_sess_v6, &key6);
  }

  if (val) {
    __builtin_memcpy(se, val, sizeof(*se));
    se->last_seen_ns = now;
    if (proto == IPPROTO_TCP) {
      __u8 ns;
      __u64 to;
      nat64_tcp_state_transition(se->tcp_state, true, tcp_flags, &ns, &to);
      se->tcp_state = ns;
      se->timeout_ns = to ? to : NAT64_TIMEOUT_TCP_TRANS_NS;
    } else {
      se->timeout_ns = nat64_session_timeout(proto);
    }

    bpf_map_update_elem(&nat64_sess_v6, &key6, se, BPF_ANY);

    __builtin_memset(&key4, 0, sizeof(key4));
    key4.src4 = se->dst4;
    key4.dst4 = se->src4;
    key4.src_port = se->dst_port4;
    key4.dst_port = se->src_port4;
    key4.proto = se->proto;
    bpf_map_update_elem(&nat64_sess_v4, &key4, se, BPF_ANY);
    return 0;
  }

  __builtin_memset(se, 0, sizeof(*se));
  __builtin_memcpy(se->src6, bib->addr6, sizeof(se->src6));
  __builtin_memcpy(se->dst6, dst6, sizeof(se->dst6));
  se->src4 = bib->addr4;
  se->dst4 = dst4;
  se->src_port6 = bib->port6;
  se->dst_port6 = dst_port;
  se->src_port4 = bib->port4;
  se->dst_port4 = dst_port;
  se->proto = proto;
  se->last_seen_ns = now;

  if (proto == IPPROTO_TCP) {
    __u8 ns;
    __u64 to;
    nat64_tcp_state_transition(CLOSED, true, tcp_flags, &ns, &to);
    se->tcp_state = ns;
    se->timeout_ns = to ? to : NAT64_TIMEOUT_TCP_TRANS_NS;
  } else {
    se->tcp_state = CLOSED;
    se->timeout_ns = nat64_session_timeout(proto);
  }

  __builtin_memset(&key6, 0, sizeof(key6));
  __builtin_memcpy(key6.src6, se->src6, sizeof(key6.src6));
  __builtin_memcpy(key6.dst6, se->dst6, sizeof(key6.dst6));
  key6.src_port = se->src_port6;
  key6.dst_port = se->dst_port6;
  key6.proto = se->proto;
  if (bpf_map_update_elem(&nat64_sess_v6, &key6, se, BPF_ANY) != 0)
    return -1;

  __builtin_memset(&key4, 0, sizeof(key4));
  key4.src4 = se->dst4;
  key4.dst4 = se->src4;
  key4.src_port = se->dst_port4;
  key4.dst_port = se->src_port4;
  key4.proto = se->proto;
  bpf_map_update_elem(&nat64_sess_v4, &key4, se, BPF_ANY);
  return 0;
}

/* Look up (and if permitted, create) a session for an IPv4 packet. */
static __noinline __attribute__((unused)) int
nat64_sess_lookup_v4(const struct nat64_config *cfg, __be32 src4, __be32 dst4,
                     __be16 src_port, __be16 dst_port, __u8 proto,
                     __u8 tcp_flags, struct nat64_sess_entry *out_sess,
                     struct nat64_stats *stats)
{
  struct nat64_sess_v4_key key4;
  struct nat64_sess_v4_key alt4;
  struct nat64_sess_v6_key key6;
  struct nat64_sess_entry *se = out_sess;
  struct nat64_sess_entry *val;
  struct nat64_bib_entry *bib;
  struct nat64_bib_v4_key bkey;
  __u64 now = bpf_ktime_get_ns();

  if (!se)
    return -1;

  __builtin_memset(&key4, 0, sizeof(key4));
  key4.src4 = src4;
  key4.dst4 = dst4;
  key4.src_port = src_port;
  key4.dst_port = dst_port;
  key4.proto = proto;

  val = bpf_map_lookup_elem(&nat64_sess_v4, &key4);

  /* Also accept the mirrored key convention for compatibility. */
  if (!val) {
    __builtin_memset(&alt4, 0, sizeof(alt4));
    alt4.src4 = dst4;
    alt4.dst4 = src4;
    alt4.src_port = dst_port;
    alt4.dst_port = src_port;
    alt4.proto = proto;
    val = bpf_map_lookup_elem(&nat64_sess_v4, &alt4);
    if (val)
      key4 = alt4;
  }

  if (!val && (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6)) {
    __u8 alt_proto =
        (proto == IPPROTO_ICMP) ? IPPROTO_ICMPV6 : IPPROTO_ICMP;

    key4.proto = alt_proto;
    val = bpf_map_lookup_elem(&nat64_sess_v4, &key4);
    if (!val) {
      __builtin_memset(&alt4, 0, sizeof(alt4));
      alt4.src4 = dst4;
      alt4.dst4 = src4;
      alt4.src_port = dst_port;
      alt4.dst_port = src_port;
      alt4.proto = alt_proto;
      val = bpf_map_lookup_elem(&nat64_sess_v4, &alt4);
      if (val)
        key4 = alt4;
    }
  }

  if (val) {
    __builtin_memcpy(se, val, sizeof(*se));
    se->last_seen_ns = now;
    if (proto == IPPROTO_TCP) {
      __u8 ns;
      __u64 to;
      nat64_tcp_state_transition(se->tcp_state, false, tcp_flags, &ns, &to);
      se->tcp_state = ns;
      se->timeout_ns = to ? to : NAT64_TIMEOUT_TCP_TRANS_NS;
    } else {
      se->timeout_ns = nat64_session_timeout(proto);
    }

    bpf_map_update_elem(&nat64_sess_v4, &key4, se, BPF_ANY);

    __builtin_memset(&key6, 0, sizeof(key6));
    __builtin_memcpy(key6.src6, se->src6, sizeof(key6.src6));
    __builtin_memcpy(key6.dst6, se->dst6, sizeof(key6.dst6));
    key6.src_port = se->src_port6;
    key6.dst_port = se->dst_port6;
    key6.proto = se->proto;
    bpf_map_update_elem(&nat64_sess_v6, &key6, se, BPF_ANY);
    return 0;
  }

  __builtin_memset(&bkey, 0, sizeof(bkey));
  bkey.addr4 = dst4;
  bkey.port = dst_port;
  bkey.proto = proto;
  bib = bpf_map_lookup_elem(&nat64_bib_v4, &bkey);
  if (!bib && (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6)) {
    bkey.proto = (proto == IPPROTO_ICMP) ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    bib = bpf_map_lookup_elem(&nat64_bib_v4, &bkey);
  }
  if (!bib) {
    NAT64_STAT_INC(stats, drop_no_bib);
    return -1;
  }

  if (!bib->is_static && !(cfg->flags & NAT64_FLAG_EIF)) {
    NAT64_STAT_INC(stats, drop_no_session);
    return -1;
  }

  __builtin_memset(se, 0, sizeof(*se));
  __builtin_memcpy(se->src6, bib->addr6, sizeof(se->src6));
  if (nat64_embed_v4(src4, cfg, se->dst6) < 0) {
    NAT64_STAT_INC(stats, drop_malformed);
    return -1;
  }
  se->src4 = bib->addr4;
  se->dst4 = src4;
  se->src_port6 = bib->port6;
  se->dst_port6 = src_port;
  se->src_port4 = bib->port4;
  se->dst_port4 = src_port;
  se->proto = proto;
  se->last_seen_ns = now;

  if (proto == IPPROTO_TCP) {
    if (tcp_flags & NAT64_TCP_FLAG_SYN) {
      se->tcp_state = V4_INIT;
      se->timeout_ns = NAT64_TIMEOUT_TCP_INIT_NS;
    } else {
      __u8 ns;
      __u64 to;
      nat64_tcp_state_transition(CLOSED, false, tcp_flags, &ns, &to);
      if (ns == CLOSED) {
        ns = ESTABLISHED;
        to = NAT64_TIMEOUT_TCP_EST_NS;
      }
      se->tcp_state = ns;
      se->timeout_ns = to ? to : NAT64_TIMEOUT_TCP_TRANS_NS;
    }
  } else {
    se->tcp_state = CLOSED;
    se->timeout_ns = nat64_session_timeout(proto);
  }

  /* key4 still holds the direct incoming IPv4 tuple. */
  key4.src4 = src4;
  key4.dst4 = dst4;
  key4.src_port = src_port;
  key4.dst_port = dst_port;
  key4.proto = proto;
  if (bpf_map_update_elem(&nat64_sess_v4, &key4, se, BPF_ANY) != 0)
    return -1;

  __builtin_memset(&key6, 0, sizeof(key6));
  __builtin_memcpy(key6.src6, se->src6, sizeof(key6.src6));
  __builtin_memcpy(key6.dst6, se->dst6, sizeof(key6.dst6));
  key6.src_port = se->src_port6;
  key6.dst_port = se->dst_port6;
  key6.proto = se->proto;
  bpf_map_update_elem(&nat64_sess_v6, &key6, se, BPF_ANY);
  return 0;
}

#endif /* NAT64_STATE_H */
