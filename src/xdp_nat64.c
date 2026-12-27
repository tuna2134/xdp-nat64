#include <linux/bpf.h>
#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmpv6.h>
#include <stdbool.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "nat64_common.h"
#include "nat64_maps.h"
#include "nat64_rfc6052.h"
#include "nat64_csum.h"
#include "nat64_state.h"

#ifndef AF_INET
#define AF_INET 2
#define AF_INET6 10
#endif

#ifndef ICMP_ECHOREPLY
#define ICMP_ECHOREPLY 0
#define ICMP_DEST_UNREACH 3
#define ICMP_ECHO 8
#define ICMP_TIME_EXCEEDED 11
#define ICMP_PARAMETERPROB 12
#endif

struct nat64_icmphdr {
  __u8 type;
  __u8 code;
  __sum16 checksum;
  union {
    struct {
      __be16 id;
      __be16 sequence;
    } echo;
    __be32 gateway;
    __u8 reserved[4];
  } un;
};

struct nat64_vlan_hdr {
  __be16 h_vlan_TCI;
  __be16 h_vlan_encapsulated_proto;
} __attribute__((packed));

struct nat64_l2_info {
  __u8 dst[6];
  __u8 src[6];
  __be16 vlan_tci;
  __u8 has_vlan;
  __u8 pad;
};

static __always_inline int nat64_l2_parse(const __u8 *data, const __u8 *data_end,
                                           struct nat64_l2_info *l2,
                                           __be16 *eth_proto)
{
  struct ethhdr *eth;

  if (data + sizeof(struct ethhdr) > data_end)
    return -1;

  eth = (struct ethhdr *)data;
  __builtin_memcpy(l2->dst, eth->h_dest, sizeof(l2->dst));
  __builtin_memcpy(l2->src, eth->h_source, sizeof(l2->src));
  l2->vlan_tci = 0;
  l2->has_vlan = 0;
  l2->pad = 0;
  *eth_proto = eth->h_proto;

  if (eth->h_proto == bpf_htons(ETH_P_8021Q)) {
    struct nat64_vlan_hdr *vh;

    if (data + sizeof(struct ethhdr) + sizeof(struct nat64_vlan_hdr) >
        data_end)
      return -1;
    vh = (struct nat64_vlan_hdr *)(data + sizeof(struct ethhdr));
    l2->vlan_tci = vh->h_vlan_TCI;
    l2->has_vlan = 1;
    *eth_proto = vh->h_vlan_encapsulated_proto;
  }

  return 0;
}

/*
 * Emit an ICMPv6 error in place: swap MACs and IPv6 addresses, replace the
 * packet contents with an 8-byte ICMPv6 error and trim the frame.
 */
static __noinline __attribute__((unused)) int
nat64_emit_icmpv6_error(struct xdp_md *ctx, struct nat64_stats *stats,
                        __u8 icmp_type, __u8 icmp_code, __u32 mtu)
{
  __u8 *data = (__u8 *)(long)ctx->data;
  __u8 *data_end = (__u8 *)(long)ctx->data_end;
  struct ethhdr *eth;
  struct ipv6hdr *ip6h;
  struct icmp6hdr *icmp6;
  struct icmp6hdr tmp;
  __u8 new_src[16] __attribute__((aligned(4)));
  __u8 new_dst[16] __attribute__((aligned(4)));
  __u8 old_mac[6];
  __be32 len_be = bpf_htonl(8);
  __be32 proto_be = bpf_htonl(IPPROTO_ICMPV6);
  __wsum sum = 0;
  __u8 *ip6b;
  bool has_vlan;
  __u32 l2_len;
  __u32 cur_len;
  __u32 target_len;

  if (data + sizeof(struct ethhdr) > data_end)
    return XDP_DROP;

  eth = (struct ethhdr *)data;
  has_vlan = eth->h_proto == bpf_htons(ETH_P_8021Q);
  l2_len = has_vlan ? (sizeof(struct ethhdr) + sizeof(struct nat64_vlan_hdr))
                    : sizeof(struct ethhdr);
  if (data + l2_len + sizeof(struct ipv6hdr) + sizeof(struct icmp6hdr) >
      data_end)
    return XDP_DROP;

  ip6h = (struct ipv6hdr *)(data + l2_len);
  icmp6 = (struct icmp6hdr *)(( __u8 *)ip6h + sizeof(struct ipv6hdr));

  __builtin_memcpy(new_src, ip6h->daddr.s6_addr, sizeof(new_src));
  __builtin_memcpy(new_dst, ip6h->saddr.s6_addr, sizeof(new_dst));

  __builtin_memset(&tmp, 0, sizeof(tmp));
  tmp.icmp6_type = icmp_type;
  tmp.icmp6_code = icmp_code;
  if (icmp_type == ICMPV6_PKT_TOOBIG)
    tmp.icmp6_mtu = bpf_htonl(mtu);
  tmp.icmp6_cksum = 0;

  sum = (__wsum)bpf_csum_diff(NULL, 0, (__be32 *)new_src, sizeof(new_src), 0);
  sum = (__wsum)bpf_csum_diff(NULL, 0, (__be32 *)new_dst, sizeof(new_dst),
                              sum);
  sum = (__wsum)bpf_csum_diff(NULL, 0, &len_be, sizeof(len_be), sum);
  sum = (__wsum)bpf_csum_diff(NULL, 0, &proto_be, sizeof(proto_be), sum);
  sum = (__wsum)bpf_csum_diff(NULL, 0, (__be32 *)&tmp, sizeof(tmp), sum);
  tmp.icmp6_cksum = nat64_csum_fold(sum);

  ip6b = (__u8 *)ip6h;
  ip6b[0] = 0x60;
  ip6b[1] = 0;
  ip6b[2] = 0;
  ip6b[3] = 0;
  ip6h->payload_len = bpf_htons(8);
  ip6h->nexthdr = IPPROTO_ICMPV6;
  ip6h->hop_limit = 64;
  __builtin_memcpy(ip6h->saddr.s6_addr, new_src, sizeof(new_src));
  __builtin_memcpy(ip6h->daddr.s6_addr, new_dst, sizeof(new_dst));

  icmp6->icmp6_type = tmp.icmp6_type;
  icmp6->icmp6_code = tmp.icmp6_code;
  icmp6->icmp6_cksum = tmp.icmp6_cksum;
  icmp6->icmp6_dataun.un_data32[0] = tmp.icmp6_dataun.un_data32[0];

  __builtin_memcpy(old_mac, eth->h_dest, sizeof(old_mac));
  __builtin_memcpy(eth->h_dest, eth->h_source, sizeof(eth->h_dest));
  __builtin_memcpy(eth->h_source, old_mac, sizeof(old_mac));

  cur_len = (__u32)((long)data_end - (long)data);
  target_len = l2_len + sizeof(struct ipv6hdr) + sizeof(struct icmp6hdr);
  if (cur_len > target_len)
    bpf_xdp_adjust_tail(ctx, -(__s32)(cur_len - target_len));

  NAT64_STAT_INC(stats, icmp_err_gen);
  return XDP_TX;
}

/* Forward a translated packet towards the IPv4 side. */
static __noinline __attribute__((unused)) int
nat64_forward_v4(struct xdp_md *ctx, const struct nat64_config *cfg)
{
  __u8 *data = (__u8 *)(long)ctx->data;
  __u8 *data_end = (__u8 *)(long)ctx->data_end;
  struct ethhdr *eth;
  bool has_vlan;
  __u32 l2_len;

  if (data + sizeof(struct ethhdr) > data_end)
    return XDP_DROP;
  eth = (struct ethhdr *)data;
  has_vlan = eth->h_proto == bpf_htons(ETH_P_8021Q);
  l2_len = has_vlan ? (sizeof(struct ethhdr) + sizeof(struct nat64_vlan_hdr))
                    : sizeof(struct ethhdr);

  if (cfg->flags & NAT64_FLAG_TEST_TX) {
    __builtin_memcpy(eth->h_dest, cfg->v4_dmac, ETH_ALEN);
    __builtin_memcpy(eth->h_source, cfg->v4_smac, ETH_ALEN);
    return XDP_TX;
  }

  if (cfg->flags & NAT64_FLAG_USE_FIB) {
    struct bpf_fib_lookup fib;
    struct iphdr *iph;
    long rc;

    if (data + l2_len + sizeof(struct iphdr) > data_end)
      return XDP_DROP;
    iph = (struct iphdr *)(data + l2_len);
    if (iph->version != 4)
      return XDP_PASS;

    __builtin_memset(&fib, 0, sizeof(fib));
    fib.family = AF_INET;
    fib.l4_protocol = iph->protocol;
    fib.tot_len = bpf_ntohs(iph->tot_len);
    fib.ifindex = cfg->v4_ifindex ? cfg->v4_ifindex : ctx->ingress_ifindex;
    fib.tos = iph->tos;
    fib.ipv4_src = iph->saddr;
    fib.ipv4_dst = iph->daddr;

    rc = bpf_fib_lookup(ctx, &fib, sizeof(fib),
                        cfg->v4_ifindex ? BPF_FIB_LOOKUP_OUTPUT : 0);
    if (rc == BPF_FIB_LKUP_RET_SUCCESS) {
      __builtin_memcpy(eth->h_dest, fib.dmac, ETH_ALEN);
      __builtin_memcpy(eth->h_source, fib.smac, ETH_ALEN);
      return bpf_redirect(fib.ifindex, 0);
    }
    return XDP_PASS;
  }

  __builtin_memcpy(eth->h_dest, cfg->v4_dmac, ETH_ALEN);
  __builtin_memcpy(eth->h_source, cfg->v4_smac, ETH_ALEN);
  if (cfg->v4_ifindex != 0 && cfg->v4_ifindex != ctx->ingress_ifindex)
    return bpf_redirect(cfg->v4_ifindex, 0);
  return XDP_TX;
}

/* Forward a translated packet towards the IPv6 side. */
static __noinline __attribute__((unused)) int
nat64_forward_v6(struct xdp_md *ctx, const struct nat64_config *cfg)
{
  __u8 *data = (__u8 *)(long)ctx->data;
  __u8 *data_end = (__u8 *)(long)ctx->data_end;
  struct ethhdr *eth;
  bool has_vlan;
  __u32 l2_len;

  if (data + sizeof(struct ethhdr) > data_end)
    return XDP_DROP;
  eth = (struct ethhdr *)data;
  has_vlan = eth->h_proto == bpf_htons(ETH_P_8021Q);
  l2_len = has_vlan ? (sizeof(struct ethhdr) + sizeof(struct nat64_vlan_hdr))
                    : sizeof(struct ethhdr);

  if (cfg->flags & NAT64_FLAG_TEST_TX) {
    __builtin_memcpy(eth->h_dest, cfg->v6_dmac, ETH_ALEN);
    __builtin_memcpy(eth->h_source, cfg->v6_smac, ETH_ALEN);
    return XDP_TX;
  }

  if (cfg->flags & NAT64_FLAG_USE_FIB) {
    struct bpf_fib_lookup fib;
    struct ipv6hdr *ip6h;
    long rc;

    if (data + l2_len + sizeof(struct ipv6hdr) > data_end)
      return XDP_DROP;
    ip6h = (struct ipv6hdr *)(data + l2_len);
    if (ip6h->version != 6)
      return XDP_PASS;

    __builtin_memset(&fib, 0, sizeof(fib));
    fib.family = AF_INET6;
    fib.l4_protocol = ip6h->nexthdr;
    fib.tot_len = bpf_ntohs(ip6h->payload_len) + sizeof(struct ipv6hdr);
    fib.ifindex = cfg->v6_ifindex ? cfg->v6_ifindex : ctx->ingress_ifindex;
    __builtin_memcpy(fib.ipv6_src, ip6h->saddr.s6_addr, 16);
    __builtin_memcpy(fib.ipv6_dst, ip6h->daddr.s6_addr, 16);

    rc = bpf_fib_lookup(ctx, &fib, sizeof(fib),
                        cfg->v6_ifindex ? BPF_FIB_LOOKUP_OUTPUT : 0);
    if (rc == BPF_FIB_LKUP_RET_SUCCESS) {
      __builtin_memcpy(eth->h_dest, fib.dmac, ETH_ALEN);
      __builtin_memcpy(eth->h_source, fib.smac, ETH_ALEN);
      return bpf_redirect(fib.ifindex, 0);
    }
    return XDP_PASS;
  }

  __builtin_memcpy(eth->h_dest, cfg->v6_dmac, ETH_ALEN);
  __builtin_memcpy(eth->h_source, cfg->v6_smac, ETH_ALEN);
  if (cfg->v6_ifindex != 0 && cfg->v6_ifindex != ctx->ingress_ifindex)
    return bpf_redirect(cfg->v6_ifindex, 0);
  return XDP_TX;
}


/* Perform a direct IPv6-to-IPv6 hairpin translation (RFC 6146 section 3.8). */
static __noinline __attribute__((unused)) int
nat64_hairpin_v6(struct xdp_md *ctx, const struct nat64_config *cfg,
                 struct nat64_stats *stats, const struct nat64_bib_entry *bib)
{
  __u8 *data = (__u8 *)(long)ctx->data;
  __u8 *data_end = (__u8 *)(long)ctx->data_end;
  struct ethhdr *eth;
  struct ipv6hdr *ip6h;
  __u8 *l4;
  __u32 l2_len;
  __be32 dst4;
  __u8 new_src6[16] __attribute__((aligned(4)));
  __u8 new_dst6[16] __attribute__((aligned(4)));
  __be32 old_s6[4], old_d6[4];
  struct nat64_bib_v4_key dkey;
  struct nat64_bib_entry *dbib;
  __be16 old_sport, old_dport, new_sport, new_dport;
  __wsum diff;

  if (data + sizeof(struct ethhdr) > data_end)
    return -1;
  eth = (struct ethhdr *)data;
  l2_len = (eth->h_proto == bpf_htons(ETH_P_8021Q))
               ? (14 + sizeof(struct nat64_vlan_hdr))
               : 14;
  if (data + l2_len + sizeof(struct ipv6hdr) > data_end)
    return -1;

  ip6h = (struct ipv6hdr *)(data + l2_len);
  if (nat64_extract_v4(ip6h->daddr.s6_addr, cfg->prefix_len, &dst4) < 0)
    return -1;

  __builtin_memset(&dkey, 0, sizeof(dkey));
  dkey.addr4 = dst4;
  if (ip6h->nexthdr == IPPROTO_TCP) {
    struct tcphdr *tcph;

    if (data + l2_len + sizeof(struct ipv6hdr) + sizeof(struct tcphdr) >
        data_end)
      return -1;
    tcph = (struct tcphdr *)(( __u8 *)ip6h + sizeof(struct ipv6hdr));
    old_sport = tcph->source;
    old_dport = tcph->dest;
  } else if (ip6h->nexthdr == IPPROTO_UDP) {
    struct udphdr *udph;

    if (data + l2_len + sizeof(struct ipv6hdr) + sizeof(struct udphdr) >
        data_end)
      return -1;
    udph = (struct udphdr *)(( __u8 *)ip6h + sizeof(struct ipv6hdr));
    old_sport = udph->source;
    old_dport = udph->dest;
  } else {
    return -1;
  }
  dkey.port = old_dport;
  dkey.proto = ip6h->nexthdr;
  dbib = bpf_map_lookup_elem(&nat64_bib_v4, &dkey);
  if (!dbib) {
    NAT64_STAT_INC(stats, drop_no_bib);
    return -1;
  }

  if (nat64_embed_v4(bib->addr4, cfg, new_src6) < 0)
    return -1;
  __builtin_memcpy(new_dst6, dbib->addr6, sizeof(new_dst6));
  new_sport = bib->port4;
  new_dport = dbib->port6;

  __builtin_memcpy(old_s6, ip6h->saddr.s6_addr, sizeof(old_s6));
  __builtin_memcpy(old_d6, ip6h->daddr.s6_addr, sizeof(old_d6));

  diff = (__wsum)bpf_csum_diff((__be32 *)old_s6, sizeof(old_s6),
                               (__be32 *)new_src6, sizeof(new_src6), 0);
  diff = (__wsum)bpf_csum_diff((__be32 *)old_d6, sizeof(old_d6),
                               (__be32 *)new_dst6, sizeof(new_dst6), diff);
  diff = nat64_csum_ports_diff(diff, old_sport, new_sport, old_dport,
                               new_dport);

  l4 = (__u8 *)ip6h + sizeof(struct ipv6hdr);
  if (ip6h->nexthdr == IPPROTO_TCP) {
    struct tcphdr *tcph;

    if (l4 + sizeof(struct tcphdr) > data_end)
      return -1;
    tcph = (struct tcphdr *)l4;
    nat64_csum_apply_diff(&tcph->check, diff, false);
    tcph->source = new_sport;
    tcph->dest = new_dport;
  } else {
    struct udphdr *udph;

    if (l4 + sizeof(struct udphdr) > data_end)
      return -1;
    udph = (struct udphdr *)l4;
    nat64_csum_apply_diff(&udph->check, diff, true);
    udph->source = new_sport;
    udph->dest = new_dport;
  }

  if ((__u8 *)ip6h + sizeof(struct ipv6hdr) > data_end)
    return -1;
  __builtin_memcpy(ip6h->saddr.s6_addr, new_src6, sizeof(new_src6));
  __builtin_memcpy(ip6h->daddr.s6_addr, new_dst6, sizeof(new_dst6));
  if (ip6h->hop_limit > 1)
    ip6h->hop_limit--;

  NAT64_STAT_INC(stats, hairpin_pkts);
  return 0;
}

/* Update L4 ports/checksums and translate ICMPv6 to ICMPv4 in place. */
static __noinline __attribute__((unused)) int
nat64_rewrite_l4_v6(struct xdp_md *ctx, const struct nat64_config *cfg,
                    const struct nat64_bib_entry *bib)
{
  __u8 *data = (__u8 *)(long)ctx->data;
  __u8 *data_end = (__u8 *)(long)ctx->data_end;
  struct ethhdr *eth;
  struct ipv6hdr *ip6h;
  __u8 *l4;
  __u32 l2_len;
  __be32 dst4;
  __u16 payload_len;

  if (data + sizeof(struct ethhdr) > data_end)
    return -1;
  eth = (struct ethhdr *)data;
  l2_len = (eth->h_proto == bpf_htons(ETH_P_8021Q))
               ? (14 + sizeof(struct nat64_vlan_hdr))
               : 14;
  if (data + l2_len + sizeof(struct ipv6hdr) > data_end)
    return -1;
  ip6h = (struct ipv6hdr *)(data + l2_len);
  payload_len = bpf_ntohs(ip6h->payload_len);
  if (nat64_extract_v4(ip6h->daddr.s6_addr, cfg->prefix_len, &dst4) < 0)
    return -1;
  l4 = (__u8 *)ip6h + sizeof(struct ipv6hdr);

  if (ip6h->nexthdr == IPPROTO_TCP) {
    struct tcphdr *tcph;
    __be16 old_sport, old_dport;

    if (payload_len < sizeof(struct tcphdr) ||
        l4 + sizeof(struct tcphdr) > data_end)
      return -1;
    tcph = (struct tcphdr *)l4;
    old_sport = tcph->source;
    old_dport = tcph->dest;
    nat64_l4_csum_6to4(&tcph->check, ip6h->saddr.s6_addr,
                       ip6h->daddr.s6_addr, bib->addr4, dst4, old_sport,
                       bib->port4, old_dport, old_dport, false);
    tcph->source = bib->port4;
    tcph->dest = old_dport;
  } else if (ip6h->nexthdr == IPPROTO_UDP) {
    struct udphdr *udph;
    __be16 old_sport, old_dport;

    if (payload_len < sizeof(struct udphdr) ||
        l4 + sizeof(struct udphdr) > data_end)
      return -1;
    udph = (struct udphdr *)l4;
    old_sport = udph->source;
    old_dport = udph->dest;
    nat64_l4_csum_6to4(&udph->check, ip6h->saddr.s6_addr,
                       ip6h->daddr.s6_addr, bib->addr4, dst4, old_sport,
                       bib->port4, old_dport, old_dport, true);
    udph->source = bib->port4;
    udph->dest = old_dport;
  } else if (ip6h->nexthdr == IPPROTO_ICMPV6) {
    struct icmp6hdr *icmp6;
    __u8 old_type, new_type;
    __be16 old_id;

    if (payload_len < sizeof(struct icmp6hdr) ||
        l4 + sizeof(struct icmp6hdr) > data_end)
      return -1;
    icmp6 = (struct icmp6hdr *)l4;
    old_type = icmp6->icmp6_type;
    if (old_type == ICMPV6_ECHO_REQUEST)
      new_type = ICMP_ECHO;
    else if (old_type == ICMPV6_ECHO_REPLY)
      new_type = ICMP_ECHOREPLY;
    else
      return -1;
    old_id = icmp6->icmp6_identifier;
    nat64_icmp6_to_icmp4_csum(&icmp6->icmp6_cksum, ip6h->saddr.s6_addr,
                              ip6h->daddr.s6_addr, payload_len, old_type,
                              icmp6->icmp6_code, new_type, 0, old_id,
                              bib->port4);
    icmp6->icmp6_type = new_type;
    icmp6->icmp6_code = 0;
    icmp6->icmp6_identifier = bib->port4;
  } else {
    return -1;
  }

  return 0;
}

/* Update L4 ports/checksums and translate ICMPv4 to ICMPv6 in place. */
static __noinline __attribute__((unused)) int
nat64_rewrite_l4_v4(struct xdp_md *ctx, const struct nat64_config *cfg,
                    const struct nat64_sess_entry *sess)
{
  __u8 *data = (__u8 *)(long)ctx->data;
  __u8 *data_end = (__u8 *)(long)ctx->data_end;
  struct ethhdr *eth;
  struct iphdr *iph;
  __u8 *l4;
  __u32 l2_len;
  __u16 tot_len;
  __u16 payload_len;
  __be32 src4, dst4;
  __u8 src6[16] __attribute__((aligned(4)));

  if (data + sizeof(struct ethhdr) > data_end)
    return -1;
  eth = (struct ethhdr *)data;
  l2_len = (eth->h_proto == bpf_htons(ETH_P_8021Q))
               ? (14 + sizeof(struct nat64_vlan_hdr))
               : 14;
  if (data + l2_len + sizeof(struct iphdr) > data_end)
    return -1;
  iph = (struct iphdr *)(data + l2_len);
  if (iph->ihl != 5)
    return -1;
  tot_len = bpf_ntohs(iph->tot_len);
  if (tot_len < sizeof(struct iphdr))
    return -1;
  payload_len = tot_len - sizeof(struct iphdr);
  src4 = iph->saddr;
  dst4 = iph->daddr;
  if (nat64_embed_v4(src4, cfg, src6) < 0)
    return -1;
  l4 = (__u8 *)iph + sizeof(struct iphdr);

  if (iph->protocol == IPPROTO_TCP) {
    struct tcphdr *tcph;
    __be16 old_sport, old_dport;

    if (payload_len < sizeof(struct tcphdr) ||
        l4 + sizeof(struct tcphdr) > data_end)
      return -1;
    tcph = (struct tcphdr *)l4;
    old_sport = tcph->source;
    old_dport = tcph->dest;
    nat64_l4_csum_4to6(&tcph->check, src4, dst4, src6, sess->src6,
                       old_sport, sess->dst_port6, old_dport,
                       sess->src_port6, false);
    tcph->source = sess->dst_port6;
    tcph->dest = sess->src_port6;
  } else if (iph->protocol == IPPROTO_UDP) {
    struct udphdr *udph;
    __be16 old_sport, old_dport;

    if (payload_len < sizeof(struct udphdr) ||
        l4 + sizeof(struct udphdr) > data_end)
      return -1;
    udph = (struct udphdr *)l4;
    old_sport = udph->source;
    old_dport = udph->dest;
    nat64_l4_csum_4to6(&udph->check, src4, dst4, src6, sess->src6,
                       old_sport, sess->dst_port6, old_dport,
                       sess->src_port6, true);
    udph->source = sess->dst_port6;
    udph->dest = sess->src_port6;
  } else if (iph->protocol == IPPROTO_ICMP) {
    struct nat64_icmphdr *icmph;
    __u8 old_type, new_type;
    __be16 old_id;

    if (payload_len < sizeof(struct nat64_icmphdr) ||
        l4 + sizeof(struct nat64_icmphdr) > data_end)
      return -1;
    icmph = (struct nat64_icmphdr *)l4;
    old_type = icmph->type;
    if (old_type == ICMP_ECHO)
      new_type = ICMPV6_ECHO_REQUEST;
    else if (old_type == ICMP_ECHOREPLY)
      new_type = ICMPV6_ECHO_REPLY;
    else
      return -1;
    old_id = icmph->un.echo.id;
    nat64_icmp4_to_icmp6_csum(&icmph->checksum, src6, sess->src6,
                              payload_len, old_type, icmph->code, new_type, 0,
                              old_id, sess->src_port6);
    icmph->type = new_type;
    icmph->code = 0;
    icmph->un.echo.id = sess->src_port6;
  } else {
    return -1;
  }

  return 0;
}

static __noinline __attribute__((unused)) int
nat64_handle_v6(struct xdp_md *ctx, const struct nat64_config *cfg,
                struct nat64_stats *stats, const struct nat64_l2_info *l2)
{
  __u8 *data = (__u8 *)(long)ctx->data;
  __u8 *data_end = (__u8 *)(long)ctx->data_end;
  struct ipv6hdr *ip6h;
  __u8 *l4;
  __u32 l2_len;
  __be32 dst4;
  __u16 payload_len;
  __u32 ipv4_total_len;
  __u8 nexthdr;
  __u8 l4_proto;
  __u8 map_proto;
  __u8 tcp_flags = 0;
  bool is_icmp = false;
  __be16 src_port = 0;
  __be16 dst_port = 0;
  __be16 sess_dst_port;
  struct nat64_bib_entry bib;
  struct nat64_sess_entry sess;
  struct tcphdr *tcph = NULL;
  struct udphdr *udph = NULL;
  struct icmp6hdr *icmp6 = NULL;
  __u8 hop_limit;
  __u8 tc;
  __u8 *v6b;
  int ret;

  l2_len = l2->has_vlan ? (14 + sizeof(struct nat64_vlan_hdr)) : 14;
  if (data + l2_len + sizeof(struct ipv6hdr) > data_end) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }
  ip6h = (struct ipv6hdr *)(data + l2_len);
  if (ip6h->version != 6) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }

  NAT64_STAT_INC(stats, rx_v6);

  if (!nat64_match_prefix(ip6h->daddr.s6_addr, cfg)) {
    NAT64_STAT_INC(stats, pass_non_nat64);
    return XDP_PASS;
  }

  /* RFC 6146 section 5.4: avoid hairpinning loops from Pref64::/n sources. */
  if (nat64_match_prefix(ip6h->saddr.s6_addr, cfg)) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }

  if (nat64_extract_v4(ip6h->daddr.s6_addr, cfg->prefix_len, &dst4) < 0) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }

  hop_limit = ip6h->hop_limit;
  if (hop_limit <= 1) {
    NAT64_STAT_INC(stats, drop_ttl);
    /* RFC 4443 section 2.4(e.1): never send an ICMPv6 error for an ICMPv6 error. */
    if (ip6h->nexthdr == IPPROTO_ICMPV6 &&
        (__u8 *)ip6h + sizeof(struct ipv6hdr) + sizeof(struct icmp6hdr) <=
            data_end) {
      struct icmp6hdr *err_ic =
          (struct icmp6hdr *)((__u8 *)ip6h + sizeof(struct ipv6hdr));
      if (err_ic->icmp6_type < ICMPV6_ERRMSG_MAX)
        return XDP_DROP;
    }
    return nat64_emit_icmpv6_error(ctx, stats, ICMPV6_TIME_EXCEED,
                                    ICMPV6_EXC_HOPLIMIT, 0);
  }

  nexthdr = ip6h->nexthdr;
  if (nexthdr == IPPROTO_HOPOPTS || nexthdr == IPPROTO_ROUTING ||
      nexthdr == IPPROTO_DSTOPTS) {
    nat64_send_slowpath(ctx, NAT64_SLOWPATH_IPV6_EXT_HDR, 1);
    return XDP_DROP;
  }
  if (nexthdr == IPPROTO_FRAGMENT) {
    nat64_send_slowpath(ctx, NAT64_SLOWPATH_IP_FRAGMENT, 1);
    return XDP_DROP;
  }

  payload_len = bpf_ntohs(ip6h->payload_len);
  ipv4_total_len = payload_len + 20;
  if (ipv4_total_len > cfg->ipv4_mtu) {
    __u32 mtu = (__u32)cfg->ipv4_mtu + 20;

    NAT64_STAT_INC(stats, drop_mtu);
    if (mtu < 1280)
      mtu = 1280;
    return nat64_emit_icmpv6_error(ctx, stats, ICMPV6_PKT_TOOBIG, 0, mtu);
  }

  l4 = (__u8 *)ip6h + sizeof(struct ipv6hdr);
  l4_proto = nexthdr;
  map_proto = nexthdr;

  if (nexthdr == IPPROTO_TCP) {
    if (payload_len < sizeof(struct tcphdr) ||
        l4 + sizeof(struct tcphdr) > data_end) {
      NAT64_STAT_INC(stats, drop_malformed);
      return XDP_DROP;
    }
    tcph = (struct tcphdr *)l4;
    src_port = tcph->source;
    dst_port = tcph->dest;
    tcp_flags = *((__u8 *)tcph + 13);
  } else if (nexthdr == IPPROTO_UDP) {
    if (payload_len < sizeof(struct udphdr) ||
        l4 + sizeof(struct udphdr) > data_end) {
      NAT64_STAT_INC(stats, drop_malformed);
      return XDP_DROP;
    }
    udph = (struct udphdr *)l4;
    /* RFC 7915 section 5.5 / RFC 2460: IPv6 UDP checksum of 0 is invalid. */
    if (udph->check == 0) {
      NAT64_STAT_INC(stats, drop_malformed);
      return XDP_DROP;
    }
    src_port = udph->source;
    dst_port = udph->dest;
  } else if (nexthdr == IPPROTO_ICMPV6) {
    if (payload_len < sizeof(struct icmp6hdr) ||
        l4 + sizeof(struct icmp6hdr) > data_end) {
      NAT64_STAT_INC(stats, drop_malformed);
      return XDP_DROP;
    }
    icmp6 = (struct icmp6hdr *)l4;
    if (icmp6->icmp6_type < ICMPV6_ERRMSG_MAX) {
      nat64_send_slowpath(ctx, NAT64_SLOWPATH_ICMP_ERROR, 1);
      return XDP_DROP;
    }
    if (icmp6->icmp6_type != ICMPV6_ECHO_REQUEST &&
        icmp6->icmp6_type != ICMPV6_ECHO_REPLY) {
      /* NDP and other informational ICMPv6 messages are not translated. */
      return XDP_PASS;
    }
    is_icmp = true;
    src_port = icmp6->icmp6_identifier;
    dst_port = src_port;
  } else {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }

  if (nat64_bib_lookup_or_create_v6(cfg, ip6h->saddr.s6_addr, src_port,
                                    map_proto, &bib, stats) < 0)
    return XDP_DROP;

  if (!is_icmp && (cfg->flags & NAT64_FLAG_HAIRPIN) &&
      nat64_is_pool_addr(dst4, cfg)) {
    if (nat64_hairpin_v6(ctx, cfg, stats, &bib) < 0)
      return XDP_DROP;
    ret = nat64_forward_v6(ctx, cfg);
    if (ret == XDP_TX || ret == XDP_REDIRECT)
      NAT64_STAT_INC(stats, tx_v6);
    return ret;
  }

  sess_dst_port = is_icmp ? bib.port4 : dst_port;
  if (nat64_sess_lookup_or_create_v6(cfg, &bib, ip6h->daddr.s6_addr, dst4,
                                     sess_dst_port, map_proto, tcp_flags,
                                     &sess) < 0) {
    NAT64_STAT_INC(stats, drop_no_session);
    return XDP_DROP;
  }

  v6b = (__u8 *)ip6h;
  tc = (__u8)(((v6b[0] & 0x0f) << 4) | (v6b[1] >> 4));

  if (nat64_rewrite_l4_v6(ctx, cfg, &bib) < 0) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }

  if (bpf_xdp_adjust_head(ctx, 20) != 0) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }

  data = (__u8 *)(long)ctx->data;
  data_end = (__u8 *)(long)ctx->data_end;
  {
    struct ethhdr *eth;
    struct iphdr *iph;

    if (l2->has_vlan) {
      struct nat64_vlan_hdr *vh;

      if (data + 14 + sizeof(struct nat64_vlan_hdr) + sizeof(struct iphdr) >
          data_end) {
        NAT64_STAT_INC(stats, drop_malformed);
        return XDP_DROP;
      }
      eth = (struct ethhdr *)data;
      __builtin_memcpy(eth->h_dest, l2->dst, 6);
      __builtin_memcpy(eth->h_source, l2->src, 6);
      eth->h_proto = bpf_htons(ETH_P_8021Q);
      vh = (struct nat64_vlan_hdr *)(data + 14);
      vh->h_vlan_TCI = l2->vlan_tci;
      vh->h_vlan_encapsulated_proto = bpf_htons(ETH_P_IP);
      iph = (struct iphdr *)(data + 14 + sizeof(struct nat64_vlan_hdr));
    } else {
      if (data + 14 + sizeof(struct iphdr) > data_end) {
        NAT64_STAT_INC(stats, drop_malformed);
        return XDP_DROP;
      }
      eth = (struct ethhdr *)data;
      __builtin_memcpy(eth->h_dest, l2->dst, 6);
      __builtin_memcpy(eth->h_source, l2->src, 6);
      eth->h_proto = bpf_htons(ETH_P_IP);
      iph = (struct iphdr *)(data + 14);
    }

    iph->version = 4;
    iph->ihl = 5;
    iph->tos = (cfg->flags & NAT64_FLAG_COPY_DSCP) ? tc : 0;
    iph->tot_len = bpf_htons(payload_len + 20);
    iph->id = 0;
    iph->frag_off = bpf_htons(0x4000);
    iph->ttl = hop_limit - 1;
    iph->protocol = is_icmp ? IPPROTO_ICMP : l4_proto;
    iph->saddr = bib.addr4;
    iph->daddr = dst4;
    iph->check = 0;
    iph->check = nat64_ipv4_hdr_csum(iph);
  }

  ret = nat64_forward_v4(ctx, cfg);
  if (ret == XDP_TX || ret == XDP_REDIRECT)
    NAT64_STAT_INC(stats, tx_v4);
  return ret;
}

static __noinline __attribute__((unused)) int
nat64_handle_v4(struct xdp_md *ctx, const struct nat64_config *cfg,
                struct nat64_stats *stats, const struct nat64_l2_info *l2)
{
  __u8 *data = (__u8 *)(long)ctx->data;
  __u8 *data_end = (__u8 *)(long)ctx->data_end;
  struct iphdr *iph;
  __u8 *l4;
  __u32 l2_len;
  __u16 tot_len;
  __u16 payload_len;
  __u32 ipv6_total_len;
  __u8 l4_proto;
  __u8 map_proto;
  __u8 tcp_flags = 0;
  bool is_icmp = false;
  __be32 src4;
  __be32 dst4;
  __be16 src_port = 0;
  __be16 dst_port = 0;
  __u8 ttl;
  __u8 tos;
  __u8 src6[16] __attribute__((aligned(4)));
  struct nat64_sess_entry sess;
  struct tcphdr *tcph = NULL;
  struct udphdr *udph = NULL;
  struct nat64_icmphdr *icmph = NULL;
  int ret;

  l2_len = l2->has_vlan ? (14 + sizeof(struct nat64_vlan_hdr)) : 14;
  if (data + l2_len + sizeof(struct iphdr) > data_end) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }
  iph = (struct iphdr *)(data + l2_len);
  if (iph->version != 4 || iph->ihl < 5) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }

  NAT64_STAT_INC(stats, rx_v4);

  if (!nat64_is_pool_addr(iph->daddr, cfg)) {
    NAT64_STAT_INC(stats, pass_non_nat64);
    return XDP_PASS;
  }

  if (iph->frag_off & bpf_htons(0x3FFF)) {
    nat64_send_slowpath(ctx, NAT64_SLOWPATH_IP_FRAGMENT, 0);
    return XDP_DROP;
  }

  ttl = iph->ttl;
  if (ttl <= 1) {
    NAT64_STAT_INC(stats, drop_ttl);
    return XDP_DROP;
  }

  if (iph->ihl > 5) {
    nat64_send_slowpath(ctx, NAT64_SLOWPATH_IPV6_EXT_HDR, 0);
    return XDP_DROP;
  }

  tot_len = bpf_ntohs(iph->tot_len);
  if (tot_len < sizeof(struct iphdr)) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }
  payload_len = tot_len - sizeof(struct iphdr);

  src4 = iph->saddr;
  dst4 = iph->daddr;
  tos = iph->tos;
  l4 = (__u8 *)iph + sizeof(struct iphdr);
  l4_proto = iph->protocol;
  map_proto = l4_proto;

  if (l4_proto == IPPROTO_TCP) {
    if (payload_len < sizeof(struct tcphdr) ||
        l4 + sizeof(struct tcphdr) > data_end) {
      NAT64_STAT_INC(stats, drop_malformed);
      return XDP_DROP;
    }
    tcph = (struct tcphdr *)l4;
    src_port = tcph->source;
    dst_port = tcph->dest;
    tcp_flags = *((__u8 *)tcph + 13);
  } else if (l4_proto == IPPROTO_UDP) {
    if (payload_len < sizeof(struct udphdr) ||
        l4 + sizeof(struct udphdr) > data_end) {
      NAT64_STAT_INC(stats, drop_malformed);
      return XDP_DROP;
    }
    udph = (struct udphdr *)l4;
    if (udph->check == 0) {
      nat64_send_slowpath(ctx, NAT64_SLOWPATH_UDP_ZERO_CSUM, 0);
      return XDP_DROP;
    }
    src_port = udph->source;
    dst_port = udph->dest;
  } else if (l4_proto == IPPROTO_ICMP) {
    __u8 type;

    if (payload_len < sizeof(struct nat64_icmphdr) ||
        l4 + sizeof(struct nat64_icmphdr) > data_end) {
      NAT64_STAT_INC(stats, drop_malformed);
      return XDP_DROP;
    }
    icmph = (struct nat64_icmphdr *)l4;
    type = icmph->type;
    if (type == ICMP_DEST_UNREACH || type == ICMP_TIME_EXCEEDED ||
        type == ICMP_PARAMETERPROB) {
      nat64_send_slowpath(ctx, NAT64_SLOWPATH_ICMP_ERROR, 0);
      return XDP_DROP;
    }
    if (type != ICMP_ECHO && type != ICMP_ECHOREPLY)
      return XDP_PASS;
    is_icmp = true;
    map_proto = IPPROTO_ICMPV6;
    src_port = icmph->un.echo.id;
    dst_port = src_port;
  } else {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }

  if (nat64_sess_lookup_v4(cfg, src4, dst4, src_port, dst_port, map_proto,
                           tcp_flags, &sess, stats) < 0)
    return XDP_DROP;

  ipv6_total_len = (__u32)payload_len + sizeof(struct ipv6hdr);
  if (ipv6_total_len > cfg->ipv6_mtu) {
    NAT64_STAT_INC(stats, drop_mtu);
    return XDP_DROP;
  }

  if (nat64_embed_v4(src4, cfg, src6) < 0) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }

  if (nat64_rewrite_l4_v4(ctx, cfg, &sess) < 0) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }

  if (bpf_xdp_adjust_head(ctx, -20) != 0) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }

  data = (__u8 *)(long)ctx->data;
  data_end = (__u8 *)(long)ctx->data_end;
  {
    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    __u8 *ip6b;
    __u32 vtf = 0x60000000U;

    if (l2->has_vlan) {
      struct nat64_vlan_hdr *vh;

      if (data + 14 + sizeof(struct nat64_vlan_hdr) +
              sizeof(struct ipv6hdr) >
          data_end) {
        NAT64_STAT_INC(stats, drop_malformed);
        return XDP_DROP;
      }
      eth = (struct ethhdr *)data;
      __builtin_memcpy(eth->h_dest, l2->dst, 6);
      __builtin_memcpy(eth->h_source, l2->src, 6);
      eth->h_proto = bpf_htons(ETH_P_8021Q);
      vh = (struct nat64_vlan_hdr *)(data + 14);
      vh->h_vlan_TCI = l2->vlan_tci;
      vh->h_vlan_encapsulated_proto = bpf_htons(ETH_P_IPV6);
      ip6h = (struct ipv6hdr *)(data + 14 + sizeof(struct nat64_vlan_hdr));
    } else {
      if (data + 14 + sizeof(struct ipv6hdr) > data_end) {
        NAT64_STAT_INC(stats, drop_malformed);
        return XDP_DROP;
      }
      eth = (struct ethhdr *)data;
      __builtin_memcpy(eth->h_dest, l2->dst, 6);
      __builtin_memcpy(eth->h_source, l2->src, 6);
      eth->h_proto = bpf_htons(ETH_P_IPV6);
      ip6h = (struct ipv6hdr *)(data + 14);
    }

    if (cfg->flags & NAT64_FLAG_COPY_DSCP)
      vtf |= ((__u32)tos << 20);

    ip6b = (__u8 *)ip6h;
    ip6b[0] = (__u8)(vtf >> 24);
    ip6b[1] = (__u8)(vtf >> 16);
    ip6b[2] = (__u8)(vtf >> 8);
    ip6b[3] = (__u8)vtf;
    ip6h->payload_len = bpf_htons(payload_len);
    ip6h->nexthdr = is_icmp ? IPPROTO_ICMPV6 : l4_proto;
    ip6h->hop_limit = ttl - 1;
    __builtin_memcpy(ip6h->saddr.s6_addr, src6, sizeof(src6));
    __builtin_memcpy(ip6h->daddr.s6_addr, sess.src6, sizeof(sess.src6));
  }

  ret = nat64_forward_v6(ctx, cfg);
  if (ret == XDP_TX || ret == XDP_REDIRECT)
    NAT64_STAT_INC(stats, tx_v6);
  return ret;
}

SEC("xdp")
int xdp_nat64(struct xdp_md *ctx)
{
  __u32 key = 0;
  struct nat64_config *cfg;
  struct nat64_stats *stats;
  struct nat64_l2_info l2;
  __be16 eth_proto;
  __u8 *data = (__u8 *)(long)ctx->data;
  __u8 *data_end = (__u8 *)(long)ctx->data_end;

  cfg = bpf_map_lookup_elem(&nat64_cfg_map, &key);
  if (!cfg)
    return XDP_PASS;
  stats = nat64_get_stats();

  if (nat64_l2_parse(data, data_end, &l2, &eth_proto) != 0) {
    NAT64_STAT_INC(stats, drop_malformed);
    return XDP_DROP;
  }

  if (eth_proto == bpf_htons(ETH_P_IPV6))
    return nat64_handle_v6(ctx, cfg, stats, &l2);
  if (eth_proto == bpf_htons(ETH_P_IP))
    return nat64_handle_v4(ctx, cfg, stats, &l2);

  NAT64_STAT_INC(stats, pass_non_nat64);
  return XDP_PASS;
}

char __license[] SEC("license") = "Dual MIT/GPL";
