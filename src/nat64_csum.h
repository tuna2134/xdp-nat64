#ifndef NAT64_CSUM_H
#define NAT64_CSUM_H

#include <linux/bpf.h>
#include <linux/types.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <stdbool.h>
#include <stddef.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "nat64_common.h"

/*
 * One's complement addition with end-around carry. Kept as a helper so that
 * intermediate 32-bit sums from bpf_csum_diff() never lose a carry.
 */
static __always_inline __wsum nat64_csum_add(__wsum csum, __wsum addend)
{
  __u32 res = (__u32)csum + (__u32)addend;
  res += (res < (__u32)csum);
  return (__wsum)res;
}

static __always_inline __sum16 nat64_csum_fold(__wsum csum)
{
  __u32 sum = (__u32)csum;

  sum = (sum & 0xffff) + (sum >> 16);
  sum = (sum & 0xffff) + (sum >> 16);
  return (__sum16)~sum;
}

/* Apply a bpf_csum_diff() result to an existing folded checksum. */
static __always_inline void nat64_csum_apply_diff(__sum16 *sum, __wsum diff,
                                                   bool is_udp)
{
  __wsum csum = nat64_csum_add(diff, ~(__wsum)(*sum));
  __sum16 folded = nat64_csum_fold(csum);

  /* UDP checksum 0x0000 means "no checksum"; zero is represented as 0xffff. */
  if (is_udp && folded == 0)
    folded = (__sum16)0xffff;

  *sum = folded;
}

static __always_inline __sum16 nat64_ipv4_hdr_csum(struct iphdr *iph)
{
  struct iphdr tmp;
  __wsum csum;

  __builtin_memcpy(&tmp, iph, sizeof(tmp));
  tmp.check = 0;
  csum = (__wsum)bpf_csum_diff(NULL, 0, (__be32 *)&tmp, sizeof(tmp), 0);
  return nat64_csum_fold(csum);
}

static __always_inline void nat64_csum_replace_u32(__sum16 *sum, __be32 old_val,
                                                   __be32 new_val, bool is_udp)
{
  __wsum diff;

  diff = (__wsum)bpf_csum_diff(&old_val, sizeof(old_val), &new_val,
                               sizeof(new_val), 0);
  nat64_csum_apply_diff(sum, diff, is_udp);
}

static __always_inline void nat64_csum_replace_u16(__sum16 *sum, __be16 old_val,
                                                   __be16 new_val, bool is_udp)
{
  __be32 old32 = (__be32)(__u32)old_val;
  __be32 new32 = (__be32)(__u32)new_val;
  __wsum diff;

  diff = (__wsum)bpf_csum_diff(&old32, sizeof(old32), &new32, sizeof(new32), 0);
  nat64_csum_apply_diff(sum, diff, is_udp);
}

static __always_inline __wsum nat64_csum_ports_diff(__wsum diff,
                                                     __be16 old_sport,
                                                     __be16 new_sport,
                                                     __be16 old_dport,
                                                     __be16 new_dport)
{
  __be32 old_s = (__be32)(__u32)old_sport;
  __be32 new_s = (__be32)(__u32)new_sport;
  __be32 old_d = (__be32)(__u32)old_dport;
  __be32 new_d = (__be32)(__u32)new_dport;

  diff = (__wsum)bpf_csum_diff(&old_s, sizeof(old_s), &new_s, sizeof(new_s),
                               diff);
  diff = (__wsum)bpf_csum_diff(&old_d, sizeof(old_d), &new_d, sizeof(new_d),
                               diff);
  return diff;
}

static __always_inline void nat64_l4_csum_6to4(
    __sum16 *sum, const __u8 src6[16], const __u8 dst6[16], __be32 src4,
    __be32 dst4, __be16 old_sport, __be16 new_sport, __be16 old_dport,
    __be16 new_dport, bool is_udp)
{
  __be32 s6[4];
  __be32 d6[4];
  __wsum diff;

  __builtin_memcpy(s6, src6, sizeof(s6));
  __builtin_memcpy(d6, dst6, sizeof(d6));

  /* Remove IPv6 pseudo-header addresses, add IPv4 pseudo-header addresses. */
  diff = (__wsum)bpf_csum_diff(s6, sizeof(s6), &src4, sizeof(src4), 0);
  diff = (__wsum)bpf_csum_diff(d6, sizeof(d6), &dst4, sizeof(dst4), diff);

  diff = nat64_csum_ports_diff(diff, old_sport, new_sport, old_dport,
                               new_dport);
  nat64_csum_apply_diff(sum, diff, is_udp);
}

static __always_inline void nat64_l4_csum_4to6(
    __sum16 *sum, __be32 src4, __be32 dst4, const __u8 src6[16],
    const __u8 dst6[16], __be16 old_sport, __be16 new_sport, __be16 old_dport,
    __be16 new_dport, bool is_udp)
{
  __be32 s6[4];
  __be32 d6[4];
  __wsum diff;

  __builtin_memcpy(s6, src6, sizeof(s6));
  __builtin_memcpy(d6, dst6, sizeof(d6));

  /* Remove IPv4 pseudo-header addresses, add IPv6 pseudo-header addresses. */
  diff = (__wsum)bpf_csum_diff(&src4, sizeof(src4), s6, sizeof(s6), 0);
  diff = (__wsum)bpf_csum_diff(&dst4, sizeof(dst4), d6, sizeof(d6), diff);

  diff = nat64_csum_ports_diff(diff, old_sport, new_sport, old_dport,
                               new_dport);
  nat64_csum_apply_diff(sum, diff, is_udp);
}

static __always_inline __wsum nat64_csum_icmp_type_code_diff(
    __wsum diff, __u8 old_type, __u8 old_code, __u8 new_type, __u8 new_code)
{
  __u8 old_tc[4] __attribute__((aligned(4))) = {old_type, old_code, 0, 0};
  __u8 new_tc[4] __attribute__((aligned(4))) = {new_type, new_code, 0, 0};

  return (__wsum)bpf_csum_diff((__be32 *)old_tc, sizeof(old_tc),
                               (__be32 *)new_tc, sizeof(new_tc), diff);
}

static __always_inline __wsum nat64_csum_icmp_id_diff(__wsum diff,
                                                       __be16 old_id,
                                                       __be16 new_id)
{
  __be32 old_w = (__be32)(__u32)old_id;
  __be32 new_w = (__be32)(__u32)new_id;

  return (__wsum)bpf_csum_diff(&old_w, sizeof(old_w), &new_w, sizeof(new_w),
                               diff);
}

static __always_inline void nat64_icmp6_to_icmp4_csum(
    __sum16 *sum, const __u8 src6[16], const __u8 dst6[16], __u32 icmp_len,
    __u8 old_type, __u8 old_code, __u8 new_type, __u8 new_code,
    __be16 old_id, __be16 new_id)
{
  __be32 s6[4];
  __be32 d6[4];
  __be32 len_be = (__be32)bpf_htonl(icmp_len);
  __be32 proto_be = (__be32)bpf_htonl(IPPROTO_ICMPV6);
  __wsum diff;

  __builtin_memcpy(s6, src6, sizeof(s6));
  __builtin_memcpy(d6, dst6, sizeof(d6));

  /* Remove the ICMPv6 pseudo-header contribution. */
  diff = (__wsum)bpf_csum_diff(s6, sizeof(s6), NULL, 0, 0);
  diff = (__wsum)bpf_csum_diff(d6, sizeof(d6), NULL, 0, diff);
  diff = (__wsum)bpf_csum_diff(&len_be, sizeof(len_be), NULL, 0, diff);
  diff = (__wsum)bpf_csum_diff(&proto_be, sizeof(proto_be), NULL, 0, diff);

  diff = nat64_csum_icmp_type_code_diff(diff, old_type, old_code, new_type,
                                        new_code);
  diff = nat64_csum_icmp_id_diff(diff, old_id, new_id);
  nat64_csum_apply_diff(sum, diff, false);
}

static __always_inline void nat64_icmp4_to_icmp6_csum(
    __sum16 *sum, const __u8 src6[16], const __u8 dst6[16], __u32 icmp_len,
    __u8 old_type, __u8 old_code, __u8 new_type, __u8 new_code,
    __be16 old_id, __be16 new_id)
{
  __be32 s6[4];
  __be32 d6[4];
  __be32 len_be = (__be32)bpf_htonl(icmp_len);
  __be32 proto_be = (__be32)bpf_htonl(IPPROTO_ICMPV6);
  __wsum diff;

  __builtin_memcpy(s6, src6, sizeof(s6));
  __builtin_memcpy(d6, dst6, sizeof(d6));

  /* Add the ICMPv6 pseudo-header contribution. */
  diff = (__wsum)bpf_csum_diff(NULL, 0, s6, sizeof(s6), 0);
  diff = (__wsum)bpf_csum_diff(NULL, 0, d6, sizeof(d6), diff);
  diff = (__wsum)bpf_csum_diff(NULL, 0, &len_be, sizeof(len_be), diff);
  diff = (__wsum)bpf_csum_diff(NULL, 0, &proto_be, sizeof(proto_be), diff);

  diff = nat64_csum_icmp_type_code_diff(diff, old_type, old_code, new_type,
                                        new_code);
  diff = nat64_csum_icmp_id_diff(diff, old_id, new_id);
  nat64_csum_apply_diff(sum, diff, false);
}

#endif /* NAT64_CSUM_H */
