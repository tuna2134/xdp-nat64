#ifndef NAT64_RFC6052_H
#define NAT64_RFC6052_H

#include <linux/types.h>
#include <stdbool.h>

#include <bpf/bpf_helpers.h>

#include "nat64_common.h"

/*
 * RFC 6052 section 2.2 IPv4-embedded IPv6 address layouts (byte offsets):
 *
 *   /32: prefix[0..3]  v4 at 4,5,6,7       u at 8
 *   /40: prefix[0..4]  v4 at 5,6,7,9       u at 8
 *   /48: prefix[0..5]  v4 at 6,7,9,10      u at 8
 *   /56: prefix[0..6]  v4 at 7,9,10,11     u at 8
 *   /64: prefix[0..7]  v4 at 9,10,11,12    u at 8
 *   /96: prefix[0..11] v4 at 12,13,14,15
 */

static __always_inline bool nat64_match_prefix(const __u8 addr6[16],
                                               const struct nat64_config *cfg)
{
  __u8 prefix_len = cfg->prefix_len;
  __u32 prefix_bytes;
  __u32 i;

  switch (prefix_len) {
  case 32:
    prefix_bytes = 4;
    break;
  case 40:
    prefix_bytes = 5;
    break;
  case 48:
    prefix_bytes = 6;
    break;
  case 56:
    prefix_bytes = 7;
    break;
  case 64:
    prefix_bytes = 8;
    break;
  case 96:
    prefix_bytes = 12;
    break;
  default:
    return false;
  }

  /* Boundary is a compile-time constant after inlining/unrolling. */
  for (i = 0; i < 12; i++) {
    if (i >= prefix_bytes)
      break;
    if (addr6[i] != cfg->prefix[i])
      return false;
  }

  /* RFC 6052 section 2.2: the u octet (byte 8) must be zero when not /96. */
  if (prefix_len != 96 && addr6[8] != 0)
    return false;

  return true;
}

static __always_inline int nat64_extract_v4(const __u8 addr6[16],
                                            __u8 prefix_len, __be32 *out_v4)
{
  __u8 v4[4];

  if (!out_v4)
    return -1;

  switch (prefix_len) {
  case 32:
    v4[0] = addr6[4];
    v4[1] = addr6[5];
    v4[2] = addr6[6];
    v4[3] = addr6[7];
    break;
  case 40:
    v4[0] = addr6[5];
    v4[1] = addr6[6];
    v4[2] = addr6[7];
    v4[3] = addr6[9];
    break;
  case 48:
    v4[0] = addr6[6];
    v4[1] = addr6[7];
    v4[2] = addr6[9];
    v4[3] = addr6[10];
    break;
  case 56:
    v4[0] = addr6[7];
    v4[1] = addr6[9];
    v4[2] = addr6[10];
    v4[3] = addr6[11];
    break;
  case 64:
    v4[0] = addr6[9];
    v4[1] = addr6[10];
    v4[2] = addr6[11];
    v4[3] = addr6[12];
    break;
  case 96:
    v4[0] = addr6[12];
    v4[1] = addr6[13];
    v4[2] = addr6[14];
    v4[3] = addr6[15];
    break;
  default:
    return -1;
  }

  __builtin_memcpy(out_v4, v4, sizeof(v4));
  return 0;
}

static __always_inline int nat64_embed_v4(__be32 addr4,
                                          const struct nat64_config *cfg,
                                          __u8 out_addr6[16])
{
  __u8 v4[4];

  if (!out_addr6)
    return -1;

  __builtin_memcpy(v4, &addr4, sizeof(v4));
  __builtin_memset(out_addr6, 0, 16);

  switch (cfg->prefix_len) {
  case 32:
    __builtin_memcpy(out_addr6, cfg->prefix, 4);
    out_addr6[4] = v4[0];
    out_addr6[5] = v4[1];
    out_addr6[6] = v4[2];
    out_addr6[7] = v4[3];
    break;
  case 40:
    __builtin_memcpy(out_addr6, cfg->prefix, 5);
    out_addr6[5] = v4[0];
    out_addr6[6] = v4[1];
    out_addr6[7] = v4[2];
    out_addr6[9] = v4[3];
    break;
  case 48:
    __builtin_memcpy(out_addr6, cfg->prefix, 6);
    out_addr6[6] = v4[0];
    out_addr6[7] = v4[1];
    out_addr6[9] = v4[2];
    out_addr6[10] = v4[3];
    break;
  case 56:
    __builtin_memcpy(out_addr6, cfg->prefix, 7);
    out_addr6[7] = v4[0];
    out_addr6[9] = v4[1];
    out_addr6[10] = v4[2];
    out_addr6[11] = v4[3];
    break;
  case 64:
    __builtin_memcpy(out_addr6, cfg->prefix, 8);
    out_addr6[9] = v4[0];
    out_addr6[10] = v4[1];
    out_addr6[11] = v4[2];
    out_addr6[12] = v4[3];
    break;
  case 96:
    __builtin_memcpy(out_addr6, cfg->prefix, 12);
    out_addr6[12] = v4[0];
    out_addr6[13] = v4[1];
    out_addr6[14] = v4[2];
    out_addr6[15] = v4[3];
    break;
  default:
    return -1;
  }

  return 0;
}

static __always_inline bool nat64_is_pool_addr(__be32 addr4,
                                               const struct nat64_config *cfg)
{
  __u32 count = cfg->pool_count;
  __u32 i;

  if (count > NAT64_MAX_POOL_ADDRS)
    count = NAT64_MAX_POOL_ADDRS;

  for (i = 0; i < NAT64_MAX_POOL_ADDRS; i++) {
    if (i >= count)
      break;
    if (cfg->pool_addrs[i] == addr4)
      return true;
  }

  return false;
}

#endif /* NAT64_RFC6052_H */
