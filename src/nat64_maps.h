#ifndef NAT64_MAPS_H
#define NAT64_MAPS_H

#include <linux/bpf.h>
#include <linux/types.h>

#include <bpf/bpf_helpers.h>

#include "nat64_common.h"

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, struct nat64_config);
  __uint(max_entries, 1);
} nat64_cfg_map SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct nat64_bib_v6_key);
  __type(value, struct nat64_bib_entry);
  __uint(max_entries, NAT64_MAX_BIB_ENTRIES);
} nat64_bib_v6 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct nat64_bib_v4_key);
  __type(value, struct nat64_bib_entry);
  __uint(max_entries, NAT64_MAX_BIB_ENTRIES);
} nat64_bib_v4 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct nat64_sess_v6_key);
  __type(value, struct nat64_sess_entry);
  __uint(max_entries, NAT64_MAX_SESSION_ENTRIES);
} nat64_sess_v6 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct nat64_sess_v4_key);
  __type(value, struct nat64_sess_entry);
  __uint(max_entries, NAT64_MAX_SESSION_ENTRIES);
} nat64_sess_v4 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct nat64_stats);
  __uint(max_entries, 1);
} nat64_stats_map SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, NAT64_RINGBUF_SIZE);
} nat64_slowpath_rb SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, __u32);
  __uint(max_entries, 1);
} nat64_port_cursor SEC(".maps");

#endif /* NAT64_MAPS_H */
