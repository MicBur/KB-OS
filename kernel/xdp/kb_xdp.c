// SPDX-License-Identifier: GPL-2.0 OR MIT
// KB Shield Kernel-Space eBPF/XDP Wire-Speed Packet Drop & Allowlist Filter

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

enum kb_stat_idx {
    STAT_RX_TOTAL = 0,
    STAT_XDP_PASS_ALLOW = 1,
    STAT_XDP_DROP_BLOCKED = 2,
    STAT_XDP_PASS_DEFAULT = 3,
    STAT_MAX = 4,
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);   // IPv4 address in network byte order
    __type(value, __u8);  // 1 = allowlisted
} allow_ipv4_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 131072);
    __type(key, __u32);   // IPv4 address in network byte order
    __type(value, __u64); // Ban timestamp / metadata
} blocked_ipv4_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats_map SEC(".maps");

static __always_inline void inc_stat(__u32 idx)
{
    __u64 *cnt = bpf_map_lookup_elem(&stats_map, &idx);
    if (cnt) {
        __sync_fetch_and_add(cnt, 1);
    }
}

SEC("xdp")
int kb_xdp_filter(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    inc_stat(STAT_RX_TOTAL);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }

    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        inc_stat(STAT_XDP_PASS_DEFAULT);
        return XDP_PASS;
    }

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) {
        return XDP_PASS;
    }

    __u32 src_ip = iph->saddr;

    // Guardrail: never drop allowlisted management/gateway IPs
    __u8 *allowed = bpf_map_lookup_elem(&allow_ipv4_map, &src_ip);
    if (allowed && *allowed) {
        inc_stat(STAT_XDP_PASS_ALLOW);
        return XDP_PASS;
    }

    // Drop confirmed attackers directly at NIC RX ring before sk_buff allocation
    __u64 *blocked = bpf_map_lookup_elem(&blocked_ipv4_map, &src_ip);
    if (blocked) {
        inc_stat(STAT_XDP_DROP_BLOCKED);
        return XDP_DROP;
    }

    inc_stat(STAT_XDP_PASS_DEFAULT);
    return XDP_PASS;
}

char _license[] SEC("license") = "Dual MIT/GPL";
