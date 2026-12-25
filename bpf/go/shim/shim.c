// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

/*
 * C half of the Go BPF library: the license of every Go upatch, and a
 * function for each extern the Go side declares. Each is always_inline
 * and inlines into the Go program, so the object keeps no function of
 * this file.
 */

#define BPF_NO_KFUNC_PROTOTYPES
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#if !defined(__BPF_FEATURE_ADDR_SPACE_CAST)
#error "BPF arena access requires clang address-space cast support"
#endif

#define SHIM		__attribute__((always_inline))
#define __arena		__attribute__((address_space(1))) \
			__attribute__((btf_type_tag("arena")))
#define NUMA_NO_NODE	(-1)

char _license[] SEC("license") = "Dual BSD/GPL";

void __arena *bpf_arena_alloc_pages(void *map, void __arena *addr,
				    __u32 page_cnt, int node_id,
				    __u64 flags) __ksym __weak;

/*
 * The verifier lets a program reach arena memory only when the program
 * loads the address of the arena map. The empty asm keeps that load in
 * every program that touches the arena.
 */
static __always_inline void arena_use(void *map)
{
	asm volatile("" : : "r"(map));
}

SHIM __u64 __shirudo_go_ktime_get_ns(void)
{
	return bpf_ktime_get_ns();
}

SHIM __u64 __shirudo_go_ktime_get_boot_ns(void)
{
	return bpf_ktime_get_boot_ns();
}

SHIM __u64 __shirudo_go_get_current_pid_tgid(void)
{
	return bpf_get_current_pid_tgid();
}

SHIM __u64 __shirudo_go_get_current_uid_gid(void)
{
	return bpf_get_current_uid_gid();
}

SHIM __u32 __shirudo_go_get_smp_processor_id(void)
{
	return bpf_get_smp_processor_id();
}

SHIM long __shirudo_go_get_current_comm(void *buf, __u32 size)
{
	return bpf_get_current_comm(buf, size);
}

SHIM long __shirudo_go_probe_read_kernel(void *dst, __u32 size,
					 const void *src)
{
	return bpf_probe_read_kernel(dst, size, src);
}

SHIM long __shirudo_go_probe_read_kernel_str(void *dst, __u32 size,
					     const void *src)
{
	return bpf_probe_read_kernel_str(dst, size, src);
}

SHIM long __shirudo_go_probe_read_user(void *dst, __u32 size, __u64 src)
{
	return bpf_probe_read_user(dst, size, (const void *)src);
}

SHIM long __shirudo_go_probe_read_user_str(void *dst, __u32 size, __u64 src)
{
	return bpf_probe_read_user_str(dst, size, (const void *)src);
}

SHIM void *__shirudo_go_map_lookup_elem(void *map, const void *key)
{
	return bpf_map_lookup_elem(map, key);
}

SHIM long __shirudo_go_map_update_elem(void *map, const void *key,
				       const void *value, __u64 flags)
{
	return bpf_map_update_elem(map, key, value, flags);
}

SHIM long __shirudo_go_map_delete_elem(void *map, const void *key)
{
	return bpf_map_delete_elem(map, key);
}

SHIM __u64 __shirudo_go_fetch_add_u64(__u64 *p, __u64 delta)
{
	return __sync_fetch_and_add(p, delta);
}

SHIM __u32 __shirudo_go_fetch_add_u32(__u32 *p, __u32 delta)
{
	return __sync_fetch_and_add(p, delta);
}

SHIM __u64 __shirudo_go_load_acquire_u64(const __u64 *p)
{
	return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

SHIM __u32 __shirudo_go_load_acquire_u32(const __u32 *p)
{
	return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

SHIM void __shirudo_go_store_release_u64(__u64 *p, __u64 v)
{
	__atomic_store_n(p, v, __ATOMIC_RELEASE);
}

SHIM void __shirudo_go_store_release_u32(__u32 *p, __u32 v)
{
	__atomic_store_n(p, v, __ATOMIC_RELEASE);
}

SHIM __u64 __shirudo_go_arena_alloc_pages(void *map, __u32 pages)
{
	return (__u64)bpf_arena_alloc_pages(map, NULL, pages, NUMA_NO_NODE, 0);
}

SHIM __u64 __shirudo_go_arena_load_u64(void *map, __u64 addr)
{
	arena_use(map);
	return *(volatile __u64 __arena *)addr;
}

SHIM __u32 __shirudo_go_arena_load_u32(void *map, __u64 addr)
{
	arena_use(map);
	return *(volatile __u32 __arena *)addr;
}

SHIM void __shirudo_go_arena_store_u64(void *map, __u64 addr, __u64 v)
{
	arena_use(map);
	*(volatile __u64 __arena *)addr = v;
}

SHIM void __shirudo_go_arena_store_u32(void *map, __u64 addr, __u32 v)
{
	arena_use(map);
	*(volatile __u32 __arena *)addr = v;
}

SHIM __u64 __shirudo_go_arena_load_acquire_u64(void *map, __u64 addr)
{
	arena_use(map);
	return __atomic_load_n((__u64 __arena *)addr, __ATOMIC_ACQUIRE);
}

SHIM void __shirudo_go_arena_store_release_u64(void *map, __u64 addr, __u64 v)
{
	arena_use(map);
	__atomic_store_n((__u64 __arena *)addr, v, __ATOMIC_RELEASE);
}

SHIM __u64 __shirudo_go_arena_swap_u64(void *map, __u64 addr, __u64 v)
{
	arena_use(map);
	return __atomic_exchange_n((__u64 __arena *)addr, v, __ATOMIC_SEQ_CST);
}

SHIM __u64 __shirudo_go_arena_fetch_add_u64(void *map, __u64 addr, __u64 delta)
{
	arena_use(map);
	return __sync_fetch_and_add((__u64 __arena *)addr, delta);
}

SHIM __u32 __shirudo_go_arena_fetch_add_u32(void *map, __u64 addr, __u32 delta)
{
	arena_use(map);
	return __sync_fetch_and_add((__u32 __arena *)addr, delta);
}
