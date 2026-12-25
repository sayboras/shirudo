// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Copies what the kernel's hooks point to: the file name and the open
// flags of each process's last open, from user and kernel memory, and the
// device name of the last mount.
package main

import (
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

const nameLen = 128

// struct open_how of include/uapi/linux/openat2.h.
type openHow struct {
	flags   uint64
	mode    uint64
	resolve uint64
}

type openRec struct {
	ns     uint64
	how    openHow
	prefix uint64
	length int64
	name   [nameLen]byte
}

type openMap struct {
	type_       *[bpf.MapTypeLRUHash]int32
	max_entries *[1024]int32
	key         *uint32
	value       *openRec
}

//go:section .maps
//go:linkname opens last_open
var opens openMap

type mountMap struct {
	type_       *[bpf.MapTypeArray]int32
	max_entries *[1]int32
	key         *uint32
	value       *[64]byte
}

//go:section .maps
//go:linkname mounts last_mount
var mounts mountMap

// long do_sys_openat2(int dfd, const char __user *filename,
// struct open_how *how)
//
//go:section fentry/do_sys_openat2
//export see_open
func seeOpen(ctx unsafe.Pointer) int32 {
	var r openRec
	filename := uintptr(bpf.Arg(ctx, 1))
	r.ns = bpf.KtimeGetNs()
	bpf.ProbeReadKernel(unsafe.Pointer(&r.how), uint32(unsafe.Sizeof(r.how)), bpf.ArgPointer(ctx, 2))
	// The name is read once: a second read of user memory, which another
	// thread may rewrite in between, need not give the same bytes.
	r.length = bpf.ProbeReadUserStr(unsafe.Pointer(&r.name), nameLen, filename)
	r.prefix = *(*uint64)(unsafe.Pointer(&r.name))
	tgid := uint32(bpf.GetCurrentPidTgid() >> 32)
	bpf.MapUpdateElem(unsafe.Pointer(&opens), unsafe.Pointer(&tgid), unsafe.Pointer(&r), bpf.Any)
	return 0
}

// int sb_mount(const char *dev_name, const struct path *path,
// const char *type, unsigned long flags, void *data)
//
// The update copies without a lock, so mounts on two CPUs at once can
// leave a name that mixes the bytes of both.
//
//go:section lsm/sb_mount
//export see_mount
func seeMount(ctx unsafe.Pointer) int32 {
	var dev [64]byte
	key := uint32(0)
	if bpf.ProbeReadKernelStr(unsafe.Pointer(&dev), uint32(len(dev)), bpf.ArgPointer(ctx, 0)) > 0 {
		bpf.MapUpdateElem(unsafe.Pointer(&mounts), unsafe.Pointer(&key), unsafe.Pointer(&dev), bpf.Any)
	}
	return int32(bpf.Arg(ctx, 5))
}

func main() {}
