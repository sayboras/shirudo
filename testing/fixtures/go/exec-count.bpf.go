// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Counts the execs of each process in an LRU hash map keyed by its PID,
// with who ran the last one, where and when. The element goes when the
// last thread of the process exits, at best: the kernel skips a run of
// the exit hook on a CPU where a preempted task left it running, and the
// element then stays until the map evicts it. A PID reused before then
// takes over its counts, which firstNs, earlier than the process's
// start, shows. The run writes through the element it looked up: when execs of
// new processes evict and reuse that element in between, its writes land
// in another process's entry.
package main

import (
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

type execInfo struct {
	firstNs uint64
	lastNs  uint64
	uidGid  uint64
	execs   uint32
	cpu     uint32
	oldPid  uint32
	tid     uint32
	comm    [bpf.TaskCommLen]byte
}

type execMap struct {
	type_       *[bpf.MapTypeLRUHash]int32
	max_entries *[4096]int32
	key         *uint32
	value       *execInfo
}

//go:section .maps
//go:linkname execs execs
var execs execMap

// Two results come back in two registers. The build types the function
// so that the verifier reads both: a load of this program shows it.
//
//go:noinline
func currentIDs() (tgid, tid uint32) {
	id := bpf.GetCurrentPidTgid()
	return uint32(id >> 32), uint32(id)
}

func lookup(tgid *uint32) *execInfo {
	return (*execInfo)(bpf.MapLookupElem(unsafe.Pointer(&execs), unsafe.Pointer(tgid)))
}

//go:section tp_btf/sched_process_exec
//export count_exec
func countExec(ctx unsafe.Pointer) int32 {
	tgid, tid := currentIDs()
	now := bpf.KtimeGetBootNs()
	info := lookup(&tgid)
	if info == nil {
		fresh := execInfo{firstNs: now}
		ret := bpf.MapUpdateElem(unsafe.Pointer(&execs), unsafe.Pointer(&tgid),
			unsafe.Pointer(&fresh), bpf.NoExist)
		if ret != 0 && ret != -bpf.EEXIST {
			return 0
		}
		info = lookup(&tgid)
		if info == nil {
			return 0
		}
	}
	bpf.FetchAddUint32(&info.execs, 1)
	info.lastNs = now
	info.uidGid = bpf.GetCurrentUidGid()
	info.cpu = bpf.GetSmpProcessorID()
	info.oldPid = uint32(bpf.Arg(ctx, 1))
	info.tid = tid
	bpf.GetCurrentComm(&info.comm)
	return 0
}

// sched_process_exit runs for every thread that exits. Its second
// argument, group_dead, is true for the last thread of the process,
// which need not be the thread group leader.
//
//go:section tp_btf/sched_process_exit
//export forget_exit
func forgetExit(ctx unsafe.Pointer) int32 {
	if uint8(bpf.Arg(ctx, 1)) == 0 {
		return 0
	}
	tgid := uint32(bpf.GetCurrentPidTgid() >> 32)
	bpf.MapDeleteElem(unsafe.Pointer(&execs), unsafe.Pointer(&tgid))
	return 0
}

func main() {}
