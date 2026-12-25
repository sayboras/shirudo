// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Records of exec kept in the BPF arena recs and rendered by its
// serializer, double-buffered as upatches/kernel-obs/obs_table.h is: the
// test-run program allocates two tables, a tp_btf hook appends to the
// active one, and shirudo_serialize__recs, unless the read peeks, points
// the hooks at the other table, renders the one they left and empties it.
package main

import (
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

const nrRecs = 64

// A record is published by its ts: a hook that takes its index stores 0
// there first, as obs_table.h clears an entry's used, and stores the time
// last with release ordering. A record whose ts is 0 is one a hook has
// not finished.
type rec struct {
	ts  uint64
	pid uint32
	cpu uint32
}

// count is the number of hook runs that took an index into recs; the
// runs past nrRecs found the table full.
type table struct {
	count uint64
	recs  [nrRecs]rec
}

const (
	pageSize  = 4096
	tableSize = unsafe.Sizeof(table{})
	offCount  = unsafe.Offsetof(table{}.count)
	offRecs   = unsafe.Offsetof(table{}.recs)
	recSize   = unsafe.Sizeof(rec{})
	offTs     = unsafe.Offsetof(rec{}.ts)
	offPid    = unsafe.Offsetof(rec{}.pid)
	offCPU    = unsafe.Offsetof(rec{}.cpu)
	// The header of the rendered records: their number, the runs that
	// found the table full and the records lost, 32 bits each, and 32
	// bits of padding.
	headerSize = 16
)

// Both tables fit in the one page shirudo_test__arena allocates; the
// constant overflows and the build fails when they do not.
const _ = pageSize - 2*tableSize

type arenaMap struct {
	type_       *[bpf.MapTypeArena]int32
	map_flags   *[bpf.FMmapable]int32
	max_entries *[1]int32
	map_extra   *[bpf.ArenaMapExtra]byte
}

//go:section .maps
//go:linkname arena recs
var arena arenaMap

type serMap struct {
	type_       *[bpf.MapTypeArray]int32
	max_entries *[1]int32
	key         *uint32
	value       *bpf.SerialChunk
}

//go:section .maps
//go:linkname ser shirudo_ser
var ser serMap

type countMap struct {
	type_       *[bpf.MapTypeArray]int32
	max_entries *[1]int32
	key         *uint32
	value       *uint64
}

// The number of hook runs.
//
//go:section .maps
//go:linkname runs recs_runs
var runs countMap

// The arena address of the table the hooks append to, 0 until
// shirudo_test__arena runs.
//
//go:linkname activeAddr recs_active
var activeAddr uint64

// The arena address of the other table, which only the serializer uses.
//
//go:linkname drainAddr recs_drain
var drainAddr uint64

// What the last drain found after it rendered, and the switch of this
// drain: lost counts runs that took an index for a record no drain
// rendered, full the runs that found their table full. The next drain
// reports them. Only the serializer uses them.
//
//go:linkname lost recs_lost
var lost uint64

//go:linkname full recs_full
var full uint64

func tableAt(addr uint64) bpf.Arena {
	return bpf.NewArena(unsafe.Pointer(&arena), uintptr(addr), tableSize)
}

//go:section syscall
//export shirudo_test__arena
func shirudoTestArena(ctx unsafe.Pointer) int32 {
	if bpf.LoadAcquireUint64(&activeAddr) != 0 {
		return 0
	}
	// The kernel hands out arena pages zeroed: both tables start empty.
	addr := bpf.ArenaAllocPages(unsafe.Pointer(&arena), 1)
	if addr == 0 {
		return -bpf.ENOMEM
	}
	drainAddr = uint64(addr) + uint64(tableSize)
	bpf.StoreReleaseUint64(&activeAddr, uint64(addr))
	return 0
}

//go:section tp_btf/sched_process_exec
//export record_exec
func recordExec(ctx unsafe.Pointer) int32 {
	key := uint32(0)
	if n := (*uint64)(bpf.MapLookupElem(unsafe.Pointer(&runs), unsafe.Pointer(&key))); n != nil {
		bpf.FetchAddUint64(n, 1)
	}
	addr := bpf.LoadAcquireUint64(&activeAddr)
	if addr == 0 {
		return 0
	}
	t := tableAt(addr)
	i, ok := t.FetchAddUint64(offCount, 1)
	if !ok || i >= nrRecs {
		return 0
	}
	off := offRecs + uintptr(i)*recSize
	t.StoreUint64(off+offTs, 0)
	t.StoreUint32(off+offPid, uint32(bpf.GetCurrentPidTgid()>>32))
	t.StoreUint32(off+offCPU, bpf.GetSmpProcessorID())
	t.StoreReleaseUint64(off+offTs, bpf.KtimeGetBootNs())
	return 0
}

// recorded returns how many records count runs that took an index wrote:
// the runs past nrRecs found the table full.
func recorded(count uint64) uint64 {
	if count > nrRecs {
		return nrRecs
	}
	return count
}

// account adds the runs that took an index in a table between two reads
// of its count, before and after, to lost and full.
func account(before, after uint64) {
	l := recorded(after) - recorded(before)
	lost += l
	full += after - before - l
}

func sat32(v uint64) uint32 {
	if v > 0xffffffff {
		return 0xffffffff
	}
	return uint32(v)
}

// unpublish sets the ts of the first n records of t to 0.
func unpublish(t bpf.Arena, n uint64) {
	for i := uintptr(0); i < uintptr(n); i++ {
		t.StoreUint64(offRecs+i*recSize+offTs, 0)
	}
}

// flip points the hooks at the table the last drain emptied and returns
// the table they leave. A hook that read the old address before the
// switch still writes into the table it leaves, which the drain expects.
// The indices taken in the emptied table since then belong to hooks that
// read its address before the switch before, and their records are lost.
// A hook that took its index before the last drain and publishes after
// it leaves a record in a table whose count is 0, so flip unpublishes
// every record of the spare, not the count's. A hook delayed across two
// drains still writes over a record a later run published at its index,
// and the next drain can render a mix of the two. The drain waits for no
// running hook, so an interrupt or a descheduled vCPU can make that
// delay; preemptible RCU makes it longer and more likely.
//
// The serializer runs are not concurrent: shirudo runs one at a time, and
// two that interleaved would make both tables one.
func flip(active uint64) bpf.Arena {
	spare := tableAt(drainAddr)
	late, _ := spare.SwapUint64(offCount, 0)
	account(0, late)
	unpublish(spare, nrRecs)
	bpf.StoreReleaseUint64(&activeAddr, drainAddr)
	drainAddr = active
	return tableAt(active)
}

// render writes the header and then the published records of t, a word
// at a time, into the chunk's payload, and returns the bytes it wrote. A
// record whose hook took an index but has not published it yet is left
// out; a drain, which empties the table after it, counts it as lost.
func render(t bpf.Arena, count uint64, drain bool, ch *bpf.SerialChunk) uint32 {
	n := recorded(count)
	data := unsafe.Pointer(&ch.Data)
	var j, unpublished uintptr
	for i := uintptr(0); i < uintptr(n); i++ {
		off := offRecs + i*recSize
		ts, _ := t.LoadAcquireUint64(off + offTs)
		if ts == 0 {
			unpublished++
			continue
		}
		pidCPU, _ := t.LoadUint64(off + offPid)
		dst := unsafe.Add(data, headerSize+j*recSize)
		*(*uint64)(dst) = ts
		*(*uint64)(unsafe.Add(dst, 8)) = pidCPU
		j++
	}
	*(*uint32)(data) = uint32(j)
	*(*uint32)(unsafe.Add(data, 4)) = sat32(count - n + full)
	if !drain {
		unpublished = 0
	}
	*(*uint32)(unsafe.Add(data, 8)) = sat32(lost + uint64(unpublished))
	*(*uint32)(unsafe.Add(data, 12)) = 0
	return uint32(headerSize + j*recSize)
}

// empty resets the count of t, which render read as count, and
// unpublishes its records. A hook that took an index between the two
// lost its record. One that takes an index after the swap writes into
// the emptied table, where the next flip finds it.
func empty(t bpf.Arena, count uint64) {
	taken, _ := t.SwapUint64(offCount, 0)
	unpublish(t, recorded(taken))
	lost, full = 0, 0
	account(count, taken)
}

//go:section syscall
//export shirudo_serialize__recs
func shirudoSerializeRecs(ctx unsafe.Pointer) int32 {
	c := (*bpf.SerializeCtx)(ctx)
	// A context of another layout is refused before the tables change.
	if c == nil || c.Magic != bpf.SerialMagic || c.Version != bpf.SerialVersion ||
		c.ChunkPayloadSize != bpf.SerialChunkPayload {
		return -bpf.EINVAL
	}
	key := uint32(0)
	ch := (*bpf.SerialChunk)(bpf.MapLookupElem(unsafe.Pointer(&ser), unsafe.Pointer(&key)))
	if ch == nil {
		return -bpf.ENOENT
	}
	var n uint32
	if active := bpf.LoadAcquireUint64(&activeAddr); active != 0 {
		if c.Flags&bpf.SerialCtxFPeek != 0 {
			t := tableAt(active)
			count, _ := t.LoadUint64(offCount)
			n = render(t, count, false, ch)
		} else {
			t := flip(active)
			count, _ := t.LoadUint64(offCount)
			n = render(t, count, true, ch)
			empty(t, count)
		}
	}
	ch.Magic = bpf.SerialMagic
	ch.Version = bpf.SerialVersion
	ch.Flags = bpf.SerialFDone
	ch.Status = 0
	ch.ChunkIndex = 0
	ch.TotalChunks = 1
	ch.BytesTotal = n
	ch.BytesInChunk = n
	ch.PageIndex = c.PageIndex
	ch.Reserved = 0
	ch.Cursor = c.Cursor
	ch.NextCursor = c.Cursor
	ch.InvocationID = c.InvocationID
	return 0
}

func main() {}
