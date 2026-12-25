// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// An lsm/file_open program that refuses with EPERM the opens by the user
// the .rodata setting deny_uid names, when the setting deny_open is not
// 0, and otherwise passes on what an earlier LSM program decided. An
// O_PATH open never reaches file_open, so that user still gets a
// descriptor that reads and writes no data. Both settings are 0 in the
// object, which refuses nothing.
package main

import (
	"runtime/volatile"
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

// [[upatches.rodata]] entries with symbol = "deny_open" and
// symbol = "deny_uid" set them, in a Beefile that names the object built
// from this file as its source.
//
//go:section .rodata
//go:linkname denyOpen deny_open
var denyOpen uint32

//go:section .rodata
//go:linkname denyUID deny_uid
var denyUID uint32

//go:section lsm/file_open
//export deny_file_open
func denyFileOpen(ctx unsafe.Pointer) int32 {
	if volatile.LoadUint32(&denyOpen) != 0 &&
		uint32(bpf.GetCurrentUidGid()) == volatile.LoadUint32(&denyUID) {
		return -bpf.EPERM
	}
	// file_open takes one argument; the result so far follows it.
	return int32(bpf.Arg(ctx, 1))
}

func main() {}
