// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// An lsm/file_open program that refuses every open with EPERM when the
// .rodata setting deny_open is not 0, and otherwise passes on what an
// earlier LSM program decided.
package main

import (
	"runtime/volatile"
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

// A [[upatches.rodata]] entry with symbol = "deny_open" sets it, in a
// Beefile that names the object built from this file as its source.
//
//go:section .rodata
//go:linkname denyOpen deny_open
var denyOpen uint32

//go:section lsm/file_open
//export deny_file_open
func denyFileOpen(ctx unsafe.Pointer) int32 {
	if volatile.LoadUint32(&denyOpen) != 0 {
		return -bpf.EPERM
	}
	// file_open takes one argument; the result so far follows it.
	return int32(bpf.Arg(ctx, 1))
}

func main() {}
