// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package bpf

import "unsafe"

// Arg returns argument n of the function or hook a tp_btf, fentry, fexit,
// fmod_ret or lsm program runs on. The kernel passes these programs an
// array of 64-bit slots, one per argument: fexit adds the return value
// after the last argument, fmod_ret and lsm the result so far. n must be
// a constant, because the verifier refuses a context access at an offset
// it does not know. Narrow the value to the argument's type:
// int32(bpf.Arg(ctx, 1)) for an int.
func Arg(ctx unsafe.Pointer, n uintptr) uint64 {
	return *(*uint64)(unsafe.Add(ctx, n*8))
}

// ArgPointer returns argument n as a pointer, for an argument that points
// to kernel memory, such as the struct file of lsm/file_open. Pass it to
// a core_read or core_load function to read a field, or to a helper such
// as ProbeReadKernel. A Go struct laid over it would fix the field
// offsets of one kernel build.
func ArgPointer(ctx unsafe.Pointer, n uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Add(ctx, n*8))
}

// PtRegsX86 is struct pt_regs of x86-64, the context of a kprobe or
// uprobe program: ctx converts to *PtRegsX86. The layout is part of the
// kernel's ABI. A function's first six arguments are in Di, Si, Dx, Cx,
// R8 and R9. Narrow each to the argument's type: the upper bits of a
// register that holds a narrower argument are not defined. A uprobe
// program can write Ax and Ip.
type PtRegsX86 struct {
	R15, R14, R13, R12, Bp, Bx uint64
	R11, R10, R9, R8           uint64
	Ax, Cx, Dx, Si, Di         uint64
	OrigAx, Ip, Cs, Flags      uint64
	Sp, Ss                     uint64
}
