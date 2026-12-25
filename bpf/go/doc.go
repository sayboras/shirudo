// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package bpf is the library of BPF programs written in Go, which
// shirudo build --experimental-go compiles into a signed upatch with
// TinyGo. It is experimental: names and forms can change.
//
// A upatch's source is one file, <name>.bpf.go, of package main. It
// declares its programs, maps and settings as below and has an empty
// func main, which the build drops. The library supplies the object's
// license, Dual BSD/GPL, from its C shim, so a program declares none.
//
// # Programs
//
// A program is a function of the context that returns int32, int64 for
// a hook whose kernel function returns long:
//
//	//go:section lsm/file_open
//	//export deny_file_open
//	func denyFileOpen(ctx unsafe.Pointer) int32 {
//		return int32(bpf.Arg(ctx, 1))
//	}
//
// //go:section gives the section, which decides where the program
// attaches, as Documentation/upatches/write/attach-kinds.rst lists.
// //export gives the program's name in the object, a C identifier, so
// the names shirudo looks for can be written: shirudo_serialize__<map>,
// shirudo_test__<id>. Arg and ArgPointer read the arguments of tp_btf,
// fentry, fexit, fmod_ret and lsm programs; a serializer reads its
// SerializeCtx.
//
// # Maps
//
// A map is a package variable in section .maps whose struct type
// encodes the map as libbpf's __uint and __type macros do: a field that
// points to an array whose length is the value, or to the key or value
// type. Go cannot name a field type, so the field is type_, which the
// build renames.
//
//	type countMap struct {
//		type_       *[bpf.MapTypeArray]int32
//		max_entries *[1]int32
//		key         *uint32
//		value       *uint64
//	}
//
//	//go:section .maps
//	//go:linkname counts counts
//	var counts countMap
//
// //go:linkname gives the map a plain name; without it the map is
// main.counts, which shirudo does not pin. Pass unsafe.Pointer(&counts)
// to MapLookupElem, MapUpdateElem and MapDeleteElem. A field holds 32
// bits, so map_extra holds at most 4 GiB minus 1: an arena map takes
// ArenaMapExtra, as *[bpf.ArenaMapExtra]byte. Its elements are bytes,
// not int32, because the kernel refuses the BTF of an array larger than
// 4 GiB minus 1 byte.
//
// # Settings
//
// A setting is a package variable in section .rodata with a plain name:
//
//	//go:section .rodata
//	//go:linkname denyOpen deny_open
//	var denyOpen uint32
//
// Read it through runtime/volatile, volatile.LoadUint32(&denyOpen). The
// compiler replaces a plain read by the value the source gives, and the
// program then ignores a value written into the object. bpm build takes
// no .bpf.go source yet: a Beefile names the <name>.bpf.o that shirudo
// build --experimental-go --emit-artifacts keeps, and a
// [[upatches.rodata]] entry of it sets the setting.
//
// # The Go subset
//
// Structs, fixed-size arrays and slices of them, constants, loops with a
// bound the verifier can see, generics and calls of Go functions build,
// a function the optimizer leaves out of line included. The build
// refuses a program that allocates on the heap, which includes a local
// variable whose address is taken and that is larger than 256 bytes,
// and one that keeps a bounds, nil or division check: test the index,
// pointer or divisor before the access. The Go runtime is not there, so
// goroutines, channels, defer, Go maps, append, string concatenation and
// floating point do not build. Use this package's atomic operations
// rather than sync/atomic, whose loads and stores llc refuses for BPF.
package bpf
