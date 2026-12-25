---
name: upatch-go
description: Writes and builds Go BPF upatches and changes shirudo's Go library under bpf/go/. Use with the upatch skill when working on a .bpf.go upatch, a fixture of testing/fixtures/go/ or the library and its C shim.
paths:
  - "**/*.bpf.go"
  - "bpf/go/**"
---

# Go upatches

Follow the upatch skill for attach kinds, fmod_ret rules, target
kernels, cost, signing and loading; this skill covers what differs for
Go. `Documentation/upatches/write/go-upatches.rst` is the reference, and
the package comment of `bpf/go/doc.go` sums it up. The support is
experimental.

## Write the program

Write one file, `<name>.bpf.go`, of package `main`, that imports
`unsafe` and `github.com/shirudo-dev/shirudo/bpf/go` (package `bpf`)
and ends with an empty `func main() {}`. Declare no license: the
library's shim, `bpf/go/shim/shim.c`, gives every object `Dual BSD/GPL`.
Tag the file `// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause`.

- A program is `//go:section <section>` and `//export <c_name>` on a
  `func(ctx unsafe.Pointer) int32`, `int64` for a hook whose kernel
  function returns `long`. `//export` gives the name shirudo looks for:
  `shirudo_serialize__<map>`, `shirudo_test__<id>`.
- Read the arguments of tp_btf, fentry, fexit, fmod_ret and lsm programs
  with `bpf.Arg(ctx, n)` and `bpf.ArgPointer(ctx, n)`, `n` a constant.
  The library has no CO-RE read: an offset added to `ArgPointer` fits
  one kernel layout only.
  The lsm and fmod_ret result so far is the slot after the last
  argument. A struct of more than 8 bytes passed by value takes two
  slots and moves the later ones on.
- A map is a package variable with `//go:section .maps` and
  `//go:linkname <var> <c_name>`, of a struct with libbpf's
  pointer-to-array fields: `type_ *[bpf.MapTypeHash]int32`,
  `max_entries *[N]int32`, `map_flags`, `key *K`, `value *V`, and
  `map_extra *[bpf.ArenaMapExtra]byte` for an arena. Without the
  linkname the map is `main.<var>`, which shirudo does not pin.
- A setting is a `.rodata` package variable with a linkname, read with
  `runtime/volatile`; a plain read folds into the code and ignores a
  value written into the object. `bpm build` takes no `.bpf.go` source
  yet: to set one from a Beefile, name the object that
  `shirudo build --experimental-go --emit-artifacts` keeps, the output
  path with `.o` for `.upatch` (`<name>.bpf.o` without `-o`), as the
  `[[upatches]]` source and add a `[[upatches.rodata]]` entry.
- Use `bpf.FetchAdd*`, `bpf.LoadAcquire*` and `bpf.StoreRelease*`, not
  `sync/atomic`, whose loads and stores llc refuses and whose `Add`
  returns the new value. The `bpf-concurrency` skill says where code
  needs each; its Coccinelle rules read the C shim and not the Go, so
  review the Go by hand.
- Keep records in an arena: `shirudo_test__<id>` allocates pages with
  `bpf.ArenaAllocPages`, publishes the address in a package variable
  with `bpf.StoreReleaseUint64`, and hooks read it with
  `bpf.LoadAcquireUint64` and reach the memory through `bpf.NewArena`
  and the `Arena` methods, which check range and alignment and bind the
  program to the arena map. `testing/fixtures/go/arena-records.bpf.go`
  is the template: two tables switched as
  `upatches/kernel-obs/obs_table.h` switches them, emptied with
  `Arena.SwapUint64`, each record published with
  `Arena.StoreReleaseUint64` and read with `Arena.LoadAcquireUint64`,
  and a serializer over `bpf.SerialChunk`.

## Stay inside the subset

The build refuses an object with an undefined symbol and names the
function: `runtime.alloc` for a heap allocation, `__bpf_trap` for a
bounds, nil or division check the optimizer kept, `__multi3` and its
kin for 128-bit arithmetic. Then:

- Keep a local variable whose address the program takes at 256 bytes
  or less; TinyGo puts a larger one on the heap. Run the build's TinyGo
  with `-print-allocs=.` to find the line.
- Test an index, pointer or divisor before the access, and a pointer
  parameter of a function kept out of line against nil.
- No goroutines, channels, `defer` or floating point, which stop TinyGo
  or llc, and no Go maps, `append` or string concatenation, which
  allocate on the heap.
- A Go function the optimizer leaves out of line becomes a BPF-to-BPF
  call; with six arguments, a struct of four fields or three results it
  loads on the 7.4 kernel.
- `bpf_loop` has no wrapper: TinyGo refuses an `//export` function as a
  func value ("cannot use an exported function as value").
- A package variable needs an initializer TinyGo can run at build time.
  The build refuses one left in the start code, which a BPF program
  never runs, when that code refers to package `main` or a library
  helper; one that touches only a `//go:linkname` variable passes and
  leaves it zero.
- Only read a setting. The build refuses a store or an atomic whose
  address is the setting, not a write through a derived pointer or a
  library call.
- Name programs, maps and settings with ASCII letters, digits, `_` and
  `.` only; the build refuses any other character.

## Build and check

```sh
shirudo build --experimental-go <name>.bpf.go --keys-dir <keys> -o <name>.upatch
gofmt -l <files>
```

The helper runs the TinyGo, Go and `bpf-go-build` that its build named
(`SHIRUDO_TINYGO_PATH`, `SHIRUDO_GO_PATH`, `SHIRUDO_BPF_GO_BUILD_PATH`)
and refuses another TinyGo release than `SHIRUDO_TINYGO_VERSION`. It
takes the library from `bpf/go` of the checkout that holds the source
or the current directory, else from `$(sharedir)/shirudo/bpf/go`.
`go vet` on a program stops at the library's functions without a body
("missing function body") and at `runtime/volatile`, which only TinyGo
has, so gofmt is the check that applies.

## Change the library

- A helper, kfunc, atomic or arena access goes through the shim: the Go
  side declares a function without a body with `//export
  __shirudo_go_<name>`, and `shim.c` defines `__shirudo_go_<name>` as a
  global `__attribute__((always_inline))` function, which the build
  inlines and drops. Never declare a helper by its kernel name in Go.
- Declare a kfunc in `shim.c` with `__ksym`: the build refuses every
  other undefined symbol.
- The shim follows the `coding` skill; Go files are `gofmt` clean. Every
  file is `GPL-2.0 OR BSD-2-Clause`, which `.github/scripts/check-spdx.sh`
  checks for `bpf/go/` and every `*.bpf.go`.
- Exercise a new function in a fixture of `testing/fixtures/go/`, build
  it through `bpf-go-build` and load it on a target kernel: a function
  no program calls leaves no code for the verifier to check.
- Update `go-upatches.rst`, the package comment and this skill with the
  change.
