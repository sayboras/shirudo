..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: upatch authors

Go upatches
===========

A upatch can be written in a subset of Go. ``shirudo build
--experimental-go`` compiles a ``<name>.bpf.go`` file with TinyGo, fits
the result to BPF and signs the object as it signs one built from C.
:doc:`/reference/cli/build` gives the option and the pinned TinyGo
release, and :doc:`/internals/go-bpf-contract` the steps of the
compile. The support is experimental: the names and forms below can
change.

The program imports shirudo's Go library, package ``bpf`` of module
``github.com/shirudo-dev/shirudo/bpf/go``, in :src:`bpf/go/`. Its C
half, :src:`bpf/go/shim/shim.c`, holds the object's license, ``Dual
BSD/GPL``, and a function for each helper call, atomic operation and
arena access of the library. The build inlines those functions into the
program and leaves no copy of them in the object. The package comment in
:src:`bpf/go/doc.go` sums up this page.

Source file
-----------

- One file, ``<name>.bpf.go``, of package ``main``.
- It imports ``unsafe`` and ``github.com/shirudo-dev/shirudo/bpf/go``.
  The build takes that module from ``bpf/go`` of the shirudo checkout
  that holds the source, or else the current directory, as it takes the
  C headers, and otherwise from ``shirudo/bpf/go`` under the data
  directory ``shirudo-build`` was installed with. It downloads no
  module.
- It ends with an empty ``func main() {}``, which the build drops.
- It declares no license.

This program, :src:`testing/fixtures/go/file-open-deny.bpf.go`, refuses
the opens by the user its setting ``deny_uid`` names that reach the
``file_open`` hook, when its setting ``deny_open`` is not 0. An
``O_PATH`` open does not reach that hook, so that user still gets a
descriptor that names the file but reads and writes none of its data:

.. literalinclude:: ../../../testing/fixtures/go/file-open-deny.bpf.go
   :language: go
   :start-at: package main

Programs
--------

A program is a function of package ``main``. Two directives in its
comment and its signature describe it:

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Form
     - Meaning
   * - ``//go:section <section>``
     - The section, which decides where the program attaches, as
       :doc:`/upatches/write/attach-kinds` lists
   * - ``//export <name>``
     - The program's name in the object, a C identifier, so that
       ``shirudo_serialize__<map>`` and ``shirudo_test__<id>`` can be
       written
   * - ``func f(ctx unsafe.Pointer) int32``
     - The signature. A hook whose kernel function returns ``long``
       returns ``int64``.

The kernel passes a ``tp_btf``, ``fentry``, ``fexit``, ``fmod_ret`` or
``lsm`` program an array of 64-bit slots, one for each argument of the
function or hook. ``fexit`` adds the return value after the last
argument, ``fmod_ret`` and ``lsm`` the result so far. A structure of more than 8 bytes passed by value takes two slots, as
``BPF_PROG2`` in libbpf counts them, and moves every later argument and
the result one slot on.
``bpf.Arg(ctx, n)`` returns slot ``n`` as a ``uint64``, which the
program narrows to the argument's type, and ``bpf.ArgPointer(ctx, n)`` returns it as an
``unsafe.Pointer`` for an argument that points to kernel memory. ``n``
is a constant, because the verifier refuses a context read at an offset
it does not know. The library has no CO-RE read: a field read at
``ArgPointer`` plus an offset fits the kernel build whose layout gave
that offset, and can read another field on a target with another
layout. A serializer converts its context to
``*bpf.SerializeCtx``.

Maps
----

A map is a package variable in section ``.maps`` whose struct type
describes the map as libbpf's ``__uint`` and ``__type`` macros do:

.. code-block:: go

   type countMap struct {
   	type_       *[bpf.MapTypeArray]int32
   	max_entries *[1]int32
   	key         *uint32
   	value       *uint64
   }

   //go:section .maps
   //go:linkname counts counts
   var counts countMap

.. list-table::
   :header-rows: 1
   :widths: 22 30 48

   * - Field
     - Type
     - Value
   * - ``type_``
     - ``*[<type>]int32``
     - The map type, one of the ``bpf.MapType`` constants. Go cannot
       name a field ``type``, and the build renames this one.
   * - ``max_entries``
     - ``*[<entries>]int32``
     - The number of entries, of pages for an arena
   * - ``map_flags``
     - ``*[<flags>]int32``
     - The creation flags, ``bpf.FNoPrealloc``, ``bpf.FMmapable`` and
       the others
   * - ``map_extra``
     - ``*[<value>]byte``
     - The extra value, ``bpf.ArenaMapExtra`` for an arena
   * - ``key``
     - ``*<type>``
     - The key type
   * - ``value``
     - ``*<type>``
     - The value type

The array's length is the value, so a value is at most 4 GiB minus 1.
The kernel refuses BTF that describes an array larger than 4 GiB minus
1 byte, so the ``map_extra`` array has bytes for elements. With
``int32`` elements, ``bpf.ArenaMapExtra`` of them would make 4 GiB.

``//go:linkname <variable> <name>`` gives the map its name in the
object. Without it the name is ``main.<variable>``, and shirudo does not
pin a map with a dot in its name. ``bpf.MapLookupElem``,
``bpf.MapUpdateElem`` and ``bpf.MapDeleteElem`` take the map as
``unsafe.Pointer(&counts)``.

Settings
--------

A setting is a package variable in section ``.rodata`` with a plain
name, as ``deny_open`` above. Read it through ``runtime/volatile``:
``volatile.LoadUint32(&denyOpen)``. The compiler replaces a plain read
by the value the source gives, and the program then never reads a value
written into the object. The build refuses a store or an atomic whose
address is the setting itself, but not a write through a pointer
derived from it or through a library call such as
``bpf.StoreReleaseUint32(&denyOpen, 1)``: do not write a setting. A
setting the program never reads is not in the object.

``bpm build`` takes no ``.bpf.go`` source in a Beefile yet. To set a
setting with a ``[[upatches.rodata]]`` entry, build the object first and
name it as the source. ``shirudo build --experimental-go
--emit-artifacts file-open-deny.bpf.go`` keeps the object as
``file-open-deny.bpf.o`` beside ``file-open-deny.bpf.upatch``. A
``[[upatches]]`` table with ``source = "file-open-deny.bpf.o"`` then
takes ``[[upatches.rodata]]`` entries with ``symbol = "deny_open"`` and
``symbol = "deny_uid"``, as
:doc:`/reference/formats/beefile` describes. ``bpm build`` signs the
upatch from the object, then writes the generated value into the
upatch's ``.rodata`` and signs it again; the object stays as it was.

Library
-------

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Function
     - Does
   * - ``KtimeGetNs()``, ``KtimeGetBootNs()``
     - ``bpf_ktime_get_ns()``, ``bpf_ktime_get_boot_ns()``
   * - ``GetCurrentPidTgid()``, ``GetCurrentUidGid()``,
       ``GetSmpProcessorID()``
     - ``bpf_get_current_pid_tgid()``, ``bpf_get_current_uid_gid()``,
       ``bpf_get_smp_processor_id()``
   * - ``GetCurrentComm(*[TaskCommLen]byte)``
     - ``bpf_get_current_comm()``
   * - ``ProbeReadKernel(dst, size, src)``,
       ``ProbeReadKernelStr(dst, size, src)``
     - ``bpf_probe_read_kernel()``, ``bpf_probe_read_kernel_str()``,
       from a kernel address, an ``unsafe.Pointer``
   * - ``ProbeReadUser(dst, size, src)``,
       ``ProbeReadUserStr(dst, size, src)``
     - ``bpf_probe_read_user()``, ``bpf_probe_read_user_str()``, from an
       address in the current task, a ``uintptr``
   * - ``MapLookupElem(m, key)``, ``MapUpdateElem(m, key, value, flags)``,
       ``MapDeleteElem(m, key)``
     - ``bpf_map_lookup_elem()``, ``bpf_map_update_elem()`` with
       ``bpf.Any``, ``bpf.NoExist`` or ``bpf.Exist``,
       ``bpf_map_delete_elem()``
   * - ``FetchAddUint64(p, delta)``, ``FetchAddUint32(p, delta)``
     - An atomic add that returns the value before it
   * - ``LoadAcquireUint64(p)``, ``LoadAcquireUint32(p)``
     - A load-acquire
   * - ``StoreReleaseUint64(p, v)``, ``StoreReleaseUint32(p, v)``
     - A store-release
   * - ``ArenaAllocPages(m, pages)``
     - ``bpf_arena_alloc_pages()`` on the arena map ``m``, which returns
       the address of the first page or 0
   * - ``NewArena(m, addr, size)``
     - An ``Arena``, the ``size`` bytes at ``addr`` of the arena map
       ``m``. Its methods refuse every offset when ``addr`` is 0, the
       address of a failed allocation

The helpers return what their kernel functions return, an error as a
negative errno; ``bpf.EPERM`` and the other errno constants are
positive. Use the atomic operations of ``bpf`` rather than
``sync/atomic``: llc stops on its loads and stores with "sequentially
consistent (seq_cst) atomic load/store is not supported", and its
``Add`` returns the value after the add.

Arenas
------

A Go upatch keeps records in an arena as a C upatch does, for the
reasons :doc:`/upatches/write/maps-arenas-serializers` gives. Go has no
pointer into an arena, so a program holds an arena address as a
``uintptr`` and reaches the memory through an ``Arena``, whose methods
take an offset into its range:

- ``LoadUint64``, ``LoadUint32``, ``StoreUint64`` and ``StoreUint32``
  read or write once, as ``READ_ONCE()`` and ``WRITE_ONCE()`` do.
- ``LoadAcquireUint64`` and ``StoreReleaseUint64`` read with acquire
  and write with release ordering, for a record a program publishes in
  the arena.
- ``SwapUint64`` writes a value and returns the one before, in one
  atomic exchange that orders every load and store before it before
  every one after it.
- ``FetchAddUint64`` and ``FetchAddUint32`` add atomically and return
  the value before.

Each refuses an offset whose bytes are not all in the range or that is
not aligned to their size, and reports it with its ``bool`` result. Each
also makes the program refer to the arena map, because the verifier
refuses an arena access in a program that does not: "addr_space_cast
insn can only be used in a program that has an associated arena".

The arena map takes ``bpf.ArenaMapExtra`` as its ``map_extra``, an
address below 4 GiB. The kernel allocates pages of an arena only once
the arena has an address, from ``map_extra`` or from the first process
that maps it, and no process maps a upatch's arena. The kernel also
refuses an arena whose range crosses a multiple of 4 GiB, so with this
address an arena holds at most 3 GiB.

The test-run program ``shirudo_test__<id>``, which shirudo runs once at
load, allocates the pages with ``bpf.ArenaAllocPages`` and publishes
the address in a package variable with ``bpf.StoreReleaseUint64``. A
hook reads it with ``bpf.LoadAcquireUint64``, returns while it is 0,
and builds its ``Arena`` with ``bpf.NewArena``.
:src:`testing/fixtures/go/arena-records.bpf.go` keeps records that
way, in two tables it switches between as :src:`upatches/kernel-obs/obs_table.h`
does. Hooks append to the active table. Unless the read peeks, the
serializer ``shirudo_serialize__recs`` points the hooks at the other
table, renders the one they left and empties it with ``SwapUint64``. A
hook that read the old table's address before the switch can still
write into that table, so the serializer counts each index taken there
within the table's capacity that it did not render as a lost record, as
"Switching buffers" in :doc:`/upatches/write/memory-consistency/hazards`
says. An index past the capacity is a run that found the table full,
which it counts apart. A hook publishes
each record by storing its timestamp last with ``StoreReleaseUint64``,
and the serializer reads the timestamp with ``LoadAcquireUint64``. A
drain leaves out a record without one and counts it as lost; a peek
leaves it out alone.

The count has a limit. A hook that took its index before a drain and
publishes after it leaves a record in the emptied table, so the next
switch clears every record of that table, not only those its count
names. A hook delayed across two drains still writes over a record a
later hook published at its index, and a drain can render a mix of the
two. The drain waits for no running hook, so an interrupt or a
descheduled vCPU can make that delay on any kernel; preemptible RCU
makes it longer and more likely.

A serializer writes into the ``shirudo_ser`` map, whose values are
``bpf.SerialChunk``: the layout of ``struct serial_chunk`` in
:src:`bpf/lib/serializer.h`, with ``bpf.SerializeCtx`` for its context
and ``bpf.SerialMagic`` and the other ``Serial`` constants. The library fails to compile when a
size differs from the one ``serializer.h`` checks.

Go subset
---------

These build and pass the verifier:

- Structs, fixed-size arrays and slices of them, constants and generics.
- Loops with a bound the verifier can see.
- ``unsafe.Pointer`` for the context, map values and helper arguments.
- ``runtime/volatile`` for settings.
- A direct call of a Go function that the optimizer leaves out of
  line. Such calls with six arguments, with a struct of four fields as
  the argument and with three results load on the 7.4 kernel.

These stop the build:

- A heap allocation, which includes a local variable whose address is
  taken and that is larger than 256 bytes.
- A bounds, nil or division check that the optimizer cannot remove.
  Test the index, pointer or divisor before the access.
- 128-bit arithmetic, which LLVM can make of a loop that sums a product.
- What needs the Go runtime or a library function: goroutines,
  channels, ``defer``, Go maps, ``append``, string concatenation and
  floating point.
- ``sync/atomic`` loads and stores.
- A package variable whose initializer TinyGo cannot run at build time,
  such as one that calls a helper, when the start code it leaves refers
  to a symbol of package ``main`` or to a library helper. Start code that
  touches only a variable renamed with ``//go:linkname`` is not caught,
  and the variable stays zero. A BPF program runs no initializer:
  compute the value in the program.
- A store or an atomic whose address is a setting.
- A program, map or setting whose name holds a character other than an
  ASCII letter, a digit, ``_`` and ``.``.

For a heap allocation, a kept check and 128-bit arithmetic, the message
names the function and the cause. For an initializer, a write to a
setting and a name, it names the line of TinyGo's IR; ``append``, Go maps and string
concatenation show up as heap allocations. Goroutines, channels,
``defer``, floating point and the loads and stores of ``sync/atomic``
stop TinyGo or llc with their own messages. Nothing stops
``sync/atomic``'s ``Add``, which returns the new value, not the old one
``bpf.FetchAddUint64`` returns.

Related
-------

- :doc:`/upatches/write/attach-kinds` for the sections
- :doc:`/upatches/write/maps-arenas-serializers` for arenas and the
  serializer protocol
- :doc:`/reference/cli/build` for ``--experimental-go``
- :doc:`/internals/go-bpf-contract` for what the build does to the
  program
