..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: shirudo contributors

Go BPF build contract
=====================

``bpf-go-build`` compiles a BPF program written in Go into a BPF object,
which ``shirudo-build`` then signs as it signs an object compiled from C.
The helper runs it for a ``<name>.bpf.go`` input given with
``--experimental-go``. The driver is :src:`vendor/bpf-rs/bpf-go/`, the Go
library and its C shim are :src:`bpf/go/`, and
:doc:`/upatches/write/go-upatches` describes the programs the library
accepts.

Invocation
----------

.. code-block:: text

   bpf-go-build <source.bpf.go> <output.o> <work-dir> <bpf-go-dir> <vmlinux.h> \
                <libbpf-include> <shirudo-bpf-include> <tinygo> <go> \
                <clang> <llvm-link> <opt> <llc>

Every argument is an absolute path. The helper fixes the tool paths when
it is built and never searches ``PATH`` for them.

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Argument
     - Meaning
   * - ``<source.bpf.go>``
     - The program: one Go file of package ``main``. Its path is UTF-8
       and holds no control character, so that a ``//line`` directive
       can name it.
   * - ``<output.o>``
     - The BPF object, written only when every step succeeded and the
       work directory is empty again. The driver writes it to a new file
       in the directory of ``<output.o>`` and renames that file to
       ``<output.o>``, so a symlink at ``<output.o>`` is replaced, not
       followed, and ``<output.o>`` never holds part of an object. A
       driver killed before the rename leaves that file; the helper
       therefore names an ``<output.o>`` in the work directory and moves
       the object into place itself.
   * - ``<work-dir>``
     - An empty directory the caller created. The driver writes every
       intermediate file there and removes all of them before it exits,
       on success and on failure, but not when a signal kills it: the
       driver has no signal handler. The caller removes the directory
       with what it holds.
   * - ``<bpf-go-dir>``
     - The Go library, ``bpf/go`` in a checkout and
       ``/usr/share/shirudo/bpf/go`` in the operator package. The driver
       compiles its ``shim/shim.c``. Its path is UTF-8 and holds no
       backslash, which Go refuses in a replacement path, and no control
       character.
   * - ``<vmlinux.h>``
     - The kernel header the shim includes.
   * - ``<libbpf-include>``
     - The directory that holds ``bpf/bpf_helpers.h``.
   * - ``<shirudo-bpf-include>``
     - ``bpf/lib``, which holds ``serializer.h`` and ``misc.h``. Without a
       checkout the helper passes the installed include directory,
       ``<sharedir>/shirudo/bpf/include``, for both include arguments.
   * - ``<tinygo>``, ``<go>``
     - TinyGo 0.45.0 and the Go toolchain TinyGo runs.
   * - ``<clang>``, ``<llvm-link>``, ``<opt>``, ``<llc>``
     - LLVM 23.

.. list-table::
   :header-rows: 1
   :widths: 12 88

   * - Exit status
     - Meaning
   * - 0
     - The object is written.
   * - 1
     - The build failed, or the driver refused the object.
   * - 2
     - Usage error: a wrong number of arguments, a relative path, or a
       work directory that is missing or not empty.

Every message of the driver goes to standard error and starts with
``bpf-go-build:``. TinyGo, clang and LLVM print their own errors before
it.

Steps
-----

.. list-table::
   :header-rows: 1
   :widths: 5 65 30

   * - Step
     - What runs
     - Written in the work directory
   * - 1
     - The driver copies the source as ``program.go`` into a Go module,
       after a first line ``//line <source.bpf.go>:1``. The module's
       ``go.mod`` names it ``upatch.invalid/program``, says ``go 1.22``,
       requires ``github.com/shirudo-dev/shirudo/bpf/go v0.0.0`` and
       replaces it with ``<bpf-go-dir>``, written as a quoted Go string.
       A replacement by a directory needs no ``go.sum`` and no download.
     - ``mod/``
   * - 2
     - ``tinygo build -target target.json -panic=trap -opt=2 -o
       program.ll .`` in ``mod/``.
     - ``target.json``, ``program.ll``, the caches of TinyGo and Go
   * - 3
     - The first pass, on TinyGo's IR.
     - ``program.fixed.ll``
   * - 4
     - ``clang -target bpf -mcpu=v4 -fno-jump-tables -O2 -g -S
       -emit-llvm`` on the shim, with the warning options of a
       ``.bpf.c`` build: ``-Wall -Wextra -Wshadow -Wtype-limits
       -Wno-missing-declarations -Wno-unused-parameter``.
     - ``shim.ll``
   * - 5
     - ``llvm-link shim.ll program.fixed.ll``: the shim comes first.
     - ``linked.bc``
   * - 6
     - ``opt -passes=always-inline,internalize,globaldce
       -internalize-public-api-list=<symbols>``.
     - ``reduced.bc``
   * - 7
     - ``opt -O2 -S``.
     - ``optimized.ll``
   * - 8
     - The second pass, on the optimized IR.
     - ``final.ll``
   * - 9
     - ``llc -march=bpfel -mcpu=v4 -O=2 -filetype=obj``.
     - ``program.o``
   * - 10
     - The check of undefined symbols, then of the work directory's
       path, which the object must not hold: the helper gives every
       build a work directory with another name, and two builds of one
       source give the same object.
     -
   * - 11
     - The driver empties the work directory, then writes the object to
       a new file beside ``<output.o>`` and renames it to ``<output.o>``.
     -

The ``<symbols>`` of step 6 are every function and global of TinyGo's IR
and of the shim that carries a section: the programs, the maps, the
settings and the shim's ``_license``. Names that start with ``llvm.`` and
the shim's ``.ksyms`` declarations are not among them. The shim's
functions are global so that the Go code can call them; once
``always-inline`` has inlined them, ``internalize`` makes them and
TinyGo's runtime internal, and ``globaldce`` removes them with the
riscv64 inline assembly of the runtime, which llc cannot assemble for
BPF.

TinyGo
------

Go reads a file name for build rules: it skips a file whose name starts
with ``_`` or ``.``, and builds one whose name ends in ``_<GOOS>`` or
``_<GOARCH>`` before its first dot only for that system. The driver
copies the source as ``program.go``, so that its name does not decide
whether TinyGo builds it. The ``//line`` directive in front of the
source gives TinyGo's messages and the debug information the path and
line numbers of ``<source.bpf.go>``, so the BTF line information of the
object names that path, as that of an object built from C does, and not
the work directory. TinyGo prints the path relative to its working
directory, ``mod/`` in the work directory, for example
``../../../home/me/probe.bpf.go:12``. Go accepts the directive before a
``//go:build`` line, which still applies. Go ignores the directive
after a byte order mark, so the copy leaves out a byte order mark at the
start of the source.

TinyGo's own LLVM has no BPF backend. The driver builds for the
bare-metal riscv64 board ``maixbit``, whose data layout is the one of
BPF, from this ``target.json``:

.. code-block:: json

   {"inherits": ["maixbit"], "gc": "none", "scheduler": "none", "default-stack-size": 512}

``-panic=trap`` turns a bounds, nil or division check that fails into
``llvm.trap``, which llc lowers to a call of ``__bpf_trap``. Without it,
the panic path pulls in runtime code that llc cannot compile for BPF.

``-opt=2`` replaces TinyGo's default ``z``, which marks every function
``minsize optsize``; the attributes stay on the functions through
``opt`` and llc. Both levels build the fixtures of
:src:`testing/fixtures/go/`, and the 7.4 kernel loads the objects of
both. With ``2``, ``exec-count``, ``arena-records`` and ``probe-read``
compile to 67, 317 and 91 instructions, with ``z`` to 68, 322 and 91.

The driver clears the environment of every tool it runs. clang,
``llvm-link``, ``opt`` and llc run with an empty one, so that no variable
of the caller's reaches them: ``CCC_OVERRIDE_OPTIONS`` would edit
clang's options and ``CPATH`` add include directories. TinyGo gets only
these variables:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Variable
     - Value
   * - ``PATH``
     - The directory of ``<go>``
   * - ``HOME``, ``XDG_CACHE_HOME``, ``GOCACHE``, ``GOPATH``,
       ``GOMODCACHE``, ``TMPDIR``
     - Directories under the work directory
   * - ``GOFLAGS``
     - ``-mod=mod``
   * - ``GOPROXY``, ``GOSUMDB``
     - ``off``
   * - ``GOTOOLCHAIN``
     - ``local``
   * - ``GOWORK``, ``GOENV``, ``GOTELEMETRY``
     - ``off``
   * - ``GO111MODULE``
     - ``on``

TinyGo therefore reads no user configuration and no cache of an earlier
build, and fetches no module. It builds picolibc under ``TMPDIR`` on
every run, and with ``TMPDIR`` in the work directory the driver writes no
file outside it but ``<output.o>`` and the new file it renames to
``<output.o>``. A build of a fixture takes 1.5 to
1.6 seconds on a 32-thread x86-64 host, most of it in TinyGo.

First pass
----------

The first pass reads TinyGo's text IR, as LLVM 22 prints it, one line at
a time, and edits only the lines of the table below. When a line it has
to change does not have the form the pass reads, for example an
attribute group without braces or a map without debug information, the
build fails with the line's number and its start. The pass never leaves
such a line as it was.

.. list-table::
   :header-rows: 1
   :widths: 26 37 37

   * - Lines
     - Edit
     - Reason
   * - ``target triple`` and ``target datalayout``
     - The triple becomes ``bpfel``. The data layout must be
       ``e-m:e-p:64:64-i64:64-i128:128-n32:64-S128``, the one of BPF,
       and the build fails at the line when it is another.
     - TinyGo's riscv64 target has the data layout of BPF, and the
       sizes, alignments and offsets in the IR follow it.
   * - ``attributes #N`` of a group that a ``define`` or ``declare``
       names
     - ``"target-cpu"`` becomes ``"v4"`` and ``"target-features"`` goes.
       A group a definition names also gets ``"no-jump-tables"="true"``,
       and ``"target-cpu"="v4"`` when it has no CPU.
     - The riscv64 CPU and features do not describe a BPF function; v4
       is the CPU clang gives the shim. LLVM 23.1.7 inlines the shim and
       llc compiles for ``-mcpu=v4`` with either value. A jump table is a
       load from ``.rodata`` at an offset the verifier cannot bound.
       TinyGo runs before the attribute is set, but a dense ten-case
       ``switch`` built with TinyGo 0.45.0 compiles to branches. Settings
       and constants live in ``.rodata`` too, so a table that did reach
       the object shows only in ``llvm-objdump -dr``, as a load from a
       ``.rodata`` address that no setting or constant symbol names.
   * - A global or function with a section
     - ``internal`` or ``private`` goes, and the name joins the
       ``<symbols>`` of step 6.
     - TinyGo makes package variables internal. llc emits an internal
       global as a static BTF variable, and libbpf refuses a map that is
       not global.
   * - A global in ``.rodata``
     - ``global`` becomes ``constant``.
     - llc puts a writable global in a second ``.rodata`` section beside
       TinyGo's constants, and the kernel refuses that BTF with
       ``Invalid offset``. A program reads a setting through
       ``runtime/volatile``, so its load stays in the code.
   * - A defined global or function whose name holds a ``$``
     - The ``$`` becomes ``_`` in the name and in every reference to it.
       A new name that another symbol already has fails the build.
     - llc names a BTF variable after the global, and the 7.3.8 kernel
       refused ``main$string``.
   * - The ``DW_TAG_member`` named ``type_`` of the struct type of a
       ``.maps`` global, followed through typedefs
     - The name becomes ``type``.
     - Go cannot name a field ``type``, and libbpf reads the map type
       from the BTF member ``type``.

Before it edits a line, the pass refuses a module that would compile to
an object other than the program its source describes:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Refused
     - Reason
   * - A call or a reference from ``@main``, or a function it reaches, to
       a symbol of package ``main`` or to a ``__shirudo_go_`` function
       of the library
     - TinyGo runs a package initializer at build time and leaves in the
       runtime's start code what it could not run, such as a helper call.
       A BPF program never runs that code, and ``opt`` drops it. Start
       code that refers only to symbols renamed with ``//go:linkname`` is
       not caught.
   * - A store, an ``atomicrmw`` or a ``cmpxchg`` through a ``.rodata``
       global, or an ``llvm.memset``, ``llvm.memcpy`` or ``llvm.memmove``
       into one
     - The loader fills the settings in. ``opt`` drops a plain store to
       the constant global, and the verifier refuses a volatile one.
   * - A global or function with a section whose name holds a character
       other than an ASCII letter, a digit, ``_`` and ``.``
     - The kernel takes no other in the name of a program or a map, and
       llc left a program with such a name out of the object.

TinyGo itself drops a ``.rodata`` setting that the program only writes,
with the global, before the pass reads the IR.

Names that start with ``llvm.`` are left alone. The pass does not rewrite
debug names: a BTF type name such as ``[]uint64`` reaches the kernel as
TinyGo writes it. The 7.4 kernel loads that BTF; 7.3.8 refused it with
``Invalid name``.

Second pass
-----------

TinyGo's ``DISubroutineType`` lists only the parameters, and LLVM reads
the first element of the list as the return type. Without a return
element, llc writes BTF prototypes that return the type of the first
parameter, and llc 23.1.7 crashes in the BPF assembly printer on a
function whose type has ``DW_CC_nocall`` and a parameter. On the 7.4
kernel, an out-of-line Go function with two results passes the verifier
with a 16-byte struct as its BTF return type and fails with
``R2 !read_ok`` with ``void`` or an 8-byte struct: llc returns each of
the two results in a register of its own, and the verifier reads the
second register only when the return type is larger than 8 bytes.

The second pass runs on the output of ``opt -O2``, as LLVM 23 prints it,
so that it types only the functions that are left, with the return types
the optimizer left them: the dead argument elimination of ``opt -O2`` can
change the return type of an internal function. For each definition
whose ``DISubprogram`` belongs to a compile unit TinyGo produced, it
writes a list with the return type first and a ``DISubroutineType`` that
names it, and points the subprogram at the new type. Lists and
subroutine types are shared between functions, so the pass adds nodes
instead of editing them; the new nodes take ids above the module's
highest. The shim's functions keep the types clang gave them.

The pass fails the build, with the line where it can name one, when it
cannot tell which functions are TinyGo's:

- a compile unit whose producer neither starts with ``TinyGo`` nor
  contains ``clang version``, as ``Debian clang version`` does;
- a module without a compile unit of TinyGo;
- a definition without a ``!dbg`` subprogram, or whose subprogram's
  unit is not a compile unit;
- a module with a definition in a section but no definition of TinyGo.

Without these checks, a function the pass skipped would reach llc with
the type of its first parameter as its BTF return type.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - IR return type
     - Debug type of the return element
   * - ``void``
     - ``null``
   * - ``i1``
     - ``bool``, 8 bits, ``DW_ATE_boolean``
   * - ``i8``, ``i16``, ``i32``, ``i64``, ``i128``
     - ``uint8`` to ``uint128``, ``DW_ATE_unsigned``
   * - ``float``, ``double``
     - ``float32``, ``float64``, ``DW_ATE_float``
   * - ``ptr``
     - A 64-bit pointer to ``void``
   * - A struct, named or not, of two integers of at most 64 bits,
       pointers or floats, such as ``{ i32, i32 }``
     - A 16-byte structure with members ``r0`` at offset 0 and ``r1`` at
       offset 64 bits, one register each, of the types below
   * - Any other ``{ ... }`` or named ``%T = type { ... }``
     - A structure with one member per element, ``r0``, ``r1`` and on,
       each integer, pointer and float aligned to its size and an ``i1``
       stored in a byte
   * - ``[N x T]``
     - An array of N elements of the type of ``T``

Any other return type of a function the pass types fails the build with
the line of its ``define``: a vector, a packed or opaque struct, a pointer
outside address space 0, an integer of another width. Every BTF function
of the Go code is static, because TinyGo marks every subprogram
``DISPFlagLocalToUnit``.

Undefined symbols
-----------------

llc leaves a call to a function that no part of the program defines as an
undefined symbol of the object. The driver refuses the object when it has
one, unless the shim declares the symbol in section ``.ksyms`` (C's
``__ksym``): a kernel function or variable that libbpf resolves when it
loads the object. The driver prints one message for each function that
refers to a refused symbol, naming the function, the symbol and the
cause:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Symbol
     - Cause in the message
   * - ``__bpf_trap``
     - A bounds, nil or division check that the optimizer could not
       remove
   * - ``runtime.alloc``
     - A heap allocation
   * - ``__multi3``, ``__divti3``, ``__udivti3``, ``__modti3``,
       ``__umodti3``
     - A 128-bit operation; LLVM also makes one when it replaces a loop
       by its closed form
   * - Another ``runtime.*`` function
     - A Go feature that Go upatches do not support
   * - Any other symbol
     - A symbol that neither the program nor the shim defines

.. code-block:: text

   bpf-go-build: trap refers to undefined symbol __bpf_trap, left by a bounds, nil or division check that the optimizer could not remove; check the index, pointer or divisor before the access

Limits
------

- The passes read text IR as the printers of LLVM 22, in TinyGo 0.45.0,
  and LLVM 23 write it. When another TinyGo release changes a line the
  first pass edits, the pass fails the build at that line.
- An unsupported return type of a TinyGo function that ``globaldce``
  keeps fails the build, even when the function is in TinyGo's runtime.
- The driver does not run the verifier. An object it writes can still
  fail to load, for example when the verifier cannot bound a loop.
