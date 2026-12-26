#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3024 -- build and sign a Go upatch through --experimental-go.
# The usage refusals run against any helper. The cases that run TinyGo
# and bpf-go-build need a helper built with the stubs of
# testing/fixtures/tinygo-stub and the driver cargo builds, as
# testing.rst shows:
#
#   SHIRUDO_TINYGO_PATH=$PWD/testing/fixtures/tinygo-stub/tinygo
#   SHIRUDO_GO_PATH=$PWD/testing/fixtures/tinygo-stub/go
#   SHIRUDO_BPF_GO_BUILD_PATH=$PWD/vendor/bpf-rs/target/release/bpf-go-build
#
# The test looks for these paths in the helper binary, not in the
# environment, and skips those cases when the helper holds other ones.
# The TinyGo stub hands the driver program.ll, a small module in the
# shape TinyGo writes for riscv64, so the driver, llc and the signing
# run as they do on a real build.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHIRUDO_BUILD="$(pwd)/../tools/shirudo-build/shirudo-build"
export SHIRUDO_BUILD

[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHIRUDO_BUILD" ] ||
	test_skip_all "shirudo-build not built (make shirudo-build)"

repo=$(cd .. && pwd)
stub="$repo/testing/fixtures/tinygo-stub"
driver="$repo/vendor/bpf-rs/target/release/bpf-go-build"
pin=$(sed -n 's/^SHIRUDO_TINYGO_VERSION ?= //p' ../Makefile.version)

# Make bakes the tool paths into the helper, which runs no other.
built_with() {
	grep -qaF "$1" "$SHIRUDO_BUILD"
}

skip_reason=
if ! built_with "$stub/tinygo" || ! built_with "$stub/go"; then
	skip_reason="shirudo-build was not built with the TinyGo and Go of testing/fixtures/tinygo-stub"
elif ! built_with "$driver"; then
	skip_reason="shirudo-build was not built with vendor/bpf-rs/target/release/bpf-go-build"
elif [ ! -x "$driver" ]; then
	skip_reason="no vendor/bpf-rs/target/release/bpf-go-build (cargo build -p bpf-go)"
elif [ ! -r ../bpf/go/go.mod ]; then
	skip_reason="no Go library in bpf/go"
elif [ ! -e ../vendor/linux/vmlinux.h ]; then
	skip_reason="no vendor/linux/vmlinux.h"
fi

work=
# A build the SIGTERM case started and did not end is ended here.
trap '[ -z "$work" ] || {
	[ ! -s "$work/helper.pid" ] || kill -TERM "$(cat "$work/helper.pid")" 2>/dev/null
	rm -rf "$work"
} || true' EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)
cat >"$work/probe.bpf.go" <<'EOF'
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
package main

import "unsafe"

//go:section tp_btf/sched_process_exec
//export handle_exec
func handleExec(ctx unsafe.Pointer) int32 {
	return 0
}

func main() {}
EOF
cp "$work/probe.bpf.go" "$work/fail.bpf.go"
cp "$work/probe.bpf.go" "$work/killed.bpf.go"
cp "$work/probe.bpf.go" "$work/slow.bpf.go"
cp "$work/probe.bpf.go" "$work/plain.go"
"$S" genkey --keys-dir "$work/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed (OpenSSL without ML-DSA?)"

expect_usage() {
	"$S" build "$@" && return 1
	[ "$?" -eq 2 ]
}

# A relative --vmlinux, which the helper hands the driver as an absolute
# path.
go_build() {
	"$S" build --experimental-go --keys-dir "$work/keys" \
		--vmlinux "$repo/vendor/linux/vmlinux.h" "$@"
}

info() {
	"$S" upatch info "$1" --json >"$work/info" &&
	grep -Eq '"payload_type" *: *"bpf"' "$work/info" &&
	grep -Eq '"signature_len" *: *[1-9]' "$work/info" &&
	grep -Eq "\"signed_name\" *: *\"$2\"" "$work/info"
}

# The stub prints the work directory of the build, which the helper
# removes.
no_work_dir_left() {
	dir=$(sed -n 's/^tinygo-stub: work directory //p' "$work/error") &&
	[ -n "$dir" ] &&
	[ ! -e "$dir" ]
}

# A build run from a directory of its own, where the stub reads the
# version and LLVM major it reports from tinygo-stub.version.
go_build_reporting() {
	mkdir -p "$work/reports" &&
	printf '%s %s\n' "$1" "$2" >"$work/reports/tinygo-stub.version" &&
	shift 2 &&
	(cd "$work/reports" &&
		"$repo/shirudo" build --experimental-go --keys-dir "$work/keys" \
			--vmlinux "$repo/vendor/linux/vmlinux.h" "$@")
}

build_case() {
	if [ -n "$skip_reason" ]; then
		TAP_COUNT=$((TAP_COUNT + 1))
		printf 'ok %d - %s # SKIP %s\n' "$TAP_COUNT" "$1" "$skip_reason"
	else
		test_expect_success "$1" "$2"
	fi
}

test_expect_success 'a .bpf.go input requires --experimental-go' '
	expect_usage "$work/probe.bpf.go" >"$work/error" 2>&1 &&
	grep -Fq "a .bpf.go input requires --experimental-go" "$work/error" &&
	test ! -e "$work/probe.bpf.upatch"
'

test_expect_success '--experimental-go requires a .bpf.go input' '
	expect_usage fixtures/basic.bpf.c --experimental-go \
		>"$work/error" 2>&1 &&
	grep -Fq -- "--experimental-go requires a .bpf.go input" "$work/error" &&
	expect_usage "$work/plain.go" --experimental-go >"$work/error" 2>&1 &&
	grep -Fq -- "--experimental-go requires a .bpf.go input" "$work/error"
'

test_expect_success 'a plain .go input is refused' '
	expect_usage "$work/plain.go" --keys-dir "$work/keys" \
		>"$work/error" 2>&1 &&
	grep -Fq "input must be .bpf.c, .bpf.rs, .bpf.go, .bpf.o or .jar" \
		"$work/error"
'

test_expect_success 'a .bpf.go input refuses the C, Rust and config options' '
	expect_usage "$work/probe.bpf.go" --experimental-go \
		--extra-cflags -O2 >"$work/error" 2>&1 &&
	grep -Fq -- "--extra-cflags applies to C source" "$work/error" &&
	expect_usage "$work/probe.bpf.go" --experimental-go \
		--rust-sysroot "$work" >"$work/error" 2>&1 &&
	grep -Fq -- "--rust-sysroot requires a .bpf.rs input" "$work/error" &&
	expect_usage "$work/probe.bpf.go" --experimental-go \
		--experimental-rust-core >"$work/error" 2>&1 &&
	grep -Fq -- "--experimental-rust-core requires a .bpf.rs input" \
		"$work/error" &&
	expect_usage "$work/probe.bpf.go" --experimental-go \
		--config-base base --config-map cfg --config-key 0 \
		>"$work/error" 2>&1 &&
	grep -Fq -- "--config-base takes a C source or a BPF object, not a .bpf.go input" \
		"$work/error"
'

build_case 'a Go source becomes a signed BPF upatch beside it' '
	go_build "$work/probe.bpf.go" 2>"$work/error" &&
	info "$work/probe.bpf.upatch" probe &&
	test ! -e "$work/probe.bpf.o" &&
	no_work_dir_left
'

build_case 'a Go build keeps its object and takes a name and an output' '
	go_build "$work/probe.bpf.go" --name explicit \
		-o "$work/explicit.upatch" --emit-artifacts 2>"$work/error" &&
	info "$work/explicit.upatch" explicit &&
	test -s "$work/explicit.o" &&
	no_work_dir_left
'

# The stub stands in for TinyGo alone: the driver's passes, clang on the
# shim, llvm-link, opt and llc run as in a real build. The second runs
# from another directory, which no object may record.
build_case 'two builds of a Go source give the same object' '
	go_build "$work/probe.bpf.go" -o "$work/first.upatch" \
		--emit-artifacts &&
	(cd ../tools && go_build "$work/probe.bpf.go" \
		-o "$work/second.upatch" --emit-artifacts) 2>"$work/error" &&
	cmp "$work/first.o" "$work/second.o" &&
	no_work_dir_left
'

build_case 'a TinyGo of another version is refused' '
	! go_build_reporting 0.44.0 22 "$work/probe.bpf.go" \
		-o "$work/older.upatch" >"$work/error" 2>&1 &&
	grep -Fq "is TinyGo 0.44.0, and the helper runs only TinyGo $pin" \
		"$work/error" &&
	! go_build_reporting "${pin}1" 22 "$work/probe.bpf.go" \
		-o "$work/longer.upatch" >"$work/error" 2>&1 &&
	grep -Fq "is TinyGo ${pin}1, and the helper runs only TinyGo $pin" \
		"$work/error" &&
	test ! -e "$work/older.upatch" &&
	test ! -e "$work/longer.upatch"
'

build_case 'a TinyGo with a newer LLVM than llvm-link is refused' '
	! go_build_reporting "$pin" 999 "$work/probe.bpf.go" \
		-o "$work/newer.upatch" >"$work/error" 2>&1 &&
	grep -Fq "tinygo uses LLVM 999, newer than LLVM " "$work/error" &&
	test ! -e "$work/newer.upatch"
'

build_case 'tinygo version runs without the caller'"'"'s environment' '
	SHIRUDO_STUB_LEAK=1 go_build "$work/probe.bpf.go" \
		-o "$work/leak.upatch" 2>"$work/error" &&
	info "$work/leak.upatch" probe &&
	no_work_dir_left
'

build_case 'a failing TinyGo leaves no upatch and no work directory' '
	! go_build "$work/fail.bpf.go" --emit-artifacts >"$work/error" 2>&1 &&
	grep -Fq "tinygo: fail.bpf.go does not compile" "$work/error" &&
	grep -Fq "$driver exited with status 1" "$work/error" &&
	test ! -e "$work/fail.bpf.upatch" &&
	test ! -e "$work/fail.bpf.o" &&
	no_work_dir_left
'

# The stub kills the driver, which leaves mod/, tmp/ and target.json in
# the work directory, and goes on writing there: the helper kills it
# before it removes the directory.
build_case 'a killed driver leaves no upatch, no work directory and no TinyGo' '
	! go_build "$work/killed.bpf.go" >"$work/error" 2>&1 &&
	grep -Fq "$driver killed by signal 9" "$work/error" &&
	! grep -Fq "cannot remove the Go work directory" "$work/error" &&
	test ! -e "$work/killed.bpf.upatch" &&
	no_work_dir_left &&
	! pgrep -f "$dir/program.ll" >/dev/null
'

# The stub runs until it is killed: SIGTERM to the helper reaches it
# through the driver's process group, and the helper, once it has removed
# the work directory, dies of the signal.
build_case 'a helper sent SIGTERM leaves no upatch, no work directory and no TinyGo' '
	"$S" build --experimental-go --keys-dir "$work/keys" \
		--vmlinux ../vendor/linux/vmlinux.h "$work/slow.bpf.go" \
		>"$work/term-error" 2>&1 &
	helper=$! &&
	echo "$helper" >"$work/helper.pid" &&
	n=0 &&
	until [ -e "$work/term-error" ] && grep -q "^tinygo-stub: work directory" "$work/term-error"; do
		n=$((n + 1)) && [ "$n" -lt 300 ] && sleep 0.1 || break
	done &&
	dir=$(sed -n "s/^tinygo-stub: work directory //p" "$work/term-error") &&
	[ -n "$dir" ] &&
	kill -TERM "$helper" &&
	{ wait "$helper"; status=$?; } &&
	: >"$work/helper.pid" &&
	[ "$status" -eq 143 ] &&
	test ! -e "$work/slow.bpf.upatch" &&
	[ ! -e "$dir" ] &&
	! pgrep -f "$dir/program.ll" >/dev/null
'

test_done
