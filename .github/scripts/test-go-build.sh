#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Run every case of t3024, with the helper built for the TinyGo stubs of
# testing/fixtures/tinygo-stub and the bpf-go-build that cargo builds. A
# case that skips fails the run: CI has every tool those cases need.

set -eu
cd "$(git rev-parse --show-toplevel)"
# The toolchain tests.sh setup prepared, OpenSSL among it, for make.
if [ -r build/vm-toolchain.env ]; then
	# shellcheck source=/dev/null
	. build/vm-toolchain.env
fi
version=$(make -s rust-version)
cargo "+$version" build --offline --locked --release -p bpf-go \
	--manifest-path vendor/bpf-rs/Cargo.toml
stub=$PWD/testing/fixtures/tinygo-stub
log=$(mktemp)
trap 'rm -f "$log"' EXIT
status=0
SHIRUDO_TINYGO_PATH=$stub/tinygo SHIRUDO_GO_PATH=$stub/go \
	SHIRUDO_BPF_GO_BUILD_PATH=$PWD/vendor/bpf-rs/target/release/bpf-go-build \
	make -C testing functional/upatch VM=0 TEST_FILTER='^t3024-' \
	>"$log" 2>&1 || status=$?
cat "$log"
[ "$status" -eq 0 ] || exit "$status"
if grep -q '# SKIP' "$log"; then
	printf 'test-go-build: t3024 skipped a case\n' >&2
	exit 1
fi
