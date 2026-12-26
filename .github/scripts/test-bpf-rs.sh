#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu
cd "$(git rev-parse --show-toplevel)"
version=$(make -s rust-version)
if ! rustup which --toolchain "$version" rustc >/dev/null 2>&1; then
	rustup toolchain install "$version" --profile minimal
fi
cargo "+$version" build --offline --locked --manifest-path vendor/bpf-rs/Cargo.toml
# The refusal tests of bpf-go compile with llc, which the LLVM packages
# install as llc-23.
if [ -z "${LLC:-}" ]; then
	LLC=$(command -v llc-23 || command -v llc || :)
	export LLC
fi
cargo "+$version" test --offline --locked --manifest-path vendor/bpf-rs/Cargo.toml --workspace
