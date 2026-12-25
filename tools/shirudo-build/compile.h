/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Operator-side compilation of BPF sources.
 */

#ifndef SHIRUDO_BUILD_COMPILE_H
#define SHIRUDO_BUILD_COMPILE_H

#include <limits.h>
#include <stdbool.h>

struct build_rust_toolchain {
	char rustc[PATH_MAX];
	char sysroot[PATH_MAX];
	char *rustc_version;
	char *llc_version;
};

int build_compile(const char *source, const char *output,
		  const char *vmlinux_h,
		  const char *extra_cflags);

int build_find_rust(struct build_rust_toolchain *toolchain, const char *sysroot);
int build_core_versions(char **clang, char **opt, char **link);
int build_compile_rust(const char *source, const char *output,
		       const struct build_rust_toolchain *toolchain);

int build_compile_rust_core(const char *source, const char *output,
			    const char *rustc, const char *sysroot,
			    const char *vmlinux_h);

/* Check the tools a Go build runs, before the build holds the signals. */
int build_check_go(void);
int build_compile_go(const char *source, const char *output,
		     const char *vmlinux_h);
/*
 * A Go build passes the hangup, interrupt, quit and termination signals
 * on to its driver, and ignores SIGPIPE, from build_hold_go_signals()
 * until build_release_go_signals(), which the caller calls once it has
 * removed its temporary files: it puts the dispositions back and dies of
 * a signal that came meanwhile. build_block_go_signals() blocks them
 * from the cleanup on, so that the caller's last look at
 * build_go_signal_caught(), which has it remove the upatch it wrote,
 * misses none.
 */
void build_hold_go_signals(void);
void build_block_go_signals(void);
void build_release_go_signals(void);
/* Whether a held signal came: the caller stops and cleans up. */
bool build_go_signal_caught(void);

#endif /* SHIRUDO_BUILD_COMPILE_H */
