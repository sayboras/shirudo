#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t4011 -- init --check-only asks the TPM for the algorithms of every key
# shirudo creates and names each template the TPM refuses.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

SHIRUDO=${SHIRUDO:-../shirudo}
[ -x helper/tpmsim-cmd ] || test_skip_all "tpmsim-cmd not built (libtpms required)"
W=$(mktemp -d) || exit 1
trap 'rm -rf "$W"' EXIT

# Every other algorithm shirudo needs is one libtpms never switches off.
ALGORITHMS=rsa,hmac,aes,mgf1,keyedhash,xor,sha256,sha384
ALGORITHMS=$ALGORITHMS,null,oaep,ecdsa,ecdh,kdf1-sp800-56a,kdf2,kdf1-sp800-108
ALGORITHMS=$ALGORITHMS,ecc,ecc-nist,symcipher,cfb,cmac,ctr,cbc

use_tpm() {
	export SHIRUDO_TPM_TCTI="cmd:exec $(pwd)/helper/tpmsim-cmd $W/$1"
}

# A TPM in state directory $1 without RSASSA, with the smallest key sizes $2.
make_tpm() {
	mkdir "$W/$1" &&
	printf '{"Name":"custom","Algorithms":"%s"}' "$ALGORITHMS,$2" \
		>"$W/$1/profile"
}

# The host fails other checks, so the exit status is 1 in every case.
preflight() {
	rc=0
	"$SHIRUDO" init --check-only --json >"$W/json" || rc=$?
	cat "$W/json" >&2
	[ "$rc" = 1 ]
}

# Field $1 of the template check, the last of the document.
template_check() {
	sed 's/.*"name":"tpm2_key_templates"//' "$W/json" |
		sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p"
}

test_expect_success 'a software TPM takes every template' '
	use_tpm full &&
	preflight &&
	[ "$(template_check result)" = ok ] &&
	{ "$SHIRUDO" init --check-only 2>/dev/null || true; } >"$W/text" &&
	grep -q "^  OK    the TPM supports the algorithms of every key" "$W/text"
'

test_expect_success 'a TPM that cannot be opened is not checked, and does not pass' '
	export SHIRUDO_TPM_TCTI="device:$W/none" &&
	preflight &&
	[ "$(template_check result)" = note ] &&
	template_check detail | grep -q "^not checked, "
'

make_tpm probe ecc-min-size=256,rsa-min-size=2048,aes-min-size=128
if ! ./helper/tpmsim-cmd "$W/probe" </dev/null 2>/dev/null; then
	echo "# libtpms takes no profile: no TPM to refuse a template"
	test_done
fi

test_expect_success 'a TPM without RSASSA takes every template' '
	make_tpm no-rsassa ecc-min-size=256,rsa-min-size=2048,aes-min-size=128 &&
	use_tpm no-rsassa &&
	preflight &&
	[ "$(template_check result)" = ok ]
'

test_expect_success 'a refused template fails the check with its name and algorithm' '
	make_tpm no-aes128 ecc-min-size=256,rsa-min-size=3072,aes-min-size=256 &&
	use_tpm no-aes128 &&
	preflight &&
	[ "$(template_check result)" = fail ] &&
	template_check detail |
		grep -qx "the TPM refused: session key, ECC P-384 with AES-128-CFB (rc=0x[0-9a-f]*)"
'

test_expect_success 'every refused template is named, the NV writer among them' '
	make_tpm no-p384 ecc-min-size=521,rsa-min-size=2048,aes-min-size=128 &&
	use_tpm no-p384 &&
	preflight &&
	[ "$(template_check result)" = fail ] &&
	template_check detail | grep -q "NV writer, ECC P-384 with ECDSA and SHA-384" &&
	template_check detail | grep -q "session key, ECC P-384 with AES-128-CFB" &&
	template_check detail | grep -q "attestation key, ECC P-384 with ECDSA and SHA-384" &&
	template_check detail | grep -q "endorsement key, ECC P-384 with AES-256-CFB"
'

test_done
