#!/bin/sh
# SPDX-License-Identifier: GPL-2.0

# Detect a six-byte GOT-indirect fentry call, not just a GCC version.
asm=$(printf '%s\n' 'int probe(void) { return 0; }' |
	"$@" -S -x c -m64 -O0 -pg -mfentry -fPIE - -o - 2>/dev/null) ||
	exit 1

printf '%s\n' "$asm" | grep -Eq 'callq?[[:space:]]+\*__fentry__@GOTPCREL'
