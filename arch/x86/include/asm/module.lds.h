/* SPDX-License-Identifier: GPL-2.0 */
#ifdef CONFIG_X86_PIE
SECTIONS {
	/* The module loader replaces this placeholder with the actual GOT. */
	.got 0 : { BYTE(0) }
}
#endif
