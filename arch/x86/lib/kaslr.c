// SPDX-License-Identifier: GPL-2.0
/*
 * Entropy functions used on early boot for KASLR base and memory
 * randomization. The base randomization is done in the compressed
 * kernel and memory randomization is done early when the regular
 * kernel starts. This file is included in the compressed kernel and
 * normally linked in the regular.
 */
#include <linux/array_size.h>
#include <linux/sizes.h>
#include <asm/asm.h>
#include <asm/kaslr.h>
#include <asm/page_types.h>
#include <asm/tsc.h>
#include <asm/archrandom.h>
#include <asm/e820/api.h>
#include <asm/shared/io.h>

/*
 * When built for the regular kernel, several functions need to be stubbed out
 * or changed to their regular kernel equivalent.
 */
#ifndef KASLR_COMPRESSED_BOOT
#include <asm/cpufeature.h>
#include <asm/setup.h>

#define debug_putstr(v) early_printk("%s", v)
#define has_cpuflag(f) cpu_feature_enabled(f)
#define get_boot_seed() kaslr_offset()
#endif

#define I8254_PORT_CONTROL	0x43
#define I8254_PORT_COUNTER0	0x40
#define I8254_CMD_READBACK	0xC0
#define I8254_SELECT_COUNTER0	0x02
#define I8254_STATUS_NOTREADY	0x40
static inline u16 i8254(void)
{
	u16 status, timer;

	do {
		outb(I8254_CMD_READBACK | I8254_SELECT_COUNTER0,
		     I8254_PORT_CONTROL);
		status = inb(I8254_PORT_COUNTER0);
		timer  = inb(I8254_PORT_COUNTER0);
		timer |= inb(I8254_PORT_COUNTER0) << 8;
	} while (status & I8254_STATUS_NOTREADY);

	return timer;
}

unsigned long kaslr_get_random_long(const char *purpose)
{
#ifdef CONFIG_X86_64
	const unsigned long mix_const = 0x5d6008cbf3848dd3UL;
#else
	const unsigned long mix_const = 0x3f39e593UL;
#endif
	unsigned long raw, random = get_boot_seed();
	bool use_i8254 = true;

	if (purpose) {
		debug_putstr(purpose);
		debug_putstr(" KASLR using");
	}

	if (has_cpuflag(X86_FEATURE_RDRAND)) {
		if (purpose)
			debug_putstr(" RDRAND");
		if (rdrand_long(&raw)) {
			random ^= raw;
			use_i8254 = false;
		}
	}

	if (has_cpuflag(X86_FEATURE_TSC)) {
		if (purpose)
			debug_putstr(" RDTSC");
		raw = rdtsc();

		random ^= raw;
		use_i8254 = false;
	}

	if (use_i8254) {
		if (purpose)
			debug_putstr(" i8254");
		random ^= i8254();
	}

	/* Circular multiply for better bit diffusion */
	asm(_ASM_MUL "%3"
	    : "=a" (random), "=d" (raw)
	    : "a" (random), "rm" (mix_const));
	random += raw;

	if (purpose)
		debug_putstr("...\n");

	return random;
}

#ifdef CONFIG_EXTENDED_RANDOMIZE_BASE
struct kernel_image_range {
	unsigned long start;
	unsigned long end;	/* inclusive */
};

/*
 * Use the unused ranges in the top 512 GiB for the kernel image.
 * See Documentation/arch/x86/x86_64/mm.rst.
 */
static const struct kernel_image_range kernel_image_ranges[] = {
	{
		.start = 0xffffff8000000000UL,
		.end   = 0xffffffeeffffffffUL,
	},
	{
		.start = 0xffffffff00000000UL,
		.end   = 0xffffffffffffffffUL,
	},
};

static unsigned long kernel_image_slots(const struct kernel_image_range *range)
{
	unsigned long puds = (range->end - range->start + 1) / SZ_1G;

	/* Leave one PUD after the kernel image for modules and fixmap. */
	return puds > 1 ? puds - 1 : 0;
}

unsigned long kaslr_pie_offset(const char *purpose)
{
	unsigned long total = 0, slot;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(kernel_image_ranges); i++)
		total += kernel_image_slots(&kernel_image_ranges[i]);

	if (!total)
		return 0;

	slot = kaslr_get_random_long(purpose) % total;
	for (i = 0; i < ARRAY_SIZE(kernel_image_ranges); i++) {
		const struct kernel_image_range *range = &kernel_image_ranges[i];
		unsigned long slots = kernel_image_slots(range);

		if (slot < slots)
			return range->start + slot * SZ_1G - __START_KERNEL_map;

		slot -= slots;
	}

	return 0;
}
#endif
