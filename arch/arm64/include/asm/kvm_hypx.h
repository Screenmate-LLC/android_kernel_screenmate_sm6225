/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2026 Screenmate LLC-FZ
 */

#ifndef __ARM64_KVM_HYPX_H__
#define __ARM64_KVM_HYPX_H__

#include <linux/jump_label.h>
#include <linux/kernel.h>
#include <linux/types.h>

struct kvm_s2_mmu;
struct kvm_vcpu;

#ifdef CONFIG_KVM_HYPX

DECLARE_STATIC_KEY_FALSE(kvm_hypx_key);

static __always_inline bool kvm_hypx_enabled(void)
{
	return static_branch_unlikely(&kvm_hypx_key);
}

bool kvm_hypx_probe(void);
bool kvm_hypx_has_blocks(void);
unsigned long kvm_hypx_call(unsigned long id, unsigned long a1,
			    unsigned long a2, unsigned long a3);
int kvm_hypx_s2_init(struct kvm_s2_mmu *mmu);
void kvm_hypx_s2_destroy(struct kvm_s2_mmu *mmu);
int kvm_hypx_s2_map(struct kvm_s2_mmu *mmu, u64 ipa, u64 pa, u64 size);
void kvm_hypx_s2_unmap(struct kvm_s2_mmu *mmu, u64 ipa, u64 size);

#else

static __always_inline bool kvm_hypx_enabled(void)
{
	return false;
}

static inline bool kvm_hypx_probe(void)
{
	return false;
}

static inline bool kvm_hypx_has_blocks(void)
{
	return false;
}

static inline unsigned long kvm_hypx_call(unsigned long id, unsigned long a1,
					  unsigned long a2, unsigned long a3)
{
	return 0;
}

static inline int kvm_hypx_s2_init(struct kvm_s2_mmu *mmu)
{
	return 0;
}

static inline void kvm_hypx_s2_destroy(struct kvm_s2_mmu *mmu)
{
}

static inline int kvm_hypx_s2_map(struct kvm_s2_mmu *mmu, u64 ipa, u64 pa,
				  u64 size)
{
	return 0;
}

static inline void kvm_hypx_s2_unmap(struct kvm_s2_mmu *mmu, u64 ipa, u64 size)
{
}

#endif /* CONFIG_KVM_HYPX */

/*
 * Arguments of a kvm_call_hyp*() routed to kvm_hypx_call(): the first three,
 * as unsigned long. Calls with more arguments are pKVM-only and never reach
 * HypX.
 */
#define __hypx_arg(x)			((unsigned long)(x))
#define __hypx_args0()			0UL, 0UL, 0UL
#define __hypx_args1(a)			__hypx_arg(a), 0UL, 0UL
#define __hypx_args2(a, b)		__hypx_arg(a), __hypx_arg(b), 0UL
#define __hypx_args3(a, b, c)		__hypx_arg(a), __hypx_arg(b), __hypx_arg(c)
#define __hypx_args4(a, b, c, ...)	__hypx_args3(a, b, c)
#define __hypx_args5(a, b, c, ...)	__hypx_args3(a, b, c)
#define __hypx_args6(a, b, c, ...)	__hypx_args3(a, b, c)
#define __hypx_args7(a, b, c, ...)	__hypx_args3(a, b, c)
#define __hypx_args(...)						\
	CONCATENATE(__hypx_args, COUNT_ARGS(__VA_ARGS__))(__VA_ARGS__)

#endif /* __ARM64_KVM_HYPX_H__ */
