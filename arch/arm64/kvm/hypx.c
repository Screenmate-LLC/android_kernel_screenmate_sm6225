// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2026 Screenmate LLC-FZ
 *
 * KVM backend for HypX, an extension loaded into Qualcomm's QHEE hypervisor.
 *
 * Here the kernel boots at EL1 and QHEE keeps EL2, so the nVHE hyp code can't
 * be installed. HypX runs a vCPU from a page the host fills (registers, EL1
 * state, FP/SIMD, GICv3 list registers) and owns one stage-2 per VM, built in
 * EL2 memory one page at a time on request of the host. The hyp calls of KVM
 * land in kvm_hypx_call(); KVM's own stage-2 tables stay as a shadow, and
 * every leaf installed into or removed from them is mirrored to HypX.
 */

#include <linux/arch_topology.h>
#include <linux/arm-smccc.h>
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/debugfs.h>
#include <linux/kvm_host.h>
#include <linux/math64.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>
#include <linux/seq_file.h>
#include <clocksource/arm_arch_timer.h>
#include <asm/arch_timer.h>
#include <asm/cpu.h>
#include <asm/kvm_asm.h>
#include <asm/kvm_emulate.h>
#include <asm/kvm_hypx.h>
#include <asm/kvm_mmu.h>

#define HYPX_SMC_BASE		0xC3004800U
#define HYPX_FN_PING		0x00
#define HYPX_FN_READ_REG	0x01
#define HYPX_FN_INFO		0x02
#define HYPX_FN_VCPU_RUN	0x03
#define HYPX_FN_MAP_PAGE	0x04
#define HYPX_FN_UNMAP_PAGE	0x05
#define HYPX_FN_VM_CREATE	0x06
#define HYPX_FN_VM_DESTROY	0x07
#define HYPX_FN_CONFIG		0x08
#define HYPX_FN_MAP_BLOCK	0x09

#define HYPX_CFG_FAST_PATH	0
#define HYPX_CFG_PROFILE	1

#define HYPX_INFO_POOL_FREE	15
#define HYPX_INFO_FAST_PATH	21
#define HYPX_INFO_FAST_INSTALLS	22
#define HYPX_INFO_FAST_CALLS	23
#define HYPX_INFO_FAST_FOREIGN_VBAR 24
#define HYPX_INFO_PROF_ON	25
#define HYPX_INFO_PROF_RUNS	26
#define HYPX_INFO_FAST_CPUS	27
#define HYPX_INFO_PROF		32	/* + phase */
#define HYPX_PROF_GUEST		11

#define HYPX_MAGIC		0x48595058UL
#define HYPX_VERSION_MIN	7
#define HYPX_VERSION_BLOCKS	11
#define HYPX_VCPU_MAGIC		0x4859505856435033ULL /* "HYPXVCP3" */

#define HYPX_RET_OK		0
#define HYPX_RET_NO_MEMORY	(-4L)
#define HYPX_RET_BUSY		(-5L)

#define HYPX_EXIT_SYNC		1
#define HYPX_EXIT_IRQ		2
#define HYPX_EXIT_FIQ		3
#define HYPX_EXIT_SERROR	4

#define HYPX_REG_MDCR_EL2	17
#define HYPX_REG_ICH_VTR_EL2	26

#define HYPX_VGIC_LRS		4

/* HypX stage-2 tables cover 36 bits of IPA. */
#define HYPX_IPA_BITS		36
#define HYPX_REGIONS		(1UL << (HYPX_IPA_BITS - PMD_SHIFT))
/* Pool pages a map can need: the level 2 and level 3 tables. */
#define HYPX_MAP_TABLES		2

enum hypx_sys {
	HSYS_SCTLR_EL1,
	HSYS_TTBR0_EL1,
	HSYS_TTBR1_EL1,
	HSYS_TCR_EL1,
	HSYS_MAIR_EL1,
	HSYS_AMAIR_EL1,
	HSYS_VBAR_EL1,
	HSYS_CONTEXTIDR_EL1,
	HSYS_TPIDR_EL0,
	HSYS_TPIDRRO_EL0,
	HSYS_TPIDR_EL1,
	HSYS_SP_EL0,
	HSYS_SP_EL1,
	HSYS_ELR_EL1,
	HSYS_SPSR_EL1,
	HSYS_ESR_EL1,
	HSYS_FAR_EL1,
	HSYS_AFSR0_EL1,
	HSYS_AFSR1_EL1,
	HSYS_PAR_EL1,
	HSYS_CPACR_EL1,
	HSYS_CSSELR_EL1,
	HSYS_CNTKCTL_EL1,
	HSYS_CNTV_CTL_EL0,
	HSYS_CNTV_CVAL_EL0,
	HSYS_MDSCR_EL1,
	HSYS_COUNT,
};

/* KVM's copy of each HypX EL1 register; SP_EL0 lives in regs.sp. */
static const u16 hypx_sys_reg[HSYS_COUNT] = {
	[HSYS_SCTLR_EL1]	= SCTLR_EL1,
	[HSYS_TTBR0_EL1]	= TTBR0_EL1,
	[HSYS_TTBR1_EL1]	= TTBR1_EL1,
	[HSYS_TCR_EL1]		= TCR_EL1,
	[HSYS_MAIR_EL1]		= MAIR_EL1,
	[HSYS_AMAIR_EL1]	= AMAIR_EL1,
	[HSYS_VBAR_EL1]		= VBAR_EL1,
	[HSYS_CONTEXTIDR_EL1]	= CONTEXTIDR_EL1,
	[HSYS_TPIDR_EL0]	= TPIDR_EL0,
	[HSYS_TPIDRRO_EL0]	= TPIDRRO_EL0,
	[HSYS_TPIDR_EL1]	= TPIDR_EL1,
	[HSYS_SP_EL1]		= SP_EL1,
	[HSYS_ELR_EL1]		= ELR_EL1,
	[HSYS_SPSR_EL1]		= SPSR_EL1,
	[HSYS_ESR_EL1]		= ESR_EL1,
	[HSYS_FAR_EL1]		= FAR_EL1,
	[HSYS_AFSR0_EL1]	= AFSR0_EL1,
	[HSYS_AFSR1_EL1]	= AFSR1_EL1,
	[HSYS_PAR_EL1]		= PAR_EL1,
	[HSYS_CPACR_EL1]	= CPACR_EL1,
	[HSYS_CSSELR_EL1]	= CSSELR_EL1,
	[HSYS_CNTKCTL_EL1]	= CNTKCTL_EL1,
	[HSYS_CNTV_CTL_EL0]	= CNTV_CTL_EL0,
	[HSYS_CNTV_CVAL_EL0]	= CNTV_CVAL_EL0,
	[HSYS_MDSCR_EL1]	= MDSCR_EL1,
};

struct hypx_fp {
	__uint128_t v[32];
	u64 fpsr;
	u64 fpcr;
};

struct hypx_vgic {
	u64 hcr;
	u64 vmcr;
	u64 ap0r0;
	u64 ap1r0;
	u64 lr[HYPX_VGIC_LRS];
	u64 misr;
	u64 eisr;
	u64 elrsr;
};

/* The vCPU page of HypX ABI v7. */
struct hypx_vcpu {
	u64 magic;
	u64 hcr_flags;
	u64 x[31];
	u64 pc;
	u64 pstate;
	u64 sys[HSYS_COUNT];
	u64 cntvoff;
	u64 vpidr;
	u64 vmpidr;
	u64 exit_reason;
	u64 esr;
	u64 far;
	u64 hpfar;
	struct hypx_fp fp;
	struct hypx_vgic vgic;
};

static_assert(offsetof(struct hypx_vcpu, fp) == 544);
static_assert(offsetof(struct hypx_vcpu, vgic) == 1072);
static_assert(sizeof(struct hypx_vcpu) == 1168);
static_assert(sizeof(struct hypx_vcpu) <= PAGE_SIZE);

DEFINE_STATIC_KEY_FALSE(kvm_hypx_key);

/* HypX v11+ maps 2 MB stage-2 blocks: one pool page per GB, not per 2 MB. */
static bool hypx_blocks __ro_after_init;

/* Tables taken back from VMs to map other memory. */
static atomic64_t hypx_table_evictions;

/* Page-aligned, as HypX requires; every run rewrites all of it. */
static DEFINE_PER_CPU(struct hypx_vcpu *, hypx_vcpu_page);

/* Exit classes for the host time between two runs of a vCPU. */
enum hypx_exit_class {
	HXC_IRQ,
	HXC_HVC,
	HXC_DABT,
	HXC_SYS64,
	HXC_WFX,
	HXC_OTHER,
	HXC_COUNT,
};

static const char *const hypx_exit_class_name[HXC_COUNT] = {
	"irq", "hvc", "dabt", "sys64", "wfx", "other",
};

/* Counter ticks; HypX v8+ splits each run into its own and guest time. */
struct hypx_stats {
	u64 runs;
	u64 smc;
	u64 smc_max;
	u64 hypx;
	u64 guest;
	u64 gap_n[HXC_COUNT];
	u64 gap[HXC_COUNT];
	u64 gap_long[HXC_COUNT];
	struct kvm_vcpu *last_vcpu;
	u64 last_exit;
	unsigned int last_class;
};

static DEFINE_PER_CPU(struct hypx_stats, hypx_stats);
/* A longer gap left KVM_RUN or blocked, and isn't exit handling. */
static u64 hypx_gap_limit;

static long hypx_smc(u32 fn, unsigned long a1, unsigned long a2,
		     unsigned long a3, struct arm_smccc_res *res)
{
	arm_smccc_smc(HYPX_SMC_BASE | fn, a1, a2, a3, 0, 0, 0, 0, res);
	return (long)res->a0;
}

static unsigned int hypx_exit_class(const struct hypx_vcpu *h)
{
	if (h->exit_reason != HYPX_EXIT_SYNC)
		return HXC_IRQ;
	switch (ESR_ELx_EC(h->esr)) {
	case ESR_ELx_EC_HVC64:
		return HXC_HVC;
	case ESR_ELx_EC_DABT_LOW:
		return HXC_DABT;
	case ESR_ELx_EC_SYS64:
		return HXC_SYS64;
	case ESR_ELx_EC_WFx:
		return HXC_WFX;
	default:
		return HXC_OTHER;
	}
}

static void hypx_account(struct kvm_vcpu *vcpu, const struct hypx_vcpu *h,
			 u64 start, u64 end, u64 el2)
{
	struct hypx_stats *st = this_cpu_ptr(&hypx_stats);
	unsigned int c = st->last_class;
	u64 gap = start - st->last_exit;

	if (st->last_vcpu == vcpu) {
		if (gap < hypx_gap_limit) {
			st->gap_n[c]++;
			st->gap[c] += gap;
		} else {
			st->gap_long[c]++;
		}
	}
	st->runs++;
	st->smc += end - start;
	st->smc_max = max(st->smc_max, end - start);
	st->hypx += lower_32_bits(el2);
	st->guest += upper_32_bits(el2);
	st->last_vcpu = vcpu;
	st->last_exit = end;
	st->last_class = hypx_exit_class(h);
}

static int hypx_errno(long ret)
{
	switch (ret) {
	case HYPX_RET_OK:
		return 0;
	case HYPX_RET_NO_MEMORY:
		return -ENOMEM;
	case HYPX_RET_BUSY:
		return -EBUSY;
	default:
		return -EINVAL;
	}
}

static u64 hypx_read_reg(unsigned long idx)
{
	struct arm_smccc_res res;

	if (hypx_smc(HYPX_FN_READ_REG, idx, 0, 0, &res))
		return 0;
	return res.a1;
}

static u64 hypx_ns(u64 ticks, u64 n)
{
	return n ? div64_u64(mul_u64_u64_div_u64(ticks, NSEC_PER_SEC,
						 arch_timer_get_rate()), n) : 0;
}

static void hypx_show_info(struct seq_file *m, const char *name, u64 idx)
{
	struct arm_smccc_res res;

	if (hypx_smc(HYPX_FN_INFO, idx, 0, 0, &res))
		seq_printf(m, "%s n/a\n", name);
	else
		seq_printf(m, "%s %lu\n", name, res.a1);
}

static int hypx_stats_show(struct seq_file *m, void *unused)
{
	struct hypx_stats t = {};
	unsigned int c;
	u64 qhee;
	int cpu;

	for_each_possible_cpu(cpu) {
		const struct hypx_stats *st = per_cpu_ptr(&hypx_stats, cpu);

		t.runs += st->runs;
		t.smc += st->smc;
		t.smc_max = max(t.smc_max, st->smc_max);
		t.hypx += st->hypx;
		t.guest += st->guest;
		for (c = 0; c < HXC_COUNT; c++) {
			t.gap_n[c] += st->gap_n[c];
			t.gap[c] += st->gap[c];
			t.gap_long[c] += st->gap_long[c];
		}
	}

	/* Exception entry/return and QHEE's SMC path (or fastpath.S). */
	qhee = t.smc > t.hypx + t.guest ? t.smc - t.hypx - t.guest : 0;
	seq_printf(m, "runs %llu\n", t.runs);
	seq_printf(m, "smc_avg_ns %llu\n", hypx_ns(t.smc, t.runs));
	seq_printf(m, "smc_max_ns %llu\n", hypx_ns(t.smc_max, 1));
	seq_printf(m, "hypx_avg_ns %llu\n", hypx_ns(t.hypx, t.runs));
	seq_printf(m, "guest_avg_ns %llu\n", hypx_ns(t.guest, t.runs));
	seq_printf(m, "entry_avg_ns %llu\n", hypx_ns(qhee, t.runs));
	seq_puts(m, "host time after exit: class n avg_ns long\n");
	for (c = 0; c < HXC_COUNT; c++)
		seq_printf(m, "  %-5s %llu %llu %llu\n", hypx_exit_class_name[c],
			   t.gap_n[c], hypx_ns(t.gap[c], t.gap_n[c]),
			   t.gap_long[c]);
	/* Stage-2 table pages left: one per 2 MB not mapped as a block. */
	hypx_show_info(m, "pool_free", HYPX_INFO_POOL_FREE);
	seq_printf(m, "table_evictions %lld\n",
		   atomic64_read(&hypx_table_evictions));
	hypx_show_info(m, "fast_path", HYPX_INFO_FAST_PATH);
	hypx_show_info(m, "fast_cpus", HYPX_INFO_FAST_CPUS);
	hypx_show_info(m, "fast_installs", HYPX_INFO_FAST_INSTALLS);
	hypx_show_info(m, "fast_calls", HYPX_INFO_FAST_CALLS);
	hypx_show_info(m, "fast_foreign_vbar", HYPX_INFO_FAST_FOREIGN_VBAR);
	return 0;
}

static int hypx_stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, hypx_stats_show, NULL);
}

/* Any write clears the counters. */
static ssize_t hypx_stats_write(struct file *file, const char __user *buf,
				size_t len, loff_t *ppos)
{
	int cpu;

	for_each_possible_cpu(cpu)
		memset(per_cpu_ptr(&hypx_stats, cpu), 0,
		       sizeof(struct hypx_stats));
	return len;
}

static const struct file_operations hypx_stats_fops = {
	.owner = THIS_MODULE,
	.open = hypx_stats_open,
	.read = seq_read,
	.write = hypx_stats_write,
	.llseek = seq_lseek,
	.release = single_release,
};

static int hypx_fast_path_get(void *data, u64 *val)
{
	struct arm_smccc_res res;

	if (hypx_smc(HYPX_FN_INFO, HYPX_INFO_FAST_PATH, 0, 0, &res))
		return -EOPNOTSUPP;
	*val = res.a1;
	return 0;
}

static int hypx_fast_path_set(void *data, u64 val)
{
	struct arm_smccc_res res;

	return hypx_errno(hypx_smc(HYPX_FN_CONFIG, HYPX_CFG_FAST_PATH, val, 0,
				   &res));
}

DEFINE_DEBUGFS_ATTRIBUTE(hypx_fast_path_fops, hypx_fast_path_get,
			 hypx_fast_path_set, "%llu\n");

/* HypX v9 VCPU_RUN phases, in order. */
static const char *const hypx_prof_name[] = {
	"vm_enter", "save_host_el1", "at_in", "copy_in", "sanitize",
	"save_qhee", "load_guest", "fp_in", "vgic_in", "timer_in",
	"enter_asm", "guest", "exit_asm", "timer_out", "vgic_out", "fp_out",
	"save_guest", "restore_qhee", "load_host", "copy_out", "ppi_wait",
	"vm_exit",
};

static int hypx_profile_show(struct seq_file *m, void *unused)
{
	struct arm_smccc_res res;
	u64 runs, ticks, total = 0;
	unsigned int i;

	if (hypx_smc(HYPX_FN_INFO, HYPX_INFO_PROF_RUNS, 0, 0, &res)) {
		seq_puts(m, "not supported\n");
		return 0;
	}
	runs = res.a1;
	hypx_show_info(m, "on", HYPX_INFO_PROF_ON);
	seq_printf(m, "runs %llu\nphase avg_ns\n", runs);
	for (i = 0; i < ARRAY_SIZE(hypx_prof_name); i++) {
		ticks = hypx_smc(HYPX_FN_INFO, HYPX_INFO_PROF + i, 0, 0, &res) ?
			0 : res.a1;
		if (i != HYPX_PROF_GUEST)
			total += ticks;
		seq_printf(m, "  %-13s %llu\n", hypx_prof_name[i],
			   hypx_ns(ticks, runs));
	}
	seq_printf(m, "hypx_total_ns %llu\n", hypx_ns(total, runs));
	return 0;
}

static int hypx_profile_open(struct inode *inode, struct file *file)
{
	return single_open(file, hypx_profile_show, NULL);
}

/* 1: reset and start, 0: stop. */
static ssize_t hypx_profile_write(struct file *file, const char __user *buf,
				  size_t len, loff_t *ppos)
{
	struct arm_smccc_res res;
	unsigned int val;
	int ret;

	ret = kstrtouint_from_user(buf, len, 0, &val);
	if (ret)
		return ret;
	ret = hypx_errno(hypx_smc(HYPX_FN_CONFIG, HYPX_CFG_PROFILE, val, 0,
				  &res));
	return ret ? ret : len;
}

static const struct file_operations hypx_profile_fops = {
	.owner = THIS_MODULE,
	.open = hypx_profile_open,
	.read = seq_read,
	.write = hypx_profile_write,
	.llseek = seq_lseek,
	.release = single_release,
};

static void hypx_debugfs_init(void)
{
	struct dentry *dir = debugfs_create_dir("kvm_hypx", NULL);

	hypx_gap_limit = arch_timer_get_rate() / 5000; /* 200 us */
	debugfs_create_file("stats", 0600, dir, NULL, &hypx_stats_fops);
	debugfs_create_file_unsafe("fast_path", 0600, dir, NULL,
				   &hypx_fast_path_fops);
	debugfs_create_file("profile", 0600, dir, NULL, &hypx_profile_fops);
}

bool kvm_hypx_probe(void)
{
	struct arm_smccc_res res;
	int cpu;

	if (hypx_smc(HYPX_FN_PING, 0, 0, 0, &res) || res.a1 != HYPX_MAGIC ||
	    res.a2 < HYPX_VERSION_MIN)
		return false;

	for_each_possible_cpu(cpu) {
		void *page = (void *)get_zeroed_page(GFP_KERNEL);

		if (!page)
			goto out_free;
		per_cpu(hypx_vcpu_page, cpu) = page;
	}

	hypx_blocks = res.a2 >= HYPX_VERSION_BLOCKS;
	static_branch_enable(&kvm_hypx_key);
	hypx_debugfs_init();
	kvm_info("HypX v%lu EL2 backend\n", res.a2);
	return true;

out_free:
	for_each_possible_cpu(cpu) {
		free_page((unsigned long)per_cpu(hypx_vcpu_page, cpu));
		per_cpu(hypx_vcpu_page, cpu) = NULL;
	}
	return false;
}

int kvm_hypx_s2_init(struct kvm_s2_mmu *mmu)
{
	struct arm_smccc_res res;
	long ret;

	/* Freeing a table takes the 2 MB unmap of v11. */
	if (hypx_blocks) {
		mmu->hypx_tables = bitmap_zalloc(HYPX_REGIONS,
						 GFP_KERNEL_ACCOUNT);
		if (!mmu->hypx_tables)
			return -ENOMEM;
	}

	ret = hypx_smc(HYPX_FN_VM_CREATE, 0, 0, 0, &res);
	if (ret) {
		bitmap_free(mmu->hypx_tables);
		mmu->hypx_tables = NULL;
		return hypx_errno(ret);
	}
	WRITE_ONCE(mmu->hypx_vm, res.a1);
	return 0;
}

void kvm_hypx_s2_destroy(struct kvm_s2_mmu *mmu)
{
	struct arm_smccc_res res;
	int vm = READ_ONCE(mmu->hypx_vm);

	if (!vm)
		return;

	/*
	 * A vCPU run reads the handle and enters EL2 with IRQs off: once no
	 * run can still use it, the handle can't be busy nor be reused
	 * under a running vCPU.
	 */
	WRITE_ONCE(mmu->hypx_vm, 0);
	synchronize_rcu();
	WARN_ON(hypx_smc(HYPX_FN_VM_DESTROY, vm, 0, 0, &res));
	bitmap_free(mmu->hypx_tables);
	mmu->hypx_tables = NULL;
}

bool kvm_hypx_has_blocks(void)
{
	return hypx_blocks;
}

/*
 * Frees the table of a 2 MB region mapped in pages, other than the one of
 * @ipa, by unmapping the region from HypX only. KVM keeps its mappings, and
 * the guest faults the pages back in (see stage2_map_walker_try_leaf()).
 * Called with the MMU lock held, like every map and unmap.
 */
static bool hypx_evict_table(struct kvm_s2_mmu *mmu, int vm, u64 ipa)
{
	unsigned long *tables = mmu->hypx_tables;
	unsigned long keep = ipa >> PMD_SHIFT;
	unsigned long region;
	struct arm_smccc_res res;

	if (!tables)
		return false;

	region = find_next_bit(tables, HYPX_REGIONS, mmu->hypx_evict_next);
	if (region == keep)
		region = find_next_bit(tables, HYPX_REGIONS, keep + 1);
	if (region >= HYPX_REGIONS) {
		region = find_first_bit(tables, HYPX_REGIONS);
		if (region == keep)
			region = find_next_bit(tables, HYPX_REGIONS, keep + 1);
		if (region >= HYPX_REGIONS)
			return false;
	}

	WARN_ON_ONCE(hypx_smc(HYPX_FN_UNMAP_PAGE, region << PMD_SHIFT, vm,
			      PMD_SIZE, &res));
	clear_bit(region, tables);
	mmu->hypx_evict_next = region + 1;
	atomic64_inc(&hypx_table_evictions);
	return true;
}

/* Maps a page or a 2 MB block, freeing tables if the pool runs out. */
static long hypx_map(struct kvm_s2_mmu *mmu, int vm, u64 ipa, u64 pa,
		     u64 size)
{
	u32 fn = size == PMD_SIZE ? HYPX_FN_MAP_BLOCK : HYPX_FN_MAP_PAGE;
	struct arm_smccc_res res;
	unsigned int evicted = 0;
	long ret;

	do {
		ret = hypx_smc(fn, ipa, (unsigned long)__va(pa), vm, &res);
	} while (ret == HYPX_RET_NO_MEMORY && evicted++ < HYPX_MAP_TABLES &&
		 hypx_evict_table(mmu, vm, ipa));

	if (!ret && mmu->hypx_tables) {
		/* A block replaces the region's table. */
		if (size == PMD_SIZE)
			clear_bit(ipa >> PMD_SHIFT, mmu->hypx_tables);
		else
			set_bit(ipa >> PMD_SHIFT, mmu->hypx_tables);
	}
	return ret;
}

int kvm_hypx_s2_map(struct kvm_s2_mmu *mmu, u64 ipa, u64 pa, u64 size)
{
	int vm = READ_ONCE(mmu->hypx_vm);
	u64 off;
	long ret;

	if (!vm)
		return -EINVAL;

	if (size == PMD_SIZE && hypx_blocks)
		return hypx_errno(hypx_map(mmu, vm, ipa, pa, size));

	for (off = 0; off < size; off += PAGE_SIZE) {
		ret = hypx_map(mmu, vm, ipa + off, pa + off, PAGE_SIZE);
		if (ret) {
			kvm_hypx_s2_unmap(mmu, ipa, off);
			return hypx_errno(ret);
		}
	}
	return 0;
}

void kvm_hypx_s2_unmap(struct kvm_s2_mmu *mmu, u64 ipa, u64 size)
{
	struct arm_smccc_res res;
	int vm = READ_ONCE(mmu->hypx_vm);
	u64 off;

	if (!vm)
		return;

	if (size == PMD_SIZE && hypx_blocks) {
		WARN_ON_ONCE(hypx_smc(HYPX_FN_UNMAP_PAGE, ipa, vm, PMD_SIZE,
				      &res));
		if (mmu->hypx_tables)
			clear_bit(ipa >> PMD_SHIFT, mmu->hypx_tables);
		return;
	}

	for (off = 0; off < size; off += PAGE_SIZE)
		WARN_ON_ONCE(hypx_smc(HYPX_FN_UNMAP_PAGE, ipa + off, vm, 0,
				      &res));
}

/* The nVHE __kvm_adjust_pc() for 64-bit EL1 guests, on KVM's copy of the state. */
static void hypx_adjust_pc(struct kvm_vcpu *vcpu)
{
	u64 flags = vcpu->arch.flags;
	unsigned long old, sctlr;

	if (flags & KVM_ARM64_PENDING_EXCEPTION) {
		if ((flags & KVM_ARM64_EXCEPT_MASK) ==
		    (KVM_ARM64_EXCEPT_AA64_ELx_SYNC | KVM_ARM64_EXCEPT_AA64_EL1)) {
			old = *vcpu_cpsr(vcpu);
			sctlr = __vcpu_sys_reg(vcpu, SCTLR_EL1);
			__vcpu_sys_reg(vcpu, ELR_EL1) = *vcpu_pc(vcpu);
			*vcpu_pc(vcpu) = __vcpu_sys_reg(vcpu, VBAR_EL1) +
					 get_except64_offset(old, PSR_MODE_EL1h,
							     except_type_sync);
			*vcpu_cpsr(vcpu) = get_except64_cpsr(old, false, sctlr,
							     PSR_MODE_EL1h);
			__vcpu_sys_reg(vcpu, SPSR_EL1) = old;
		}
		vcpu->arch.flags &= ~(KVM_ARM64_PENDING_EXCEPTION |
				      KVM_ARM64_EXCEPT_MASK);
	} else if (flags & KVM_ARM64_INCREMENT_PC) {
		if (vcpu_mode_is_32bit(vcpu)) {
			kvm_skip_instr32(vcpu);
		} else {
			*vcpu_pc(vcpu) += 4;
			*vcpu_cpsr(vcpu) &= ~PSR_BTYPE_MASK;
		}
		*vcpu_cpsr(vcpu) &= ~DBG_SPSR_SS;
		vcpu->arch.flags &= ~KVM_ARM64_INCREMENT_PC;
	}
}

/*
 * The MIDR every vCPU sees, wherever its thread runs. vCPU threads float
 * across both clusters, and a guest picks its errata workarounds by MIDR:
 * with the biggest CPU's (Cortex-A73 here) it applies erratum 858921's
 * CNTVCT workaround, which v8.0 can't enforce by trapping, on every CPU.
 * Computed at the first run, once CPU capacities are final.
 */
static u32 hypx_vm_midr(void)
{
	static u32 vm_midr;
	unsigned long cap, best = 0;
	u32 midr = READ_ONCE(vm_midr);
	int cpu;

	if (midr)
		return midr;
	midr = read_cpuid_id();
	for_each_possible_cpu(cpu) {
		cap = topology_get_cpu_scale(cpu);
		if (per_cpu(cpu_data, cpu).reg_midr && cap >= best) {
			best = cap;
			midr = (u32)per_cpu(cpu_data, cpu).reg_midr;
		}
	}
	WRITE_ONCE(vm_midr, midr);
	return midr;
}

static void hypx_load_vcpu(struct hypx_vcpu *h, struct kvm_vcpu *vcpu)
{
	struct kvm_cpu_context *ctxt = &vcpu->arch.ctxt;
	struct vgic_v3_cpu_if *cpu_if = &vcpu->arch.vgic_cpu.vgic_v3;
	int i;

	h->magic = HYPX_VCPU_MAGIC;
	/* EL2 keeps only the bits a guest may control. */
	h->hcr_flags = vcpu->arch.hcr_el2;
	memcpy(h->x, ctxt->regs.regs, sizeof(h->x));
	h->pc = ctxt->regs.pc;
	h->pstate = ctxt->regs.pstate;
	for (i = 0; i < HSYS_COUNT; i++)
		h->sys[i] = ctxt->sys_regs[hypx_sys_reg[i]];
	h->sys[HSYS_SP_EL0] = ctxt->regs.sp;
	h->cntvoff = ctxt->sys_regs[CNTVOFF_EL2];
	h->vpidr = hypx_vm_midr();
	h->vmpidr = ctxt->sys_regs[MPIDR_EL1];

	memcpy(h->fp.v, ctxt->fp_regs.vregs, sizeof(h->fp.v));
	h->fp.fpsr = ctxt->fp_regs.fpsr;
	h->fp.fpcr = ctxt->fp_regs.fpcr;

	/*
	 * Like __vgic_v3_restore_state(), which leaves ICH_HCR_EL2 off when
	 * no list register is in use.
	 */
	h->vgic.hcr = cpu_if->used_lrs ? cpu_if->vgic_hcr : 0;
	h->vgic.vmcr = cpu_if->vgic_vmcr;
	h->vgic.ap0r0 = cpu_if->vgic_ap0r[0];
	h->vgic.ap1r0 = cpu_if->vgic_ap1r[0];
	for (i = 0; i < HYPX_VGIC_LRS; i++)
		h->vgic.lr[i] = i < cpu_if->used_lrs ? cpu_if->vgic_lr[i] : 0;
}

static void hypx_store_vcpu(struct kvm_vcpu *vcpu, const struct hypx_vcpu *h)
{
	struct kvm_cpu_context *ctxt = &vcpu->arch.ctxt;
	struct vgic_v3_cpu_if *cpu_if = &vcpu->arch.vgic_cpu.vgic_v3;
	int i;

	memcpy(ctxt->regs.regs, h->x, sizeof(h->x));
	ctxt->regs.pc = h->pc;
	ctxt->regs.pstate = h->pstate;
	for (i = 0; i < HSYS_COUNT; i++)
		ctxt->sys_regs[hypx_sys_reg[i]] = h->sys[i];
	ctxt->regs.sp = h->sys[HSYS_SP_EL0];

	memcpy(ctxt->fp_regs.vregs, h->fp.v, sizeof(h->fp.v));
	ctxt->fp_regs.fpsr = h->fp.fpsr;
	ctxt->fp_regs.fpcr = h->fp.fpcr;

	/* Taking the vSError clears HCR_EL2.VSE (see __deactivate_traps()). */
	if (vcpu->arch.hcr_el2 & HCR_VSE) {
		vcpu->arch.hcr_el2 &= ~HCR_VSE;
		vcpu->arch.hcr_el2 |= h->hcr_flags & HCR_VSE;
	}

	/* As __vgic_v3_save_state() */
	for (i = 0; i < cpu_if->used_lrs; i++) {
		if (h->vgic.elrsr & BIT(i))
			cpu_if->vgic_lr[i] &= ~ICH_LR_STATE;
		else
			cpu_if->vgic_lr[i] = h->vgic.lr[i];
	}
	cpu_if->vgic_vmcr = h->vgic.vmcr;
	cpu_if->vgic_ap0r[0] = h->vgic.ap0r0;
	cpu_if->vgic_ap1r[0] = h->vgic.ap1r0;

	vcpu->arch.fault.esr_el2 = h->esr;
	vcpu->arch.fault.far_el2 = h->far;
	vcpu->arch.fault.hpfar_el2 = h->hpfar;
}

static int hypx_vcpu_run(struct kvm_vcpu *vcpu)
{
	struct hypx_vcpu *h = this_cpu_read(hypx_vcpu_page);
	int vm = READ_ONCE(vcpu->arch.hw_mmu->hypx_vm);
	struct arm_smccc_res res;
	u64 start, end;
	bool masked;
	long ret;

	if (!vm)
		return ARM_EXCEPTION_IL;

	hypx_adjust_pc(vcpu);
	hypx_load_vcpu(h, vcpu);

	masked = kvm_timer_hypx_mask(vcpu);
	start = __arch_counter_get_cntvct();
	ret = hypx_smc(HYPX_FN_VCPU_RUN, (unsigned long)h, vm, 0, &res);
	end = __arch_counter_get_cntvct();
	if (masked)
		kvm_timer_hypx_unmask();
	if (ret) {
		pr_err_ratelimited("kvm/hypx: vCPU run refused: %ld\n", ret);
		return ARM_EXCEPTION_IL;
	}

	hypx_store_vcpu(vcpu, h);
	hypx_account(vcpu, h, start, end, res.a3);

	switch (h->exit_reason) {
	case HYPX_EXIT_SYNC:
		return ARM_EXCEPTION_TRAP;
	case HYPX_EXIT_IRQ:
	case HYPX_EXIT_FIQ:
		return ARM_EXCEPTION_IRQ;
	case HYPX_EXIT_SERROR:
		return ARM_EXCEPTION_EL1_SERROR;
	default:
		pr_err_ratelimited("kvm/hypx: exit reason %llu, ESR %llx\n",
				   h->exit_reason, h->esr);
		return ARM_EXCEPTION_IL;
	}
}

unsigned long kvm_hypx_call(unsigned long id, unsigned long a1,
			    unsigned long a2, unsigned long a3)
{
	switch (id) {
	case __KVM_HOST_SMCCC_FUNC___kvm_vcpu_run:
		return hypx_vcpu_run((struct kvm_vcpu *)a1);
	case __KVM_HOST_SMCCC_FUNC___kvm_adjust_pc:
		hypx_adjust_pc((struct kvm_vcpu *)a1);
		return 0;
	case __KVM_HOST_SMCCC_FUNC___kvm_get_mdcr_el2:
		return hypx_read_reg(HYPX_REG_MDCR_EL2);
	case __KVM_HOST_SMCCC_FUNC___vgic_v3_get_gic_config:
		/* Bit 63 clear: no GICv2-compatible CPU interface. */
		return hypx_read_reg(HYPX_REG_ICH_VTR_EL2);
	case __KVM_HOST_SMCCC_FUNC___kvm_flush_vm_context:
	case __KVM_HOST_SMCCC_FUNC___kvm_tlb_flush_vmid_ipa:
	case __KVM_HOST_SMCCC_FUNC___kvm_tlb_flush_vmid:
	case __KVM_HOST_SMCCC_FUNC___kvm_flush_cpu_context:
		/*
		 * EL2 invalidates its stage-2 on every change and guests run
		 * with HCR_EL2.FB, so their own TLB maintenance is broadcast.
		 */
	case __KVM_HOST_SMCCC_FUNC___kvm_timer_set_cntvoff:
		/* Each run loads the vCPU's CNTVOFF_EL2. */
	case __KVM_HOST_SMCCC_FUNC___vgic_v3_init_lrs:
	case __KVM_HOST_SMCCC_FUNC___vgic_v3_save_vmcr_aprs:
	case __KVM_HOST_SMCCC_FUNC___vgic_v3_restore_vmcr_aprs:
		/* The list registers, VMCR and APRs travel with each run. */
		return 0;
	default:
		WARN_ONCE(1, "kvm/hypx: unsupported hyp call %lu\n", id);
		return 0;
	}
}
