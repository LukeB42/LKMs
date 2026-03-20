// SPDX-License-Identifier: MIT-Modern-Variant
/*
 * phonon.c - hardware side-channel detection & CPU topology isolation
 *
 * Features:
 *  26. PMU Side-Channel Detector
 *  36. NUMA Isolation Enforcer
 *  38. Spectre Mitigation Integrity Checker
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/perf_event.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/cpumask.h>
#include <linux/smp.h>
#include <linux/topology.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/hashtable.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/timer.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/atomic.h>
#include <linux/moduleparam.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <linux/string.h>
#include <asm/msr.h>
#include <asm/processor.h>
#include <asm/cpufeature.h>

MODULE_LICENSE("MIT");
MODULE_VERSION("0.0.1");
MODULE_AUTHOR("Float64");
MODULE_DESCRIPTION("Hardware side-channel detection and CPU topology isolation");

#ifndef MSR_IA32_SPEC_CTRL
#define MSR_IA32_SPEC_CTRL	0x00000048
#endif
#ifndef MSR_IA32_ARCH_CAPABILITIES
#define MSR_IA32_ARCH_CAPABILITIES	0x0000010a
#endif

/* SPEC_CTRL bits */
#define SPEC_CTRL_IBRS		BIT(0)
#define SPEC_CTRL_STIBP		BIT(1)
#define SPEC_CTRL_SSBD		BIT(2)

static int pmu_alert_threshold = 50000;
module_param(pmu_alert_threshold, int, 0644);
MODULE_PARM_DESC(pmu_alert_threshold, "LLC miss rate alert threshold (misses/ms)");

static struct proc_dir_entry *phonon_dir;
static struct timer_list phonon_timer;

/* =========================================================
 * Feature 26: PMU Side-Channel Detector
 * ========================================================= */

static struct perf_event **llc_events;
static struct perf_event **branch_events;
static u64 *llc_last_count;
static u64 *branch_last_count;
static ktime_t pmu_last_read;

static DEFINE_SPINLOCK(pmu_lock);
static atomic_t pmu_alerts = ATOMIC_INIT(0);

struct pmu_cpu_stat {
	u64 llc_rate;     /* misses/ms */
	u64 branch_rate;  /* misses/ms */
	bool alert;
};

static struct pmu_cpu_stat *pmu_stats;

static void pmu_overflow_handler(struct perf_event *event,
				 struct perf_sample_data *data,
				 struct pt_regs *regs)
{
	/* Overflow just means counter wrapped; we read periodically */
}

static void pmu_read_cpu(void *info)
{
	int cpu = smp_processor_id();
	u64 llc_count = 0, branch_count = 0;
	u64 enabled, running;
	u64 llc_delta, branch_delta;
	ktime_t now;
	s64 elapsed_ms;
	unsigned long flags;

	if (!llc_events || !llc_events[cpu] || IS_ERR(llc_events[cpu]))
		return;

	now = ktime_get();
	llc_count = perf_event_read_value(llc_events[cpu], &enabled, &running);

	if (branch_events && branch_events[cpu] && !IS_ERR(branch_events[cpu]))
		branch_count = perf_event_read_value(branch_events[cpu],
						     &enabled, &running);

	spin_lock_irqsave(&pmu_lock, flags);
	elapsed_ms = ktime_ms_delta(now, pmu_last_read);
	if (elapsed_ms < 1)
		elapsed_ms = 1;

	llc_delta = llc_count - llc_last_count[cpu];
	branch_delta = branch_count - branch_last_count[cpu];

	llc_last_count[cpu] = llc_count;
	branch_last_count[cpu] = branch_count;

	if (pmu_stats) {
		pmu_stats[cpu].llc_rate = div64_u64(llc_delta, (u64)elapsed_ms);
		pmu_stats[cpu].branch_rate = div64_u64(branch_delta, (u64)elapsed_ms);
		pmu_stats[cpu].alert =
			(pmu_stats[cpu].llc_rate > (u64)pmu_alert_threshold);
	}
	spin_unlock_irqrestore(&pmu_lock, flags);

	if (pmu_stats && pmu_stats[cpu].alert) {
		atomic_inc(&pmu_alerts);
		pr_warn_ratelimited("phonon: PMU high LLC rate CPU%d: %llu/ms\n",
			cpu, pmu_stats[cpu].llc_rate);
	}
}

static int pmu_stats_show(struct seq_file *m, void *v)
{
	int cpu;
	unsigned long flags;

	seq_printf(m, "PMU alerts: %d (threshold: %d/ms)\n",
		atomic_read(&pmu_alerts), pmu_alert_threshold);
	seq_printf(m, "%-6s %-16s %-16s %s\n",
		"CPU", "llc_miss/ms", "branch_miss/ms", "alert");

	spin_lock_irqsave(&pmu_lock, flags);
	if (pmu_stats) {
		for_each_possible_cpu(cpu) {
			seq_printf(m, "%-6d %-16llu %-16llu %s\n",
				cpu,
				pmu_stats[cpu].llc_rate,
				pmu_stats[cpu].branch_rate,
				pmu_stats[cpu].alert ? "YES" : "no");
		}
	}
	spin_unlock_irqrestore(&pmu_lock, flags);
	return 0;
}

static int pmu_stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, pmu_stats_show, NULL);
}

static const struct proc_ops pmu_stats_ops = {
	.proc_open    = pmu_stats_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Feature 36: NUMA Isolation Enforcer
 * ========================================================= */

struct numa_protected_proc {
	struct hlist_node node;
	pid_t pid;
	int assigned_node;
	u32 key;
};

static DECLARE_HASHTABLE(numa_table, 8);
static DEFINE_MUTEX(numa_lock);
static atomic_t numa_violations = ATOMIC_INIT(0);

static int numa_protect_write(struct file *file, const char __user *buf,
			      size_t count, loff_t *ppos)
{
	char kbuf[32];
	pid_t pid;
	struct task_struct *task;
	struct numa_protected_proc *np;
	u32 key;
	int node;
	size_t len = min(count, sizeof(kbuf) - 1);

	if (copy_from_user(kbuf, buf, len))
		return -EFAULT;
	kbuf[len] = '\0';

	if (kstrtoint(kbuf, 10, &pid) < 0)
		return -EINVAL;

	/* Find the task */
	rcu_read_lock();
	task = find_task_by_vpid(pid);
	if (!task) {
		rcu_read_unlock();
		return -ESRCH;
	}
	get_task_struct(task);
	rcu_read_unlock();

	/* Assign to NUMA node 0 by default, or the task's current node */
	node = 0;
#ifdef CONFIG_NUMA
	node = task_node(task);
#endif
	/* Pin CPUs */
	{
		const struct cpumask *node_mask = cpumask_of_node(node);

		if (!cpumask_empty(node_mask))
			set_cpus_allowed_ptr(task, node_mask);
	}

	key = hash_32(pid, 8);
	mutex_lock(&numa_lock);
	np = kmalloc(sizeof(*np), GFP_KERNEL);
	if (np) {
		np->pid = pid;
		np->assigned_node = node;
		np->key = key;
		hash_add(numa_table, &np->node, key);
		pr_info("phonon: NUMA protect pid=%d node=%d\n", pid, node);
	}
	mutex_unlock(&numa_lock);

	put_task_struct(task);
	return count;
}

static int numa_protect_show(struct seq_file *m, void *v)
{
	struct numa_protected_proc *np;
	int bkt;

	seq_printf(m, "NUMA violations (cross-node allocs logged): %d\n",
		atomic_read(&numa_violations));
	seq_printf(m, "Write a PID to this file to protect it.\n");
	seq_printf(m, "%-8s %s\n", "pid", "node");
	mutex_lock(&numa_lock);
	hash_for_each(numa_table, bkt, np, node) {
		seq_printf(m, "%-8d %d\n", np->pid, np->assigned_node);
	}
	mutex_unlock(&numa_lock);
	return 0;
}

static int numa_protect_open(struct inode *inode, struct file *file)
{
	return single_open(file, numa_protect_show, NULL);
}

static const struct proc_ops numa_protect_ops = {
	.proc_open    = numa_protect_open,
	.proc_read    = seq_read,
	.proc_write   = numa_protect_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Feature 38: Spectre Mitigation Integrity Checker
 * ========================================================= */

struct msr_snapshot {
	u64 spec_ctrl;
	u64 arch_caps;
	bool spec_ctrl_ok;
	bool arch_caps_ok;
};

static struct msr_snapshot *initial_msrs;  /* per-cpu */
static struct msr_snapshot *current_msrs;  /* per-cpu, refreshed by timer */
static DEFINE_SPINLOCK(msr_lock);
static atomic_t msr_alert_count = ATOMIC_INIT(0);

static char vuln_spectre_v2[256];
static char vuln_mds[256];
static bool vuln_info_loaded;
static struct work_struct vuln_read_work;

static void read_vuln_files(struct work_struct *work)
{
	struct file *f;
	loff_t pos;
	ssize_t n;

	f = filp_open("/sys/devices/system/cpu/vulnerabilities/spectre_v2",
		      O_RDONLY, 0);
	if (!IS_ERR(f)) {
		pos = 0;
		n = kernel_read(f, vuln_spectre_v2,
				sizeof(vuln_spectre_v2) - 1, &pos);
		if (n > 0) {
			vuln_spectre_v2[n] = '\0';
			/* strip trailing newline */
			if (n > 0 && vuln_spectre_v2[n-1] == '\n')
				vuln_spectre_v2[n-1] = '\0';
		}
		filp_close(f, NULL);
	}

	f = filp_open("/sys/devices/system/cpu/vulnerabilities/mds",
		      O_RDONLY, 0);
	if (!IS_ERR(f)) {
		pos = 0;
		n = kernel_read(f, vuln_mds, sizeof(vuln_mds) - 1, &pos);
		if (n > 0) {
			vuln_mds[n] = '\0';
			if (n > 0 && vuln_mds[n-1] == '\n')
				vuln_mds[n-1] = '\0';
		}
		filp_close(f, NULL);
	}

	vuln_info_loaded = true;
	pr_info("phonon: spectre_v2 status: %s\n", vuln_spectre_v2);
}

static void read_msrs_on_cpu(void *info)
{
	struct msr_snapshot *snap = (struct msr_snapshot *)info;
	int cpu = smp_processor_id();

	snap[cpu].spec_ctrl_ok =
		(rdmsrl_safe(MSR_IA32_SPEC_CTRL, &snap[cpu].spec_ctrl) == 0);
	snap[cpu].arch_caps_ok =
		(rdmsrl_safe(MSR_IA32_ARCH_CAPABILITIES, &snap[cpu].arch_caps) == 0);
}

static void check_msr_drift(int cpu)
{
	unsigned long flags;

	if (!initial_msrs || !current_msrs)
		return;
	if (!initial_msrs[cpu].spec_ctrl_ok || !current_msrs[cpu].spec_ctrl_ok)
		return;

	spin_lock_irqsave(&msr_lock, flags);

	/* IBRS: bit 0 */
	if ((initial_msrs[cpu].spec_ctrl & SPEC_CTRL_IBRS) &&
	    !(current_msrs[cpu].spec_ctrl & SPEC_CTRL_IBRS)) {
		atomic_inc(&msr_alert_count);
		spin_unlock_irqrestore(&msr_lock, flags);
		pr_alert("phonon: IBRS disabled on CPU%d! was=0x%llx now=0x%llx\n",
			cpu, initial_msrs[cpu].spec_ctrl,
			current_msrs[cpu].spec_ctrl);
		return;
	}
	/* STIBP: bit 1 */
	if ((initial_msrs[cpu].spec_ctrl & SPEC_CTRL_STIBP) &&
	    !(current_msrs[cpu].spec_ctrl & SPEC_CTRL_STIBP)) {
		atomic_inc(&msr_alert_count);
		spin_unlock_irqrestore(&msr_lock, flags);
		pr_alert("phonon: STIBP disabled on CPU%d! was=0x%llx now=0x%llx\n",
			cpu, initial_msrs[cpu].spec_ctrl,
			current_msrs[cpu].spec_ctrl);
		return;
	}
	/* SSBD: bit 2 */
	if ((initial_msrs[cpu].spec_ctrl & SPEC_CTRL_SSBD) &&
	    !(current_msrs[cpu].spec_ctrl & SPEC_CTRL_SSBD)) {
		atomic_inc(&msr_alert_count);
		spin_unlock_irqrestore(&msr_lock, flags);
		pr_alert("phonon: SSBD disabled on CPU%d! was=0x%llx now=0x%llx\n",
			cpu, initial_msrs[cpu].spec_ctrl,
			current_msrs[cpu].spec_ctrl);
		return;
	}

	spin_unlock_irqrestore(&msr_lock, flags);
}

static int spectre_show(struct seq_file *m, void *v)
{
	int cpu;

	seq_printf(m, "MSR alert count: %d\n", atomic_read(&msr_alert_count));

	if (vuln_info_loaded) {
		seq_printf(m, "spectre_v2: %s\n", vuln_spectre_v2);
		seq_printf(m, "mds:        %s\n", vuln_mds);
	} else {
		seq_printf(m, "vulnerability info: not yet loaded\n");
	}

	seq_printf(m, "\n%-6s %-18s %-6s %-6s %-6s\n",
		"CPU", "SPEC_CTRL", "IBRS", "STIBP", "SSBD");

	for_each_possible_cpu(cpu) {
		if (!initial_msrs || !initial_msrs[cpu].spec_ctrl_ok) {
			seq_printf(m, "%-6d (MSR not available)\n", cpu);
			continue;
		}
		seq_printf(m, "%-6d 0x%-16llx %-6s %-6s %-6s\n",
			cpu,
			initial_msrs[cpu].spec_ctrl,
			(initial_msrs[cpu].spec_ctrl & SPEC_CTRL_IBRS) ?
				"ON" : "off",
			(initial_msrs[cpu].spec_ctrl & SPEC_CTRL_STIBP) ?
				"ON" : "off",
			(initial_msrs[cpu].spec_ctrl & SPEC_CTRL_SSBD) ?
				"ON" : "off");
	}
	return 0;
}

static int spectre_open(struct inode *inode, struct file *file)
{
	return single_open(file, spectre_show, NULL);
}

static const struct proc_ops spectre_ops = {
	.proc_open    = spectre_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Timer callback
 * ========================================================= */

static void phonon_timer_fn(struct timer_list *t)
{
	int cpu;

	/* PMU: read all CPUs */
	pmu_last_read = ktime_get();
	on_each_cpu(pmu_read_cpu, NULL, 1);

	/* MSR: re-read and check drift */
	if (current_msrs) {
		on_each_cpu(read_msrs_on_cpu, current_msrs, 1);
		for_each_possible_cpu(cpu)
			check_msr_drift(cpu);
	}

	mod_timer(t, jiffies + msecs_to_jiffies(1000));
}

/* =========================================================
 * Module init / exit
 * ========================================================= */

static void pmu_cleanup(void)
{
	int cpu;
	int ncpus = num_possible_cpus();

	if (llc_events) {
		for (cpu = 0; cpu < ncpus; cpu++) {
			if (llc_events[cpu] && !IS_ERR(llc_events[cpu]))
				perf_event_release_kernel(llc_events[cpu]);
		}
		kfree(llc_events);
		llc_events = NULL;
	}
	if (branch_events) {
		for (cpu = 0; cpu < ncpus; cpu++) {
			if (branch_events[cpu] && !IS_ERR(branch_events[cpu]))
				perf_event_release_kernel(branch_events[cpu]);
		}
		kfree(branch_events);
		branch_events = NULL;
	}
	kfree(llc_last_count);
	llc_last_count = NULL;
	kfree(branch_last_count);
	branch_last_count = NULL;
	kfree(pmu_stats);
	pmu_stats = NULL;
}

static void numa_cleanup(void)
{
	struct numa_protected_proc *np;
	struct hlist_node *tmp;
	int bkt;

	mutex_lock(&numa_lock);
	hash_for_each_safe(numa_table, bkt, tmp, np, node) {
		hash_del(&np->node);
		kfree(np);
	}
	mutex_unlock(&numa_lock);
}

static int __init phonon_init(void)
{
	int cpu, ncpus;
	struct perf_event_attr attr;
	int ret = 0;

	ncpus = num_possible_cpus();

	phonon_dir = proc_mkdir("phonon", NULL);
	if (!phonon_dir)
		return -ENOMEM;

	/* --- Feature 26: PMU setup --- */
	llc_events = kcalloc(ncpus, sizeof(*llc_events), GFP_KERNEL);
	branch_events = kcalloc(ncpus, sizeof(*branch_events), GFP_KERNEL);
	llc_last_count = kcalloc(ncpus, sizeof(*llc_last_count), GFP_KERNEL);
	branch_last_count = kcalloc(ncpus, sizeof(*branch_last_count), GFP_KERNEL);
	pmu_stats = kcalloc(ncpus, sizeof(*pmu_stats), GFP_KERNEL);

	if (!llc_events || !branch_events || !llc_last_count ||
	    !branch_last_count || !pmu_stats) {
		ret = -ENOMEM;
		goto err_pmu;
	}

	memset(&attr, 0, sizeof(attr));
	attr.type   = PERF_TYPE_HARDWARE;
	attr.size   = sizeof(attr);
	attr.pinned = 1;

	for_each_possible_cpu(cpu) {
		attr.config = PERF_COUNT_HW_CACHE_MISSES;
		llc_events[cpu] = perf_event_create_kernel_counter(
			&attr, cpu, NULL, pmu_overflow_handler, NULL);
		if (IS_ERR(llc_events[cpu])) {
			pr_warn("phonon: LLC perf event CPU%d failed (%ld)\n",
				cpu, PTR_ERR(llc_events[cpu]));
		}

		attr.config = PERF_COUNT_HW_BRANCH_MISSES;
		branch_events[cpu] = perf_event_create_kernel_counter(
			&attr, cpu, NULL, pmu_overflow_handler, NULL);
		if (IS_ERR(branch_events[cpu])) {
			pr_warn("phonon: branch perf event CPU%d failed (%ld)\n",
				cpu, PTR_ERR(branch_events[cpu]));
		}
	}

	pmu_last_read = ktime_get();
	proc_create("pmu_stats", 0444, phonon_dir, &pmu_stats_ops);

	/* --- Feature 36: NUMA --- */
	proc_create("numa_protection", 0644, phonon_dir, &numa_protect_ops);

	/* --- Feature 38: MSR snapshot --- */
	initial_msrs = kcalloc(ncpus, sizeof(*initial_msrs), GFP_KERNEL);
	current_msrs = kcalloc(ncpus, sizeof(*current_msrs), GFP_KERNEL);
	if (!initial_msrs || !current_msrs) {
		pr_warn("phonon: failed to alloc MSR buffers\n");
	} else {
		on_each_cpu(read_msrs_on_cpu, initial_msrs, 1);
		memcpy(current_msrs, initial_msrs,
		       ncpus * sizeof(*initial_msrs));
	}

	INIT_WORK(&vuln_read_work, read_vuln_files);
	schedule_work(&vuln_read_work);

	proc_create("spectre_status", 0444, phonon_dir, &spectre_ops);

	/* Start periodic timer */
	timer_setup(&phonon_timer, phonon_timer_fn, 0);
	mod_timer(&phonon_timer, jiffies + msecs_to_jiffies(1000));

	pr_info("phonon: loaded — PMU monitoring %d CPUs, Spectre MSR checks active\n",
		ncpus);
	return 0;

err_pmu:
	pmu_cleanup();
	remove_proc_subtree("phonon", NULL);
	return ret;
}

static void __exit phonon_exit(void)
{
	del_timer_sync(&phonon_timer);
	flush_work(&vuln_read_work);

	pmu_cleanup();
	numa_cleanup();

	kfree(initial_msrs);
	initial_msrs = NULL;
	kfree(current_msrs);
	current_msrs = NULL;

	remove_proc_subtree("phonon", NULL);
	pr_info("phonon: unloaded\n");
}

module_init(phonon_init);
module_exit(phonon_exit);
