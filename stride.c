// SPDX-License-Identifier: MIT-Modern-Variant
/*
 * stride.c - Syscall monitoring, profiling and dispatch-table hardening
 *
 * Features:
 *   4.  Syscall Anomaly Detector
 *   14. Seccomp Auto-Profiler
 *   15. Syscall Table Integrity Monitor
 *   20. Randomized Syscall Numbering (infrastructure)
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/hashtable.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/timer.h>
#include <linux/jiffies.h>
#include <linux/random.h>
#include <linux/bitops.h>
#include <linux/bitmap.h>
#include <linux/atomic.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <trace/events/syscalls.h>

MODULE_LICENSE("MIT");
MODULE_VERSION("0.0.1");
MODULE_AUTHOR("Float64");
MODULE_DESCRIPTION("Syscall monitoring, profiling and dispatch-table hardening");

/* =========================================================================
 * kallsyms_lookup_name retrieval via kprobe trick
 * ========================================================================= */

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
static kallsyms_lookup_name_t stride_ksym_lookup = NULL;

static struct kprobe kp_ksym = {
	.symbol_name = "kallsyms_lookup_name",
};

/* =========================================================================
 * Constants
 * ========================================================================= */

#define STRIDE_NR_SYSCALLS	512
#define STRIDE_BASELINE_COUNT	1000
#define STRIDE_HTABLE_BITS	10
#define STRIDE_INTEGRITY_SECS	30

/* Syscalls considered suspicious if first seen after baseline */
static const int suspicious_syscalls[] = {
	59,  /* execve */
	57,  /* fork */
	56,  /* clone */
	101, /* ptrace */
	175, /* init_module */
	176, /* delete_module */
};
#define SUSPICIOUS_COUNT ARRAY_SIZE(suspicious_syscalls)

/* =========================================================================
 * Feature 4: Syscall Anomaly Detector
 * ========================================================================= */

struct proc_baseline {
	struct hlist_node node;
	pid_t             pid;
	u16               syscall_counts[STRIDE_NR_SYSCALLS];
	u64               total_calls;
	bool              baseline_ready;
	u32               key;
};

static DECLARE_HASHTABLE(anomaly_table, STRIDE_HTABLE_BITS);
static DEFINE_SPINLOCK(anomaly_lock);
static atomic_t anomaly_alert_count = ATOMIC_INIT(0);

static bool is_suspicious(long nr)
{
	int i;

	if (nr < 0 || nr >= STRIDE_NR_SYSCALLS)
		return false;
	for (i = 0; i < SUSPICIOUS_COUNT; i++) {
		if (suspicious_syscalls[i] == (int)nr)
			return true;
	}
	return false;
}

static struct proc_baseline *anomaly_find(pid_t pid)
{
	struct proc_baseline *pb;
	u32 key = hash_32((u32)pid, STRIDE_HTABLE_BITS);

	hash_for_each_possible(anomaly_table, pb, node, key) {
		if (pb->pid == pid)
			return pb;
	}
	return NULL;
}

static void anomaly_handle_syscall(pid_t pid, long syscall_nr)
{
	struct proc_baseline *pb;
	unsigned long flags;
	u32 key;

	if (syscall_nr < 0 || syscall_nr >= STRIDE_NR_SYSCALLS)
		return;

	spin_lock_irqsave(&anomaly_lock, flags);

	pb = anomaly_find(pid);
	if (!pb) {
		spin_unlock_irqrestore(&anomaly_lock, flags);

		pb = kzalloc(sizeof(*pb), GFP_ATOMIC);
		if (!pb)
			return;

		pb->pid = pid;
		pb->key = hash_32((u32)pid, STRIDE_HTABLE_BITS);

		spin_lock_irqsave(&anomaly_lock, flags);
		/* Check again after re-acquiring the lock */
		if (!anomaly_find(pid))
			hash_add(anomaly_table, &pb->node, pb->key);
		else {
			spin_unlock_irqrestore(&anomaly_lock, flags);
			kfree(pb);
			spin_lock_irqsave(&anomaly_lock, flags);
			pb = anomaly_find(pid);
			if (!pb) {
				spin_unlock_irqrestore(&anomaly_lock, flags);
				return;
			}
		}
	}

	if (!pb->baseline_ready) {
		if (pb->syscall_counts[syscall_nr] < U16_MAX)
			pb->syscall_counts[syscall_nr]++;
		pb->total_calls++;
		if (pb->total_calls >= STRIDE_BASELINE_COUNT)
			pb->baseline_ready = true;
	} else {
		/* Post-baseline: check for suspicious new syscalls */
		if (pb->syscall_counts[syscall_nr] == 0 && is_suspicious(syscall_nr)) {
			atomic_inc(&anomaly_alert_count);
			spin_unlock_irqrestore(&anomaly_lock, flags);
			pr_warn_ratelimited(
				"stride: ANOMALY pid=%d comm=%s syscall=%ld "
				"(first seen post-baseline, suspicious)\n",
				pid, current->comm, syscall_nr);
			return;
		}
		/* Still count it so repeated anomalies are tracked */
		if (pb->syscall_counts[syscall_nr] < U16_MAX)
			pb->syscall_counts[syscall_nr]++;
	}

	spin_unlock_irqrestore(&anomaly_lock, flags);
}

static void anomaly_free_all(void)
{
	struct proc_baseline *pb;
	struct hlist_node *tmp;
	unsigned long flags;
	int bkt;

	spin_lock_irqsave(&anomaly_lock, flags);
	hash_for_each_safe(anomaly_table, bkt, tmp, pb, node) {
		hash_del(&pb->node);
		kfree(pb);
	}
	spin_unlock_irqrestore(&anomaly_lock, flags);
}

/* /proc/stride/anomaly_detector */
static int anomaly_proc_show(struct seq_file *m, void *v)
{
	struct proc_baseline *pb;
	unsigned long flags;
	int bkt;

	seq_printf(m, "Syscall Anomaly Detector\n");
	seq_printf(m, "Total alerts: %d\n\n", atomic_read(&anomaly_alert_count));
	seq_printf(m, "%-8s %-16s %-12s %-8s\n",
		   "PID", "STATUS", "TOTAL_CALLS", "UNIQUE");

	spin_lock_irqsave(&anomaly_lock, flags);
	hash_for_each(anomaly_table, bkt, pb, node) {
		int unique = 0, i;

		for (i = 0; i < STRIDE_NR_SYSCALLS; i++)
			if (pb->syscall_counts[i] > 0)
				unique++;

		seq_printf(m, "%-8d %-16s %-12llu %-8d\n",
			   pb->pid,
			   pb->baseline_ready ? "MONITORING" : "BASELINING",
			   pb->total_calls,
			   unique);
	}
	spin_unlock_irqrestore(&anomaly_lock, flags);
	return 0;
}

static int anomaly_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, anomaly_proc_show, NULL);
}

static const struct proc_ops anomaly_proc_ops = {
	.proc_open    = anomaly_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Feature 14: Seccomp Auto-Profiler
 * ========================================================================= */

struct seccomp_profile {
	struct hlist_node node;
	pid_t             pid;
	char              comm[TASK_COMM_LEN];
	unsigned long     syscall_bitmap[BITS_TO_LONGS(STRIDE_NR_SYSCALLS)];
	u32               key;
};

static DECLARE_HASHTABLE(seccomp_table, STRIDE_HTABLE_BITS);
static DEFINE_SPINLOCK(seccomp_lock);

static struct seccomp_profile *seccomp_find(pid_t pid)
{
	struct seccomp_profile *sp;
	u32 key = hash_32((u32)pid, STRIDE_HTABLE_BITS);

	hash_for_each_possible(seccomp_table, sp, node, key) {
		if (sp->pid == pid)
			return sp;
	}
	return NULL;
}

static void seccomp_handle_syscall(pid_t pid, long syscall_nr)
{
	struct seccomp_profile *sp;
	unsigned long flags;
	u32 key;

	if (syscall_nr < 0 || syscall_nr >= STRIDE_NR_SYSCALLS)
		return;

	spin_lock_irqsave(&seccomp_lock, flags);
	sp = seccomp_find(pid);
	if (!sp) {
		spin_unlock_irqrestore(&seccomp_lock, flags);

		sp = kzalloc(sizeof(*sp), GFP_ATOMIC);
		if (!sp)
			return;

		sp->pid = pid;
		sp->key = hash_32((u32)pid, STRIDE_HTABLE_BITS);
		strscpy(sp->comm, current->comm, TASK_COMM_LEN);

		spin_lock_irqsave(&seccomp_lock, flags);
		if (!seccomp_find(pid)) {
			hash_add(seccomp_table, &sp->node, sp->key);
		} else {
			spin_unlock_irqrestore(&seccomp_lock, flags);
			kfree(sp);
			spin_lock_irqsave(&seccomp_lock, flags);
			sp = seccomp_find(pid);
			if (!sp) {
				spin_unlock_irqrestore(&seccomp_lock, flags);
				return;
			}
		}
	}

	set_bit(syscall_nr, sp->syscall_bitmap);
	spin_unlock_irqrestore(&seccomp_lock, flags);
}

/* Syscall name table for common syscalls (x86_64) */
static const char *stride_syscall_name(int nr)
{
	switch (nr) {
	case   0: return "NR_read";
	case   1: return "NR_write";
	case   2: return "NR_open";
	case   3: return "NR_close";
	case   4: return "NR_stat";
	case   5: return "NR_fstat";
	case   6: return "NR_lstat";
	case   7: return "NR_poll";
	case   8: return "NR_lseek";
	case   9: return "NR_mmap";
	case  10: return "NR_mprotect";
	case  11: return "NR_munmap";
	case  12: return "NR_brk";
	case  13: return "NR_rt_sigaction";
	case  14: return "NR_rt_sigprocmask";
	case  15: return "NR_rt_sigreturn";
	case  16: return "NR_ioctl";
	case  17: return "NR_pread64";
	case  18: return "NR_pwrite64";
	case  19: return "NR_readv";
	case  20: return "NR_writev";
	case  21: return "NR_access";
	case  22: return "NR_pipe";
	case  23: return "NR_select";
	case  24: return "NR_sched_yield";
	case  25: return "NR_mremap";
	case  26: return "NR_msync";
	case  27: return "NR_mincore";
	case  28: return "NR_madvise";
	case  29: return "NR_shmget";
	case  30: return "NR_shmat";
	case  31: return "NR_shmctl";
	case  32: return "NR_dup";
	case  33: return "NR_dup2";
	case  34: return "NR_pause";
	case  35: return "NR_nanosleep";
	case  36: return "NR_getitimer";
	case  37: return "NR_alarm";
	case  38: return "NR_setitimer";
	case  39: return "NR_getpid";
	case  40: return "NR_sendfile";
	case  41: return "NR_socket";
	case  42: return "NR_connect";
	case  43: return "NR_accept";
	case  44: return "NR_sendto";
	case  45: return "NR_recvfrom";
	case  46: return "NR_sendmsg";
	case  47: return "NR_recvmsg";
	case  48: return "NR_shutdown";
	case  49: return "NR_bind";
	case  50: return "NR_listen";
	case  51: return "NR_getsockname";
	case  52: return "NR_getpeername";
	case  53: return "NR_socketpair";
	case  54: return "NR_setsockopt";
	case  55: return "NR_getsockopt";
	case  56: return "NR_clone";
	case  57: return "NR_fork";
	case  58: return "NR_vfork";
	case  59: return "NR_execve";
	case  60: return "NR_exit";
	case  61: return "NR_wait4";
	case  62: return "NR_kill";
	case  63: return "NR_uname";
	case  72: return "NR_fcntl";
	case  78: return "NR_getdents";
	case  79: return "NR_getcwd";
	case  80: return "NR_chdir";
	case  81: return "NR_fchdir";
	case  82: return "NR_rename";
	case  83: return "NR_mkdir";
	case  84: return "NR_rmdir";
	case  85: return "NR_creat";
	case  86: return "NR_link";
	case  87: return "NR_unlink";
	case  88: return "NR_symlink";
	case  89: return "NR_readlink";
	case  90: return "NR_chmod";
	case  91: return "NR_fchmod";
	case  92: return "NR_chown";
	case  93: return "NR_fchown";
	case  94: return "NR_lchown";
	case  95: return "NR_umask";
	case  96: return "NR_gettimeofday";
	case  97: return "NR_getrlimit";
	case  98: return "NR_getrusage";
	case  99: return "NR_sysinfo";
	case 100: return "NR_times";
	case 101: return "NR_ptrace";
	case 102: return "NR_getuid";
	case 105: return "NR_setuid";
	case 110: return "NR_getppid";
	case 111: return "NR_getpgrp";
	case 112: return "NR_setsid";
	case 137: return "NR_statfs";
	case 157: return "NR_prctl";
	case 158: return "NR_arch_prctl";
	case 175: return "NR_init_module";
	case 176: return "NR_delete_module";
	case 186: return "NR_gettid";
	case 202: return "NR_futex";
	case 217: return "NR_getdents64";
	case 218: return "NR_set_tid_address";
	case 228: return "NR_clock_gettime";
	case 230: return "NR_clock_nanosleep";
	case 231: return "NR_exit_group";
	case 232: return "NR_epoll_wait";
	case 233: return "NR_epoll_ctl";
	case 234: return "NR_tgkill";
	case 257: return "NR_openat";
	case 262: return "NR_newfstatat";
	case 269: return "NR_faccessat";
	case 270: return "NR_pselect6";
	case 271: return "NR_ppoll";
	case 272: return "NR_unshare";
	case 281: return "NR_epoll_pwait";
	case 285: return "NR_fallocate";
	case 290: return "NR_eventfd2";
	case 291: return "NR_epoll_create1";
	case 292: return "NR_dup3";
	case 293: return "NR_pipe2";
	case 302: return "NR_prlimit64";
	case 316: return "NR_renameat2";
	case 317: return "NR_seccomp";
	case 318: return "NR_getrandom";
	case 319: return "NR_memfd_create";
	case 322: return "NR_execveat";
	case 332: return "NR_statx";
	case 334: return "NR_rseq";
	default:  return NULL;
	}
}

static void seccomp_emit_profile(struct seccomp_profile *sp)
{
	int nr;
	/* Use a temporary buffer to build the syscall list line */
	char *buf;
	int pos = 0;
	int bufsize = 4096;
	const char *name;
	char nrbuf[16];

	buf = kzalloc(bufsize, GFP_ATOMIC);
	if (!buf) {
		pr_info("stride: SECCOMP_PROFILE pid=%d comm=%s: <oom>\n",
			sp->pid, sp->comm);
		return;
	}

	for_each_set_bit(nr, sp->syscall_bitmap, STRIDE_NR_SYSCALLS) {
		name = stride_syscall_name(nr);
		if (!name) {
			snprintf(nrbuf, sizeof(nrbuf), "NR_%d", nr);
			name = nrbuf;
		}
		if (pos + (int)strlen(name) + 2 < bufsize - 1) {
			if (pos > 0)
				buf[pos++] = ' ';
			pos += scnprintf(buf + pos, bufsize - pos, "%s", name);
		}
	}

	pr_info("stride: SECCOMP_PROFILE pid=%d comm=%s: %s\n",
		sp->pid, sp->comm, buf);
	kfree(buf);
}

static void seccomp_finalize_pid(pid_t pid)
{
	struct seccomp_profile *sp;
	unsigned long flags;

	spin_lock_irqsave(&seccomp_lock, flags);
	sp = seccomp_find(pid);
	if (sp) {
		hash_del(&sp->node);
		spin_unlock_irqrestore(&seccomp_lock, flags);
		seccomp_emit_profile(sp);
		kfree(sp);
		return;
	}
	spin_unlock_irqrestore(&seccomp_lock, flags);
}

static void seccomp_free_all(void)
{
	struct seccomp_profile *sp;
	struct hlist_node *tmp;
	unsigned long flags;
	int bkt;

	spin_lock_irqsave(&seccomp_lock, flags);
	hash_for_each_safe(seccomp_table, bkt, tmp, sp, node) {
		hash_del(&sp->node);
		kfree(sp);
	}
	spin_unlock_irqrestore(&seccomp_lock, flags);
}

/* kprobe on do_exit to capture process exit */
static int do_exit_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	seccomp_finalize_pid(current->pid);
	return 0;
}

static struct kprobe kp_exit = {
	.symbol_name = "do_exit",
	.pre_handler = do_exit_pre_handler,
};

/* /proc/stride/seccomp_profiles */
static int seccomp_proc_show(struct seq_file *m, void *v)
{
	struct seccomp_profile *sp;
	unsigned long flags;
	int bkt, nr;
	const char *name;
	char nrbuf[16];

	seq_printf(m, "Seccomp Auto-Profiler — Active Profiles\n\n");
	seq_printf(m, "%-8s %-16s %s\n", "PID", "COMM", "SYSCALLS");

	spin_lock_irqsave(&seccomp_lock, flags);
	hash_for_each(seccomp_table, bkt, sp, node) {
		seq_printf(m, "%-8d %-16s ", sp->pid, sp->comm);
		for_each_set_bit(nr, sp->syscall_bitmap, STRIDE_NR_SYSCALLS) {
			name = stride_syscall_name(nr);
			if (!name) {
				snprintf(nrbuf, sizeof(nrbuf), "NR_%d", nr);
				name = nrbuf;
			}
			seq_printf(m, "%s ", name);
		}
		seq_putc(m, '\n');
	}
	spin_unlock_irqrestore(&seccomp_lock, flags);
	return 0;
}

static int seccomp_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, seccomp_proc_show, NULL);
}

static const struct proc_ops seccomp_proc_ops = {
	.proc_open    = seccomp_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Shared syscall entry tracepoint handler (Features 4 and 14)
 * ========================================================================= */

static void syscall_entry_probe(void *data, struct pt_regs *regs, long id)
{
	pid_t pid = current->pid;

	anomaly_handle_syscall(pid, id);
	seccomp_handle_syscall(pid, id);
}

/* =========================================================================
 * Feature 15: Syscall Table Integrity Monitor
 * ========================================================================= */

static unsigned long *sys_call_table_ptr = NULL;
static unsigned long syscall_table_snapshot[STRIDE_NR_SYSCALLS];
static DEFINE_SPINLOCK(integrity_lock);
static atomic_t tamper_count = ATOMIC_INIT(0);
static u64 last_checked_jiffies = 0;

/* Mismatch record for /proc display */
#define MAX_MISMATCHES 32
struct integrity_mismatch {
	int  index;
	unsigned long expected;
	unsigned long actual;
};
static struct integrity_mismatch mismatches[MAX_MISMATCHES];
static int mismatch_count = 0;

static struct timer_list integrity_timer;

static void integrity_check(struct timer_list *t)
{
	int i;
	unsigned long flags;
	unsigned long actual;
	int new_tampers = 0;

	if (!sys_call_table_ptr)
		goto rearm;

	spin_lock_irqsave(&integrity_lock, flags);
	mismatch_count = 0;

	for (i = 0; i < STRIDE_NR_SYSCALLS; i++) {
		actual = READ_ONCE(sys_call_table_ptr[i]);
		if (actual != syscall_table_snapshot[i]) {
			pr_alert("stride: INTEGRITY VIOLATION syscall[%d] "
				 "expected=0x%lx actual=0x%lx\n",
				 i, syscall_table_snapshot[i], actual);
			atomic_inc(&tamper_count);
			new_tampers++;

			if (mismatch_count < MAX_MISMATCHES) {
				mismatches[mismatch_count].index    = i;
				mismatches[mismatch_count].expected = syscall_table_snapshot[i];
				mismatches[mismatch_count].actual   = actual;
				mismatch_count++;
			}
		}
	}

	last_checked_jiffies = get_jiffies_64();
	spin_unlock_irqrestore(&integrity_lock, flags);

	if (new_tampers)
		pr_alert("stride: %d syscall table tamper(s) detected this pass "
			 "(total=%d)\n", new_tampers, atomic_read(&tamper_count));

rearm:
	mod_timer(&integrity_timer, jiffies + STRIDE_INTEGRITY_SECS * HZ);
}

/* /proc/stride/syscall_integrity */
static int integrity_proc_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	int i, tc, mc;
	u64 lc;

	spin_lock_irqsave(&integrity_lock, flags);
	tc = atomic_read(&tamper_count);
	lc = last_checked_jiffies;
	mc = mismatch_count;

	seq_printf(m, "Syscall Table Integrity Monitor\n");
	seq_printf(m, "sys_call_table : 0x%lx\n",
		   sys_call_table_ptr ? (unsigned long)sys_call_table_ptr : 0UL);
	seq_printf(m, "entries_checked: %d\n", STRIDE_NR_SYSCALLS);
	seq_printf(m, "tamper_count   : %d\n", tc);
	seq_printf(m, "last_checked   : %llu jiffies ago\n",
		   lc ? (u64)(get_jiffies_64() - lc) : 0ULL);
	seq_printf(m, "check_interval : %d seconds\n", STRIDE_INTEGRITY_SECS);

	if (mc > 0) {
		seq_printf(m, "\nCurrent mismatches (%d):\n", mc);
		seq_printf(m, "  %-8s %-20s %-20s\n",
			   "NR", "EXPECTED", "ACTUAL");
		for (i = 0; i < mc; i++) {
			seq_printf(m, "  %-8d 0x%-18lx 0x%-18lx\n",
				   mismatches[i].index,
				   mismatches[i].expected,
				   mismatches[i].actual);
		}
	} else {
		seq_printf(m, "\nNo mismatches detected.\n");
	}

	spin_unlock_irqrestore(&integrity_lock, flags);
	return 0;
}

static int integrity_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, integrity_proc_show, NULL);
}

static const struct proc_ops integrity_proc_ops = {
	.proc_open    = integrity_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Feature 20: Randomized Syscall Numbering (infrastructure)
 * ========================================================================= */

static u16 syscall_translation[STRIDE_NR_SYSCALLS]; /* obfuscated → real */
static u32 remap_seed = 0;
static bool remap_enabled = false;
static DEFINE_SPINLOCK(remap_lock);

/*
 * kretprobe on syscall_trace_enter to demonstrate the hook mechanism.
 * When remap_enabled is set, the retval (syscall nr in rax) would be
 * translated.  We only log the first interception to avoid spam.
 */
static atomic_t remap_hook_fires = ATOMIC_INIT(0);

static int remap_kret_handler(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	long orig_nr;
	long translated_nr;
	unsigned long flags;
	bool enabled;

	spin_lock_irqsave(&remap_lock, flags);
	enabled = remap_enabled;
	spin_unlock_irqrestore(&remap_lock, flags);

	if (!enabled)
		return 0;

	orig_nr = (long)regs_return_value(regs);
	if (orig_nr < 0 || orig_nr >= STRIDE_NR_SYSCALLS)
		return 0;

	translated_nr = syscall_translation[orig_nr];

	/* Only log first N fires to avoid flooding */
	if (atomic_inc_return(&remap_hook_fires) <= 5) {
		pr_info("stride: remap hook: obfuscated=%ld -> real=%ld\n",
			orig_nr, translated_nr);
	}

	return 0;
}

static struct kretprobe kret_remap = {
	.handler     = remap_kret_handler,
	.maxactive   = 64,
	.kp.symbol_name = "syscall_trace_enter",
};
static bool kret_remap_registered = false;

static void generate_syscall_permutation(void)
{
	u16 temp[STRIDE_NR_SYSCALLS];
	u32 rand_val;
	int i, j;

	get_random_bytes(&remap_seed, sizeof(remap_seed));

	/* Identity mapping first */
	for (i = 0; i < STRIDE_NR_SYSCALLS; i++)
		temp[i] = (u16)i;

	/* Fisher-Yates shuffle using get_random_bytes */
	for (i = STRIDE_NR_SYSCALLS - 1; i > 0; i--) {
		get_random_bytes(&rand_val, sizeof(rand_val));
		j = rand_val % (i + 1);
		/* swap temp[i] and temp[j] */
		u16 t = temp[i];
		temp[i] = temp[j];
		temp[j] = t;
	}

	memcpy(syscall_translation, temp, sizeof(syscall_translation));
	pr_info("stride: syscall obfuscation table generated, seed=%u\n",
		remap_seed);
}

/* /proc/stride/syscall_map (mode 0400) */
static int syscall_map_proc_show(struct seq_file *m, void *v)
{
	int i;

	seq_printf(m, "# Syscall obfuscation map: obfuscated_nr -> real_nr\n");
	seq_printf(m, "# seed=%u\n", remap_seed);
	seq_printf(m, "# Use this table to patch VDSO in userspace\n\n");

	for (i = 0; i < STRIDE_NR_SYSCALLS; i++) {
		if (syscall_translation[i] != (u16)i) /* only non-identity entries */
			seq_printf(m, "%d %d\n", i, (int)syscall_translation[i]);
	}
	return 0;
}

static int syscall_map_proc_open(struct inode *inode, struct file *file)
{
	/* Root-only access enforced by proc mode 0400 */
	return single_open(file, syscall_map_proc_show, NULL);
}

static const struct proc_ops syscall_map_proc_ops = {
	.proc_open    = syscall_map_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* /proc/stride/syscall_remap (write "ENABLE" to activate) */
static ssize_t syscall_remap_write(struct file *file, const char __user *ubuf,
				   size_t count, loff_t *ppos)
{
	char buf[16];
	size_t len = min(count, sizeof(buf) - 1);
	unsigned long flags;

	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';

	/* Strip trailing newline */
	if (len > 0 && buf[len - 1] == '\n')
		buf[len - 1] = '\0';

	if (strcmp(buf, "ENABLE") == 0) {
		spin_lock_irqsave(&remap_lock, flags);
		if (!remap_enabled) {
			remap_enabled = true;
			spin_unlock_irqrestore(&remap_lock, flags);

			if (!kret_remap_registered) {
				int ret = register_kretprobe(&kret_remap);
				if (ret < 0) {
					pr_err("stride: failed to register remap kretprobe: %d\n",
					       ret);
					spin_lock_irqsave(&remap_lock, flags);
					remap_enabled = false;
					spin_unlock_irqrestore(&remap_lock, flags);
					return ret;
				}
				kret_remap_registered = true;
				pr_info("stride: syscall remap ENABLED "
					"(kretprobe on syscall_trace_enter)\n");
			}
		} else {
			spin_unlock_irqrestore(&remap_lock, flags);
			pr_info("stride: syscall remap already enabled\n");
		}
	} else if (strcmp(buf, "DISABLE") == 0) {
		spin_lock_irqsave(&remap_lock, flags);
		if (remap_enabled) {
			remap_enabled = false;
			spin_unlock_irqrestore(&remap_lock, flags);

			if (kret_remap_registered) {
				unregister_kretprobe(&kret_remap);
				kret_remap_registered = false;
				pr_info("stride: syscall remap DISABLED\n");
			}
		} else {
			spin_unlock_irqrestore(&remap_lock, flags);
			pr_info("stride: syscall remap already disabled\n");
		}
	} else {
		pr_warn("stride: syscall_remap: unknown command (use ENABLE or DISABLE)\n");
		return -EINVAL;
	}

	return (ssize_t)count;
}

static int syscall_remap_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	bool enabled;

	spin_lock_irqsave(&remap_lock, flags);
	enabled = remap_enabled;
	spin_unlock_irqrestore(&remap_lock, flags);

	seq_printf(m, "syscall_remap status: %s\n",
		   enabled ? "ENABLED" : "DISABLED");
	seq_printf(m, "hook_fires: %d\n", atomic_read(&remap_hook_fires));
	seq_printf(m, "Write ENABLE or DISABLE to this file.\n");
	return 0;
}

static int syscall_remap_open(struct inode *inode, struct file *file)
{
	return single_open(file, syscall_remap_show, NULL);
}

static const struct proc_ops syscall_remap_proc_ops = {
	.proc_open    = syscall_remap_open,
	.proc_read    = seq_read,
	.proc_write   = syscall_remap_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * /proc/stride directory and entries
 * ========================================================================= */

static struct proc_dir_entry *stride_proc_dir = NULL;

static int stride_proc_init(void)
{
	stride_proc_dir = proc_mkdir("stride", NULL);
	if (!stride_proc_dir) {
		pr_err("stride: failed to create /proc/stride\n");
		return -ENOMEM;
	}

	if (!proc_create("anomaly_detector", 0444, stride_proc_dir,
			 &anomaly_proc_ops)) {
		pr_err("stride: failed to create /proc/stride/anomaly_detector\n");
		return -ENOMEM;
	}

	if (!proc_create("seccomp_profiles", 0444, stride_proc_dir,
			 &seccomp_proc_ops)) {
		pr_err("stride: failed to create /proc/stride/seccomp_profiles\n");
		return -ENOMEM;
	}

	if (!proc_create("syscall_integrity", 0444, stride_proc_dir,
			 &integrity_proc_ops)) {
		pr_err("stride: failed to create /proc/stride/syscall_integrity\n");
		return -ENOMEM;
	}

	/* mode 0400: root read-only */
	if (!proc_create("syscall_map", 0400, stride_proc_dir,
			 &syscall_map_proc_ops)) {
		pr_err("stride: failed to create /proc/stride/syscall_map\n");
		return -ENOMEM;
	}

	if (!proc_create("syscall_remap", 0600, stride_proc_dir,
			 &syscall_remap_proc_ops)) {
		pr_err("stride: failed to create /proc/stride/syscall_remap\n");
		return -ENOMEM;
	}

	return 0;
}

static void stride_proc_exit(void)
{
	if (stride_proc_dir) {
		remove_proc_entry("anomaly_detector", stride_proc_dir);
		remove_proc_entry("seccomp_profiles",  stride_proc_dir);
		remove_proc_entry("syscall_integrity", stride_proc_dir);
		remove_proc_entry("syscall_map",       stride_proc_dir);
		remove_proc_entry("syscall_remap",     stride_proc_dir);
		remove_proc_entry("stride", NULL);
		stride_proc_dir = NULL;
	}
}

/* =========================================================================
 * Module init / exit
 * ========================================================================= */

static int __init stride_init(void)
{
	int ret;
	int i;

	pr_info("stride: loading syscall monitoring module\n");

	/* ---- Resolve kallsyms_lookup_name via kprobe ---- */
	ret = register_kprobe(&kp_ksym);
	if (ret < 0) {
		pr_err("stride: failed to register kp_ksym: %d\n", ret);
		return ret;
	}
	stride_ksym_lookup = (kallsyms_lookup_name_t)(kp_ksym.addr);
	unregister_kprobe(&kp_ksym);

	if (!stride_ksym_lookup) {
		pr_err("stride: could not resolve kallsyms_lookup_name\n");
		return -ENOENT;
	}
	pr_info("stride: kallsyms_lookup_name at 0x%lx\n",
		(unsigned long)stride_ksym_lookup);

	/* ---- Feature 15: Get sys_call_table and snapshot ---- */
	sys_call_table_ptr = (unsigned long *)stride_ksym_lookup("sys_call_table");
	if (!sys_call_table_ptr) {
		pr_warn("stride: could not find sys_call_table; "
			"integrity monitor disabled\n");
	} else {
		pr_info("stride: sys_call_table at 0x%lx\n",
			(unsigned long)sys_call_table_ptr);
		for (i = 0; i < STRIDE_NR_SYSCALLS; i++)
			syscall_table_snapshot[i] = READ_ONCE(sys_call_table_ptr[i]);
		pr_info("stride: syscall table snapshot taken (%d entries)\n",
			STRIDE_NR_SYSCALLS);
	}

	/* ---- Feature 15: Set up integrity timer ---- */
	timer_setup(&integrity_timer, integrity_check, 0);
	mod_timer(&integrity_timer,
		  jiffies + (unsigned long)(STRIDE_INTEGRITY_SECS * HZ));

	/* ---- Feature 20: Generate syscall permutation ---- */
	generate_syscall_permutation();

	/* ---- Feature 14: Register kprobe on do_exit ---- */
	ret = register_kprobe(&kp_exit);
	if (ret < 0) {
		pr_err("stride: failed to register kp_exit: %d\n", ret);
		goto err_timer;
	}

	/* ---- Features 4+14: Register syscall entry tracepoint ---- */
	ret = register_trace_sys_enter(syscall_entry_probe, NULL);
	if (ret < 0) {
		pr_err("stride: failed to register sys_enter tracepoint: %d\n",
		       ret);
		goto err_kp_exit;
	}

	/* ---- Create /proc entries ---- */
	ret = stride_proc_init();
	if (ret < 0)
		goto err_tracepoint;

	pr_info("stride: module loaded successfully\n");
	pr_info("stride:   /proc/stride/anomaly_detector\n");
	pr_info("stride:   /proc/stride/seccomp_profiles\n");
	pr_info("stride:   /proc/stride/syscall_integrity\n");
	pr_info("stride:   /proc/stride/syscall_map (root only)\n");
	pr_info("stride:   /proc/stride/syscall_remap\n");
	return 0;

err_tracepoint:
	unregister_trace_sys_enter(syscall_entry_probe, NULL);
	tracepoint_synchronize_unregister();
err_kp_exit:
	unregister_kprobe(&kp_exit);
err_timer:
	del_timer_sync(&integrity_timer);
	return ret;
}

static void __exit stride_exit(void)
{
	pr_info("stride: unloading\n");

	/* Remove /proc entries first so no new readers arrive */
	stride_proc_exit();

	/* Disable remap kretprobe if active */
	if (kret_remap_registered) {
		unregister_kretprobe(&kret_remap);
		kret_remap_registered = false;
	}

	/* Unregister tracepoint and wait for existing callbacks to finish */
	unregister_trace_sys_enter(syscall_entry_probe, NULL);
	tracepoint_synchronize_unregister();

	/* Unregister kprobe on do_exit */
	unregister_kprobe(&kp_exit);

	/* Stop the integrity timer */
	del_timer_sync(&integrity_timer);

	/* Free all hashtable entries */
	anomaly_free_all();
	seccomp_free_all();

	pr_info("stride: unloaded\n");
}

module_init(stride_init);
module_exit(stride_exit);
