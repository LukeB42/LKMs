// SPDX-License-Identifier: MIT-Modern-Variant
/*
 * dendrite.c - Process memory, lineage, swap and credential integrity
 *
 * Features:
 *   7  - Process Memory Canary Injector
 *   18 - Encrypted Swap Enforcer
 *   19 - Process Lineage Recorder
 *   32 - Live Memory Forensics Exporter
 *   35 - Kernel Heap Spray Detector
 *   37 - Credential Scrubber
 *   40 - Kernel Credential Confusion Detector
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/mm.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/ktime.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/atomic.h>
#include <linux/random.h>
#include <linux/string.h>
#include <asm/ptrace.h>

MODULE_LICENSE("MIT");
MODULE_VERSION("0.0.1");
MODULE_AUTHOR("Float64");
MODULE_DESCRIPTION("Process memory, lineage, swap and credential integrity");

/* =========================================================================
 * IOCTL definitions (Feature 32)
 * ========================================================================= */

#define DENDRITE_IOC_MAGIC 0xDE

struct dendrite_mem_info {
	pid_t          pid;
	unsigned long  start_code;
	unsigned long  end_code;
	unsigned long  start_stack;
	unsigned long  total_vm;
};

#define DENDRITE_MEM_SET_PID  _IOW(DENDRITE_IOC_MAGIC, 1, pid_t)
#define DENDRITE_MEM_GET_INFO _IOR(DENDRITE_IOC_MAGIC, 2, struct dendrite_mem_info)

/* =========================================================================
 * Feature 7 - Process Memory Canary Injector
 * ========================================================================= */

#define CANARY_HASH_BITS 8

struct canary_entry {
	struct hlist_node node;
	pid_t             pid;
	unsigned long     vaddr;
	u64               canary_value;
	bool              triggered;
	u32               key;
};

static DEFINE_HASHTABLE(canary_table, CANARY_HASH_BITS);
static DEFINE_SPINLOCK(canary_lock);
static atomic_t canary_count = ATOMIC_INIT(0);

static struct canary_entry *canary_find(pid_t pid)
{
	struct canary_entry *ce;

	hash_for_each_possible(canary_table, ce, node, (u32)pid) {
		if (ce->pid == pid)
			return ce;
	}
	return NULL;
}

/* kprobe: wake_up_new_task — detect new process creation */
static int wake_up_new_task_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct task_struct *new_task = (struct task_struct *)regs->di;

	if (!new_task)
		return 0;

	/* Nothing to do at fork time for canary; entries added via /proc write */
	return 0;
}

static struct kprobe kp_wake_up_new_task = {
	.symbol_name = "wake_up_new_task",
	.pre_handler = wake_up_new_task_pre,
};

/* kprobe: handle_mm_fault — detect accesses to canary virtual addresses */
static int handle_mm_fault_pre(struct kprobe *p, struct pt_regs *regs)
{
	/*
	 * handle_mm_fault(struct vm_area_struct *vma, unsigned long address,
	 *                 unsigned int flags, struct pt_regs *regs)
	 * x86_64: di=vma, si=address, dx=flags, cx=regs
	 */
	unsigned long address = regs->si;
	struct canary_entry *ce;
	unsigned long flags;

	if (!current || current->pid == 0)
		return 0;

	spin_lock_irqsave(&canary_lock, flags);
	ce = canary_find(current->pid);
	if (ce && !ce->triggered) {
		/* Check if the faulting address falls within the canary page */
		if ((address & PAGE_MASK) == (ce->vaddr & PAGE_MASK)) {
			ce->triggered = true;
			spin_unlock_irqrestore(&canary_lock, flags);
			pr_alert("dendrite: CANARY TRIGGERED pid=%d addr=0x%lx expected_canary=0x%llx\n",
				 current->pid, address, ce->canary_value);
			return 0;
		}
	}
	spin_unlock_irqrestore(&canary_lock, flags);
	return 0;
}

static struct kprobe kp_handle_mm_fault = {
	.symbol_name = "handle_mm_fault",
	.pre_handler = handle_mm_fault_pre,
};

/* /proc/dendrite/canary_watch write: add a pid to the watch list */
static ssize_t canary_watch_write(struct file *file, const char __user *ubuf,
				  size_t count, loff_t *ppos)
{
	char buf[32];
	pid_t pid;
	struct canary_entry *ce;
	unsigned long flags;
	struct task_struct *task;

	if (count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';

	if (kstrtoint(buf, 10, &pid) != 0)
		return -EINVAL;

	ce = kzalloc(sizeof(*ce), GFP_KERNEL);
	if (!ce)
		return -ENOMEM;

	/* Try to find a plausible canary vaddr from the task's mm */
	rcu_read_lock();
	task = pid_task(find_vpid(pid), PIDTYPE_PID);
	if (task && task->mm) {
		/* Place the canary in the stack area, offset slightly */
		ce->vaddr = task->mm->start_stack - PAGE_SIZE * 4;
	} else {
		ce->vaddr = 0xdeadbeef000UL; /* fallback sentinel */
	}
	rcu_read_unlock();

	get_random_bytes(&ce->canary_value, sizeof(ce->canary_value));
	get_random_bytes(&ce->key, sizeof(ce->key));
	ce->pid       = pid;
	ce->triggered = false;

	spin_lock_irqsave(&canary_lock, flags);
	/* Remove any existing entry for this pid */
	{
		struct canary_entry *old;
		struct hlist_node *tmp;

		hash_for_each_possible_safe(canary_table, old, tmp, node, (u32)pid) {
			if (old->pid == pid) {
				hash_del(&old->node);
				kfree(old);
				atomic_dec(&canary_count);
			}
		}
	}
	hash_add(canary_table, &ce->node, (u32)pid);
	atomic_inc(&canary_count);
	spin_unlock_irqrestore(&canary_lock, flags);

	pr_info("dendrite: watching canary for pid=%d vaddr=0x%lx val=0x%llx\n",
		pid, ce->vaddr, ce->canary_value);
	return count;
}

static int canaries_seq_show(struct seq_file *m, void *v)
{
	struct canary_entry *ce;
	unsigned long flags;
	int bkt;

	seq_printf(m, "%-8s  %-18s  %-18s  %-10s\n",
		   "PID", "VADDR", "CANARY_VALUE", "TRIGGERED");

	spin_lock_irqsave(&canary_lock, flags);
	hash_for_each(canary_table, bkt, ce, node) {
		seq_printf(m, "%-8d  0x%-16lx  0x%-16llx  %-10s\n",
			   ce->pid, ce->vaddr, ce->canary_value,
			   ce->triggered ? "YES" : "no");
	}
	spin_unlock_irqrestore(&canary_lock, flags);
	return 0;
}

static int canaries_open(struct inode *inode, struct file *file)
{
	return single_open(file, canaries_seq_show, NULL);
}

static const struct proc_ops canaries_fops = {
	.proc_open    = canaries_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
	.proc_write   = canary_watch_write,
};

/* =========================================================================
 * Feature 18 - Encrypted Swap Enforcer
 * ========================================================================= */

static bool encrypted_swap_required = false;
module_param(encrypted_swap_required, bool, 0644);
MODULE_PARM_DESC(encrypted_swap_required, "Require encrypted swap (dm-crypt backed)");

static atomic_t unencrypted_swap_violations = ATOMIC_INIT(0);

/*
 * kprobe on "add_to_swap": fires when the kernel decides to move a page to
 * swap.  At this point we check whether the swap device looks encrypted.
 *
 * Signature: bool add_to_swap(struct folio *folio)   (6.x)
 * or         int  add_to_swap(struct page *page)     (older 6.x)
 * Either way arg0 (regs->di) is the folio/page pointer — we only need the
 * swap device info which we derive from the global swap_info[] indirectly
 * through the first active swap_info entry visible via first_swap_type().
 * Because direct access to swap_info[] requires unexported symbols we use
 * a conservative heuristic: if no dm- device is the swap backing store we
 * flag the violation.  We detect this by iterating /proc/swaps information
 * is unavailable in-kernel, so we instead check the global
 * nr_swap_pages > 0 and encrypted_swap_required flag, then emit a warning.
 * A full dm-crypt check would require exported symbols not available here.
 */
static int add_to_swap_pre(struct kprobe *p, struct pt_regs *regs)
{
	if (!encrypted_swap_required)
		return 0;

	/*
	 * We cannot easily inspect the swap device name from a kprobe context
	 * without unexported symbols.  We emit a warning for every swap-out
	 * when the policy is enabled and no verification of dm-crypt can be
	 * performed, which is the safest conservative approach.
	 */
	atomic_inc(&unencrypted_swap_violations);
	pr_warn_ratelimited("dendrite: swap_enforcer: page swap-out detected; "
			    "encrypted swap cannot be verified (pid=%d comm=%s)\n",
			    current->pid, current->comm);
	return 0;
}

static struct kprobe kp_add_to_swap = {
	.symbol_name = "add_to_swap",
	.pre_handler = add_to_swap_pre,
};

static int swap_enforcer_seq_show(struct seq_file *m, void *v)
{
	seq_printf(m, "encrypted_swap_required : %s\n",
		   encrypted_swap_required ? "yes" : "no");
	seq_printf(m, "unencrypted_violations  : %d\n",
		   atomic_read(&unencrypted_swap_violations));
	return 0;
}

static int swap_enforcer_open(struct inode *inode, struct file *file)
{
	return single_open(file, swap_enforcer_seq_show, NULL);
}

static ssize_t swap_enforcer_write(struct file *file, const char __user *ubuf,
				   size_t count, loff_t *ppos)
{
	char buf[8];
	int val;

	if (count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';

	if (kstrtoint(buf, 10, &val) != 0)
		return -EINVAL;

	encrypted_swap_required = (val != 0);
	pr_info("dendrite: swap_enforcer: encrypted_swap_required=%s\n",
		encrypted_swap_required ? "true" : "false");
	return count;
}

static const struct proc_ops swap_enforcer_fops = {
	.proc_open    = swap_enforcer_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
	.proc_write   = swap_enforcer_write,
};

/* =========================================================================
 * Feature 19 - Process Lineage Recorder
 * ========================================================================= */

#define LINEAGE_MAX_EVENTS 10000

struct lineage_entry {
	struct list_head list;
	pid_t            pid;
	pid_t            ppid;
	char             comm[TASK_COMM_LEN];
	char             filename[256];
	ktime_t          timestamp;
	u32              arg_hash;
	/* 'F' = fork, 'E' = exec */
	char             event_type;
};

static LIST_HEAD(lineage_list);
static DEFINE_SPINLOCK(lineage_lock);
static atomic_t lineage_count = ATOMIC_INIT(0);

static void lineage_add(struct lineage_entry *le)
{
	unsigned long flags;
	struct lineage_entry *oldest;

	spin_lock_irqsave(&lineage_lock, flags);
	list_add(&le->list, &lineage_list);
	if (atomic_inc_return(&lineage_count) > LINEAGE_MAX_EVENTS) {
		/* Remove the oldest entry (tail) */
		oldest = list_last_entry(&lineage_list, struct lineage_entry, list);
		list_del(&oldest->list);
		atomic_dec(&lineage_count);
		spin_unlock_irqrestore(&lineage_lock, flags);
		kfree(oldest);
	} else {
		spin_unlock_irqrestore(&lineage_lock, flags);
	}
}

/* kprobe: wake_up_new_task — record fork lineage */
static int lineage_wake_up_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct task_struct *new_task = (struct task_struct *)regs->di;
	struct lineage_entry *le;

	if (!new_task)
		return 0;

	le = kzalloc(sizeof(*le), GFP_ATOMIC);
	if (!le)
		return 0;

	le->pid        = new_task->pid;
	le->ppid       = (new_task->real_parent) ? new_task->real_parent->pid : 0;
	le->timestamp  = ktime_get();
	le->event_type = 'F';
	strlcpy(le->comm, new_task->comm, TASK_COMM_LEN);
	snprintf(le->filename, sizeof(le->filename), "(fork)");

	lineage_add(le);
	return 0;
}

/*
 * We use a separate kprobe struct for lineage on wake_up_new_task so that
 * it can coexist with the canary one.  In Linux, multiple kprobes on the
 * same symbol are allowed (aggregation).
 */
static struct kprobe kp_lineage_fork = {
	.symbol_name = "wake_up_new_task",
	.pre_handler = lineage_wake_up_pre,
};

/*
 * kprobe: security_bprm_check — record exec lineage
 * Signature: int security_bprm_check(struct linux_binprm *bprm)
 * di = struct linux_binprm *bprm
 */
static int security_bprm_check_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct linux_binprm *bprm = (struct linux_binprm *)regs->di;
	struct lineage_entry *le;
	const char *fname;

	if (!bprm)
		return 0;

	le = kzalloc(sizeof(*le), GFP_ATOMIC);
	if (!le)
		return 0;

	le->pid        = current->pid;
	le->ppid       = (current->real_parent) ? current->real_parent->pid : 0;
	le->timestamp  = ktime_get();
	le->event_type = 'E';
	strlcpy(le->comm, current->comm, TASK_COMM_LEN);

	/* bprm->filename is a const char * to the path string */
	fname = bprm->filename;
	if (fname)
		strlcpy(le->filename, fname, sizeof(le->filename));
	else
		snprintf(le->filename, sizeof(le->filename), "(unknown)");

	/* Simple hash of first bytes of argv area if available */
	if (current->mm && current->mm->arg_start) {
		u8 sample[64] = {0};
		int i;
		u32 h = 2166136261U;

		if (access_process_vm(current, current->mm->arg_start,
				      sample, sizeof(sample), 0) > 0) {
			for (i = 0; i < (int)sizeof(sample); i++) {
				h ^= sample[i];
				h *= 16777619U;
			}
			le->arg_hash = h;
		}
	}

	lineage_add(le);
	return 0;
}

static struct kprobe kp_security_bprm_check = {
	.symbol_name = "security_bprm_check",
	.pre_handler = security_bprm_check_pre,
};

static int lineage_seq_show(struct seq_file *m, void *v)
{
	struct lineage_entry *le;
	unsigned long flags;

	seq_printf(m, "%-4s  %-8s  %-8s  %-16s  %-16s  %-18s  %s\n",
		   "TYPE", "PID", "PPID", "COMM", "ARG_HASH", "TIMESTAMP_NS",
		   "FILENAME");

	spin_lock_irqsave(&lineage_lock, flags);
	list_for_each_entry(le, &lineage_list, list) {
		seq_printf(m, "%-4c  %-8d  %-8d  %-16s  0x%-14x  %-18lld  %s\n",
			   le->event_type, le->pid, le->ppid, le->comm,
			   le->arg_hash, ktime_to_ns(le->timestamp),
			   le->filename);
	}
	spin_unlock_irqrestore(&lineage_lock, flags);
	return 0;
}

static int lineage_open(struct inode *inode, struct file *file)
{
	return single_open(file, lineage_seq_show, NULL);
}

static const struct proc_ops lineage_fops = {
	.proc_open    = lineage_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Feature 32 - Live Memory Forensics Exporter
 * ========================================================================= */

static DEFINE_MUTEX(mem_exporter_lock);
static pid_t mem_target_pid = 0;
static atomic_t mem_reads = ATOMIC_INIT(0);

static int dendrite_mem_open(struct inode *inode, struct file *file)
{
	return 0;
}

static int dendrite_mem_release(struct inode *inode, struct file *file)
{
	return 0;
}

static ssize_t dendrite_mem_read(struct file *file, char __user *ubuf,
				 size_t count, loff_t *ppos)
{
	struct task_struct *task;
	struct mm_struct *mm;
	char *kbuf;
	ssize_t ret;
	unsigned long vaddr = (unsigned long)*ppos;

	if (count == 0)
		return 0;
	if (count > PAGE_SIZE)
		count = PAGE_SIZE;

	mutex_lock(&mem_exporter_lock);
	if (mem_target_pid == 0) {
		mutex_unlock(&mem_exporter_lock);
		return -ESRCH;
	}

	rcu_read_lock();
	task = pid_task(find_vpid(mem_target_pid), PIDTYPE_PID);
	if (!task) {
		rcu_read_unlock();
		mutex_unlock(&mem_exporter_lock);
		return -ESRCH;
	}
	get_task_struct(task);
	rcu_read_unlock();
	mutex_unlock(&mem_exporter_lock);

	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return -EINVAL;
	}

	kbuf = kmalloc(count, GFP_KERNEL);
	if (!kbuf) {
		mmput(mm);
		put_task_struct(task);
		return -ENOMEM;
	}

	ret = access_process_vm(task, vaddr, kbuf, count, 0);
	mmput(mm);
	put_task_struct(task);

	if (ret <= 0) {
		kfree(kbuf);
		return ret < 0 ? ret : -EIO;
	}

	if (copy_to_user(ubuf, kbuf, ret)) {
		kfree(kbuf);
		return -EFAULT;
	}

	kfree(kbuf);
	atomic_inc(&mem_reads);
	*ppos += ret;
	return ret;
}

static long dendrite_mem_ioctl(struct file *file, unsigned int cmd,
			       unsigned long arg)
{
	switch (cmd) {
	case DENDRITE_MEM_SET_PID: {
		pid_t pid;

		if (copy_from_user(&pid, (pid_t __user *)arg, sizeof(pid)))
			return -EFAULT;
		mutex_lock(&mem_exporter_lock);
		mem_target_pid = pid;
		mutex_unlock(&mem_exporter_lock);
		pr_info("dendrite: mem_exporter target pid set to %d\n", pid);
		return 0;
	}
	case DENDRITE_MEM_GET_INFO: {
		struct dendrite_mem_info info = {0};
		struct task_struct *task;
		struct mm_struct *mm;

		mutex_lock(&mem_exporter_lock);
		info.pid = mem_target_pid;
		if (mem_target_pid == 0) {
			mutex_unlock(&mem_exporter_lock);
			if (copy_to_user((void __user *)arg, &info, sizeof(info)))
				return -EFAULT;
			return 0;
		}

		rcu_read_lock();
		task = pid_task(find_vpid(mem_target_pid), PIDTYPE_PID);
		if (!task) {
			rcu_read_unlock();
			mutex_unlock(&mem_exporter_lock);
			return -ESRCH;
		}
		get_task_struct(task);
		rcu_read_unlock();
		mutex_unlock(&mem_exporter_lock);

		mm = get_task_mm(task);
		if (mm) {
			info.start_code  = mm->start_code;
			info.end_code    = mm->end_code;
			info.start_stack = mm->start_stack;
			info.total_vm    = mm->total_vm;
			mmput(mm);
		}
		put_task_struct(task);

		if (copy_to_user((void __user *)arg, &info, sizeof(info)))
			return -EFAULT;
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations dendrite_mem_fops = {
	.owner          = THIS_MODULE,
	.open           = dendrite_mem_open,
	.release        = dendrite_mem_release,
	.read           = dendrite_mem_read,
	.unlocked_ioctl = dendrite_mem_ioctl,
};

static struct miscdevice dendrite_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "dendrite_mem",
	.fops  = &dendrite_mem_fops,
};

static int mem_exporter_seq_show(struct seq_file *m, void *v)
{
	seq_printf(m, "target_pid  : %d\n", mem_target_pid);
	seq_printf(m, "total_reads : %d\n", atomic_read(&mem_reads));
	return 0;
}

static int mem_exporter_open(struct inode *inode, struct file *file)
{
	return single_open(file, mem_exporter_seq_show, NULL);
}

static const struct proc_ops mem_exporter_fops = {
	.proc_open    = mem_exporter_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Feature 35 - Kernel Heap Spray Detector
 * ========================================================================= */

/*
 * Track allocations per ilog2(size) bucket.
 * Sizes 8..4M => ilog2 3..22 => 20 buckets, index = ilog2(size) - 3
 */
#define SPRAY_BUCKETS 20
#define SPRAY_THRESHOLD 1000
#define SPRAY_WINDOW_NS (100 * NSEC_PER_MSEC)

static u64         spray_alloc_count[SPRAY_BUCKETS];
static ktime_t     spray_window_start[SPRAY_BUCKETS];
static DEFINE_SPINLOCK(spray_lock);
static atomic_t spray_alerts = ATOMIC_INIT(0);

static int kmalloc_pre(struct kprobe *p, struct pt_regs *regs)
{
	/* __kmalloc(size_t size, gfp_t flags): di=size, si=flags */
	unsigned long size  = (unsigned long)regs->di;
	int           idx;
	ktime_t       now;
	unsigned long flags;

	if (size == 0 || size > (4U << 20))
		return 0;

	idx = ilog2(size) - 3;
	if (idx < 0)
		idx = 0;
	if (idx >= SPRAY_BUCKETS)
		idx = SPRAY_BUCKETS - 1;

	now = ktime_get();

	spin_lock_irqsave(&spray_lock, flags);
	if (ktime_to_ns(spray_window_start[idx]) == 0 ||
	    ktime_sub(now, spray_window_start[idx]) > SPRAY_WINDOW_NS) {
		spray_window_start[idx] = now;
		spray_alloc_count[idx]  = 1;
	} else {
		spray_alloc_count[idx]++;
		if (spray_alloc_count[idx] == SPRAY_THRESHOLD) {
			spin_unlock_irqrestore(&spray_lock, flags);
			atomic_inc(&spray_alerts);
			pr_warn("dendrite: heap_spray: >%d allocations of size ~%lu "
				"within 100ms window (pid=%d comm=%s)\n",
				SPRAY_THRESHOLD, size,
				current->pid, current->comm);
			return 0;
		}
	}
	spin_unlock_irqrestore(&spray_lock, flags);
	return 0;
}

static struct kprobe kp_kmalloc = {
	.symbol_name = "__kmalloc",
	.pre_handler = kmalloc_pre,
};

static int heap_spray_seq_show(struct seq_file *m, void *v)
{
	int i;
	unsigned long flags;

	seq_printf(m, "spray_alerts: %d\n", atomic_read(&spray_alerts));
	seq_printf(m, "threshold   : %d allocs / 100ms\n", SPRAY_THRESHOLD);
	seq_printf(m, "\n%-6s  %-12s  %-20s  %-20s\n",
		   "IDX", "SIZE_CLASS", "ALLOC_COUNT", "WINDOW_START_NS");

	spin_lock_irqsave(&spray_lock, flags);
	for (i = 0; i < SPRAY_BUCKETS; i++) {
		if (spray_alloc_count[i] > 0) {
			seq_printf(m, "%-6d  %-12lu  %-20llu  %-20lld\n",
				   i, 1UL << (i + 3),
				   spray_alloc_count[i],
				   ktime_to_ns(spray_window_start[i]));
		}
	}
	spin_unlock_irqrestore(&spray_lock, flags);
	return 0;
}

static int heap_spray_open(struct inode *inode, struct file *file)
{
	return single_open(file, heap_spray_seq_show, NULL);
}

static const struct proc_ops heap_spray_fops = {
	.proc_open    = heap_spray_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Feature 37 - Credential Scrubber
 * ========================================================================= */

static atomic_t scrubbed_count = ATOMIC_INIT(0);

static int do_exit_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct task_struct *tsk = current;
	struct mm_struct   *mm;
	char saved_comm[TASK_COMM_LEN];
	unsigned long env_start, env_end, arg_start, arg_end;
	unsigned long env_size, arg_size;

	if (!tsk || tsk->pid == 0)
		return 0;

	strlcpy(saved_comm, tsk->comm, TASK_COMM_LEN);

	/* Zero out the task comm */
	memset(tsk->comm, 0, TASK_COMM_LEN);

	mm = tsk->mm;
	if (!mm)
		goto done;

	env_start = mm->env_start;
	env_end   = mm->env_end;
	arg_start = mm->arg_start;
	arg_end   = mm->arg_end;

	/* Zero the environment region */
	if (env_end > env_start) {
		char *zeros;
		unsigned long offset = 0;

		env_size = env_end - env_start;
		if (env_size > (1UL << 20))
			env_size = 1UL << 20; /* cap at 1MB */

		zeros = kzalloc(PAGE_SIZE, GFP_ATOMIC);
		if (zeros) {
			while (offset < env_size) {
				unsigned long chunk =
					min_t(unsigned long, PAGE_SIZE,
					      env_size - offset);
				access_process_vm(tsk, env_start + offset,
						  zeros, chunk, FOLL_WRITE);
				offset += chunk;
			}
			kfree(zeros);
		}
	}

	/* Zero the argv region */
	if (arg_end > arg_start) {
		char *zeros;
		unsigned long offset = 0;

		arg_size = arg_end - arg_start;
		if (arg_size > (1UL << 20))
			arg_size = 1UL << 20;

		zeros = kzalloc(PAGE_SIZE, GFP_ATOMIC);
		if (zeros) {
			while (offset < arg_size) {
				unsigned long chunk =
					min_t(unsigned long, PAGE_SIZE,
					      arg_size - offset);
				access_process_vm(tsk, arg_start + offset,
						  zeros, chunk, FOLL_WRITE);
				offset += chunk;
			}
			kfree(zeros);
		}
	}

done:
	atomic_inc(&scrubbed_count);
	pr_debug("dendrite: scrubbed credentials for pid=%d comm=%s\n",
		 tsk->pid, saved_comm);
	return 0;
}

static struct kprobe kp_do_exit = {
	.symbol_name = "do_exit",
	.pre_handler = do_exit_pre,
};

static int scrubber_seq_show(struct seq_file *m, void *v)
{
	seq_printf(m, "processes_scrubbed: %d\n", atomic_read(&scrubbed_count));
	return 0;
}

static int scrubber_open(struct inode *inode, struct file *file)
{
	return single_open(file, scrubber_seq_show, NULL);
}

static const struct proc_ops scrubber_fops = {
	.proc_open    = scrubber_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Feature 40 - Kernel Credential Confusion Detector
 * ========================================================================= */

static atomic_t cred_alerts = ATOMIC_INIT(0);

/* Last alert details protected by a spinlock */
static DEFINE_SPINLOCK(cred_alert_lock);
static pid_t   last_cred_pid;
static uid_t   last_cred_old_uid;
static uid_t   last_cred_new_uid;
static char    last_cred_comm[TASK_COMM_LEN];
static void   *last_cred_retaddr;

static int commit_creds_pre(struct kprobe *p, struct pt_regs *regs)
{
	const struct cred *new_cred = (const struct cred *)regs->di;
	unsigned long flags;

	if (!new_cred)
		return 0;

	/*
	 * Alert if: the new credentials have euid==0 and the current
	 * effective uid is non-zero — this is a privilege escalation.
	 */
	if (new_cred->euid.val == 0 && current_euid().val != 0) {
		atomic_inc(&cred_alerts);

		spin_lock_irqsave(&cred_alert_lock, flags);
		last_cred_pid     = current->pid;
		last_cred_old_uid = current_euid().val;
		last_cred_new_uid = new_cred->euid.val;
		strlcpy(last_cred_comm, current->comm, TASK_COMM_LEN);
		last_cred_retaddr = __builtin_return_address(0);
		spin_unlock_irqrestore(&cred_alert_lock, flags);

		pr_alert("dendrite: CREDENTIAL CONFUSION: pid=%d comm=%s "
			 "old_euid=%u new_euid=0 retaddr=%pS\n",
			 current->pid, current->comm,
			 current_euid().val,
			 __builtin_return_address(0));
		dump_stack();
	}
	return 0;
}

static struct kprobe kp_commit_creds = {
	.symbol_name = "commit_creds",
	.pre_handler = commit_creds_pre,
};

static int cred_confusion_seq_show(struct seq_file *m, void *v)
{
	unsigned long flags;

	seq_printf(m, "alert_count : %d\n", atomic_read(&cred_alerts));

	spin_lock_irqsave(&cred_alert_lock, flags);
	if (atomic_read(&cred_alerts) > 0) {
		seq_printf(m, "last_pid    : %d\n",  last_cred_pid);
		seq_printf(m, "last_comm   : %s\n",  last_cred_comm);
		seq_printf(m, "last_old_uid: %u\n",  last_cred_old_uid);
		seq_printf(m, "last_new_uid: %u\n",  last_cred_new_uid);
		seq_printf(m, "last_retaddr: %pS\n", last_cred_retaddr);
	}
	spin_unlock_irqrestore(&cred_alert_lock, flags);
	return 0;
}

static int cred_confusion_open(struct inode *inode, struct file *file)
{
	return single_open(file, cred_confusion_seq_show, NULL);
}

static const struct proc_ops cred_confusion_fops = {
	.proc_open    = cred_confusion_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Module init / exit
 * ========================================================================= */

static struct proc_dir_entry *dendrite_proc_dir;

static int __init dendrite_init(void)
{
	int ret;

	pr_info("dendrite: loading module\n");

	/* Create /proc/dendrite directory */
	dendrite_proc_dir = proc_mkdir("dendrite", NULL);
	if (!dendrite_proc_dir) {
		pr_err("dendrite: failed to create /proc/dendrite\n");
		return -ENOMEM;
	}

	/* /proc/dendrite/canaries (Feature 7) */
	if (!proc_create("canaries", 0644, dendrite_proc_dir, &canaries_fops)) {
		pr_err("dendrite: failed to create /proc/dendrite/canaries\n");
		ret = -ENOMEM;
		goto err_remove_proc;
	}

	/* /proc/dendrite/swap_enforcer (Feature 18) */
	if (!proc_create("swap_enforcer", 0644, dendrite_proc_dir,
			 &swap_enforcer_fops)) {
		pr_err("dendrite: failed to create /proc/dendrite/swap_enforcer\n");
		ret = -ENOMEM;
		goto err_remove_proc;
	}

	/* /proc/dendrite/lineage (Feature 19) */
	if (!proc_create("lineage", 0444, dendrite_proc_dir, &lineage_fops)) {
		pr_err("dendrite: failed to create /proc/dendrite/lineage\n");
		ret = -ENOMEM;
		goto err_remove_proc;
	}

	/* /proc/dendrite/mem_exporter (Feature 32) */
	if (!proc_create("mem_exporter", 0444, dendrite_proc_dir,
			 &mem_exporter_fops)) {
		pr_err("dendrite: failed to create /proc/dendrite/mem_exporter\n");
		ret = -ENOMEM;
		goto err_remove_proc;
	}

	/* /proc/dendrite/heap_spray (Feature 35) */
	if (!proc_create("heap_spray", 0444, dendrite_proc_dir,
			 &heap_spray_fops)) {
		pr_err("dendrite: failed to create /proc/dendrite/heap_spray\n");
		ret = -ENOMEM;
		goto err_remove_proc;
	}

	/* /proc/dendrite/scrubber (Feature 37) */
	if (!proc_create("scrubber", 0444, dendrite_proc_dir, &scrubber_fops)) {
		pr_err("dendrite: failed to create /proc/dendrite/scrubber\n");
		ret = -ENOMEM;
		goto err_remove_proc;
	}

	/* /proc/dendrite/cred_confusion (Feature 40) */
	if (!proc_create("cred_confusion", 0444, dendrite_proc_dir,
			 &cred_confusion_fops)) {
		pr_err("dendrite: failed to create /proc/dendrite/cred_confusion\n");
		ret = -ENOMEM;
		goto err_remove_proc;
	}

	/* Register misc device (Feature 32) */
	ret = misc_register(&dendrite_misc);
	if (ret) {
		pr_err("dendrite: misc_register failed: %d\n", ret);
		goto err_remove_proc;
	}

	/* Register kprobes — Feature 7: canary via wake_up_new_task */
	ret = register_kprobe(&kp_wake_up_new_task);
	if (ret) {
		pr_err("dendrite: register_kprobe(wake_up_new_task) failed: %d\n", ret);
		goto err_misc_deregister;
	}

	/* Feature 7: canary fault detection via handle_mm_fault */
	ret = register_kprobe(&kp_handle_mm_fault);
	if (ret) {
		pr_err("dendrite: register_kprobe(handle_mm_fault) failed: %d\n", ret);
		goto err_unregister_wake_up;
	}

	/* Feature 18: swap enforcer */
	ret = register_kprobe(&kp_add_to_swap);
	if (ret) {
		pr_warn("dendrite: register_kprobe(add_to_swap) failed: %d "
			"(swap enforcer disabled)\n", ret);
		/* Non-fatal: continue without swap enforcer */
	}

	/* Feature 19: lineage fork */
	ret = register_kprobe(&kp_lineage_fork);
	if (ret) {
		pr_err("dendrite: register_kprobe(lineage_fork/wake_up_new_task) failed: %d\n",
		       ret);
		goto err_unregister_mm_fault;
	}

	/* Feature 19: lineage exec */
	ret = register_kprobe(&kp_security_bprm_check);
	if (ret) {
		pr_err("dendrite: register_kprobe(security_bprm_check) failed: %d\n", ret);
		goto err_unregister_lineage_fork;
	}

	/* Feature 35: heap spray detector */
	ret = register_kprobe(&kp_kmalloc);
	if (ret) {
		pr_err("dendrite: register_kprobe(__kmalloc) failed: %d\n", ret);
		goto err_unregister_bprm;
	}

	/* Feature 37: credential scrubber */
	ret = register_kprobe(&kp_do_exit);
	if (ret) {
		pr_err("dendrite: register_kprobe(do_exit) failed: %d\n", ret);
		goto err_unregister_kmalloc;
	}

	/* Feature 40: credential confusion */
	ret = register_kprobe(&kp_commit_creds);
	if (ret) {
		pr_err("dendrite: register_kprobe(commit_creds) failed: %d\n", ret);
		goto err_unregister_do_exit;
	}

	pr_info("dendrite: all hooks registered; /proc/dendrite/ ready; "
		"/dev/dendrite_mem ready\n");
	return 0;

err_unregister_do_exit:
	unregister_kprobe(&kp_do_exit);
err_unregister_kmalloc:
	unregister_kprobe(&kp_kmalloc);
err_unregister_bprm:
	unregister_kprobe(&kp_security_bprm_check);
err_unregister_lineage_fork:
	unregister_kprobe(&kp_lineage_fork);
err_unregister_mm_fault:
	if (kp_add_to_swap.addr)
		unregister_kprobe(&kp_add_to_swap);
	unregister_kprobe(&kp_handle_mm_fault);
err_unregister_wake_up:
	unregister_kprobe(&kp_wake_up_new_task);
err_misc_deregister:
	misc_deregister(&dendrite_misc);
err_remove_proc:
	remove_proc_subtree("dendrite", NULL);
	return ret;
}

static void __exit dendrite_exit(void)
{
	struct lineage_entry *le, *tmp_le;
	struct canary_entry  *ce;
	struct hlist_node    *tmp_ce;
	unsigned long flags;
	int bkt;

	pr_info("dendrite: unloading module\n");

	/* Unregister all kprobes */
	unregister_kprobe(&kp_commit_creds);
	unregister_kprobe(&kp_do_exit);
	unregister_kprobe(&kp_kmalloc);
	unregister_kprobe(&kp_security_bprm_check);
	unregister_kprobe(&kp_lineage_fork);
	if (kp_add_to_swap.addr)
		unregister_kprobe(&kp_add_to_swap);
	unregister_kprobe(&kp_handle_mm_fault);
	unregister_kprobe(&kp_wake_up_new_task);

	/* Deregister misc device */
	misc_deregister(&dendrite_misc);

	/* Remove /proc entries */
	remove_proc_subtree("dendrite", NULL);

	/* Free lineage list */
	spin_lock_irqsave(&lineage_lock, flags);
	list_for_each_entry_safe(le, tmp_le, &lineage_list, list) {
		list_del(&le->list);
		kfree(le);
	}
	spin_unlock_irqrestore(&lineage_lock, flags);

	/* Free canary table */
	spin_lock_irqsave(&canary_lock, flags);
	hash_for_each_safe(canary_table, bkt, tmp_ce, ce, node) {
		hash_del(&ce->node);
		kfree(ce);
	}
	spin_unlock_irqrestore(&canary_lock, flags);

	pr_info("dendrite: unloaded\n");
}

module_init(dendrite_init);
module_exit(dendrite_exit);
