// SPDX-License-Identifier: MIT-Modern-Variant
/*
 * torus.c - cgroup resource integrity & container policy drift auditing
 *
 * Features:
 *  45. cgroup CPU Throttle Integrity Monitor
 *  46. Seccomp Profile Inheritance Enforcer
 *  47. Device Cgroup Bypass Detector
 *  48. Overlay Filesystem Mount Auditor
 *  49. PID Namespace Exhaustion Monitor
 *  50. Capabilities Drift Detector
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/cgroup.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/nsproxy.h>
#include <linux/user_namespace.h>
#include <linux/pid_namespace.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/timer.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/atomic.h>
#include <linux/moduleparam.h>
#include <linux/signal.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/mount.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <asm/ptrace.h>

MODULE_LICENSE("MIT");
MODULE_VERSION("0.0.1");
MODULE_AUTHOR("Float64");
MODULE_DESCRIPTION("cgroup resource integrity and container policy drift auditing");

static int fork_rate_threshold = 500;
module_param(fork_rate_threshold, int, 0644);
MODULE_PARM_DESC(fork_rate_threshold, "Max forks per second per cgroup before alert");

static bool auto_throttle;
module_param(auto_throttle, bool, 0644);
MODULE_PARM_DESC(auto_throttle, "Kill forking process when threshold exceeded");

static struct proc_dir_entry *torus_dir;

/* =========================================================
 * Feature 45: cgroup CPU Throttle Integrity Monitor
 * ========================================================= */

struct quota_record {
	struct hlist_node node;
	unsigned long tg_ptr;
	u64 original_quota;
	u64 current_quota;
	u32 tamper_count;
	u32 key;
};

static DECLARE_HASHTABLE(quota_table, 8);
static DEFINE_SPINLOCK(quota_lock);
static atomic_t quota_tamper_total = ATOMIC_INIT(0);

static int tg_set_cfs_pre(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long tg_ptr = regs->di;
	u64 quota = regs->dx;
	struct quota_record *qr;
	u32 key;
	unsigned long flags;

	if (!tg_ptr)
		return 0;

	key = hash_32((u32)tg_ptr, 8);

	spin_lock_irqsave(&quota_lock, flags);
	hash_for_each_possible(quota_table, qr, node, key) {
		if (qr->tg_ptr == tg_ptr) {
			if (quota > qr->original_quota * 2 && qr->original_quota > 0) {
				qr->tamper_count++;
				atomic_inc(&quota_tamper_total);
				pr_warn_ratelimited("torus: CPU quota tamper tg=%lx old=%llu new=%llu pid=%d\n",
					tg_ptr, qr->original_quota, quota, current->pid);
			}
			qr->current_quota = quota;
			spin_unlock_irqrestore(&quota_lock, flags);
			return 0;
		}
	}

	/* New entry */
	qr = kmalloc(sizeof(*qr), GFP_ATOMIC);
	if (qr) {
		qr->tg_ptr = tg_ptr;
		qr->original_quota = quota;
		qr->current_quota = quota;
		qr->tamper_count = 0;
		qr->key = key;
		hash_add(quota_table, &qr->node, key);
	}
	spin_unlock_irqrestore(&quota_lock, flags);
	return 0;
}

static int cpu_throttle_show(struct seq_file *m, void *v)
{
	struct quota_record *qr;
	int bkt;
	unsigned long flags;

	seq_printf(m, "Total tamper events: %d\n", atomic_read(&quota_tamper_total));
	seq_printf(m, "%-18s %-16s %-16s %s\n",
		"tg_ptr", "orig_quota", "cur_quota", "tampers");
	spin_lock_irqsave(&quota_lock, flags);
	hash_for_each(quota_table, bkt, qr, node) {
		seq_printf(m, "0x%-16lx %-16llu %-16llu %u\n",
			qr->tg_ptr, qr->original_quota,
			qr->current_quota, qr->tamper_count);
	}
	spin_unlock_irqrestore(&quota_lock, flags);
	return 0;
}

static int cpu_throttle_open(struct inode *inode, struct file *file)
{
	return single_open(file, cpu_throttle_show, NULL);
}

static const struct proc_ops cpu_throttle_ops = {
	.proc_open    = cpu_throttle_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Feature 46: Seccomp Profile Inheritance Enforcer
 * ========================================================= */

struct seccomp_event {
	struct hlist_node node;
	pid_t pid;
	char comm[TASK_COMM_LEN];
	unsigned int flags;
	ktime_t timestamp;
	u32 key;
};

static DECLARE_HASHTABLE(seccomp_table, 8);
static DEFINE_SPINLOCK(seccomp_lock);
static atomic_t seccomp_violations = ATOMIC_INIT(0);

static int do_seccomp_pre(struct kprobe *p, struct pt_regs *regs)
{
	unsigned int op = (unsigned int)regs->di;
	unsigned int flags = (unsigned int)regs->si;
	struct seccomp_event *ev;
	u32 key;
	unsigned long irqflags;

	/* op == SECCOMP_SET_MODE_FILTER (1) */
	if (op != 1)
		return 0;

	/* Check for suspicious flags: SECCOMP_FILTER_FLAG_NEW_LISTENER (0x8) */
	if (!(flags & 0x8))
		return 0;

	/* Check if caller is in a container */
	if (current->nsproxy &&
	    current->nsproxy->mnt_ns == init_task.nsproxy->mnt_ns)
		return 0;

	atomic_inc(&seccomp_violations);
	pr_warn_ratelimited("torus: seccomp inheritance concern pid=%d comm=%s flags=0x%x\n",
		current->pid, current->comm, flags);

	key = hash_32(current->pid, 8);
	spin_lock_irqsave(&seccomp_lock, irqflags);
	hash_for_each_possible(seccomp_table, ev, node, key) {
		if (ev->pid == current->pid) {
			ev->flags = flags;
			ev->timestamp = ktime_get();
			spin_unlock_irqrestore(&seccomp_lock, irqflags);
			return 0;
		}
	}
	ev = kmalloc(sizeof(*ev), GFP_ATOMIC);
	if (ev) {
		ev->pid = current->pid;
		strncpy(ev->comm, current->comm, TASK_COMM_LEN - 1);
		ev->comm[TASK_COMM_LEN - 1] = '\0';
		ev->flags = flags;
		ev->timestamp = ktime_get();
		ev->key = key;
		hash_add(seccomp_table, &ev->node, key);
	}
	spin_unlock_irqrestore(&seccomp_lock, irqflags);
	return 0;
}

static int seccomp_inherit_show(struct seq_file *m, void *v)
{
	struct seccomp_event *ev;
	int bkt;
	unsigned long flags;

	seq_printf(m, "Seccomp inheritance violations: %d\n",
		atomic_read(&seccomp_violations));
	seq_printf(m, "%-8s %-16s %-10s %s\n", "pid", "comm", "flags", "timestamp_ns");
	spin_lock_irqsave(&seccomp_lock, flags);
	hash_for_each(seccomp_table, bkt, ev, node) {
		seq_printf(m, "%-8d %-16s 0x%-8x %lld\n",
			ev->pid, ev->comm, ev->flags, ktime_to_ns(ev->timestamp));
	}
	spin_unlock_irqrestore(&seccomp_lock, flags);
	return 0;
}

static int seccomp_inherit_open(struct inode *inode, struct file *file)
{
	return single_open(file, seccomp_inherit_show, NULL);
}

static const struct proc_ops seccomp_inherit_ops = {
	.proc_open    = seccomp_inherit_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Feature 47: Device Cgroup Bypass Detector
 * ========================================================= */

#define MAX_DEVICE_EVENTS 512

struct device_access_event {
	struct list_head list;
	pid_t pid;
	char comm[TASK_COMM_LEN];
	unsigned int major;
	unsigned int minor;
	unsigned long mnt_ns_id;
	ktime_t timestamp;
};

static LIST_HEAD(device_events);
static int device_event_count;
static DEFINE_SPINLOCK(device_event_lock);
static atomic_t device_bypass_alerts = ATOMIC_INIT(0);

/* Dangerous major numbers */
static const unsigned int dangerous_majors[] = { 1, 8, 259, 0 };

static bool is_dangerous_major(unsigned int maj)
{
	int i;

	for (i = 0; dangerous_majors[i]; i++) {
		if (maj == dangerous_majors[i])
			return true;
	}
	return false;
}

static int chrdev_open_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct inode *inode = (struct inode *)regs->di;
	struct device_access_event *ev;
	unsigned int maj, min;
	unsigned long flags;

	if (!inode)
		return 0;

	/* Only interested in character devices */
	if (!S_ISCHR(inode->i_mode))
		return 0;

	/* Only alert for non-init mount namespace */
	if (current->nsproxy &&
	    current->nsproxy->mnt_ns == init_task.nsproxy->mnt_ns)
		return 0;

	maj = imajor(inode);
	min = iminor(inode);

	if (!is_dangerous_major(maj))
		return 0;

	atomic_inc(&device_bypass_alerts);
	pr_warn_ratelimited("torus: device bypass pid=%d comm=%s dev=%u:%u\n",
		current->pid, current->comm, maj, min);

	ev = kmalloc(sizeof(*ev), GFP_ATOMIC);
	if (!ev)
		return 0;

	ev->pid = current->pid;
	strncpy(ev->comm, current->comm, TASK_COMM_LEN - 1);
	ev->comm[TASK_COMM_LEN - 1] = '\0';
	ev->major = maj;
	ev->minor = min;
	ev->mnt_ns_id = (unsigned long)current->nsproxy->mnt_ns;
	ev->timestamp = ktime_get();
	INIT_LIST_HEAD(&ev->list);

	spin_lock_irqsave(&device_event_lock, flags);
	if (device_event_count >= MAX_DEVICE_EVENTS) {
		struct device_access_event *old =
			list_first_entry(&device_events,
				struct device_access_event, list);
		list_del(&old->list);
		kfree(old);
		device_event_count--;
	}
	list_add_tail(&ev->list, &device_events);
	device_event_count++;
	spin_unlock_irqrestore(&device_event_lock, flags);
	return 0;
}

static int device_bypass_show(struct seq_file *m, void *v)
{
	struct device_access_event *ev;
	unsigned long flags;

	seq_printf(m, "Device bypass alerts: %d\n",
		atomic_read(&device_bypass_alerts));
	seq_printf(m, "%-8s %-16s %-6s %-6s %-18s %s\n",
		"pid", "comm", "major", "minor", "mnt_ns", "timestamp_ns");
	spin_lock_irqsave(&device_event_lock, flags);
	list_for_each_entry(ev, &device_events, list) {
		seq_printf(m, "%-8d %-16s %-6u %-6u 0x%-16lx %lld\n",
			ev->pid, ev->comm, ev->major, ev->minor,
			ev->mnt_ns_id, ktime_to_ns(ev->timestamp));
	}
	spin_unlock_irqrestore(&device_event_lock, flags);
	return 0;
}

static int device_bypass_open(struct inode *inode, struct file *file)
{
	return single_open(file, device_bypass_show, NULL);
}

static const struct proc_ops device_bypass_ops = {
	.proc_open    = device_bypass_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Feature 48: Overlay Filesystem Mount Auditor
 * ========================================================= */

#define MAX_OVL_EVENTS 256

struct overlay_mount_event {
	struct list_head list;
	pid_t pid;
	char comm[TASK_COMM_LEN];
	unsigned long mnt_ns_id;
	char upper_dir[256];
	char lower_dir[256];
	ktime_t timestamp;
	bool nested;
};

static LIST_HEAD(ovl_events);
static int ovl_event_count;
static DEFINE_SPINLOCK(ovl_event_lock);
static atomic_t ovl_mount_total = ATOMIC_INIT(0);

static int path_mount_pre(struct kprobe *p, struct pt_regs *regs)
{
	const char *type_page = (const char *)regs->dx;
	const char *data_page = (const char *)regs->r8;
	struct overlay_mount_event *ev;
	char upper[256] = {0};
	char lower[256] = {0};
	const char *p_upper, *p_lower, *end;
	size_t len;
	unsigned long flags;

	if (!type_page)
		return 0;

	/* Check if this is an overlayfs mount */
	if (strncmp(type_page, "overlay", 7) != 0)
		return 0;

	atomic_inc(&ovl_mount_total);

	/* Parse upper/lower from data options */
	if (data_page) {
		p_upper = strstr(data_page, "upperdir=");
		if (p_upper) {
			p_upper += 9;
			end = strchrnul(p_upper, ',');
			len = min_t(size_t, end - p_upper, sizeof(upper) - 1);
			memcpy(upper, p_upper, len);
		}
		p_lower = strstr(data_page, "lowerdir=");
		if (p_lower) {
			p_lower += 9;
			end = strchrnul(p_lower, ',');
			len = min_t(size_t, end - p_lower, sizeof(lower) - 1);
			memcpy(lower, p_lower, len);
		}
	}

	ev = kmalloc(sizeof(*ev), GFP_ATOMIC);
	if (!ev)
		return 0;

	ev->pid = current->pid;
	strncpy(ev->comm, current->comm, TASK_COMM_LEN - 1);
	ev->comm[TASK_COMM_LEN - 1] = '\0';
	ev->mnt_ns_id = current->nsproxy ?
		(unsigned long)current->nsproxy->mnt_ns : 0;
	strncpy(ev->upper_dir, upper, sizeof(ev->upper_dir) - 1);
	strncpy(ev->lower_dir, lower, sizeof(ev->lower_dir) - 1);
	ev->timestamp = ktime_get();
	ev->nested = (current->nsproxy &&
		current->nsproxy->mnt_ns != init_task.nsproxy->mnt_ns);
	INIT_LIST_HEAD(&ev->list);

	if (ev->nested) {
		pr_warn("torus: nested overlay mount pid=%d comm=%s upper=%s\n",
			ev->pid, ev->comm, ev->upper_dir);
	}

	spin_lock_irqsave(&ovl_event_lock, flags);
	if (ovl_event_count >= MAX_OVL_EVENTS) {
		struct overlay_mount_event *old =
			list_first_entry(&ovl_events,
				struct overlay_mount_event, list);
		list_del(&old->list);
		kfree(old);
		ovl_event_count--;
	}
	list_add_tail(&ev->list, &ovl_events);
	ovl_event_count++;
	spin_unlock_irqrestore(&ovl_event_lock, flags);
	return 0;
}

static int ovl_mounts_show(struct seq_file *m, void *v)
{
	struct overlay_mount_event *ev;
	unsigned long flags;

	seq_printf(m, "Overlay mounts: %d\n", atomic_read(&ovl_mount_total));
	seq_printf(m, "%-8s %-16s %-6s %-18s %s\n",
		"pid", "comm", "nested", "mnt_ns", "upper_dir");
	spin_lock_irqsave(&ovl_event_lock, flags);
	list_for_each_entry(ev, &ovl_events, list) {
		seq_printf(m, "%-8d %-16s %-6s 0x%-16lx %s\n",
			ev->pid, ev->comm,
			ev->nested ? "yes" : "no",
			ev->mnt_ns_id, ev->upper_dir);
	}
	spin_unlock_irqrestore(&ovl_event_lock, flags);
	return 0;
}

static int ovl_mounts_open(struct inode *inode, struct file *file)
{
	return single_open(file, ovl_mounts_show, NULL);
}

static const struct proc_ops ovl_mounts_ops = {
	.proc_open    = ovl_mounts_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Feature 49: PID Namespace Exhaustion Monitor
 * ========================================================= */

struct fork_tracker {
	struct hlist_node node;
	u64 cgroup_id;
	atomic_t forks_in_window;
	ktime_t window_start;
	u32 throttle_count;
	u32 key;
};

static DECLARE_HASHTABLE(fork_table, 8);
static DEFINE_SPINLOCK(fork_table_lock);
static atomic_t fork_spray_alerts = ATOMIC_INIT(0);

static int copy_process_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct fork_tracker *ft;
	u64 cgid = 0;
	u32 key;
	unsigned long flags;
	ktime_t now;
	s64 elapsed_ms;

#ifdef CONFIG_CGROUPS
	{
		struct cgroup *cgrp = task_dfl_cgroup(current);
		if (cgrp)
			cgid = cgroup_id(cgrp);
	}
#endif

	key = hash_32((u32)cgid, 8);
	now = ktime_get();

	spin_lock_irqsave(&fork_table_lock, flags);
	hash_for_each_possible(fork_table, ft, node, key) {
		if (ft->cgroup_id == cgid) {
			elapsed_ms = ktime_ms_delta(now, ft->window_start);
			if (elapsed_ms >= 1000) {
				/* New window */
				atomic_set(&ft->forks_in_window, 1);
				ft->window_start = now;
			} else {
				int count = atomic_inc_return(&ft->forks_in_window);
				if (count > fork_rate_threshold) {
					ft->throttle_count++;
					atomic_inc(&fork_spray_alerts);
					spin_unlock_irqrestore(&fork_table_lock, flags);
					pr_alert_ratelimited(
						"torus: PID exhaustion cgroup=%llu rate=%d/s pid=%d\n",
						cgid, count, current->pid);
					if (auto_throttle)
						send_sig(SIGKILL, current, 1);
					return 0;
				}
				/* Fork spray: >100 in 100ms */
				if (elapsed_ms < 100 && count > 100) {
					spin_unlock_irqrestore(&fork_table_lock, flags);
					pr_warn_ratelimited(
						"torus: fork spray cgroup=%llu count=%d in %lldms\n",
						cgid, count, elapsed_ms);
					return 0;
				}
			}
			spin_unlock_irqrestore(&fork_table_lock, flags);
			return 0;
		}
	}

	ft = kmalloc(sizeof(*ft), GFP_ATOMIC);
	if (ft) {
		ft->cgroup_id = cgid;
		atomic_set(&ft->forks_in_window, 1);
		ft->window_start = now;
		ft->throttle_count = 0;
		ft->key = key;
		hash_add(fork_table, &ft->node, key);
	}
	spin_unlock_irqrestore(&fork_table_lock, flags);
	return 0;
}

static int pid_exhaust_show(struct seq_file *m, void *v)
{
	struct fork_tracker *ft;
	int bkt;
	unsigned long flags;

	seq_printf(m, "Fork spray alerts: %d (threshold: %d forks/s)\n",
		atomic_read(&fork_spray_alerts), fork_rate_threshold);
	seq_printf(m, "%-20s %-16s %s\n", "cgroup_id", "cur_forks", "throttles");
	spin_lock_irqsave(&fork_table_lock, flags);
	hash_for_each(fork_table, bkt, ft, node) {
		seq_printf(m, "%-20llu %-16d %u\n",
			ft->cgroup_id,
			atomic_read(&ft->forks_in_window),
			ft->throttle_count);
	}
	spin_unlock_irqrestore(&fork_table_lock, flags);
	return 0;
}

static int pid_exhaust_open(struct inode *inode, struct file *file)
{
	return single_open(file, pid_exhaust_show, NULL);
}

static const struct proc_ops pid_exhaust_ops = {
	.proc_open    = pid_exhaust_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Feature 50: Capabilities Drift Detector
 * ========================================================= */

struct container_caps {
	struct hlist_node node;
	unsigned long ns_id;        /* mnt_ns pointer as ID */
	kernel_cap_t initial_caps;
	u32 drift_count;
	ktime_t created;
	u32 key;
};

static DECLARE_HASHTABLE(caps_table, 8);
static DEFINE_SPINLOCK(caps_table_lock);
static atomic_t caps_drift_total = ATOMIC_INIT(0);

/* Record initial caps when a new namespace is created */
static int create_ns_pre(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long ns_id;
	struct container_caps *cc;
	u32 key;
	unsigned long flags;
	const struct cred *cred;

	if (!current->nsproxy)
		return 0;

	ns_id = (unsigned long)current->nsproxy->mnt_ns;
	key = hash_32((u32)ns_id, 8);

	spin_lock_irqsave(&caps_table_lock, flags);
	hash_for_each_possible(caps_table, cc, node, key) {
		if (cc->ns_id == ns_id) {
			spin_unlock_irqrestore(&caps_table_lock, flags);
			return 0;
		}
	}
	cc = kmalloc(sizeof(*cc), GFP_ATOMIC);
	if (cc) {
		cred = current_cred();
		cc->ns_id = ns_id;
		cc->initial_caps = cred->cap_effective;
		cc->drift_count = 0;
		cc->created = ktime_get();
		cc->key = key;
		hash_add(caps_table, &cc->node, key);
	}
	spin_unlock_irqrestore(&caps_table_lock, flags);
	return 0;
}

/* Check capability drift on commit_creds */
static int commit_creds_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct cred *new_cred = (struct cred *)regs->di;
	struct container_caps *cc;
	unsigned long ns_id;
	u32 key;
	unsigned long flags;

	if (!new_cred || !current->nsproxy)
		return 0;

	/* Only check container processes (non-init mnt namespace) */
	if (current->nsproxy->mnt_ns == init_task.nsproxy->mnt_ns)
		return 0;

	ns_id = (unsigned long)current->nsproxy->mnt_ns;
	key = hash_32((u32)ns_id, 8);

	spin_lock_irqsave(&caps_table_lock, flags);
	hash_for_each_possible(caps_table, cc, node, key) {
		if (cc->ns_id == ns_id) {
			/* Check if new caps exceed initial caps */
			if (!cap_issubset(new_cred->cap_effective,
					  cc->initial_caps)) {
				cc->drift_count++;
				atomic_inc(&caps_drift_total);
				spin_unlock_irqrestore(&caps_table_lock, flags);
				pr_alert("torus: CAPS DRIFT pid=%d comm=%s ns=0x%lx\n",
					current->pid, current->comm, ns_id);
				return 0;
			}
			break;
		}
	}
	spin_unlock_irqrestore(&caps_table_lock, flags);
	return 0;
}

static int caps_drift_show(struct seq_file *m, void *v)
{
	struct container_caps *cc;
	int bkt;
	unsigned long flags;

	seq_printf(m, "Capability drift events: %d\n",
		atomic_read(&caps_drift_total));
	seq_printf(m, "%-18s %-10s %s\n", "ns_id", "drifts", "created_ns");
	spin_lock_irqsave(&caps_table_lock, flags);
	hash_for_each(caps_table, bkt, cc, node) {
		seq_printf(m, "0x%-16lx %-10u %lld\n",
			cc->ns_id, cc->drift_count,
			ktime_to_ns(cc->created));
	}
	spin_unlock_irqrestore(&caps_table_lock, flags);
	return 0;
}

static int caps_drift_open(struct inode *inode, struct file *file)
{
	return single_open(file, caps_drift_show, NULL);
}

static const struct proc_ops caps_drift_ops = {
	.proc_open    = caps_drift_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * kprobe definitions
 * ========================================================= */

static struct kprobe kp_tg_set_cfs = {
	.symbol_name = "tg_set_cfs_bandwidth",
	.pre_handler = tg_set_cfs_pre,
};

static struct kprobe kp_do_seccomp = {
	.symbol_name = "do_seccomp",
	.pre_handler = do_seccomp_pre,
};

static struct kprobe kp_chrdev_open = {
	.symbol_name = "chrdev_open",
	.pre_handler = chrdev_open_pre,
};

static struct kprobe kp_path_mount = {
	.symbol_name = "path_mount",
	.pre_handler = path_mount_pre,
};

static struct kprobe kp_copy_process = {
	.symbol_name = "copy_process",
	.pre_handler = copy_process_pre,
};

static struct kprobe kp_commit_creds = {
	.symbol_name = "commit_creds",
	.pre_handler = commit_creds_pre,
};

static struct kprobe kp_create_ns = {
	.symbol_name = "create_new_namespaces",
	.pre_handler = create_ns_pre,
};

/* =========================================================
 * Module init / exit
 * ========================================================= */

static void torus_free_tables(void)
{
	struct quota_record *qr;
	struct hlist_node *tmp;
	struct seccomp_event *ev;
	struct fork_tracker *ft;
	struct container_caps *cc;
	struct device_access_event *dev_ev, *dev_tmp;
	struct overlay_mount_event *ovl_ev, *ovl_tmp;
	int bkt;
	unsigned long flags;

	spin_lock_irqsave(&quota_lock, flags);
	hash_for_each_safe(quota_table, bkt, tmp, qr, node) {
		hash_del(&qr->node);
		kfree(qr);
	}
	spin_unlock_irqrestore(&quota_lock, flags);

	spin_lock_irqsave(&seccomp_lock, flags);
	hash_for_each_safe(seccomp_table, bkt, tmp, ev, node) {
		hash_del(&ev->node);
		kfree(ev);
	}
	spin_unlock_irqrestore(&seccomp_lock, flags);

	spin_lock_irqsave(&fork_table_lock, flags);
	hash_for_each_safe(fork_table, bkt, tmp, ft, node) {
		hash_del(&ft->node);
		kfree(ft);
	}
	spin_unlock_irqrestore(&fork_table_lock, flags);

	spin_lock_irqsave(&caps_table_lock, flags);
	hash_for_each_safe(caps_table, bkt, tmp, cc, node) {
		hash_del(&cc->node);
		kfree(cc);
	}
	spin_unlock_irqrestore(&caps_table_lock, flags);

	spin_lock_irqsave(&device_event_lock, flags);
	list_for_each_entry_safe(dev_ev, dev_tmp, &device_events, list) {
		list_del(&dev_ev->list);
		kfree(dev_ev);
	}
	spin_unlock_irqrestore(&device_event_lock, flags);

	spin_lock_irqsave(&ovl_event_lock, flags);
	list_for_each_entry_safe(ovl_ev, ovl_tmp, &ovl_events, list) {
		list_del(&ovl_ev->list);
		kfree(ovl_ev);
	}
	spin_unlock_irqrestore(&ovl_event_lock, flags);
}

static int __init torus_init(void)
{
	int ret;

	torus_dir = proc_mkdir("torus", NULL);
	if (!torus_dir)
		return -ENOMEM;

	/* Feature 45 */
	ret = register_kprobe(&kp_tg_set_cfs);
	if (ret) {
		pr_warn("torus: tg_set_cfs_bandwidth kprobe failed (%d), skipping\n", ret);
		kp_tg_set_cfs.symbol_name = NULL;
	}
	proc_create("cpu_throttle", 0444, torus_dir, &cpu_throttle_ops);

	/* Feature 46 */
	ret = register_kprobe(&kp_do_seccomp);
	if (ret) {
		pr_warn("torus: do_seccomp kprobe failed (%d), skipping\n", ret);
		kp_do_seccomp.symbol_name = NULL;
	}
	proc_create("seccomp_inheritance", 0444, torus_dir, &seccomp_inherit_ops);

	/* Feature 47 */
	ret = register_kprobe(&kp_chrdev_open);
	if (ret) {
		pr_warn("torus: chrdev_open kprobe failed (%d), skipping\n", ret);
		kp_chrdev_open.symbol_name = NULL;
	}
	proc_create("device_bypass", 0444, torus_dir, &device_bypass_ops);

	/* Feature 48 */
	ret = register_kprobe(&kp_path_mount);
	if (ret) {
		pr_warn("torus: path_mount kprobe failed (%d), skipping\n", ret);
		kp_path_mount.symbol_name = NULL;
	}
	proc_create("overlay_mounts", 0444, torus_dir, &ovl_mounts_ops);

	/* Feature 49 */
	ret = register_kprobe(&kp_copy_process);
	if (ret) {
		pr_warn("torus: copy_process kprobe failed (%d), skipping\n", ret);
		kp_copy_process.symbol_name = NULL;
	}
	proc_create("pid_exhaustion", 0444, torus_dir, &pid_exhaust_ops);

	/* Feature 50 */
	ret = register_kprobe(&kp_create_ns);
	if (ret) {
		pr_warn("torus: create_new_namespaces kprobe failed (%d), skipping\n", ret);
		kp_create_ns.symbol_name = NULL;
	}
	ret = register_kprobe(&kp_commit_creds);
	if (ret) {
		pr_warn("torus: commit_creds kprobe failed (%d), skipping\n", ret);
		kp_commit_creds.symbol_name = NULL;
	}
	proc_create("caps_drift", 0444, torus_dir, &caps_drift_ops);

	pr_info("torus: loaded — cgroup resource integrity monitoring active\n");
	return 0;
}

static void __exit torus_exit(void)
{
	if (kp_tg_set_cfs.symbol_name)
		unregister_kprobe(&kp_tg_set_cfs);
	if (kp_do_seccomp.symbol_name)
		unregister_kprobe(&kp_do_seccomp);
	if (kp_chrdev_open.symbol_name)
		unregister_kprobe(&kp_chrdev_open);
	if (kp_path_mount.symbol_name)
		unregister_kprobe(&kp_path_mount);
	if (kp_copy_process.symbol_name)
		unregister_kprobe(&kp_copy_process);
	if (kp_commit_creds.symbol_name)
		unregister_kprobe(&kp_commit_creds);
	if (kp_create_ns.symbol_name)
		unregister_kprobe(&kp_create_ns);

	remove_proc_subtree("torus", NULL);
	torus_free_tables();
	pr_info("torus: unloaded\n");
}

module_init(torus_init);
module_exit(torus_exit);
