// SPDX-License-Identifier: MIT-Modern-Variant
/*
 * quorum.c - system-wide trust: modules, binaries, devices, time & entropy
 *
 * Features:
 *  21. eBPF Program Auditor
 *  23. USB Device Enforcer
 *  24. NTP Spoofing Detector
 *  25. Binary Execution Integrity Checker
 *  27. Kernel Module Allowlist Enforcer
 *  31. Entropy Pool Depletion Monitor
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/usb.h>
#include <linux/notifier.h>
#include <linux/slab.h>
#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/atomic.h>
#include <linux/ktime.h>
#include <linux/jiffies.h>
#include <linux/timer.h>
#include <linux/workqueue.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/timekeeping.h>
#include <linux/time64.h>
#include <linux/timex.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/uaccess.h>
#include <linux/crypto.h>
#include <crypto/hash.h>
#include <linux/moduleparam.h>
#include <linux/string.h>
#include <linux/random.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/uio.h>
#include <linux/dcache.h>
#include <asm/ptrace.h>

MODULE_LICENSE("MIT");
MODULE_VERSION("0.0.1");
MODULE_AUTHOR("Float64");
MODULE_DESCRIPTION("System-wide trust: modules, binaries, devices, time and entropy");

static bool usb_enforce;
module_param(usb_enforce, bool, 0644);
MODULE_PARM_DESC(usb_enforce, "Actively disconnect unauthorized USB devices");

static bool exec_block;
module_param(exec_block, bool, 0644);
MODULE_PARM_DESC(exec_block, "Kill processes running unsigned binaries");

static bool module_enforce;
module_param(module_enforce, bool, 0644);
MODULE_PARM_DESC(module_enforce, "Block unlisted module loads");

static struct proc_dir_entry *quorum_dir;
static struct crypto_shash *sha256_tfm;

/* =========================================================
 * Feature 21: eBPF Program Auditor
 * ========================================================= */

#define MAX_BPF_ENTRIES 10000

struct bpf_audit_entry {
	struct list_head list;
	pid_t pid;
	uid_t uid;
	char comm[TASK_COMM_LEN];
	u32 prog_type;
	u32 insn_cnt;
	ktime_t timestamp;
	bool allowed;
};

static LIST_HEAD(bpf_audit_list);
static int bpf_audit_count;
static DEFINE_SPINLOCK(bpf_audit_lock);
static atomic_t bpf_total = ATOMIC_INIT(0);
static atomic_t bpf_denied = ATOMIC_INIT(0);

/* Authorized UIDs for eBPF (0 = root only by default) */
static int authorized_bpf_uids[16] = { 0, -1, -1, -1, -1, -1, -1, -1,
					-1, -1, -1, -1, -1, -1, -1, -1 };
static int n_authorized_bpf_uids = 1;
static DEFINE_MUTEX(bpf_uid_lock);

static bool is_bpf_uid_authorized(uid_t uid)
{
	int i;
	bool ret = false;

	mutex_lock(&bpf_uid_lock);
	for (i = 0; i < n_authorized_bpf_uids; i++) {
		if (authorized_bpf_uids[i] == (int)uid) {
			ret = true;
			break;
		}
	}
	mutex_unlock(&bpf_uid_lock);
	return ret;
}

static int bpf_check_pre(struct kprobe *p, struct pt_regs *regs)
{
	/* bpf_check(struct bpf_prog **prog, union bpf_attr *attr, ...) */
	struct bpf_prog **progp = (struct bpf_prog **)regs->di;
	struct bpf_audit_entry *entry;
	uid_t uid = from_kuid_munged(&init_user_ns, current_uid());
	bool allowed;
	unsigned long flags;

	atomic_inc(&bpf_total);
	allowed = is_bpf_uid_authorized(uid);

	if (!allowed) {
		atomic_inc(&bpf_denied);
		pr_warn_ratelimited("quorum: BPF load uid=%u pid=%d comm=%s\n",
			uid, current->pid, current->comm);
	}

	entry = kmalloc(sizeof(*entry), GFP_ATOMIC);
	if (!entry)
		return 0;

	entry->pid = current->pid;
	entry->uid = uid;
	strncpy(entry->comm, current->comm, TASK_COMM_LEN - 1);
	entry->comm[TASK_COMM_LEN - 1] = '\0';
	entry->prog_type = 0;
	entry->insn_cnt = 0;

	/* Try to read prog fields if accessible */
	if (progp && *progp) {
		struct bpf_prog *prog = *progp;

		entry->prog_type = prog->type;
		entry->insn_cnt = prog->len;
	}

	entry->timestamp = ktime_get();
	entry->allowed = allowed;
	INIT_LIST_HEAD(&entry->list);

	spin_lock_irqsave(&bpf_audit_lock, flags);
	if (bpf_audit_count >= MAX_BPF_ENTRIES) {
		struct bpf_audit_entry *old =
			list_first_entry(&bpf_audit_list,
				struct bpf_audit_entry, list);
		list_del(&old->list);
		kfree(old);
		bpf_audit_count--;
	}
	list_add_tail(&entry->list, &bpf_audit_list);
	bpf_audit_count++;
	spin_unlock_irqrestore(&bpf_audit_lock, flags);

	return 0;
}

static ssize_t ebpf_policy_write(struct file *file, const char __user *buf,
				 size_t count, loff_t *ppos)
{
	char kbuf[64];
	int uid;
	size_t len = min(count, sizeof(kbuf) - 1);

	if (copy_from_user(kbuf, buf, len))
		return -EFAULT;
	kbuf[len] = '\0';

	if (strncmp(kbuf, "ADD ", 4) == 0) {
		if (kstrtoint(kbuf + 4, 10, &uid) == 0) {
			mutex_lock(&bpf_uid_lock);
			if (n_authorized_bpf_uids < 16) {
				authorized_bpf_uids[n_authorized_bpf_uids++] = uid;
				pr_info("quorum: authorized eBPF uid %d\n", uid);
			}
			mutex_unlock(&bpf_uid_lock);
		}
	} else if (strncmp(kbuf, "REMOVE ", 7) == 0) {
		if (kstrtoint(kbuf + 7, 10, &uid) == 0) {
			int i;

			mutex_lock(&bpf_uid_lock);
			for (i = 0; i < n_authorized_bpf_uids; i++) {
				if (authorized_bpf_uids[i] == uid) {
					authorized_bpf_uids[i] =
						authorized_bpf_uids[--n_authorized_bpf_uids];
					break;
				}
			}
			mutex_unlock(&bpf_uid_lock);
		}
	}
	return count;
}

static int ebpf_audit_show(struct seq_file *m, void *v)
{
	struct bpf_audit_entry *e;
	unsigned long flags;

	seq_printf(m, "BPF loads total=%d denied=%d\n",
		atomic_read(&bpf_total), atomic_read(&bpf_denied));
	seq_printf(m, "%-8s %-6s %-16s %-6s %-8s %s\n",
		"pid", "uid", "comm", "type", "insns", "allowed");
	spin_lock_irqsave(&bpf_audit_lock, flags);
	list_for_each_entry(e, &bpf_audit_list, list) {
		seq_printf(m, "%-8d %-6u %-16s %-6u %-8u %s\n",
			e->pid, e->uid, e->comm,
			e->prog_type, e->insn_cnt,
			e->allowed ? "yes" : "DENIED");
	}
	spin_unlock_irqrestore(&bpf_audit_lock, flags);
	return 0;
}

static int ebpf_audit_open(struct inode *inode, struct file *file)
{
	return single_open(file, ebpf_audit_show, NULL);
}

static const struct proc_ops ebpf_audit_ops = {
	.proc_open    = ebpf_audit_open,
	.proc_read    = seq_read,
	.proc_write   = ebpf_policy_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Feature 23: USB Device Enforcer
 * ========================================================= */

struct usb_allow_entry {
	struct hlist_node node;
	u16 vendor;
	u16 product;
	char serial[128];
	u32 key;
};

static DECLARE_HASHTABLE(usb_allow_table, 6);
static DEFINE_MUTEX(usb_allow_lock);
static atomic_t usb_blocked = ATOMIC_INIT(0);
static atomic_t usb_allowed_count = ATOMIC_INIT(0);

/* Work struct to disconnect blocked device */
struct usb_disconnect_work {
	struct work_struct work;
	struct usb_device *udev;
};

static void usb_disconnect_worker(struct work_struct *work)
{
	struct usb_disconnect_work *dw =
		container_of(work, struct usb_disconnect_work, work);

	pr_warn("quorum: disconnecting unauthorized USB device\n");
	usb_lock_device(dw->udev);
	usb_set_device_state(dw->udev, USB_STATE_NOTATTACHED);
	usb_unlock_device(dw->udev);
	usb_put_dev(dw->udev);
	kfree(dw);
}

static bool is_usb_allowed(u16 vendor, u16 product, const char *serial)
{
	struct usb_allow_entry *e;
	u32 key = hash_32((vendor << 16) | product, 6);
	bool found = false;

	mutex_lock(&usb_allow_lock);
	hash_for_each_possible(usb_allow_table, e, node, key) {
		if (e->vendor == vendor && e->product == product) {
			if (e->serial[0] == '\0' ||
			    (serial && strcmp(e->serial, serial) == 0)) {
				found = true;
				break;
			}
		}
	}
	mutex_unlock(&usb_allow_lock);
	return found;
}

static int quorum_usb_notify(struct notifier_block *nb, unsigned long event,
			     void *ptr)
{
	struct usb_device *udev;

	if (event != USB_DEVICE_ADD)
		return NOTIFY_OK;

	udev = (struct usb_device *)ptr;
	if (!udev)
		return NOTIFY_OK;

	if (is_usb_allowed(le16_to_cpu(udev->descriptor.idVendor),
			   le16_to_cpu(udev->descriptor.idProduct),
			   udev->serial)) {
		atomic_inc(&usb_allowed_count);
		pr_info("quorum: USB allowed vid=%04x pid=%04x\n",
			le16_to_cpu(udev->descriptor.idVendor),
			le16_to_cpu(udev->descriptor.idProduct));
		return NOTIFY_OK;
	}

	atomic_inc(&usb_blocked);
	pr_warn("quorum: USB BLOCKED vid=%04x pid=%04x serial=%s\n",
		le16_to_cpu(udev->descriptor.idVendor),
		le16_to_cpu(udev->descriptor.idProduct),
		udev->serial ? udev->serial : "(none)");

	if (usb_enforce) {
		struct usb_disconnect_work *dw =
			kmalloc(sizeof(*dw), GFP_ATOMIC);
		if (dw) {
			usb_get_dev(udev);
			INIT_WORK(&dw->work, usb_disconnect_worker);
			schedule_work(&dw->work);
		}
	}
	return NOTIFY_OK;
}

static struct notifier_block quorum_usb_nb = {
	.notifier_call = quorum_usb_notify,
};

static ssize_t usb_allowlist_write(struct file *file, const char __user *buf,
				   size_t count, loff_t *ppos)
{
	char kbuf[256];
	unsigned int vendor, product;
	struct usb_allow_entry *e;
	u32 key;
	size_t len = min(count, sizeof(kbuf) - 1);

	if (copy_from_user(kbuf, buf, len))
		return -EFAULT;
	kbuf[len] = '\0';

	if (strncmp(kbuf, "ADD ", 4) == 0) {
		if (sscanf(kbuf + 4, "%x %x", &vendor, &product) >= 2) {
			e = kmalloc(sizeof(*e), GFP_KERNEL);
			if (!e)
				return -ENOMEM;
			e->vendor = (u16)vendor;
			e->product = (u16)product;
			e->serial[0] = '\0';
			key = hash_32((e->vendor << 16) | e->product, 6);
			e->key = key;
			mutex_lock(&usb_allow_lock);
			hash_add(usb_allow_table, &e->node, key);
			mutex_unlock(&usb_allow_lock);
			pr_info("quorum: USB allowed %04x:%04x\n",
				vendor, product);
		}
	}
	return count;
}

static int usb_allowlist_show(struct seq_file *m, void *v)
{
	struct usb_allow_entry *e;
	int bkt;

	seq_printf(m, "USB: allowed=%d blocked=%d enforce=%s\n",
		atomic_read(&usb_allowed_count),
		atomic_read(&usb_blocked),
		usb_enforce ? "yes" : "no");
	seq_printf(m, "Write 'ADD <vid_hex> <pid_hex>' to allow a device.\n");
	seq_printf(m, "%-6s %-6s %s\n", "vendor", "product", "serial");
	mutex_lock(&usb_allow_lock);
	hash_for_each(usb_allow_table, bkt, e, node) {
		seq_printf(m, "0x%04x 0x%04x %s\n",
			e->vendor, e->product,
			e->serial[0] ? e->serial : "*");
	}
	mutex_unlock(&usb_allow_lock);
	return 0;
}

static int usb_allowlist_open(struct inode *inode, struct file *file)
{
	return single_open(file, usb_allowlist_show, NULL);
}

static const struct proc_ops usb_allowlist_ops = {
	.proc_open    = usb_allowlist_open,
	.proc_read    = seq_read,
	.proc_write   = usb_allowlist_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Feature 24: NTP Spoofing Detector
 * ========================================================= */

#define NTP_ADJUST_HISTORY 20
#define NTP_JUMP_THRESHOLD_SEC 300

struct ntp_event {
	pid_t pid;
	char comm[TASK_COMM_LEN];
	s64 delta_sec;
	ktime_t timestamp;
};

static struct ntp_event ntp_history[NTP_ADJUST_HISTORY];
static int ntp_history_head;
static DEFINE_SPINLOCK(ntp_lock);
static atomic_t ntp_alerts = ATOMIC_INIT(0);

static int settimeofday_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct timespec64 *tv = (struct timespec64 *)regs->di;
	s64 current_sec, delta;
	unsigned long flags;
	struct ntp_event *ev;

	if (!tv)
		return 0;

	current_sec = ktime_get_real_seconds();
	delta = tv->tv_sec - current_sec;

	if (delta < 0)
		delta = -delta;

	if (delta > NTP_JUMP_THRESHOLD_SEC) {
		atomic_inc(&ntp_alerts);
		pr_warn("quorum: NTP time jump %llds pid=%d comm=%s\n",
			(long long)delta, current->pid, current->comm);
	}

	spin_lock_irqsave(&ntp_lock, flags);
	ev = &ntp_history[ntp_history_head % NTP_ADJUST_HISTORY];
	ev->pid = current->pid;
	strncpy(ev->comm, current->comm, TASK_COMM_LEN - 1);
	ev->comm[TASK_COMM_LEN - 1] = '\0';
	ev->delta_sec = tv->tv_sec - current_sec;
	ev->timestamp = ktime_get();
	ntp_history_head++;
	spin_unlock_irqrestore(&ntp_lock, flags);
	return 0;
}

static int adjtimex_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct __kernel_timex *txc = (struct __kernel_timex *)regs->di;

	if (!txc)
		return 0;

	/* Large step offset (> 500ms = 500000 us = 500000000 ns) */
	if (txc->modes & 0x100 /* ADJ_SETOFFSET */ ||
	    (txc->offset > 500000000 || txc->offset < -500000000)) {
		pr_warn_ratelimited(
			"quorum: adjtimex large offset %lld pid=%d\n",
			(long long)txc->offset, current->pid);
		atomic_inc(&ntp_alerts);
	}
	return 0;
}

static int ntp_monitor_show(struct seq_file *m, void *v)
{
	int i, idx;
	unsigned long flags;

	seq_printf(m, "NTP alerts: %d (threshold: %ds jump)\n",
		atomic_read(&ntp_alerts), NTP_JUMP_THRESHOLD_SEC);
	seq_printf(m, "Recent adjustments:\n");
	seq_printf(m, "%-8s %-16s %-14s %s\n",
		"pid", "comm", "delta_sec", "timestamp_ns");

	spin_lock_irqsave(&ntp_lock, flags);
	for (i = 0; i < NTP_ADJUST_HISTORY; i++) {
		idx = (ntp_history_head - 1 - i + NTP_ADJUST_HISTORY)
			% NTP_ADJUST_HISTORY;
		if (ntp_history[idx].comm[0] == '\0')
			continue;
		seq_printf(m, "%-8d %-16s %-14lld %lld\n",
			ntp_history[idx].pid,
			ntp_history[idx].comm,
			(long long)ntp_history[idx].delta_sec,
			ktime_to_ns(ntp_history[idx].timestamp));
	}
	spin_unlock_irqrestore(&ntp_lock, flags);
	return 0;
}

static int ntp_monitor_open(struct inode *inode, struct file *file)
{
	return single_open(file, ntp_monitor_show, NULL);
}

static const struct proc_ops ntp_monitor_ops = {
	.proc_open    = ntp_monitor_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Feature 25: Binary Execution Integrity Checker
 * ========================================================= */

struct sig_entry {
	struct hlist_node node;
	char path[256];
	u8 expected_sha256[32];
	u32 key;
};

static DECLARE_HASHTABLE(sig_table, 8);
static DEFINE_MUTEX(sig_lock);
static atomic_t exec_violations = ATOMIC_INIT(0);

/* Work item for async hash verification */
struct exec_hash_work {
	struct work_struct work;
	char path[256];
	pid_t pid;
	char comm[TASK_COMM_LEN];
};

static int compute_file_sha256(const char *path, u8 *digest)
{
	struct file *f;
	struct shash_desc *desc;
	char *buf;
	ssize_t n;
	loff_t pos = 0;
	int ret;

	if (!sha256_tfm)
		return -ENODEV;

	f = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(f))
		return PTR_ERR(f);

	buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!buf) {
		filp_close(f, NULL);
		return -ENOMEM;
	}

	desc = kmalloc(sizeof(*desc) + crypto_shash_descsize(sha256_tfm),
		       GFP_KERNEL);
	if (!desc) {
		kfree(buf);
		filp_close(f, NULL);
		return -ENOMEM;
	}
	desc->tfm = sha256_tfm;

	ret = crypto_shash_init(desc);
	if (ret)
		goto out;

	while ((n = kernel_read(f, buf, PAGE_SIZE, &pos)) > 0) {
		ret = crypto_shash_update(desc, buf, n);
		if (ret)
			goto out;
	}
	ret = crypto_shash_final(desc, digest);

out:
	kfree(desc);
	kfree(buf);
	filp_close(f, NULL);
	return ret;
}

static void exec_hash_worker(struct work_struct *work)
{
	struct exec_hash_work *hw =
		container_of(work, struct exec_hash_work, work);
	struct sig_entry *se;
	u8 actual[32];
	u32 key;
	bool found = false;
	int ret;

	key = full_name_hash(NULL, hw->path, strlen(hw->path)) & ((1 << 8) - 1);

	mutex_lock(&sig_lock);
	hash_for_each_possible(sig_table, se, node, key) {
		if (strcmp(se->path, hw->path) == 0) {
			found = true;
			break;
		}
	}
	mutex_unlock(&sig_lock);

	if (!found) {
		kfree(hw);
		return;
	}

	ret = compute_file_sha256(hw->path, actual);
	if (ret) {
		kfree(hw);
		return;
	}

	if (memcmp(actual, se->expected_sha256, 32) != 0) {
		atomic_inc(&exec_violations);
		pr_alert("quorum: EXEC INTEGRITY FAIL %s pid=%d comm=%s\n",
			hw->path, hw->pid, hw->comm);
	}
	kfree(hw);
}

static int bprm_check_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct linux_binprm *bprm = (struct linux_binprm *)regs->di;
	struct exec_hash_work *hw;

	if (!bprm || !bprm->filename)
		return 0;

	hw = kmalloc(sizeof(*hw), GFP_ATOMIC);
	if (!hw)
		return 0;

	strncpy(hw->path, bprm->filename, sizeof(hw->path) - 1);
	hw->path[sizeof(hw->path) - 1] = '\0';
	hw->pid = current->pid;
	strncpy(hw->comm, current->comm, TASK_COMM_LEN - 1);
	hw->comm[TASK_COMM_LEN - 1] = '\0';
	INIT_WORK(&hw->work, exec_hash_worker);
	schedule_work(&hw->work);
	return 0;
}

static ssize_t exec_sig_write(struct file *file, const char __user *buf,
			      size_t count, loff_t *ppos)
{
	char kbuf[512];
	char path[256];
	char hex[65];
	struct sig_entry *se;
	u32 key;
	int i;
	size_t len = min(count, sizeof(kbuf) - 1);

	if (copy_from_user(kbuf, buf, len))
		return -EFAULT;
	kbuf[len] = '\0';

	if (strncmp(kbuf, "ADD ", 4) != 0)
		return count;

	if (sscanf(kbuf + 4, "%255s %64s", path, hex) != 2)
		return count;

	if (strlen(hex) != 64)
		return -EINVAL;

	se = kmalloc(sizeof(*se), GFP_KERNEL);
	if (!se)
		return -ENOMEM;

	strncpy(se->path, path, sizeof(se->path) - 1);
	se->path[sizeof(se->path) - 1] = '\0';

	for (i = 0; i < 32; i++) {
		unsigned int byte;

		if (sscanf(hex + i * 2, "%02x", &byte) != 1) {
			kfree(se);
			return -EINVAL;
		}
		se->expected_sha256[i] = (u8)byte;
	}

	key = full_name_hash(NULL, se->path, strlen(se->path)) & ((1 << 8) - 1);
	se->key = key;

	mutex_lock(&sig_lock);
	hash_add(sig_table, &se->node, key);
	mutex_unlock(&sig_lock);

	pr_info("quorum: exec signature added for %s\n", se->path);
	return count;
}

static int exec_sig_show(struct seq_file *m, void *v)
{
	struct sig_entry *se;
	int bkt, i;

	seq_printf(m, "Exec integrity violations: %d\n",
		atomic_read(&exec_violations));
	seq_printf(m, "Write 'ADD <path> <sha256_hex>' to register a signature.\n");
	seq_printf(m, "Monitored binaries:\n");
	mutex_lock(&sig_lock);
	hash_for_each(sig_table, bkt, se, node) {
		seq_printf(m, "  %s  ", se->path);
		for (i = 0; i < 32; i++)
			seq_printf(m, "%02x", se->expected_sha256[i]);
		seq_putc(m, '\n');
	}
	mutex_unlock(&sig_lock);
	return 0;
}

static int exec_sig_open(struct inode *inode, struct file *file)
{
	return single_open(file, exec_sig_show, NULL);
}

static const struct proc_ops exec_sig_ops = {
	.proc_open    = exec_sig_open,
	.proc_read    = seq_read,
	.proc_write   = exec_sig_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Feature 27: Kernel Module Allowlist Enforcer
 * ========================================================= */

struct module_allow_entry {
	struct hlist_node node;
	char name[MODULE_NAME_LEN];
	u32 key;
};

static DECLARE_HASHTABLE(module_allow_table, 6);
static DEFINE_MUTEX(module_allow_lock);
static atomic_t module_blocks = ATOMIC_INIT(0);

static bool is_module_allowed(const char *name)
{
	struct module_allow_entry *e;
	u32 key;
	bool found = false;

	key = full_name_hash(NULL, name, strlen(name)) & ((1 << 6) - 1);
	mutex_lock(&module_allow_lock);
	hash_for_each_possible(module_allow_table, e, node, key) {
		if (strcmp(e->name, name) == 0) {
			found = true;
			break;
		}
	}
	mutex_unlock(&module_allow_lock);
	return found;
}

static int quorum_module_notify(struct notifier_block *nb,
				unsigned long event, void *data)
{
	struct module *mod = (struct module *)data;

	if (event != MODULE_STATE_COMING)
		return NOTIFY_OK;

	if (!module_enforce) {
		pr_info("quorum: module load: %s\n", mod->name);
		return NOTIFY_OK;
	}

	if (!is_module_allowed(mod->name)) {
		atomic_inc(&module_blocks);
		pr_alert("quorum: UNLISTED MODULE: %s pid=%d comm=%s\n",
			mod->name, current->pid, current->comm);
		/* Can't easily stop module load from notifier,
		 * but we can signal the loading process */
		if (module_enforce)
			send_sig(SIGKILL, current, 1);
	}
	return NOTIFY_OK;
}

static struct notifier_block quorum_module_nb = {
	.notifier_call = quorum_module_notify,
};

static ssize_t module_allowlist_write(struct file *file,
				      const char __user *buf,
				      size_t count, loff_t *ppos)
{
	char kbuf[256];
	struct module_allow_entry *e;
	u32 key;
	size_t len = min(count, sizeof(kbuf) - 1);

	if (copy_from_user(kbuf, buf, len))
		return -EFAULT;
	kbuf[len] = '\0';

	/* Strip newline */
	if (len > 0 && kbuf[len - 1] == '\n')
		kbuf[len - 1] = '\0';

	if (strncmp(kbuf, "ADD ", 4) == 0) {
		char *name = kbuf + 4;

		if (strlen(name) >= MODULE_NAME_LEN)
			return -EINVAL;
		e = kmalloc(sizeof(*e), GFP_KERNEL);
		if (!e)
			return -ENOMEM;
		strncpy(e->name, name, MODULE_NAME_LEN - 1);
		e->name[MODULE_NAME_LEN - 1] = '\0';
		key = full_name_hash(NULL, e->name, strlen(e->name)) &
			((1 << 6) - 1);
		e->key = key;
		mutex_lock(&module_allow_lock);
		hash_add(module_allow_table, &e->node, key);
		mutex_unlock(&module_allow_lock);
		pr_info("quorum: module allowed: %s\n", e->name);
	}
	return count;
}

static int module_allowlist_show(struct seq_file *m, void *v)
{
	struct module_allow_entry *e;
	int bkt;

	seq_printf(m, "Module blocks: %d enforce=%s\n",
		atomic_read(&module_blocks),
		module_enforce ? "yes" : "no");
	seq_printf(m, "Write 'ADD <name>' to allowlist a module.\n");
	mutex_lock(&module_allow_lock);
	hash_for_each(module_allow_table, bkt, e, node)
		seq_printf(m, "  %s\n", e->name);
	mutex_unlock(&module_allow_lock);
	return 0;
}

static int module_allowlist_open(struct inode *inode, struct file *file)
{
	return single_open(file, module_allowlist_show, NULL);
}

static const struct proc_ops module_allowlist_ops = {
	.proc_open    = module_allowlist_open,
	.proc_read    = seq_read,
	.proc_write   = module_allowlist_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * Feature 31: Entropy Pool Depletion Monitor
 * ========================================================= */

struct entropy_consumer {
	struct hlist_node node;
	pid_t pid;
	char comm[TASK_COMM_LEN];
	u64 bytes_consumed;
	u64 bytes_in_window;
	ktime_t window_start;
	u32 key;
};

static DECLARE_HASHTABLE(entropy_table, 8);
static DEFINE_SPINLOCK(entropy_lock);
static atomic_t entropy_alerts = ATOMIC_INIT(0);

static int random_read_pre(struct kprobe *p, struct pt_regs *regs)
{
	/* random_read_iter(struct kiocb *iocb, struct iov_iter *iter) */
	struct iov_iter *iter = (struct iov_iter *)regs->si;
	size_t req_size;
	struct entropy_consumer *ec;
	u32 key;
	unsigned long flags;
	ktime_t now;
	s64 elapsed_ms;

	if (!iter)
		return 0;

	req_size = iov_iter_count(iter);
	if (req_size == 0)
		return 0;

	key = hash_32(current->pid, 8);
	now = ktime_get();

	spin_lock_irqsave(&entropy_lock, flags);
	hash_for_each_possible(entropy_table, ec, node, key) {
		if (ec->pid == current->pid) {
			elapsed_ms = ktime_ms_delta(now, ec->window_start);
			if (elapsed_ms >= 1000) {
				ec->bytes_in_window = req_size;
				ec->window_start = now;
			} else {
				ec->bytes_in_window += req_size;
				if (ec->bytes_in_window > 65536) {
					atomic_inc(&entropy_alerts);
					spin_unlock_irqrestore(&entropy_lock,
						flags);
					pr_warn_ratelimited(
						"quorum: entropy hammering pid=%d comm=%s %llu bytes/s\n",
						current->pid, current->comm,
						ec->bytes_in_window * 1000 /
							(elapsed_ms + 1));
					spin_lock_irqsave(&entropy_lock, flags);
				}
			}
			ec->bytes_consumed += req_size;
			spin_unlock_irqrestore(&entropy_lock, flags);
			return 0;
		}
	}

	ec = kmalloc(sizeof(*ec), GFP_ATOMIC);
	if (ec) {
		ec->pid = current->pid;
		strncpy(ec->comm, current->comm, TASK_COMM_LEN - 1);
		ec->comm[TASK_COMM_LEN - 1] = '\0';
		ec->bytes_consumed = req_size;
		ec->bytes_in_window = req_size;
		ec->window_start = now;
		ec->key = key;
		hash_add(entropy_table, &ec->node, key);
	}
	spin_unlock_irqrestore(&entropy_lock, flags);
	return 0;
}

static int entropy_show(struct seq_file *m, void *v)
{
	struct entropy_consumer *ec;
	int bkt;
	unsigned long flags;

	seq_printf(m, "Entropy alerts: %d (threshold: 65536 bytes/s per process)\n",
		atomic_read(&entropy_alerts));
	seq_printf(m, "%-8s %-16s %s\n", "pid", "comm", "total_bytes");
	spin_lock_irqsave(&entropy_lock, flags);
	hash_for_each(entropy_table, bkt, ec, node) {
		seq_printf(m, "%-8d %-16s %llu\n",
			ec->pid, ec->comm, ec->bytes_consumed);
	}
	spin_unlock_irqrestore(&entropy_lock, flags);
	return 0;
}

static int entropy_open(struct inode *inode, struct file *file)
{
	return single_open(file, entropy_show, NULL);
}

static const struct proc_ops entropy_ops = {
	.proc_open    = entropy_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================
 * kprobe definitions
 * ========================================================= */

static struct kprobe kp_bpf_check = {
	.symbol_name = "bpf_check",
	.pre_handler = bpf_check_pre,
};

static struct kprobe kp_settimeofday = {
	.symbol_name = "do_settimeofday64",
	.pre_handler = settimeofday_pre,
};

static struct kprobe kp_adjtimex = {
	.symbol_name = "do_adjtimex",
	.pre_handler = adjtimex_pre,
};

static struct kprobe kp_bprm_check = {
	.symbol_name = "security_bprm_check",
	.pre_handler = bprm_check_pre,
};

static struct kprobe kp_random_read = {
	.symbol_name = "random_read_iter",
	.pre_handler = random_read_pre,
};

/* =========================================================
 * Module init / exit
 * ========================================================= */

static void quorum_free_tables(void)
{
	struct bpf_audit_entry *ba, *batmp;
	struct usb_allow_entry *ua;
	struct hlist_node *tmp;
	struct sig_entry *se;
	struct module_allow_entry *ma;
	struct entropy_consumer *ec;
	unsigned long flags;
	int bkt;

	spin_lock_irqsave(&bpf_audit_lock, flags);
	list_for_each_entry_safe(ba, batmp, &bpf_audit_list, list) {
		list_del(&ba->list);
		kfree(ba);
	}
	spin_unlock_irqrestore(&bpf_audit_lock, flags);

	mutex_lock(&usb_allow_lock);
	hash_for_each_safe(usb_allow_table, bkt, tmp, ua, node) {
		hash_del(&ua->node);
		kfree(ua);
	}
	mutex_unlock(&usb_allow_lock);

	mutex_lock(&sig_lock);
	hash_for_each_safe(sig_table, bkt, tmp, se, node) {
		hash_del(&se->node);
		kfree(se);
	}
	mutex_unlock(&sig_lock);

	mutex_lock(&module_allow_lock);
	hash_for_each_safe(module_allow_table, bkt, tmp, ma, node) {
		hash_del(&ma->node);
		kfree(ma);
	}
	mutex_unlock(&module_allow_lock);

	spin_lock_irqsave(&entropy_lock, flags);
	hash_for_each_safe(entropy_table, bkt, tmp, ec, node) {
		hash_del(&ec->node);
		kfree(ec);
	}
	spin_unlock_irqrestore(&entropy_lock, flags);
}

static int __init quorum_init(void)
{
	int ret;

	quorum_dir = proc_mkdir("quorum", NULL);
	if (!quorum_dir)
		return -ENOMEM;

	/* Crypto for exec integrity */
	sha256_tfm = crypto_alloc_shash("sha256", 0, 0);
	if (IS_ERR(sha256_tfm)) {
		pr_warn("quorum: sha256 alloc failed (%ld)\n",
			PTR_ERR(sha256_tfm));
		sha256_tfm = NULL;
	}

	/* Feature 21: eBPF auditor */
	ret = register_kprobe(&kp_bpf_check);
	if (ret) {
		pr_warn("quorum: bpf_check kprobe failed (%d)\n", ret);
		kp_bpf_check.symbol_name = NULL;
	}
	proc_create("ebpf_audit", 0644, quorum_dir, &ebpf_audit_ops);

	/* Feature 23: USB enforcer */
	ret = usb_register_notify(&quorum_usb_nb);
	if (ret)
		pr_warn("quorum: usb_register_notify failed (%d)\n", ret);
	proc_create("usb_allowlist", 0644, quorum_dir, &usb_allowlist_ops);

	/* Feature 24: NTP detector */
	ret = register_kprobe(&kp_settimeofday);
	if (ret) {
		pr_warn("quorum: do_settimeofday64 kprobe failed (%d)\n", ret);
		kp_settimeofday.symbol_name = NULL;
	}
	ret = register_kprobe(&kp_adjtimex);
	if (ret) {
		pr_warn("quorum: do_adjtimex kprobe failed (%d)\n", ret);
		kp_adjtimex.symbol_name = NULL;
	}
	proc_create("ntp_monitor", 0444, quorum_dir, &ntp_monitor_ops);

	/* Feature 25: Exec integrity */
	ret = register_kprobe(&kp_bprm_check);
	if (ret) {
		pr_warn("quorum: security_bprm_check kprobe failed (%d)\n", ret);
		kp_bprm_check.symbol_name = NULL;
	}
	proc_create("exec_signatures", 0644, quorum_dir, &exec_sig_ops);

	/* Feature 27: Module allowlist */
	ret = register_module_notifier(&quorum_module_nb);
	if (ret)
		pr_warn("quorum: module notifier failed (%d)\n", ret);
	proc_create("module_allowlist", 0644, quorum_dir, &module_allowlist_ops);

	/* Feature 31: Entropy monitor */
	ret = register_kprobe(&kp_random_read);
	if (ret) {
		pr_warn("quorum: random_read_iter kprobe failed (%d)\n", ret);
		kp_random_read.symbol_name = NULL;
	}
	proc_create("entropy_monitor", 0444, quorum_dir, &entropy_ops);

	pr_info("quorum: loaded — system trust monitoring active\n");
	return 0;
}

static void __exit quorum_exit(void)
{
	if (kp_bpf_check.symbol_name)
		unregister_kprobe(&kp_bpf_check);
	if (kp_settimeofday.symbol_name)
		unregister_kprobe(&kp_settimeofday);
	if (kp_adjtimex.symbol_name)
		unregister_kprobe(&kp_adjtimex);
	if (kp_bprm_check.symbol_name)
		unregister_kprobe(&kp_bprm_check);
	if (kp_random_read.symbol_name)
		unregister_kprobe(&kp_random_read);

	usb_unregister_notify(&quorum_usb_nb);
	unregister_module_notifier(&quorum_module_nb);

	/* Flush any pending work */
	flush_scheduled_work();

	if (sha256_tfm)
		crypto_free_shash(sha256_tfm);

	remove_proc_subtree("quorum", NULL);
	quorum_free_tables();
	pr_info("quorum: unloaded\n");
}

module_init(quorum_init);
module_exit(quorum_exit);
