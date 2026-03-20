// SPDX-License-Identifier: MIT-Modern-Variant
/*
 * lattice.c - Filesystem integrity, auditing, deception and exfiltration detection
 *
 * Features:
 *   8.  Filesystem Integrity Monitor
 *   9.  Exfiltration Correlator
 *   10. Encrypted Overlay Filesystem (key manager / policy enforcer)
 *   13. Ransomware Behavior Detector
 *   16. Honeypot Filesystem
 *   33. Filesystem Slack Space Scanner
 *   39. Container Write Auditor
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/path.h>
#include <linux/namei.h>
#include <linux/dcache.h>
#include <linux/slab.h>
#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <linux/crypto.h>
#include <crypto/hash.h>
#include <linux/scatterlist.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/skbuff.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/atomic.h>
#include <linux/ktime.h>
#include <linux/nsproxy.h>
#include <linux/mount.h>
#include <linux/statfs.h>
#include <linux/pagemap.h>
#include <linux/signal.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/pid.h>
#include <linux/blkdev.h>
#include <linux/ioctl.h>
#include <linux/mnt_namespace.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <linux/fdtable.h>

MODULE_LICENSE("MIT");
MODULE_VERSION("0.0.1");
MODULE_AUTHOR("Float64");
MODULE_DESCRIPTION("Filesystem integrity, auditing, deception and exfiltration detection");

static bool auto_suspend = false;
module_param(auto_suspend, bool, 0644);
MODULE_PARM_DESC(auto_suspend, "Auto-suspend processes flagged as ransomware (default: false)");

/* ============================================================
 * Globals
 * ============================================================ */

static struct proc_dir_entry *lattice_proc_dir;
static struct crypto_shash *sha256_tfm;

/* ============================================================
 * FEATURE 8 - Filesystem Integrity Monitor
 * ============================================================ */

#define WATCH_HASH_BITS 8

struct watched_file {
	struct hlist_node node;
	char path[256];
	u64 inode_num;
	dev_t dev;
	u8 sha256[32];
	unsigned long last_check;
	u32 key;
};

static DEFINE_HASHTABLE(watch_table, WATCH_HASH_BITS);
static DEFINE_SPINLOCK(watch_lock);

struct integrity_work {
	struct work_struct work;
	char path[256];
};

static int compute_file_hash(const char *path, u8 *out_hash)
{
	struct file *filp;
	char *buf;
	loff_t pos = 0;
	ssize_t bytes;
	SHASH_DESC_ON_STACK(desc, sha256_tfm);
	int ret;

	if (!sha256_tfm)
		return -ENODEV;

	filp = filp_open(path, O_RDONLY | O_LARGEFILE, 0);
	if (IS_ERR(filp))
		return PTR_ERR(filp);

	buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!buf) {
		filp_close(filp, NULL);
		return -ENOMEM;
	}

	desc->tfm = sha256_tfm;
	ret = crypto_shash_init(desc);
	if (ret)
		goto out;

	while ((bytes = kernel_read(filp, buf, PAGE_SIZE, &pos)) > 0) {
		ret = crypto_shash_update(desc, buf, bytes);
		if (ret)
			goto out;
	}
	if (bytes < 0) {
		ret = bytes;
		goto out;
	}

	ret = crypto_shash_final(desc, out_hash);

out:
	kfree(buf);
	filp_close(filp, NULL);
	return ret;
}

static void integrity_check_work(struct work_struct *work)
{
	struct integrity_work *iw = container_of(work, struct integrity_work, work);
	u8 new_hash[32];
	struct watched_file *wf;
	unsigned long flags;
	int ret;

	ret = compute_file_hash(iw->path, new_hash);
	if (ret) {
		kfree(iw);
		return;
	}

	spin_lock_irqsave(&watch_lock, flags);
	hash_for_each_possible(watch_table, wf, node, wf->key) {
		if (strncmp(wf->path, iw->path, 255) == 0) {
			if (memcmp(wf->sha256, new_hash, 32) != 0) {
				pr_warn("LATTICE INTEGRITY: file modified: %s\n", wf->path);
				memcpy(wf->sha256, new_hash, 32);
			}
			wf->last_check = jiffies;
			break;
		}
	}
	spin_unlock_irqrestore(&watch_lock, flags);
	kfree(iw);
}

static int watch_proc_write(struct file *file, const char __user *ubuf,
			    size_t count, loff_t *ppos)
{
	char path[256];
	struct watched_file *wf;
	struct path kpath;
	unsigned long flags;
	size_t len;
	int ret;
	u32 key;

	if (count == 0 || count >= sizeof(path))
		return -EINVAL;

	if (copy_from_user(path, ubuf, count))
		return -EFAULT;

	len = count;
	while (len > 0 && (path[len - 1] == '\n' || path[len - 1] == '\r'))
		len--;
	path[len] = '\0';

	if (len == 0)
		return -EINVAL;

	ret = kern_path(path, LOOKUP_FOLLOW, &kpath);
	if (ret)
		return ret;

	wf = kzalloc(sizeof(*wf), GFP_KERNEL);
	if (!wf) {
		path_put(&kpath);
		return -ENOMEM;
	}

	strncpy(wf->path, path, 255);
	wf->inode_num = kpath.dentry->d_inode->i_ino;
	wf->dev = kpath.dentry->d_inode->i_sb->s_dev;
	wf->last_check = jiffies;
	key = (u32)(wf->inode_num ^ (u64)wf->dev);
	wf->key = key;
	path_put(&kpath);

	/* Initial hash */
	ret = compute_file_hash(wf->path, wf->sha256);
	if (ret) {
		kfree(wf);
		return ret;
	}

	spin_lock_irqsave(&watch_lock, flags);
	hash_add(watch_table, &wf->node, key);
	spin_unlock_irqrestore(&watch_lock, flags);

	pr_info("LATTICE INTEGRITY: watching %s (inode %llu)\n", path, wf->inode_num);
	return count;
}

static int integrity_seq_show(struct seq_file *m, void *v)
{
	struct watched_file *wf;
	unsigned long flags;
	int bkt;
	int i;

	seq_puts(m, "PATH                                                             INODE              LAST_HASH\n");
	spin_lock_irqsave(&watch_lock, flags);
	hash_for_each(watch_table, bkt, wf, node) {
		seq_printf(m, "%-64s %-18llu ", wf->path, wf->inode_num);
		for (i = 0; i < 32; i++)
			seq_printf(m, "%02x", wf->sha256[i]);
		seq_putc(m, '\n');
	}
	spin_unlock_irqrestore(&watch_lock, flags);
	return 0;
}

static int integrity_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, integrity_seq_show, NULL);
}

static const struct proc_ops integrity_proc_ops = {
	.proc_open    = integrity_proc_open,
	.proc_read    = seq_read,
	.proc_write   = watch_proc_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* vfs_write kprobe - shared with ransomware detector and container auditor */
/* Forward declarations */
static int vfs_write_pre(struct kprobe *p, struct pt_regs *regs);
static int vfs_rename_pre(struct kprobe *p, struct pt_regs *regs);
static int vfs_read_pre(struct kprobe *p, struct pt_regs *regs);
static int vfs_open_pre(struct kprobe *p, struct pt_regs *regs);
static int vfs_unlink_pre(struct kprobe *p, struct pt_regs *regs);

/* ============================================================
 * FEATURE 9 - Exfiltration Correlator
 * ============================================================ */

#define EXFIL_HASH_BITS 8
#define EXFIL_WINDOW_MS 5000

struct exfil_event {
	struct hlist_node node;
	pid_t pid;
	ktime_t file_read_time;
	char filename[256];
	bool socket_opened;
	u32 key;
};

static DEFINE_HASHTABLE(exfil_table, EXFIL_HASH_BITS);
static DEFINE_SPINLOCK(exfil_lock);

/* Alert ring buffer */
#define EXFIL_ALERT_MAX 256
struct exfil_alert {
	pid_t pid;
	char comm[TASK_COMM_LEN];
	char filename[256];
	__be32 dst_addr;
	u16 dst_port;
	ktime_t ts;
};
static struct exfil_alert exfil_alerts[EXFIL_ALERT_MAX];
static int exfil_alert_head;
static int exfil_alert_count;
static DEFINE_SPINLOCK(exfil_alert_lock);

static bool is_sensitive_path(const char *path)
{
	if (!path)
		return false;
	if (strstr(path, "/etc/passwd"))
		return true;
	if (strstr(path, "/etc/shadow"))
		return true;
	if (strstr(path, "/etc/ssh"))
		return true;
	if (strstr(path, "/root"))
		return true;
	if (strstr(path, "/.ssh"))
		return true;
	return false;
}

static void exfil_record_read(pid_t pid, const char *filename)
{
	struct exfil_event *ev;
	unsigned long flags;

	ev = kzalloc(sizeof(*ev), GFP_ATOMIC);
	if (!ev)
		return;

	ev->pid = pid;
	ev->file_read_time = ktime_get();
	strncpy(ev->filename, filename, 255);
	ev->key = (u32)pid;

	spin_lock_irqsave(&exfil_lock, flags);
	hash_add(exfil_table, &ev->node, ev->key);
	spin_unlock_irqrestore(&exfil_lock, flags);
}

static int exfil_seq_show(struct seq_file *m, void *v)
{
	int i, count;
	unsigned long flags;

	seq_puts(m, "EXFILTRATION ALERTS\n");
	seq_puts(m, "-------------------\n");

	spin_lock_irqsave(&exfil_alert_lock, flags);
	count = exfil_alert_count < EXFIL_ALERT_MAX ? exfil_alert_count : EXFIL_ALERT_MAX;
	for (i = 0; i < count; i++) {
		int idx = (exfil_alert_head - count + i + EXFIL_ALERT_MAX) % EXFIL_ALERT_MAX;
		struct exfil_alert *a = &exfil_alerts[idx];
		seq_printf(m, "pid=%-6d comm=%-16s file=%-40s dst=%pI4:%d\n",
			   a->pid, a->comm, a->filename,
			   &a->dst_addr, ntohs(a->dst_port));
	}
	spin_unlock_irqrestore(&exfil_alert_lock, flags);
	return 0;
}

static int exfil_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, exfil_seq_show, NULL);
}

static const struct proc_ops exfil_proc_ops = {
	.proc_open    = exfil_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* Netfilter hook for exfil correlator */
static unsigned int exfil_nf_hook(void *priv, struct sk_buff *skb,
				  const struct nf_hook_state *state)
{
	struct iphdr *iph;
	struct tcphdr *tcph;
	struct task_struct *task;
	struct exfil_event *ev;
	pid_t pid;
	unsigned long flags;
	ktime_t now;
	s64 delta_ms;

	if (!skb)
		return NF_ACCEPT;

	iph = ip_hdr(skb);
	if (!iph || iph->protocol != IPPROTO_TCP)
		return NF_ACCEPT;

	if (!pskb_may_pull(skb, sizeof(*iph) + sizeof(*tcph)))
		return NF_ACCEPT;

	tcph = (struct tcphdr *)((u8 *)iph + iph->ihl * 4);
	if (!tcph->syn || tcph->ack)
		return NF_ACCEPT;

	pid = current->pid;
	now = ktime_get();

	spin_lock_irqsave(&exfil_lock, flags);
	hash_for_each_possible(exfil_table, ev, node, (u32)pid) {
		if (ev->pid != pid)
			continue;
		delta_ms = ktime_to_ms(ktime_sub(now, ev->file_read_time));
		if (delta_ms >= 0 && delta_ms <= EXFIL_WINDOW_MS) {
			/* Correlation hit */
			struct exfil_alert *a;
			int idx;
			unsigned long afl;

			spin_unlock_irqrestore(&exfil_lock, flags);

			task = current;
			pr_alert("LATTICE EXFIL ALERT: pid %d comm %s read sensitive file %s and opened socket to %pI4:%d\n",
				 pid, task->comm, ev->filename,
				 &iph->daddr, ntohs(tcph->dest));

			spin_lock_irqsave(&exfil_alert_lock, afl);
			idx = exfil_alert_head % EXFIL_ALERT_MAX;
			a = &exfil_alerts[idx];
			a->pid = pid;
			strncpy(a->comm, task->comm, TASK_COMM_LEN - 1);
			strncpy(a->filename, ev->filename, 255);
			a->dst_addr = iph->daddr;
			a->dst_port = tcph->dest;
			a->ts = now;
			exfil_alert_head = (exfil_alert_head + 1) % EXFIL_ALERT_MAX;
			if (exfil_alert_count < EXFIL_ALERT_MAX)
				exfil_alert_count++;
			spin_unlock_irqrestore(&exfil_alert_lock, afl);

			return NF_ACCEPT;
		}
	}
	spin_unlock_irqrestore(&exfil_lock, flags);

	return NF_ACCEPT;
}

static struct nf_hook_ops exfil_nf_ops = {
	.hook     = exfil_nf_hook,
	.pf       = PF_INET,
	.hooknum  = NF_INET_LOCAL_OUT,
	.priority = NF_IP_PRI_FIRST,
};

/* ============================================================
 * FEATURE 10 - Encrypted Overlay Filesystem (Key Manager)
 * ============================================================ */

#define KEY_HASH_BITS 8

struct file_key_entry {
	struct hlist_node node;
	char path[256];
	u8 key[32];
	bool active;
	u32 key_hash;
};

static DEFINE_HASHTABLE(key_table, KEY_HASH_BITS);
static DEFINE_SPINLOCK(key_lock);

/* XOR demo buffer */
#define CRYPTO_BUF_SIZE 256
static u8 crypto_overlay_buf[CRYPTO_BUF_SIZE];
static u8 crypto_overlay_key[8] = { 0xDE, 0xAD, 0xBE, 0xEF,
				     0xCA, 0xFE, 0xBA, 0xBE };
static DEFINE_SPINLOCK(crypto_buf_lock);

static void xor_buffer(u8 *buf, size_t len, const u8 *key, size_t klen)
{
	size_t i;
	for (i = 0; i < len; i++)
		buf[i] ^= key[i % klen];
}

static u32 path_hash(const char *path)
{
	u32 h = 0;
	while (*path)
		h = h * 31 + (u8)*path++;
	return h;
}

static int crypto_overlay_write(struct file *file, const char __user *ubuf,
				size_t count, loff_t *ppos)
{
	char buf[300];
	char *cmd, *path_str, *hex_key;
	struct file_key_entry *entry;
	unsigned long flags;
	size_t len;
	int i;

	if (count == 0 || count >= sizeof(buf))
		return -EINVAL;

	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;

	len = count;
	while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
		len--;
	buf[len] = '\0';

	cmd = buf;
	path_str = strchr(cmd, ' ');
	if (!path_str)
		return -EINVAL;
	*path_str++ = '\0';

	if (strcmp(cmd, "ADD") != 0)
		return -EINVAL;

	hex_key = strchr(path_str, ' ');
	if (!hex_key)
		return -EINVAL;
	*hex_key++ = '\0';

	if (strlen(hex_key) < 64)
		return -EINVAL;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return -ENOMEM;

	strncpy(entry->path, path_str, 255);
	for (i = 0; i < 32; i++) {
		unsigned int byte;
		if (sscanf(hex_key + i * 2, "%02x", &byte) != 1) {
			kfree(entry);
			return -EINVAL;
		}
		entry->key[i] = (u8)byte;
	}
	entry->active = true;
	entry->key_hash = path_hash(entry->path);

	spin_lock_irqsave(&key_lock, flags);
	hash_add(key_table, &entry->node, entry->key_hash);
	spin_unlock_irqrestore(&key_lock, flags);

	pr_info("LATTICE CRYPTO: registered key for %s\n", entry->path);
	return count;
}

static int crypto_overlay_seq_show(struct seq_file *m, void *v)
{
	struct file_key_entry *entry;
	unsigned long flags;
	int bkt, i;

	seq_puts(m, "CRYPTO OVERLAY KEY REGISTRY\n");
	seq_puts(m, "PATH                                                             ACTIVE KEY_HASH\n");
	spin_lock_irqsave(&key_lock, flags);
	hash_for_each(key_table, bkt, entry, node) {
		seq_printf(m, "%-64s %-6s %08x  key=",
			   entry->path, entry->active ? "yes" : "no",
			   entry->key_hash);
		for (i = 0; i < 32; i++)
			seq_printf(m, "%02x", entry->key[i]);
		seq_putc(m, '\n');
	}
	spin_unlock_irqrestore(&key_lock, flags);

	seq_puts(m, "\nXOR DEMO BUFFER (hex):\n");
	spin_lock_irqsave(&crypto_buf_lock, flags);
	for (i = 0; i < CRYPTO_BUF_SIZE; i++)
		seq_printf(m, "%02x", crypto_overlay_buf[i]);
	spin_unlock_irqrestore(&crypto_buf_lock, flags);
	seq_putc(m, '\n');
	return 0;
}

static int crypto_overlay_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, crypto_overlay_seq_show, NULL);
}

static const struct proc_ops crypto_overlay_proc_ops = {
	.proc_open    = crypto_overlay_proc_open,
	.proc_read    = seq_read,
	.proc_write   = crypto_overlay_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* ============================================================
 * FEATURE 13 - Ransomware Behavior Detector
 * ============================================================ */

#define RANSOM_HASH_BITS 8
#define RANSOM_WINDOW_S  10
#define RANSOM_WRITE_THRESHOLD  100
#define RANSOM_RENAME_THRESHOLD  50

struct ransom_tracker {
	struct hlist_node node;
	pid_t pid;
	char comm[TASK_COMM_LEN];
	u32 writes_in_window;
	u32 renames_in_window;
	ktime_t window_start;
	u64 total_bytes_written;
	u32 high_entropy_writes;
	u32 key;
};

static DEFINE_HASHTABLE(ransom_table, RANSOM_HASH_BITS);
static DEFINE_SPINLOCK(ransom_lock);

/* Ring buffer for ransom alerts */
#define RANSOM_ALERT_MAX 64
struct ransom_alert_entry {
	pid_t pid;
	char comm[TASK_COMM_LEN];
	u32 writes;
	u32 renames;
	ktime_t ts;
};
static struct ransom_alert_entry ransom_alerts[RANSOM_ALERT_MAX];
static int ransom_alert_head;
static int ransom_alert_count;
static DEFINE_SPINLOCK(ransom_alert_lock);

/*
 * Compute Shannon entropy of a byte buffer.
 * Returns entropy * 1000 (fixed-point, avoid floating point in kernel).
 * 7000 == 7.0 bits/byte threshold.
 */
static u32 shannon_entropy_fp(const u8 *data, size_t len)
{
	u32 freq[256] = {0};
	size_t i;
	u64 entropy_fp = 0; /* in units of 1/1000 bits */

	if (len == 0)
		return 0;

	for (i = 0; i < len; i++)
		freq[data[i]]++;

	for (i = 0; i < 256; i++) {
		u64 p, log2p;
		u32 shifts;

		if (freq[i] == 0)
			continue;

		p = (u64)freq[i] * 1000 / len; /* p * 1000 */
		if (p == 0)
			continue;

		/*
		 * Approximate log2(freq[i]/len) using integer log2.
		 * log2(p/1000) = log2(p) - log2(1000)
		 * log2(1000) ~= 9.965 -> use 9965/1000
		 */
		shifts = 0;
		{
			u64 v = freq[i];
			while (v > 1) { v >>= 1; shifts++; }
		}
		/* log2(freq[i]) ~= shifts (integer) */
		/* log2(len) */
		{
			u64 loglen = 0;
			u64 v = len;
			while (v > 1) { v >>= 1; loglen++; }
			/* log2(freq[i]/len) ~= shifts - loglen */
			if (shifts >= loglen)
				log2p = (shifts - loglen) * 1000;
			else
				log2p = 0;
		}
		/* H += -(p/len) * log2(p/len)  but we only care if > 7.0 */
		entropy_fp += (u64)freq[i] * log2p / len;
	}

	return (u32)(entropy_fp > 0xFFFFFFFFU ? 0xFFFFFFFFU : entropy_fp);
}

static void ransom_check_alert(struct ransom_tracker *rt)
{
	if (rt->writes_in_window > RANSOM_WRITE_THRESHOLD &&
	    rt->renames_in_window > RANSOM_RENAME_THRESHOLD) {
		struct ransom_alert_entry *a;
		int idx;
		unsigned long afl;

		pr_alert("LATTICE RANSOMWARE ALERT: pid=%d comm=%s writes=%u renames=%u high_entropy=%u\n",
			 rt->pid, rt->comm, rt->writes_in_window,
			 rt->renames_in_window, rt->high_entropy_writes);

		spin_lock_irqsave(&ransom_alert_lock, afl);
		idx = ransom_alert_head % RANSOM_ALERT_MAX;
		a = &ransom_alerts[idx];
		a->pid = rt->pid;
		strncpy(a->comm, rt->comm, TASK_COMM_LEN - 1);
		a->writes = rt->writes_in_window;
		a->renames = rt->renames_in_window;
		a->ts = ktime_get();
		ransom_alert_head = (ransom_alert_head + 1) % RANSOM_ALERT_MAX;
		if (ransom_alert_count < RANSOM_ALERT_MAX)
			ransom_alert_count++;
		spin_unlock_irqrestore(&ransom_alert_lock, afl);

		if (auto_suspend) {
			struct pid *pid_struct = find_get_pid(rt->pid);
			if (pid_struct) {
				struct task_struct *task = pid_task(pid_struct, PIDTYPE_PID);
				if (task)
					send_sig(SIGSTOP, task, 1);
				put_pid(pid_struct);
			}
		}

		/* Reset window */
		rt->writes_in_window = 0;
		rt->renames_in_window = 0;
		rt->high_entropy_writes = 0;
		rt->window_start = ktime_get();
	}
}

static int ransom_seq_show(struct seq_file *m, void *v)
{
	int i, count;
	unsigned long flags;

	seq_puts(m, "RANSOMWARE DETECTOR ALERTS\n");
	seq_puts(m, "--------------------------\n");

	spin_lock_irqsave(&ransom_alert_lock, flags);
	count = ransom_alert_count < RANSOM_ALERT_MAX ? ransom_alert_count : RANSOM_ALERT_MAX;
	for (i = 0; i < count; i++) {
		int idx = (ransom_alert_head - count + i + RANSOM_ALERT_MAX) % RANSOM_ALERT_MAX;
		struct ransom_alert_entry *a = &ransom_alerts[idx];
		seq_printf(m, "pid=%-6d comm=%-16s writes=%-6u renames=%-6u\n",
			   a->pid, a->comm, a->writes, a->renames);
	}
	spin_unlock_irqrestore(&ransom_alert_lock, flags);

	seq_puts(m, "\nACTIVE TRACKERS\n");
	{
		struct ransom_tracker *rt;
		int bkt;
		spin_lock_irqsave(&ransom_lock, flags);
		hash_for_each(ransom_table, bkt, rt, node) {
			seq_printf(m, "pid=%-6d comm=%-16s writes=%-6u renames=%-6u bytes=%llu\n",
				   rt->pid, rt->comm, rt->writes_in_window,
				   rt->renames_in_window, rt->total_bytes_written);
		}
		spin_unlock_irqrestore(&ransom_lock, flags);
	}
	return 0;
}

static int ransom_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, ransom_seq_show, NULL);
}

static const struct proc_ops ransom_proc_ops = {
	.proc_open    = ransom_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* ============================================================
 * FEATURE 16 - Honeypot Filesystem
 * ============================================================ */

#define HONEYPOT_LOG_MAX 512
struct honeypot_log_entry {
	pid_t pid;
	pid_t ppid;
	char comm[TASK_COMM_LEN];
	char parent_comm[TASK_COMM_LEN];
	char filename[64];
	ktime_t ts;
};
static struct honeypot_log_entry honeypot_log[HONEYPOT_LOG_MAX];
static int honeypot_log_head;
static int honeypot_log_count;
static DEFINE_SPINLOCK(honeypot_log_lock);

static void honeypot_log_access(const char *filename)
{
	struct honeypot_log_entry *e;
	int idx;
	unsigned long flags;
	struct task_struct *parent;

	pr_warn("HONEYPOT: pid=%d comm=%s accessed %s\n",
		current->pid, current->comm, filename);

	spin_lock_irqsave(&honeypot_log_lock, flags);
	idx = honeypot_log_head % HONEYPOT_LOG_MAX;
	e = &honeypot_log[idx];
	e->pid = current->pid;
	strncpy(e->comm, current->comm, TASK_COMM_LEN - 1);
	e->ts = ktime_get();
	strncpy(e->filename, filename, 63);

	rcu_read_lock();
	parent = rcu_dereference(current->real_parent);
	if (parent) {
		e->ppid = parent->pid;
		strncpy(e->parent_comm, parent->comm, TASK_COMM_LEN - 1);
	} else {
		e->ppid = 0;
		e->parent_comm[0] = '\0';
	}
	rcu_read_unlock();

	honeypot_log_head = (honeypot_log_head + 1) % HONEYPOT_LOG_MAX;
	if (honeypot_log_count < HONEYPOT_LOG_MAX)
		honeypot_log_count++;
	spin_unlock_irqrestore(&honeypot_log_lock, flags);
}

/* Fake file content */
static const char honeypot_passwords_content[] =
	"root:x:0:0:root:/root:/bin/bash\n"
	"user:x:1000:1000::/home/user:/bin/bash\n";

static const char honeypot_id_rsa_content[] =
	"-----BEGIN OPENSSH PRIVATE KEY-----\n"
	"b3BlbnNzaC1rZXktdjEAAAAA (HONEYPOT KEY - NOT REAL)\n"
	"-----END OPENSSH PRIVATE KEY-----\n";

static const char honeypot_credentials_content[] =
	"{ \"username\": \"admin\", \"password\": \"hunter2\" }\n";

struct honeypot_file_info {
	const char *name;
	const char *content;
	size_t size;
};

static struct honeypot_file_info honeypot_files[] = {
	{ "passwords.txt",    honeypot_passwords_content,    0 },
	{ "id_rsa",           honeypot_id_rsa_content,       0 },
	{ "credentials.json", honeypot_credentials_content,  0 },
};

static int honeypot_file_open(struct inode *inode, struct file *file)
{
	const char *name = file->f_path.dentry->d_name.name;
	honeypot_log_access(name);
	return 0;
}

static ssize_t honeypot_file_read(struct file *file, char __user *buf,
				  size_t count, loff_t *ppos)
{
	const char *name = file->f_path.dentry->d_name.name;
	const char *content = NULL;
	size_t content_size = 0;
	int i;

	honeypot_log_access(name);

	for (i = 0; i < ARRAY_SIZE(honeypot_files); i++) {
		if (strcmp(honeypot_files[i].name, name) == 0) {
			content = honeypot_files[i].content;
			content_size = honeypot_files[i].size;
			break;
		}
	}
	if (!content)
		return 0;

	return simple_read_from_buffer(buf, count, ppos, content, content_size);
}

static const struct file_operations honeypot_file_fops = {
	.open  = honeypot_file_open,
	.read  = honeypot_file_read,
	.llseek = default_llseek,
};

static int honeypot_log_seq_show(struct seq_file *m, void *v)
{
	int i, count;
	unsigned long flags;

	seq_puts(m, "HONEYPOT ACCESS LOG\n");
	seq_puts(m, "-------------------\n");

	spin_lock_irqsave(&honeypot_log_lock, flags);
	count = honeypot_log_count < HONEYPOT_LOG_MAX ? honeypot_log_count : HONEYPOT_LOG_MAX;
	for (i = 0; i < count; i++) {
		int idx = (honeypot_log_head - count + i + HONEYPOT_LOG_MAX) % HONEYPOT_LOG_MAX;
		struct honeypot_log_entry *e = &honeypot_log[idx];
		seq_printf(m, "pid=%-6d ppid=%-6d comm=%-16s parent=%-16s file=%s\n",
			   e->pid, e->ppid, e->comm, e->parent_comm, e->filename);
	}
	spin_unlock_irqrestore(&honeypot_log_lock, flags);
	return 0;
}

static int honeypot_log_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, honeypot_log_seq_show, NULL);
}

static const struct proc_ops honeypot_log_proc_ops = {
	.proc_open    = honeypot_log_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* Honeypot filesystem inode allocation */
static struct inode *honeypot_make_inode(struct super_block *sb, umode_t mode,
					 const struct file_operations *fops,
					 loff_t size)
{
	struct inode *inode = new_inode(sb);
	if (!inode)
		return NULL;

	inode->i_ino = get_next_ino();
	inode->i_mode = mode;
	inode->i_uid = GLOBAL_ROOT_UID;
	inode->i_gid = GLOBAL_ROOT_GID;
	simple_inode_init_ts(inode);
	if (fops)
		inode->i_fop = fops;
	if (S_ISREG(mode))
		inode->i_size = size;
	return inode;
}

static int honeypot_fill_super(struct super_block *sb, void *data, int silent)
{
	struct inode *root_inode;
	struct dentry *root_dentry;
	int i;

	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_magic = 0x484F4E45; /* "HONE" */
	sb->s_op = &simple_super_operations;
	sb->s_time_gran = 1;

	root_inode = honeypot_make_inode(sb, S_IFDIR | 0755,
					 &simple_dir_operations, 0);
	if (!root_inode)
		return -ENOMEM;

	root_inode->i_op = &simple_dir_inode_operations;

	root_dentry = d_make_root(root_inode);
	if (!root_dentry)
		return -ENOMEM;

	sb->s_root = root_dentry;

	/* Populate fake files */
	for (i = 0; i < ARRAY_SIZE(honeypot_files); i++) {
		struct honeypot_file_info *hfi = &honeypot_files[i];
		struct dentry *dentry;
		struct inode *inode;
		loff_t sz = strlen(hfi->content);

		hfi->size = (size_t)sz;

		dentry = d_alloc_name(root_dentry, hfi->name);
		if (!dentry)
			continue;

		inode = honeypot_make_inode(sb, S_IFREG | 0444,
					    &honeypot_file_fops, sz);
		if (!inode) {
			dput(dentry);
			continue;
		}

		d_add(dentry, inode);
	}

	return 0;
}

static struct dentry *honeypot_mount(struct file_system_type *fs_type,
				     int flags, const char *dev_name,
				     void *data)
{
	return mount_nodev(fs_type, flags, data, honeypot_fill_super);
}

static void honeypot_kill_sb(struct super_block *sb)
{
	kill_litter_super(sb);
}

static struct file_system_type honeypot_fs_type = {
	.name     = "honeypotfs",
	.mount    = honeypot_mount,
	.kill_sb  = honeypot_kill_sb,
	.owner    = THIS_MODULE,
};

/* ============================================================
 * FEATURE 33 - Filesystem Slack Space Scanner
 * ============================================================ */

#define LATTICE_IOCTL_MAGIC 'L'
#define LATTICE_SCAN_DEVICE _IOW(LATTICE_IOCTL_MAGIC, 1, char[256])
#define LATTICE_GET_RESULTS _IOR(LATTICE_IOCTL_MAGIC, 2, struct slack_result)

struct slack_result {
	unsigned long inode_num;
	unsigned long file_size;
	unsigned long block_size;
	unsigned long slack_bytes;
	u8 slack_data[4096];
};

static struct slack_result slack_last_result;
static DEFINE_SPINLOCK(slack_lock);

struct slack_scan_request {
	unsigned long inode_num;
	char dev_path[256];
};

static int slack_do_scan(const char *dev_path)
{
	struct block_device *bdev;
	struct inode *bd_inode;
	sector_t nr_sectors;
	unsigned long bs;
	unsigned long flags;

	bdev = blkdev_get_by_path(dev_path, BLK_OPEN_READ, NULL, NULL);
	if (IS_ERR(bdev))
		return PTR_ERR(bdev);

	bd_inode = bdev->bd_inode;
	bs = bdev_logical_block_size(bdev);
	nr_sectors = bdev_nr_sectors(bdev);

	spin_lock_irqsave(&slack_lock, flags);
	memset(&slack_last_result, 0, sizeof(slack_last_result));
	slack_last_result.block_size = bs;
	slack_last_result.file_size = (unsigned long)(nr_sectors * 512);
	slack_last_result.inode_num = bd_inode->i_ino;
	slack_last_result.slack_bytes = slack_last_result.file_size % bs;
	spin_unlock_irqrestore(&slack_lock, flags);

	blkdev_put(bdev, NULL);
	return 0;
}

static long slack_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case LATTICE_SCAN_DEVICE: {
		char dev_path[256];
		if (copy_from_user(dev_path, (void __user *)arg, sizeof(dev_path)))
			return -EFAULT;
		dev_path[255] = '\0';
		return slack_do_scan(dev_path);
	}
	case LATTICE_GET_RESULTS: {
		unsigned long flags;
		struct slack_result tmp;
		spin_lock_irqsave(&slack_lock, flags);
		memcpy(&tmp, &slack_last_result, sizeof(tmp));
		spin_unlock_irqrestore(&slack_lock, flags);
		if (copy_to_user((void __user *)arg, &tmp, sizeof(tmp)))
			return -EFAULT;
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations slack_fops = {
	.owner          = THIS_MODULE,
	.unlocked_ioctl = slack_ioctl,
};

static struct miscdevice slack_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "lattice_slack",
	.fops  = &slack_fops,
};

static int slack_seq_show(struct seq_file *m, void *v)
{
	struct slack_result tmp;
	unsigned long flags;
	int i;

	spin_lock_irqsave(&slack_lock, flags);
	memcpy(&tmp, &slack_last_result, sizeof(tmp));
	spin_unlock_irqrestore(&slack_lock, flags);

	seq_printf(m, "inode      : %lu\n", tmp.inode_num);
	seq_printf(m, "file_size  : %lu\n", tmp.file_size);
	seq_printf(m, "block_size : %lu\n", tmp.block_size);
	seq_printf(m, "slack_bytes: %lu\n", tmp.slack_bytes);

	if (tmp.slack_bytes > 0) {
		size_t show = tmp.slack_bytes < 4096 ? tmp.slack_bytes : 4096;
		seq_puts(m, "slack_data : ");
		for (i = 0; i < (int)show; i++)
			seq_printf(m, "%02x", tmp.slack_data[i]);
		seq_putc(m, '\n');
	}
	return 0;
}

static int slack_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, slack_seq_show, NULL);
}

static const struct proc_ops slack_proc_ops = {
	.proc_open    = slack_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* ============================================================
 * FEATURE 39 - Container Write Auditor
 * ============================================================ */

#define CONTAINER_RING_SIZE 1000

struct container_write_event {
	struct list_head list;
	pid_t pid;
	char comm[TASK_COMM_LEN];
	unsigned long mnt_ns_id;
	char path[256];
	size_t size;
	ktime_t timestamp;
	bool has_socket;
};

static struct container_write_event container_ring[CONTAINER_RING_SIZE];
static int container_ring_head;
static int container_ring_count;
static DEFINE_SPINLOCK(container_lock);

static bool process_has_socket(struct task_struct *task)
{
	struct files_struct *files;
	struct fdtable *fdt;
	int fd;
	bool found = false;

	files = task->files;
	if (!files)
		return false;

	rcu_read_lock();
	fdt = rcu_dereference(files->fdt);
	if (!fdt) {
		rcu_read_unlock();
		return false;
	}

	for (fd = 0; fd < fdt->max_fds && !found; fd++) {
		struct file *f;
		if (!test_bit(fd, fdt->open_fds))
			continue;
		f = rcu_dereference(fdt->fd[fd]);
		if (f && S_ISSOCK(file_inode(f)->i_mode))
			found = true;
	}
	rcu_read_unlock();
	return found;
}

static bool is_container_process(struct task_struct *task)
{
	if (!task->nsproxy || !task->nsproxy->mnt_ns)
		return false;
	if (!init_task.nsproxy || !init_task.nsproxy->mnt_ns)
		return false;
	return task->nsproxy->mnt_ns != init_task.nsproxy->mnt_ns;
}

static void container_record_event(struct task_struct *task,
				   const char *path, size_t size)
{
	struct container_write_event *ev;
	unsigned long flags;
	int idx;

	spin_lock_irqsave(&container_lock, flags);
	idx = container_ring_head % CONTAINER_RING_SIZE;
	ev = &container_ring[idx];
	ev->pid = task->pid;
	strncpy(ev->comm, task->comm, TASK_COMM_LEN - 1);
	ev->mnt_ns_id = (unsigned long)(uintptr_t)task->nsproxy->mnt_ns;
	strncpy(ev->path, path ? path : "<unknown>", 255);
	ev->size = size;
	ev->timestamp = ktime_get();
	ev->has_socket = process_has_socket(task);
	container_ring_head = (container_ring_head + 1) % CONTAINER_RING_SIZE;
	if (container_ring_count < CONTAINER_RING_SIZE)
		container_ring_count++;
	spin_unlock_irqrestore(&container_lock, flags);
}

static int container_seq_show(struct seq_file *m, void *v)
{
	int i, count;
	unsigned long flags;

	seq_puts(m, "CONTAINER WRITE AUDIT LOG\n");
	seq_puts(m, "-------------------------\n");

	spin_lock_irqsave(&container_lock, flags);
	count = container_ring_count < CONTAINER_RING_SIZE ?
		container_ring_count : CONTAINER_RING_SIZE;
	for (i = 0; i < count; i++) {
		int idx = (container_ring_head - count + i + CONTAINER_RING_SIZE)
			  % CONTAINER_RING_SIZE;
		struct container_write_event *ev = &container_ring[idx];
		seq_printf(m, "pid=%-6d comm=%-16s ns=%016lx size=%-8zu sock=%-3s path=%s\n",
			   ev->pid, ev->comm, ev->mnt_ns_id, ev->size,
			   ev->has_socket ? "yes" : "no", ev->path);
	}
	spin_unlock_irqrestore(&container_lock, flags);
	return 0;
}

static int container_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, container_seq_show, NULL);
}

static const struct proc_ops container_proc_ops = {
	.proc_open    = container_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* ============================================================
 * Helper: get path string from a file*
 * ============================================================ */
static void file_get_path_str(struct file *filp, char *out, size_t len)
{
	char *tmp_buf, *p;

	tmp_buf = kmalloc(PATH_MAX, GFP_ATOMIC);
	if (!tmp_buf) {
		strncpy(out, "<oom>", len);
		return;
	}

	p = d_path(&filp->f_path, tmp_buf, PATH_MAX);
	if (IS_ERR(p))
		strncpy(out, "<err>", len);
	else
		strncpy(out, p, len - 1);

	kfree(tmp_buf);
}

/* ============================================================
 * kprobe: vfs_write
 * Handles: integrity monitor, ransomware detector, container auditor
 * ============================================================ */
static int vfs_write_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct file *filp = (struct file *)regs->di;
	size_t count = (size_t)regs->dx;
	char path[256] = "<unknown>";
	struct inode *inode;
	pid_t pid;
	unsigned long flags;

	if (!filp)
		return 0;

	inode = file_inode(filp);
	if (!inode)
		return 0;

	pid = current->pid;
	file_get_path_str(filp, path, sizeof(path));

	/* --- Feature 8: Integrity Monitor --- */
	{
		struct watched_file *wf;
		u64 ino = inode->i_ino;
		dev_t dev = inode->i_sb->s_dev;

		spin_lock_irqsave(&watch_lock, flags);
		hash_for_each_possible(watch_table, wf, node, (u32)(ino ^ (u64)dev)) {
			if (wf->inode_num == ino && wf->dev == dev) {
				struct integrity_work *iw;
				spin_unlock_irqrestore(&watch_lock, flags);

				iw = kmalloc(sizeof(*iw), GFP_ATOMIC);
				if (iw) {
					strncpy(iw->path, wf->path, 255);
					INIT_WORK(&iw->work, integrity_check_work);
					schedule_work(&iw->work);
				}
				goto done_integrity;
			}
		}
		spin_unlock_irqrestore(&watch_lock, flags);
	}
done_integrity:

	/* --- Feature 13: Ransomware Detector --- */
	{
		struct ransom_tracker *rt = NULL;
		struct ransom_tracker *found = NULL;
		ktime_t now = ktime_get();

		spin_lock_irqsave(&ransom_lock, flags);
		hash_for_each_possible(ransom_table, rt, node, (u32)pid) {
			if (rt->pid == pid) {
				found = rt;
				break;
			}
		}
		if (!found) {
			spin_unlock_irqrestore(&ransom_lock, flags);
			found = kzalloc(sizeof(*found), GFP_ATOMIC);
			if (found) {
				found->pid = pid;
				strncpy(found->comm, current->comm, TASK_COMM_LEN - 1);
				found->window_start = now;
				found->key = (u32)pid;
				spin_lock_irqsave(&ransom_lock, flags);
				hash_add(ransom_table, &found->node, found->key);
				spin_unlock_irqrestore(&ransom_lock, flags);
			}
		} else {
			spin_unlock_irqrestore(&ransom_lock, flags);
		}

		if (found) {
			s64 elapsed = ktime_to_ms(ktime_sub(now, found->window_start));
			if (elapsed > RANSOM_WINDOW_S * 1000) {
				found->writes_in_window = 0;
				found->renames_in_window = 0;
				found->high_entropy_writes = 0;
				found->window_start = now;
			}
			found->writes_in_window++;
			found->total_bytes_written += count;

			/* Entropy check on first 256 bytes of user buffer */
			if (count > 0) {
				const char __user *ubuf = (const char __user *)regs->si;
				u8 sample[256];
				size_t sample_len = min_t(size_t, count, 256);
				if (ubuf && !copy_from_user(sample, ubuf, sample_len)) {
					u32 entropy = shannon_entropy_fp(sample, sample_len);
					if (entropy > 7000)
						found->high_entropy_writes++;
				}
			}

			ransom_check_alert(found);
		}
	}

	/* --- Feature 39: Container Write Auditor --- */
	if (is_container_process(current))
		container_record_event(current, path, count);

	return 0;
}

static struct kprobe vfs_write_kp = {
	.symbol_name = "vfs_write",
	.pre_handler = vfs_write_pre,
};

/* ============================================================
 * kprobe: vfs_rename
 * Handles: ransomware detector, container auditor
 * ============================================================ */
static int vfs_rename_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct renamedata *rd = (struct renamedata *)regs->di;
	pid_t pid;
	unsigned long flags;
	ktime_t now;
	char path[256] = "<unknown>";

	if (!rd)
		return 0;

	pid = current->pid;
	now = ktime_get();

	/* Build path from old_dentry */
	if (rd->old_dentry && rd->old_dentry->d_name.name)
		strncpy(path, rd->old_dentry->d_name.name, sizeof(path) - 1);

	/* --- Feature 13: Ransomware Detector --- */
	{
		struct ransom_tracker *rt = NULL;
		struct ransom_tracker *found = NULL;

		spin_lock_irqsave(&ransom_lock, flags);
		hash_for_each_possible(ransom_table, rt, node, (u32)pid) {
			if (rt->pid == pid) {
				found = rt;
				break;
			}
		}
		spin_unlock_irqrestore(&ransom_lock, flags);

		if (!found) {
			found = kzalloc(sizeof(*found), GFP_ATOMIC);
			if (found) {
				found->pid = pid;
				strncpy(found->comm, current->comm, TASK_COMM_LEN - 1);
				found->window_start = now;
				found->key = (u32)pid;
				spin_lock_irqsave(&ransom_lock, flags);
				hash_add(ransom_table, &found->node, found->key);
				spin_unlock_irqrestore(&ransom_lock, flags);
			}
		}

		if (found) {
			s64 elapsed = ktime_to_ms(ktime_sub(now, found->window_start));
			if (elapsed > RANSOM_WINDOW_S * 1000) {
				found->writes_in_window = 0;
				found->renames_in_window = 0;
				found->high_entropy_writes = 0;
				found->window_start = now;
			}
			found->renames_in_window++;
			ransom_check_alert(found);
		}
	}

	/* --- Feature 39: Container Write Auditor --- */
	if (is_container_process(current))
		container_record_event(current, path, 0);

	return 0;
}

static struct kprobe vfs_rename_kp = {
	.symbol_name = "vfs_rename",
	.pre_handler = vfs_rename_pre,
};

/* ============================================================
 * kprobe: vfs_read
 * Handles: exfiltration correlator
 * ============================================================ */
static int vfs_read_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct file *filp = (struct file *)regs->di;
	char path[256];

	if (!filp)
		return 0;

	file_get_path_str(filp, path, sizeof(path));

	if (is_sensitive_path(path))
		exfil_record_read(current->pid, path);

	return 0;
}

static struct kprobe vfs_read_kp = {
	.symbol_name = "vfs_read",
	.pre_handler = vfs_read_pre,
};

/* ============================================================
 * kprobe: vfs_open (do_filp_open)
 * Handles: encrypted overlay key manager
 * ============================================================ */
static int vfs_open_pre(struct kprobe *p, struct pt_regs *regs)
{
	/* do_filp_open(int dfd, struct filename *pathname, const struct open_flags *op)
	 * regs->di = dfd (int), regs->si = struct filename*, regs->dx = open_flags*
	 * We get the name string from struct filename.
	 */
	struct filename *fn = (struct filename *)regs->si;
	const char *name;
	struct file_key_entry *entry;
	u32 khash;
	unsigned long flags;
	bool found = false;

	if (!fn)
		return 0;

	name = fn->name;
	if (!name)
		return 0;

	khash = path_hash(name);

	spin_lock_irqsave(&key_lock, flags);
	hash_for_each_possible(key_table, entry, node, khash) {
		if (strncmp(entry->path, name, 255) == 0) {
			found = true;
			if (entry->active) {
				pr_info("LATTICE CRYPTO: opening protected file %s — key registered, would decrypt\n",
					name);
			}
			break;
		}
	}
	spin_unlock_irqrestore(&key_lock, flags);

	if (!found) {
		/*
		 * Check if path is under any registered protected path prefix.
		 * A "protected" file is one whose path is registered in the key table.
		 * Only report violation if the file matches a registered entry
		 * (no key = policy violation).  For non-registered paths we stay silent.
		 */
		spin_lock_irqsave(&key_lock, flags);
		hash_for_each_possible(key_table, entry, node, khash) {
			if (strstr(name, entry->path) || strstr(entry->path, name)) {
				pr_warn("LATTICE CRYPTO POLICY VIOLATION: %s opened without registered key\n",
					name);
				break;
			}
		}
		spin_unlock_irqrestore(&key_lock, flags);
	}

	return 0;
}

static struct kprobe vfs_open_kp = {
	.symbol_name = "do_filp_open",
	.pre_handler = vfs_open_pre,
};

/* ============================================================
 * kprobe: vfs_unlink
 * Handles: container write auditor
 * ============================================================ */
static int vfs_unlink_pre(struct kprobe *p, struct pt_regs *regs)
{
	/* vfs_unlink(struct mnt_idmap *, struct inode *, struct dentry *, struct inode **)
	 * regs->dx = struct dentry*
	 */
	struct dentry *dentry = (struct dentry *)regs->dx;
	char path[256] = "<unknown>";

	if (!is_container_process(current))
		return 0;

	if (dentry && dentry->d_name.name)
		strncpy(path, dentry->d_name.name, sizeof(path) - 1);

	container_record_event(current, path, 0);
	return 0;
}

static struct kprobe vfs_unlink_kp = {
	.symbol_name = "vfs_unlink",
	.pre_handler = vfs_unlink_pre,
};

/* ============================================================
 * Module init / exit
 * ============================================================ */

static int __init lattice_init(void)
{
	int ret;

	pr_info("LATTICE: loading module\n");

	/* SHA-256 transform */
	sha256_tfm = crypto_alloc_shash("sha256", 0, 0);
	if (IS_ERR(sha256_tfm)) {
		pr_err("LATTICE: failed to allocate sha256 tfm: %ld\n",
		       PTR_ERR(sha256_tfm));
		sha256_tfm = NULL;
		return PTR_ERR(sha256_tfm);
	}

	/* /proc/lattice directory */
	lattice_proc_dir = proc_mkdir("lattice", NULL);
	if (!lattice_proc_dir) {
		pr_err("LATTICE: failed to create /proc/lattice\n");
		ret = -ENOMEM;
		goto err_tfm;
	}

	if (!proc_create("integrity", 0644, lattice_proc_dir, &integrity_proc_ops)) {
		pr_err("LATTICE: failed to create /proc/lattice/integrity\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	if (!proc_create("exfil_alerts", 0444, lattice_proc_dir, &exfil_proc_ops)) {
		pr_err("LATTICE: failed to create /proc/lattice/exfil_alerts\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	if (!proc_create("crypto_overlay", 0644, lattice_proc_dir,
			 &crypto_overlay_proc_ops)) {
		pr_err("LATTICE: failed to create /proc/lattice/crypto_overlay\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	if (!proc_create("ransom_detector", 0444, lattice_proc_dir,
			 &ransom_proc_ops)) {
		pr_err("LATTICE: failed to create /proc/lattice/ransom_detector\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	if (!proc_create("honeypot_log", 0444, lattice_proc_dir,
			 &honeypot_log_proc_ops)) {
		pr_err("LATTICE: failed to create /proc/lattice/honeypot_log\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	if (!proc_create("slack_scanner", 0444, lattice_proc_dir,
			 &slack_proc_ops)) {
		pr_err("LATTICE: failed to create /proc/lattice/slack_scanner\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	if (!proc_create("container_writes", 0444, lattice_proc_dir,
			 &container_proc_ops)) {
		pr_err("LATTICE: failed to create /proc/lattice/container_writes\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	/* Register kprobes */
	ret = register_kprobe(&vfs_write_kp);
	if (ret) {
		pr_err("LATTICE: failed to register vfs_write kprobe: %d\n", ret);
		goto err_proc;
	}

	ret = register_kprobe(&vfs_rename_kp);
	if (ret) {
		pr_err("LATTICE: failed to register vfs_rename kprobe: %d\n", ret);
		goto err_kp_write;
	}

	ret = register_kprobe(&vfs_read_kp);
	if (ret) {
		pr_err("LATTICE: failed to register vfs_read kprobe: %d\n", ret);
		goto err_kp_rename;
	}

	ret = register_kprobe(&vfs_open_kp);
	if (ret) {
		pr_err("LATTICE: failed to register do_filp_open kprobe: %d\n", ret);
		goto err_kp_read;
	}

	ret = register_kprobe(&vfs_unlink_kp);
	if (ret) {
		pr_err("LATTICE: failed to register vfs_unlink kprobe: %d\n", ret);
		goto err_kp_open;
	}

	/* Netfilter hook for exfil correlator */
	ret = nf_register_net_hook(&init_net, &exfil_nf_ops);
	if (ret) {
		pr_err("LATTICE: failed to register netfilter hook: %d\n", ret);
		goto err_kp_unlink;
	}

	/* Honeypot filesystem */
	ret = register_filesystem(&honeypot_fs_type);
	if (ret) {
		pr_err("LATTICE: failed to register honeypotfs: %d\n", ret);
		goto err_nf;
	}

	/* Misc device for slack scanner */
	ret = misc_register(&slack_misc);
	if (ret) {
		pr_err("LATTICE: failed to register misc device: %d\n", ret);
		goto err_fs;
	}

	/* Initialise XOR demo buffer with some data */
	{
		int i;
		unsigned long ifl;
		spin_lock_irqsave(&crypto_buf_lock, ifl);
		for (i = 0; i < CRYPTO_BUF_SIZE; i++)
			crypto_overlay_buf[i] = (u8)(i & 0xFF);
		xor_buffer(crypto_overlay_buf, CRYPTO_BUF_SIZE,
			   crypto_overlay_key, sizeof(crypto_overlay_key));
		spin_unlock_irqrestore(&crypto_buf_lock, ifl);
	}

	pr_info("LATTICE: module loaded — features 8,9,10,13,16,33,39 active\n");
	return 0;

err_fs:
	unregister_filesystem(&honeypot_fs_type);
err_nf:
	nf_unregister_net_hook(&init_net, &exfil_nf_ops);
err_kp_unlink:
	unregister_kprobe(&vfs_unlink_kp);
err_kp_open:
	unregister_kprobe(&vfs_open_kp);
err_kp_read:
	unregister_kprobe(&vfs_read_kp);
err_kp_rename:
	unregister_kprobe(&vfs_rename_kp);
err_kp_write:
	unregister_kprobe(&vfs_write_kp);
err_proc:
	remove_proc_subtree("lattice", NULL);
err_tfm:
	if (sha256_tfm)
		crypto_free_shash(sha256_tfm);
	return ret;
}

static void __exit lattice_exit(void)
{
	struct watched_file *wf;
	struct exfil_event *ev;
	struct ransom_tracker *rt;
	struct file_key_entry *ke;
	struct hlist_node *tmp;
	unsigned long flags;
	int bkt;

	pr_info("LATTICE: unloading module\n");

	misc_deregister(&slack_misc);
	unregister_filesystem(&honeypot_fs_type);
	nf_unregister_net_hook(&init_net, &exfil_nf_ops);
	unregister_kprobe(&vfs_unlink_kp);
	unregister_kprobe(&vfs_open_kp);
	unregister_kprobe(&vfs_read_kp);
	unregister_kprobe(&vfs_rename_kp);
	unregister_kprobe(&vfs_write_kp);

	/* Flush any pending integrity work */
	flush_scheduled_work();

	/* Free watch table */
	spin_lock_irqsave(&watch_lock, flags);
	hash_for_each_safe(watch_table, bkt, tmp, wf, node) {
		hash_del(&wf->node);
		kfree(wf);
	}
	spin_unlock_irqrestore(&watch_lock, flags);

	/* Free exfil table */
	spin_lock_irqsave(&exfil_lock, flags);
	hash_for_each_safe(exfil_table, bkt, tmp, ev, node) {
		hash_del(&ev->node);
		kfree(ev);
	}
	spin_unlock_irqrestore(&exfil_lock, flags);

	/* Free ransom table */
	spin_lock_irqsave(&ransom_lock, flags);
	hash_for_each_safe(ransom_table, bkt, tmp, rt, node) {
		hash_del(&rt->node);
		kfree(rt);
	}
	spin_unlock_irqrestore(&ransom_lock, flags);

	/* Free key table */
	spin_lock_irqsave(&key_lock, flags);
	hash_for_each_safe(key_table, bkt, tmp, ke, node) {
		hash_del(&ke->node);
		kfree(ke);
	}
	spin_unlock_irqrestore(&key_lock, flags);

	remove_proc_subtree("lattice", NULL);

	if (sha256_tfm)
		crypto_free_shash(sha256_tfm);

	pr_info("LATTICE: module unloaded\n");
}

module_init(lattice_init);
module_exit(lattice_exit);
