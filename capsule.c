// SPDX-License-Identifier: MIT-Modern-Variant
/*
 * capsule.c - Container escape detection and namespace isolation enforcement
 *
 * Features:
 *   17 - Container Escape Detector
 *   29 - Cross-Namespace Traffic Auditor
 *   41 - cgroup Escape Detector
 *   42 - Namespace Ancestry Enforcer
 *   43 - cgroup Memory Pressure Covert Channel Blocker
 *   44 - Privileged Container Hardener
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/nsproxy.h>
#include <linux/pid_namespace.h>
#include <linux/user_namespace.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/hashtable.h>
#include <linux/atomic.h>
#include <linux/ktime.h>
#include <linux/signal.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <net/sock.h>
#include <net/net_namespace.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <asm/ptrace.h>
#include <linux/cgroup.h>
#include <linux/string.h>
#include <linux/uaccess.h>

MODULE_LICENSE("MIT");
MODULE_VERSION("0.0.1");
MODULE_AUTHOR("Float64");
MODULE_DESCRIPTION("Container escape detection and namespace isolation enforcement");

/* =========================================================================
 * Module parameters
 * ========================================================================= */

static bool enforce_userns_policy = false;
module_param(enforce_userns_policy, bool, 0644);
MODULE_PARM_DESC(enforce_userns_policy,
		 "When true, kill processes that violate userns policy");

/* =========================================================================
 * /proc directory
 * ========================================================================= */

static struct proc_dir_entry *capsule_proc_dir;

/* =========================================================================
 * Feature 17 – Container Escape Detector
 * ========================================================================= */

#define ESCAPE_LIST_MAX 1000

struct escape_attempt {
	struct list_head list;
	pid_t            pid;
	char             comm[TASK_COMM_LEN];
	unsigned long    ns_id;
	char             method[64];
	ktime_t          timestamp;
};

static LIST_HEAD(escape_list);
static DEFINE_SPINLOCK(escape_lock);
static unsigned int escape_count;

static void record_escape(pid_t pid, const char *comm,
			   unsigned long ns_id, const char *method)
{
	struct escape_attempt *ea;
	unsigned long flags;

	ea = kmalloc(sizeof(*ea), GFP_ATOMIC);
	if (!ea)
		return;

	ea->pid       = pid;
	ea->ns_id     = ns_id;
	ea->timestamp = ktime_get_real();
	strscpy(ea->comm,   comm,   sizeof(ea->comm));
	strscpy(ea->method, method, sizeof(ea->method));

	pr_alert("CONTAINER ESCAPE: pid=%d comm=%s method=%s ns_id=%lu\n",
		 pid, comm, method, ns_id);

	spin_lock_irqsave(&escape_lock, flags);
	if (escape_count >= ESCAPE_LIST_MAX) {
		struct escape_attempt *old =
			list_first_entry(&escape_list,
					 struct escape_attempt, list);
		list_del(&old->list);
		kfree(old);
		escape_count--;
	}
	list_add_tail(&ea->list, &escape_list);
	escape_count++;
	spin_unlock_irqrestore(&escape_lock, flags);
}

/*
 * is_in_init_ns - true if task lives in both the init mount ns and init pid ns
 */
static inline bool is_in_init_ns(struct task_struct *task)
{
	if (!task->nsproxy)
		return true;
	return (task->nsproxy->mnt_ns  == init_task.nsproxy->mnt_ns &&
		task->nsproxy->pid_ns_for_children == &init_pid_ns);
}

/* --- kprobe: __x64_sys_open_by_handle_at --------------------------------- */

static int kp_open_by_handle_pre(struct kprobe *kp, struct pt_regs *regs)
{
	if (is_in_init_ns(current))
		return 0;

	record_escape(task_pid_nr(current), current->comm,
		      (unsigned long)current->nsproxy->mnt_ns,
		      "open_by_handle_at");
	return 0;
}

static struct kprobe kp_open_by_handle = {
	.symbol_name = "__x64_sys_open_by_handle_at",
	.pre_handler = kp_open_by_handle_pre,
};

/* --- kprobe: ptrace_attach ------------------------------------------------ */

static int kp_ptrace_attach_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct task_struct *tracee = (struct task_struct *)regs->di;

	if (!tracee)
		return 0;

	/*
	 * Alert when a container task tries to ptrace a task in the init
	 * PID namespace (i.e. the host).
	 */
	if (!is_in_init_ns(current) &&
	    tracee->nsproxy &&
	    tracee->nsproxy->pid_ns_for_children == &init_pid_ns) {
		record_escape(task_pid_nr(current), current->comm,
			      (unsigned long)current->nsproxy->mnt_ns,
			      "ptrace_attach_cross_ns");
	}
	return 0;
}

static struct kprobe kp_ptrace_attach = {
	.symbol_name = "ptrace_attach",
	.pre_handler = kp_ptrace_attach_pre,
};

/* --- /proc/capsule/escape_attempts --------------------------------------- */

static int escape_seq_show(struct seq_file *m, void *v)
{
	struct escape_attempt *ea;
	unsigned long flags;

	seq_puts(m, "pid\tcomm\tns_id\tmethod\ttimestamp_ns\n");
	spin_lock_irqsave(&escape_lock, flags);
	list_for_each_entry(ea, &escape_list, list) {
		seq_printf(m, "%d\t%s\t%lu\t%s\t%lld\n",
			   ea->pid, ea->comm, ea->ns_id,
			   ea->method, ktime_to_ns(ea->timestamp));
	}
	spin_unlock_irqrestore(&escape_lock, flags);
	return 0;
}

static int escape_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, escape_seq_show, NULL);
}

static const struct proc_ops escape_proc_ops = {
	.proc_open    = escape_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Feature 29 – Cross-Namespace Traffic Auditor
 * ========================================================================= */

#define XNS_HASH_BITS 8

struct xns_traffic_entry {
	struct hlist_node node;
	u32    ns_id;
	__be32 saddr;
	__be32 daddr;
	u16    sport;
	u16    dport;
	pid_t  pid;
	u64    pkt_count;
	u32    key;
};

static DEFINE_HASHTABLE(xns_table, XNS_HASH_BITS);
static DEFINE_SPINLOCK(xns_lock);

static u32 xns_key(u32 ns_id, __be32 saddr, __be32 daddr)
{
	return (u32)(ns_id ^ (u32)saddr ^ (u32)daddr);
}

static unsigned int xns_hook_out(void *priv, struct sk_buff *skb,
				 const struct nf_hook_state *state)
{
	struct iphdr *iph;
	struct net   *net_ns;
	u32           ns_id, key;
	u16           sport = 0, dport = 0;
	struct xns_traffic_entry *entry = NULL, *new_entry;
	unsigned long  flags;
	bool           first_hit = false;

	if (!skb->sk)
		goto out;

	net_ns = sock_net(skb->sk);
	if (net_ns == &init_net)
		goto out;

	if (!skb_network_header(skb))
		goto out;

	iph = ip_hdr(skb);
	if (!iph)
		goto out;

	ns_id = (u32)(unsigned long)net_ns;

	if (iph->protocol == IPPROTO_TCP) {
		struct tcphdr *th = tcp_hdr(skb);
		if (th) {
			sport = ntohs(th->source);
			dport = ntohs(th->dest);
		}
	} else if (iph->protocol == IPPROTO_UDP) {
		struct udphdr *uh = udp_hdr(skb);
		if (uh) {
			sport = ntohs(uh->source);
			dport = ntohs(uh->dest);
		}
	}

	key = xns_key(ns_id, iph->saddr, iph->daddr);

	spin_lock_irqsave(&xns_lock, flags);
	hash_for_each_possible(xns_table, entry, node, key) {
		if (entry->ns_id  == ns_id   &&
		    entry->saddr  == iph->saddr &&
		    entry->daddr  == iph->daddr &&
		    entry->sport  == sport    &&
		    entry->dport  == dport) {
			entry->pkt_count++;
			if (entry->pkt_count == 1 ||
			    (entry->pkt_count % 1000) == 0)
				first_hit = true;
			spin_unlock_irqrestore(&xns_lock, flags);
			if (first_hit)
				pr_info("XNS_TRAFFIC: ns=%u %pI4:%u -> %pI4:%u "
					"proto=%u pid=%d pkt=%llu\n",
					ns_id,
					&iph->saddr, sport,
					&iph->daddr, dport,
					iph->protocol,
					entry->pid,
					entry->pkt_count);
			goto out;
		}
	}
	spin_unlock_irqrestore(&xns_lock, flags);

	new_entry = kmalloc(sizeof(*new_entry), GFP_ATOMIC);
	if (!new_entry)
		goto out;

	new_entry->ns_id     = ns_id;
	new_entry->saddr     = iph->saddr;
	new_entry->daddr     = iph->daddr;
	new_entry->sport     = sport;
	new_entry->dport     = dport;
	new_entry->pid       = task_pid_nr(current);
	new_entry->pkt_count = 1;
	new_entry->key       = key;

	spin_lock_irqsave(&xns_lock, flags);
	hash_add(xns_table, &new_entry->node, key);
	spin_unlock_irqrestore(&xns_lock, flags);

	pr_info("XNS_TRAFFIC: ns=%u %pI4:%u -> %pI4:%u proto=%u pid=%d "
		"pkt=1 (new flow)\n",
		ns_id, &iph->saddr, sport, &iph->daddr, dport,
		iph->protocol, new_entry->pid);
out:
	return NF_ACCEPT;
}

static struct nf_hook_ops xns_nf_ops = {
	.hook     = xns_hook_out,
	.pf       = NFPROTO_IPV4,
	.hooknum  = NF_INET_LOCAL_OUT,
	.priority = NF_IP_PRI_FIRST + 1,
};

/* --- /proc/capsule/xns_traffic ------------------------------------------- */

static int xns_seq_show(struct seq_file *m, void *v)
{
	struct xns_traffic_entry *entry;
	unsigned long  flags;
	unsigned int   bkt;

	seq_puts(m, "ns_id\tsaddr\tdaddr\tsport\tdport\tpid\tpkt_count\n");
	spin_lock_irqsave(&xns_lock, flags);
	hash_for_each(xns_table, bkt, entry, node) {
		seq_printf(m, "%u\t%pI4\t%pI4\t%u\t%u\t%d\t%llu\n",
			   entry->ns_id,
			   &entry->saddr,
			   &entry->daddr,
			   entry->sport,
			   entry->dport,
			   entry->pid,
			   entry->pkt_count);
	}
	spin_unlock_irqrestore(&xns_lock, flags);
	return 0;
}

static int xns_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, xns_seq_show, NULL);
}

static const struct proc_ops xns_proc_ops = {
	.proc_open    = xns_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Feature 41 – cgroup Escape Detector
 * ========================================================================= */

#define CGROUP_ESC_MAX 1000

struct cgroup_escape_event {
	struct list_head list;
	pid_t    pid;
	char     comm[TASK_COMM_LEN];
	u64      src_cgroup_id;
	u64      dst_cgroup_id;
	ktime_t  timestamp;
};

static LIST_HEAD(cgroup_esc_list);
static DEFINE_SPINLOCK(cgroup_esc_lock);
static unsigned int cgroup_esc_count;

static void record_cgroup_escape(pid_t pid, const char *comm,
				 u64 src_id, u64 dst_id)
{
	struct cgroup_escape_event *ev;
	unsigned long flags;

	ev = kmalloc(sizeof(*ev), GFP_ATOMIC);
	if (!ev)
		return;

	ev->pid           = pid;
	ev->src_cgroup_id = src_id;
	ev->dst_cgroup_id = dst_id;
	ev->timestamp     = ktime_get_real();
	strscpy(ev->comm, comm, sizeof(ev->comm));

	pr_alert("CGROUP ESCAPE: pid=%d comm=%s src_cg=%llu dst_cg=%llu\n",
		 pid, comm, src_id, dst_id);

	spin_lock_irqsave(&cgroup_esc_lock, flags);
	if (cgroup_esc_count >= CGROUP_ESC_MAX) {
		struct cgroup_escape_event *old =
			list_first_entry(&cgroup_esc_list,
					 struct cgroup_escape_event, list);
		list_del(&old->list);
		kfree(old);
		cgroup_esc_count--;
	}
	list_add_tail(&ev->list, &cgroup_esc_list);
	cgroup_esc_count++;
	spin_unlock_irqrestore(&cgroup_esc_lock, flags);
}

/*
 * kprobe on cgroup_attach_task:
 *   arg0 (rdi) = struct cgroup *dst_cgrp
 *   arg1 (rsi) = struct task_struct *task
 *   arg2 (rdx) = bool threadgroup
 *
 * Alert when dst_cgrp is NOT a descendant of the task's current cgroup.
 */
static int kp_cgroup_attach_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct cgroup      *dst_cgrp = (struct cgroup *)regs->di;
	struct task_struct *task     = (struct task_struct *)regs->si;
	struct cgroup      *src_cgrp;

	if (!dst_cgrp || !task)
		return 0;

	/*
	 * Retrieve the task's current cgroup in the unified hierarchy (v2).
	 * task_dfl_cgroup() returns the cgroup for the default (v2) hierarchy.
	 */
	rcu_read_lock();
	src_cgrp = task_dfl_cgroup(task);
	if (!src_cgrp) {
		rcu_read_unlock();
		return 0;
	}

	/*
	 * If dst is not a descendant of src, the task is trying to escape
	 * its current cgroup subtree.
	 */
	if (!cgroup_is_descendant(dst_cgrp, src_cgrp)) {
		record_cgroup_escape(
			task_pid_nr(task),
			task->comm,
			cgroup_id(src_cgrp),
			cgroup_id(dst_cgrp));
	}
	rcu_read_unlock();
	return 0;
}

static struct kprobe kp_cgroup_attach = {
	.symbol_name = "cgroup_attach_task",
	.pre_handler = kp_cgroup_attach_pre,
};

/* --- /proc/capsule/cgroup_escape ----------------------------------------- */

static int cgroup_esc_seq_show(struct seq_file *m, void *v)
{
	struct cgroup_escape_event *ev;
	unsigned long flags;

	seq_puts(m, "pid\tcomm\tsrc_cgroup_id\tdst_cgroup_id\ttimestamp_ns\n");
	spin_lock_irqsave(&cgroup_esc_lock, flags);
	list_for_each_entry(ev, &cgroup_esc_list, list) {
		seq_printf(m, "%d\t%s\t%llu\t%llu\t%lld\n",
			   ev->pid, ev->comm,
			   ev->src_cgroup_id, ev->dst_cgroup_id,
			   ktime_to_ns(ev->timestamp));
	}
	spin_unlock_irqrestore(&cgroup_esc_lock, flags);
	return 0;
}

static int cgroup_esc_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, cgroup_esc_seq_show, NULL);
}

static const struct proc_ops cgroup_esc_proc_ops = {
	.proc_open    = cgroup_esc_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Feature 42 – Namespace Ancestry Enforcer
 * ========================================================================= */

#define NS_LINEAGE_HASH_BITS 8
#define NS_LINEAGE_MAX       1000

struct ns_lineage {
	struct hlist_node node;
	u64      ns_id;
	u64      parent_ns_id;
	pid_t    creator_pid;
	u32      initial_caps; /* low 32 bits of cap_effective */
	ktime_t  created;
	u32      key;
};

static DEFINE_HASHTABLE(ns_lineage_table, NS_LINEAGE_HASH_BITS);
static DEFINE_SPINLOCK(ns_lineage_lock);
static atomic_t ns_lineage_count = ATOMIC_INIT(0);

static void record_ns_lineage(u64 ns_id, u64 parent_ns_id,
			      pid_t creator_pid, u32 initial_caps)
{
	struct ns_lineage *nl;
	unsigned long flags;

	if (atomic_read(&ns_lineage_count) >= NS_LINEAGE_MAX) {
		/* Drop oldest: iterate and remove one entry */
		unsigned int bkt;
		struct ns_lineage *victim = NULL;
		struct hlist_node *tmp;

		spin_lock_irqsave(&ns_lineage_lock, flags);
		hash_for_each_safe(ns_lineage_table, bkt, tmp, victim, node) {
			hash_del(&victim->node);
			kfree(victim);
			atomic_dec(&ns_lineage_count);
			break;
		}
		spin_unlock_irqrestore(&ns_lineage_lock, flags);
	}

	nl = kmalloc(sizeof(*nl), GFP_ATOMIC);
	if (!nl)
		return;

	nl->ns_id        = ns_id;
	nl->parent_ns_id = parent_ns_id;
	nl->creator_pid  = creator_pid;
	nl->initial_caps = initial_caps;
	nl->created      = ktime_get_real();
	nl->key          = (u32)ns_id;

	spin_lock_irqsave(&ns_lineage_lock, flags);
	hash_add(ns_lineage_table, &nl->node, nl->key);
	spin_unlock_irqrestore(&ns_lineage_lock, flags);
	atomic_inc(&ns_lineage_count);
}

/*
 * kprobe on create_new_namespaces:
 *   arg0 (rdi) = unsigned long flags (CLONE_NEW*)
 *   arg1 (rsi) = struct task_struct *task
 *   arg2 (rdx) = struct user_namespace *user_ns
 */
static int kp_create_ns_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct task_struct   *task     = (struct task_struct *)regs->si;
	struct user_namespace *user_ns = (struct user_namespace *)regs->dx;
	u64   ns_id, parent_ns_id;
	u32   caps;
	const struct cred *cred;

	if (!task)
		task = current;

	/*
	 * Use the user_namespace pointer as the new ns ID.
	 * Parent is the current user_ns of the creating task.
	 */
	ns_id = (u64)(unsigned long)user_ns;

	rcu_read_lock();
	cred = __task_cred(task);
	parent_ns_id = (u64)(unsigned long)cred->user_ns;
	caps = (u32)cred->cap_effective.cap[0];
	rcu_read_unlock();

	record_ns_lineage(ns_id, parent_ns_id,
			  task_pid_nr(task), caps);
	return 0;
}

static struct kprobe kp_create_ns = {
	.symbol_name = "create_new_namespaces",
	.pre_handler = kp_create_ns_pre,
};

/*
 * kprobe on cap_capable:
 *   arg0 (rdi) = const struct cred *cred
 *   arg1 (rsi) = struct user_namespace *targ_ns
 *   arg2 (rdx) = int cap
 *   arg3 (rcx) = unsigned int opts
 *
 * Alert when a process in a child user namespace requests a capability that
 * was not in the creator's initial capability set.
 */
static int kp_cap_capable_pre(struct kprobe *kp, struct pt_regs *regs)
{
	const struct cred     *cred    = (const struct cred *)regs->di;
	struct user_namespace *targ_ns = (struct user_namespace *)regs->si;
	int cap = (int)regs->dx;

	struct ns_lineage *nl;
	unsigned long      flags;
	u64                ns_id;

	if (!targ_ns || targ_ns == &init_user_ns)
		return 0;

	if (!cred)
		return 0;

	/* cap_raised checks a kernel_cap_t, cap[0] covers caps 0..31 */
	if (cap >= 0 && cap < 32 &&
	    cap_raised(cred->cap_effective, cap))
		return 0; /* task already has it — not an escalation attempt */

	ns_id = (u64)(unsigned long)targ_ns;

	spin_lock_irqsave(&ns_lineage_lock, flags);
	hash_for_each_possible(ns_lineage_table, nl, node, (u32)ns_id) {
		if (nl->ns_id == ns_id) {
			if (cap >= 0 && cap < 32 &&
			    !(nl->initial_caps & (1u << cap))) {
				spin_unlock_irqrestore(&ns_lineage_lock, flags);
				pr_warn("NAMESPACE ANCESTRY: pid=%d attempts "
					"cap %d in child ns without parent "
					"grant (ns=%llu)\n",
					task_pid_nr(current), cap, ns_id);
				return 0;
			}
			break;
		}
	}
	spin_unlock_irqrestore(&ns_lineage_lock, flags);
	return 0;
}

static struct kprobe kp_cap_capable = {
	.symbol_name = "cap_capable",
	.pre_handler = kp_cap_capable_pre,
};

/* --- /proc/capsule/ns_lineage -------------------------------------------- */

static int ns_lineage_seq_show(struct seq_file *m, void *v)
{
	struct ns_lineage *nl;
	unsigned long      flags;
	unsigned int       bkt;

	seq_puts(m, "ns_id\tparent_ns_id\tcreator_pid\tinitial_caps\t"
		    "created_ns\n");
	spin_lock_irqsave(&ns_lineage_lock, flags);
	hash_for_each(ns_lineage_table, bkt, nl, node) {
		seq_printf(m, "%llu\t%llu\t%d\t0x%08x\t%lld\n",
			   nl->ns_id, nl->parent_ns_id,
			   nl->creator_pid, nl->initial_caps,
			   ktime_to_ns(nl->created));
	}
	spin_unlock_irqrestore(&ns_lineage_lock, flags);
	return 0;
}

static int ns_lineage_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, ns_lineage_seq_show, NULL);
}

static const struct proc_ops ns_lineage_proc_ops = {
	.proc_open    = ns_lineage_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Feature 43 – cgroup Memory Pressure Covert Channel Blocker
 * ========================================================================= */

#define PRESSURE_RING_SIZE  100
#define COVERT_VARIANCE_NS  (10LL * NSEC_PER_MSEC) /* 10 ms threshold */
#define COVERT_MIN_EVENTS   20

struct pressure_event {
	ktime_t timestamp;
	int     level;
};

static struct pressure_event pressure_ring[PRESSURE_RING_SIZE];
static unsigned int pressure_head;    /* index of next write slot */
static unsigned int pressure_total;   /* total events recorded     */
static DEFINE_SPINLOCK(pressure_lock);

static atomic_t covert_alerts = ATOMIC_INIT(0);

/*
 * Analyse the last COVERT_MIN_EVENTS timestamps in the ring buffer.
 * If the variance of inter-event gaps is below COVERT_VARIANCE_NS we flag a
 * potential covert channel (suspiciously regular timing).
 */
static void analyse_pressure_timing(void)
{
	ktime_t gaps[COVERT_MIN_EVENTS - 1];
	s64     mean = 0, variance = 0;
	int     n = COVERT_MIN_EVENTS - 1;
	int     i, base;

	if (pressure_total < (unsigned int)COVERT_MIN_EVENTS)
		return;

	/* Find start index: COVERT_MIN_EVENTS entries ago */
	base = ((int)pressure_head - COVERT_MIN_EVENTS + PRESSURE_RING_SIZE)
	       % PRESSURE_RING_SIZE;

	for (i = 0; i < n; i++) {
		int cur  = (base + i + 1) % PRESSURE_RING_SIZE;
		int prev = (base + i)     % PRESSURE_RING_SIZE;
		gaps[i] = ktime_sub(pressure_ring[cur].timestamp,
				    pressure_ring[prev].timestamp);
		mean += ktime_to_ns(gaps[i]);
	}
	mean /= n;

	for (i = 0; i < n; i++) {
		s64 d = ktime_to_ns(gaps[i]) - mean;
		variance += d * d;
	}
	variance /= n;

	/* Variance in ns^2; compare sqrt heuristically using threshold^2 */
	if (variance < COVERT_VARIANCE_NS * COVERT_VARIANCE_NS) {
		int cnt = atomic_inc_return(&covert_alerts);
		pr_alert("COVERT CHANNEL: suspiciously regular memory pressure "
			 "events detected (variance=%lld ns^2, alert#%d)\n",
			 variance, cnt);
	}
}

/*
 * We hook into vmpressure_notify.  If that symbol is not available the kprobe
 * will simply fail to register and the feature degrades gracefully.
 *
 * vmpressure_notify(struct vmpressure *vmpr, enum vmpressure_levels level,
 *                   bool ancestor, bool signalled)
 * rdi = vmpr, rsi = level
 */
static int kp_vmpressure_pre(struct kprobe *kp, struct pt_regs *regs)
{
	int level = (int)regs->si;
	unsigned long flags;

	spin_lock_irqsave(&pressure_lock, flags);
	pressure_ring[pressure_head].timestamp = ktime_get();
	pressure_ring[pressure_head].level     = level;
	pressure_head = (pressure_head + 1) % PRESSURE_RING_SIZE;
	pressure_total++;
	analyse_pressure_timing();
	spin_unlock_irqrestore(&pressure_lock, flags);
	return 0;
}

static struct kprobe kp_vmpressure = {
	.symbol_name = "vmpressure_notify",
	.pre_handler = kp_vmpressure_pre,
};

/* --- /proc/capsule/covert_channel ---------------------------------------- */

static int covert_seq_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	unsigned int  i, count;

	seq_printf(m, "total_pressure_events: %u\n", pressure_total);
	seq_printf(m, "covert_channel_alerts: %d\n",
		   atomic_read(&covert_alerts));
	seq_puts(m, "\nlast_events (index timestamp_ns level):\n");

	spin_lock_irqsave(&pressure_lock, flags);
	count = min_t(unsigned int, pressure_total, PRESSURE_RING_SIZE);
	for (i = 0; i < count; i++) {
		unsigned int idx =
			((int)pressure_head - (int)count + (int)i +
			 PRESSURE_RING_SIZE) % PRESSURE_RING_SIZE;
		seq_printf(m, "%u\t%lld\t%d\n",
			   i,
			   ktime_to_ns(pressure_ring[idx].timestamp),
			   pressure_ring[idx].level);
	}
	spin_unlock_irqrestore(&pressure_lock, flags);
	return 0;
}

static int covert_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, covert_seq_show, NULL);
}

static const struct proc_ops covert_proc_ops = {
	.proc_open    = covert_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Feature 44 – Privileged Container Hardener
 * ========================================================================= */

/*
 * Policy state: minimum UID required to create a user namespace from within
 * a container.  Defaults to 0 (disabled) – set via the proc file.
 */
static uid_t userns_min_uid   = 0;
static bool  userns_deny_net  = false; /* deny CLONE_NEWUSER|CLONE_NEWNET */
static DEFINE_SPINLOCK(userns_policy_lock);

/*
 * kprobe on copy_process.
 *
 * copy_process(struct pid *pid, int trace, int node,
 *              struct kernel_clone_args *args)
 * rdi = pid, rsi = trace, rdx = node, rcx = args
 *
 * struct kernel_clone_args { u64 flags; ... }
 */
static int kp_copy_process_pre(struct kprobe *kp, struct pt_regs *regs)
{
	/*
	 * args is in rcx.  The first field is u64 flags.
	 * We dereference carefully with get_user equivalent using
	 * probe_kernel_read (copy_from_kernel_nofault).
	 */
	unsigned long __user *args_ptr = (unsigned long __user *)regs->cx;
	unsigned long clone_flags = 0;
	const struct cred *cred;
	uid_t uid;
	bool deny;
	unsigned long pol_flags;

	if (!args_ptr)
		return 0;

	if (copy_from_kernel_nofault(&clone_flags, args_ptr,
				     sizeof(clone_flags)))
		return 0;

	if (!(clone_flags & CLONE_NEWUSER))
		return 0;

	/* Only care about container (non-init) user namespaces */
	rcu_read_lock();
	cred = current_cred();
	if (cred->user_ns == &init_user_ns) {
		rcu_read_unlock();
		return 0;
	}
	uid = from_kuid_munged(cred->user_ns, cred->uid);
	rcu_read_unlock();

	spin_lock_irqsave(&userns_policy_lock, pol_flags);
	deny = (userns_min_uid > 0 && uid < userns_min_uid) ||
	       (userns_deny_net && (clone_flags & CLONE_NEWNET));
	spin_unlock_irqrestore(&userns_policy_lock, pol_flags);

	if (!deny)
		return 0;

	pr_alert("USERNS POLICY: pid=%d comm=%s uid=%u attempted "
		 "CLONE_NEWUSER%s from container ns — policy violation\n",
		 task_pid_nr(current), current->comm, uid,
		 (clone_flags & CLONE_NEWNET) ? "|CLONE_NEWNET" : "");

	if (enforce_userns_policy) {
		pr_alert("USERNS POLICY: sending SIGKILL to pid=%d\n",
			 task_pid_nr(current));
		send_sig(SIGKILL, current, 1);
	}
	return 0;
}

static struct kprobe kp_copy_process = {
	.symbol_name = "copy_process",
	.pre_handler = kp_copy_process_pre,
};

/* --- /proc/capsule/userns_policy ----------------------------------------- */

static int userns_policy_seq_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	uid_t   min_uid;
	bool    deny_net;

	spin_lock_irqsave(&userns_policy_lock, flags);
	min_uid  = userns_min_uid;
	deny_net = userns_deny_net;
	spin_unlock_irqrestore(&userns_policy_lock, flags);

	seq_printf(m, "enforce_userns_policy: %s\n",
		   enforce_userns_policy ? "true" : "false");
	seq_printf(m, "min_uid: %u\n", min_uid);
	seq_printf(m, "deny_newuser_newnet: %s\n",
		   deny_net ? "true" : "false");
	seq_puts(m,
		 "\nCommands (write to this file):\n"
		 "  THRESHOLD min_uid=<N>   set minimum UID\n"
		 "  DENY NET                deny CLONE_NEWUSER|CLONE_NEWNET\n"
		 "  ALLOW NET               allow CLONE_NEWUSER|CLONE_NEWNET\n");
	return 0;
}

static int userns_policy_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, userns_policy_seq_show, NULL);
}

#define USERNS_CMD_MAX 64

static ssize_t userns_policy_proc_write(struct file *file,
					const char __user *buf,
					size_t count, loff_t *ppos)
{
	char cmd[USERNS_CMD_MAX];
	size_t len = min(count, (size_t)(USERNS_CMD_MAX - 1));
	unsigned long flags;
	unsigned int val;

	if (copy_from_user(cmd, buf, len))
		return -EFAULT;
	cmd[len] = '\0';

	spin_lock_irqsave(&userns_policy_lock, flags);

	if (sscanf(cmd, "THRESHOLD min_uid=%u", &val) == 1) {
		userns_min_uid = (uid_t)val;
	} else if (strncmp(cmd, "DENY NET", 8) == 0) {
		userns_deny_net = true;
	} else if (strncmp(cmd, "ALLOW NET", 9) == 0) {
		userns_deny_net = false;
	} else {
		spin_unlock_irqrestore(&userns_policy_lock, flags);
		return -EINVAL;
	}

	spin_unlock_irqrestore(&userns_policy_lock, flags);
	return (ssize_t)count;
}

static const struct proc_ops userns_policy_proc_ops = {
	.proc_open    = userns_policy_proc_open,
	.proc_read    = seq_read,
	.proc_write   = userns_policy_proc_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* =========================================================================
 * Module init / exit
 * ========================================================================= */

/*
 * Cleanup helpers – called on partial failure during init.
 */
static bool kp_open_by_handle_registered;
static bool kp_ptrace_attach_registered;
static bool kp_cgroup_attach_registered;
static bool kp_create_ns_registered;
static bool kp_cap_capable_registered;
static bool kp_vmpressure_registered;
static bool kp_copy_process_registered;
static bool nf_hook_registered;

static void capsule_cleanup_probes(void)
{
	if (kp_copy_process_registered)
		unregister_kprobe(&kp_copy_process);
	if (kp_cap_capable_registered)
		unregister_kprobe(&kp_cap_capable);
	if (kp_create_ns_registered)
		unregister_kprobe(&kp_create_ns);
	if (kp_cgroup_attach_registered)
		unregister_kprobe(&kp_cgroup_attach);
	if (kp_ptrace_attach_registered)
		unregister_kprobe(&kp_ptrace_attach);
	if (kp_open_by_handle_registered)
		unregister_kprobe(&kp_open_by_handle);
	if (kp_vmpressure_registered)
		unregister_kprobe(&kp_vmpressure);
}

static void capsule_free_lists(void)
{
	struct escape_attempt      *ea, *ea_tmp;
	struct cgroup_escape_event *ce, *ce_tmp;
	struct ns_lineage          *nl;
	struct xns_traffic_entry   *xe;
	struct hlist_node          *htmp;
	unsigned long               flags;
	unsigned int                bkt;

	spin_lock_irqsave(&escape_lock, flags);
	list_for_each_entry_safe(ea, ea_tmp, &escape_list, list) {
		list_del(&ea->list);
		kfree(ea);
	}
	spin_unlock_irqrestore(&escape_lock, flags);

	spin_lock_irqsave(&cgroup_esc_lock, flags);
	list_for_each_entry_safe(ce, ce_tmp, &cgroup_esc_list, list) {
		list_del(&ce->list);
		kfree(ce);
	}
	spin_unlock_irqrestore(&cgroup_esc_lock, flags);

	spin_lock_irqsave(&ns_lineage_lock, flags);
	hash_for_each_safe(ns_lineage_table, bkt, htmp, nl, node) {
		hash_del(&nl->node);
		kfree(nl);
	}
	spin_unlock_irqrestore(&ns_lineage_lock, flags);

	spin_lock_irqsave(&xns_lock, flags);
	hash_for_each_safe(xns_table, bkt, htmp, xe, node) {
		hash_del(&xe->node);
		kfree(xe);
	}
	spin_unlock_irqrestore(&xns_lock, flags);
}

static int __init capsule_init(void)
{
	int ret;

	pr_info("capsule: loading container escape detection module\n");

	/* Create /proc/capsule/ */
	capsule_proc_dir = proc_mkdir("capsule", NULL);
	if (!capsule_proc_dir) {
		pr_err("capsule: failed to create /proc/capsule\n");
		return -ENOMEM;
	}

	/* /proc/capsule/escape_attempts */
	if (!proc_create("escape_attempts", 0444, capsule_proc_dir,
			 &escape_proc_ops)) {
		pr_err("capsule: failed to create escape_attempts proc\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	/* /proc/capsule/xns_traffic */
	if (!proc_create("xns_traffic", 0444, capsule_proc_dir,
			 &xns_proc_ops)) {
		pr_err("capsule: failed to create xns_traffic proc\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	/* /proc/capsule/cgroup_escape */
	if (!proc_create("cgroup_escape", 0444, capsule_proc_dir,
			 &cgroup_esc_proc_ops)) {
		pr_err("capsule: failed to create cgroup_escape proc\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	/* /proc/capsule/ns_lineage */
	if (!proc_create("ns_lineage", 0444, capsule_proc_dir,
			 &ns_lineage_proc_ops)) {
		pr_err("capsule: failed to create ns_lineage proc\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	/* /proc/capsule/covert_channel */
	if (!proc_create("covert_channel", 0444, capsule_proc_dir,
			 &covert_proc_ops)) {
		pr_err("capsule: failed to create covert_channel proc\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	/* /proc/capsule/userns_policy */
	if (!proc_create("userns_policy", 0644, capsule_proc_dir,
			 &userns_policy_proc_ops)) {
		pr_err("capsule: failed to create userns_policy proc\n");
		ret = -ENOMEM;
		goto err_proc;
	}

	/* Feature 17 – kprobe: __x64_sys_open_by_handle_at */
	ret = register_kprobe(&kp_open_by_handle);
	if (ret) {
		pr_warn("capsule: kprobe open_by_handle_at failed (%d), "
			"continuing\n", ret);
	} else {
		kp_open_by_handle_registered = true;
	}

	/* Feature 17 – kprobe: ptrace_attach */
	ret = register_kprobe(&kp_ptrace_attach);
	if (ret) {
		pr_warn("capsule: kprobe ptrace_attach failed (%d), "
			"continuing\n", ret);
	} else {
		kp_ptrace_attach_registered = true;
	}

	/* Feature 29 – netfilter hook */
	ret = nf_register_net_hook(&init_net, &xns_nf_ops);
	if (ret) {
		pr_err("capsule: netfilter hook registration failed (%d)\n",
		       ret);
		goto err_probes;
	}
	nf_hook_registered = true;

	/* Feature 41 – kprobe: cgroup_attach_task */
	ret = register_kprobe(&kp_cgroup_attach);
	if (ret) {
		pr_warn("capsule: kprobe cgroup_attach_task failed (%d), "
			"continuing\n", ret);
	} else {
		kp_cgroup_attach_registered = true;
	}

	/* Feature 42 – kprobe: create_new_namespaces */
	ret = register_kprobe(&kp_create_ns);
	if (ret) {
		pr_warn("capsule: kprobe create_new_namespaces failed (%d), "
			"continuing\n", ret);
	} else {
		kp_create_ns_registered = true;
	}

	/* Feature 42 – kprobe: cap_capable */
	ret = register_kprobe(&kp_cap_capable);
	if (ret) {
		pr_warn("capsule: kprobe cap_capable failed (%d), "
			"continuing\n", ret);
	} else {
		kp_cap_capable_registered = true;
	}

	/* Feature 43 – kprobe: vmpressure_notify (optional) */
	ret = register_kprobe(&kp_vmpressure);
	if (ret) {
		pr_warn("capsule: kprobe vmpressure_notify failed (%d) — "
			"covert channel detection degraded\n", ret);
	} else {
		kp_vmpressure_registered = true;
	}

	/* Feature 44 – kprobe: copy_process */
	ret = register_kprobe(&kp_copy_process);
	if (ret) {
		pr_warn("capsule: kprobe copy_process failed (%d), "
			"continuing\n", ret);
	} else {
		kp_copy_process_registered = true;
	}

	pr_info("capsule: loaded successfully\n");
	return 0;

err_probes:
	capsule_cleanup_probes();
err_proc:
	remove_proc_subtree("capsule", NULL);
	capsule_free_lists();
	return ret;
}

static void __exit capsule_exit(void)
{
	pr_info("capsule: unloading\n");

	capsule_cleanup_probes();

	if (nf_hook_registered)
		nf_unregister_net_hook(&init_net, &xns_nf_ops);

	remove_proc_subtree("capsule", NULL);
	capsule_free_lists();

	pr_info("capsule: unloaded\n");
}

module_init(capsule_init);
module_exit(capsule_exit);
