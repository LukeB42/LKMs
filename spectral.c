// SPDX-License-Identifier: MIT-Modern-Variant
/*
 * spectral.c - Network traffic analysis and covert channel detection
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_arp.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/icmp.h>
#include <linux/if_arp.h>
#include <net/arp.h>
#include <linux/skbuff.h>
#include <linux/hashtable.h>
#include <linux/spinlock.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/atomic.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <net/fib_notifier.h>
#include <net/ip_fib.h>
#include <linux/notifier.h>
#include <linux/etherdevice.h>

MODULE_LICENSE("MIT");
MODULE_VERSION("0.0.1");
MODULE_AUTHOR("Float64");
MODULE_DESCRIPTION("Network traffic analysis and covert channel detection");

/* ============================================================
 * Shared proc directory
 * ============================================================ */
static struct proc_dir_entry *proc_dir;

/* ============================================================
 * Helper: integer log2 approximation
 * ============================================================ */
static inline u32 ilog2_approx(u32 x)
{
	return x ? 31 - __builtin_clz(x) : 0;
}

/*
 * Shannon entropy of a byte buffer.
 * Returns value 0..800 representing 0.0..8.0 bits/byte (multiplied by 100).
 */
static u32 compute_entropy(const u8 *data, u32 len)
{
	u32 freq[256];
	u32 i, entropy_fixed = 0;

	if (!data || len == 0)
		return 0;

	memset(freq, 0, sizeof(freq));
	for (i = 0; i < len; i++)
		freq[data[i]]++;

	/*
	 * Compute -sum(p * log2(p)) in fixed point.
	 * We represent p as freq[i] * 1000 / len (probability * 1000).
	 * log2(p) ~= log2(freq[i]) - log2(len), scaled.
	 * We use integer approximation: entropy_fixed accumulates in units of
	 * (bits/byte * 100).
	 *
	 * entropy = -sum_{i} (c/n) * log2(c/n)
	 *         = log2(n) - (1/n)*sum_{i} c * log2(c)    (natural form)
	 *
	 * Scaled by 100 and using ilog2_approx (floor log2):
	 */
	{
		u32 log2_len = ilog2_approx(len);
		u64 sum_c_log2c = 0;

		for (i = 0; i < 256; i++) {
			if (freq[i] == 0)
				continue;
			sum_c_log2c += (u64)freq[i] * ilog2_approx(freq[i]);
		}

		/*
		 * entropy_bits_x100 = (log2(len) - sum_c_log2c/len) * 100
		 * We keep it non-negative.
		 */
		if ((u64)log2_len * len >= sum_c_log2c) {
			u64 diff = (u64)log2_len * len - sum_c_log2c;
			/* diff / len gives bits; multiply by 100 */
			entropy_fixed = (u32)((diff * 100) / len);
		} else {
			entropy_fixed = 0;
		}

		/* Clamp to 800 */
		if (entropy_fixed > 800)
			entropy_fixed = 800;
	}

	return entropy_fixed;
}

/* ============================================================
 * Feature 1: Passive OS Fingerprinter
 * ============================================================ */

struct os_fp_entry {
	struct hlist_node node;
	__be32 saddr;
	u8  ttl;
	u16 window;
	u8  opts[16];
	u8  opt_count;
	char os_guess[32];
	u32 key;
};

#define OS_FP_BITS 10
static DECLARE_HASHTABLE(os_fp_table, OS_FP_BITS);
static DEFINE_SPINLOCK(os_fp_lock);

static const char *guess_os(u8 ttl, u16 window, const u8 *opts, u8 opt_count)
{
	int has_mss = 0, has_sack = 0, has_ts = 0;
	int i;

	for (i = 0; i < opt_count; i++) {
		if (opts[i] == TCPOPT_MSS)
			has_mss = 1;
		else if (opts[i] == TCPOPT_SACK_PERM)
			has_sack = 1;
		else if (opts[i] == TCPOPT_TIMESTAMP)
			has_ts = 1;
	}

	if (ttl >= 60 && ttl <= 65) {
		if (has_mss && has_sack && has_ts)
			return "Linux";
		if (has_ts && !has_sack)
			return "FreeBSD";
		return "Unix-like";
	}
	if (ttl >= 120 && ttl <= 130)
		return "Windows";
	if (ttl >= 250)
		return "Cisco/Network";

	return "Unknown";
}

static void os_fp_process(const struct iphdr *iph, const struct tcphdr *th)
{
	struct os_fp_entry *e;
	u32 key;
	u8 opts[16];
	u8 opt_count = 0;
	const u8 *opt_ptr, *opt_end;
	bool found = false;

	/* Parse TCP options */
	opt_ptr = (const u8 *)th + sizeof(*th);
	opt_end = (const u8 *)th + th->doff * 4;

	while (opt_ptr < opt_end && opt_count < 16) {
		u8 kind = *opt_ptr;

		if (kind == TCPOPT_EOL)
			break;
		opts[opt_count++] = kind;
		if (kind == TCPOPT_NOP) {
			opt_ptr++;
			continue;
		}
		if (opt_ptr + 1 >= opt_end)
			break;
		u8 len = opt_ptr[1];
		if (len < 2)
			break;
		opt_ptr += len;
	}

	key = (__force u32)iph->saddr;

	spin_lock_bh(&os_fp_lock);
	hash_for_each_possible(os_fp_table, e, node, key) {
		if (e->saddr == iph->saddr) {
			e->ttl    = iph->ttl;
			e->window = ntohs(th->window);
			e->opt_count = opt_count;
			memcpy(e->opts, opts, opt_count);
			strncpy(e->os_guess,
				guess_os(iph->ttl, ntohs(th->window),
					 opts, opt_count),
				sizeof(e->os_guess) - 1);
			found = true;
			break;
		}
	}
	spin_unlock_bh(&os_fp_lock);

	if (!found) {
		e = kmalloc(sizeof(*e), GFP_ATOMIC);
		if (!e)
			return;
		e->saddr     = iph->saddr;
		e->ttl       = iph->ttl;
		e->window    = ntohs(th->window);
		e->opt_count = opt_count;
		memcpy(e->opts, opts, opt_count);
		e->key       = key;
		strncpy(e->os_guess,
			guess_os(iph->ttl, ntohs(th->window), opts, opt_count),
			sizeof(e->os_guess) - 1);
		e->os_guess[sizeof(e->os_guess) - 1] = '\0';

		spin_lock_bh(&os_fp_lock);
		hash_add(os_fp_table, &e->node, key);
		spin_unlock_bh(&os_fp_lock);
	}
}

static int os_fp_show(struct seq_file *m, void *v)
{
	struct os_fp_entry *e;
	int bkt;

	seq_printf(m, "%-16s %-5s %-7s %-32s Options\n",
		   "SrcIP", "TTL", "Window", "OS_Guess");

	spin_lock_bh(&os_fp_lock);
	hash_for_each(os_fp_table, bkt, e, node) {
		int i;
		seq_printf(m, "%-16pI4 %-5u %-7u %-32s",
			   &e->saddr, e->ttl, e->window, e->os_guess);
		for (i = 0; i < e->opt_count; i++)
			seq_printf(m, "%u ", e->opts[i]);
		seq_putc(m, '\n');
	}
	spin_unlock_bh(&os_fp_lock);
	return 0;
}

static int os_fp_open(struct inode *inode, struct file *file)
{
	return single_open(file, os_fp_show, NULL);
}

static const struct proc_ops os_fp_proc_ops = {
	.proc_open    = os_fp_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* ============================================================
 * Feature 2: ICMP Covert Channel Detector
 * ============================================================ */

struct icmp_stats_entry {
	struct hlist_node node;
	__be32 saddr;
	u32 pkt_count;
	u64 total_bytes;
	u32 entropy_sum;
	u32 entropy_count;
	/*
	 * size_hist buckets:
	 *  0:   0-7
	 *  1:   8-15
	 *  2:   16-31
	 *  3:   32-63
	 *  4:   64-127
	 *  5:   128-255
	 *  6:   256-511
	 *  7:   512-1023
	 *  8:   1024+
	 *  9-15: reserved
	 */
	u32 size_hist[16];
	u32 key;
};

#define ICMP_BITS 10
static DECLARE_HASHTABLE(icmp_table, ICMP_BITS);
static DEFINE_SPINLOCK(icmp_lock);

static int icmp_size_bucket(u32 size)
{
	if (size < 8)   return 0;
	if (size < 16)  return 1;
	if (size < 32)  return 2;
	if (size < 64)  return 3;
	if (size < 128) return 4;
	if (size < 256) return 5;
	if (size < 512) return 6;
	if (size < 1024) return 7;
	return 8;
}

/*
 * Integer square root (floor).
 */
static u32 isqrt32(u32 n)
{
	u32 x = n, y = 0, bit;

	if (n == 0)
		return 0;
	for (bit = 1u << 30; bit > n; bit >>= 2)
		;
	for (; bit; bit >>= 2) {
		if (x >= y + bit) {
			x -= y + bit;
			y = (y >> 1) + bit;
		} else {
			y >>= 1;
		}
	}
	return y;
}

static void icmp_check_alert(struct icmp_stats_entry *e)
{
	u32 entropy_avg;
	/* Check entropy */
	if (e->entropy_count > 0) {
		entropy_avg = e->entropy_sum / e->entropy_count;
		if (entropy_avg > 720) {
			pr_warn_ratelimited(
				"spectral: ICMP covert channel suspected from %pI4 "
				"(avg entropy=%u.%02u bits/byte, pkts=%u)\n",
				&e->saddr,
				entropy_avg / 100, entropy_avg % 100,
				e->pkt_count);
		}
	}

	/* Check size distribution std_dev after 10+ packets */
	if (e->pkt_count >= 10) {
		u64 mean_sq = 0, sq_mean = 0;
		u32 n = 0, i;
		u32 total = 0;

		/* compute mean of size_hist bucket indices */
		for (i = 0; i < 9; i++)
			total += e->size_hist[i];

		if (total == 0)
			return;

		for (i = 0; i < 9; i++) {
			mean_sq += (u64)e->size_hist[i] * i * i;
			sq_mean += (u64)e->size_hist[i] * i;
			n += e->size_hist[i];
		}

		if (n > 0) {
			u64 mean_val = sq_mean / n;
			u64 var_num  = mean_sq * n - sq_mean * sq_mean;
			u32 std_dev;

			if (var_num > 0 && n > 0)
				std_dev = isqrt32((u32)(var_num / ((u64)n * n)));
			else
				std_dev = 0;

			if (std_dev < 2) {
				pr_warn_ratelimited(
					"spectral: ICMP size anomaly from %pI4 "
					"(std_dev=%u, pkts=%u)\n",
					&e->saddr, std_dev, e->pkt_count);
			}
		}
	}
}

static void icmp_process(const struct iphdr *iph, const struct icmphdr *ich,
			 const struct sk_buff *skb)
{
	struct icmp_stats_entry *e;
	u32 key = (__force u32)iph->saddr;
	u32 hdr_offset = (u32)((u8 *)ich - (u8 *)iph);
	u32 payload_len;
	const u8 *payload;
	u32 entropy;
	int bucket;
	bool found = false;

	/* ICMP payload = bytes after icmphdr */
	if (hdr_offset + sizeof(*ich) > skb->len)
		return;
	payload_len = skb->len - hdr_offset - sizeof(*ich);
	payload     = (const u8 *)ich + sizeof(*ich);

	entropy = compute_entropy(payload, payload_len);
	bucket  = icmp_size_bucket(payload_len);

	spin_lock_bh(&icmp_lock);
	hash_for_each_possible(icmp_table, e, node, key) {
		if (e->saddr == iph->saddr) {
			e->pkt_count++;
			e->total_bytes += payload_len;
			e->entropy_sum += entropy;
			e->entropy_count++;
			if (bucket < 16)
				e->size_hist[bucket]++;
			icmp_check_alert(e);
			found = true;
			break;
		}
	}
	spin_unlock_bh(&icmp_lock);

	if (!found) {
		e = kmalloc(sizeof(*e), GFP_ATOMIC);
		if (!e)
			return;
		memset(e, 0, sizeof(*e));
		e->saddr        = iph->saddr;
		e->key          = key;
		e->pkt_count    = 1;
		e->total_bytes  = payload_len;
		e->entropy_sum  = entropy;
		e->entropy_count = 1;
		if (bucket < 16)
			e->size_hist[bucket] = 1;

		spin_lock_bh(&icmp_lock);
		hash_add(icmp_table, &e->node, key);
		spin_unlock_bh(&icmp_lock);
	}
}

static int icmp_show(struct seq_file *m, void *v)
{
	struct icmp_stats_entry *e;
	int bkt;

	seq_printf(m, "%-16s %-8s %-12s %-10s %-10s SizeHistogram\n",
		   "SrcIP", "Packets", "TotalBytes", "EntropySum", "EntCount");

	spin_lock_bh(&icmp_lock);
	hash_for_each(icmp_table, bkt, e, node) {
		int i;
		u32 avg = e->entropy_count ? e->entropy_sum / e->entropy_count : 0;

		seq_printf(m, "%-16pI4 %-8u %-12llu entropy_avg=%u.%02u ",
			   &e->saddr, e->pkt_count, e->total_bytes,
			   avg / 100, avg % 100);
		for (i = 0; i < 9; i++)
			seq_printf(m, "%u ", e->size_hist[i]);
		seq_putc(m, '\n');
	}
	spin_unlock_bh(&icmp_lock);
	return 0;
}

static int icmp_open(struct inode *inode, struct file *file)
{
	return single_open(file, icmp_show, NULL);
}

static const struct proc_ops icmp_proc_ops = {
	.proc_open    = icmp_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* ============================================================
 * Feature 3: ARP Poisoning Detector
 * ============================================================ */

struct arp_entry {
	struct hlist_node  node;
	__be32             ip;
	u8                 mac[ETH_ALEN];
	unsigned long      last_change;
	u32                change_count;
	unsigned long      last_alert_jiffies;
	u32                key;
};

static atomic_t arp_violations = ATOMIC_INIT(0);

#define ARP_BITS 10
static DECLARE_HASHTABLE(arp_table_ht, ARP_BITS);
static DEFINE_SPINLOCK(arp_lock);

static void arp_process(const struct sk_buff *skb)
{
	struct arphdr *arp;
	unsigned char *ptr;
	u8  sender_mac[ETH_ALEN];
	__be32 sender_ip;
	struct arp_entry *e;
	u32 key;
	bool found = false;

	arp = arp_hdr(skb);
	if (!arp)
		return;
	if (arp->ar_op != htons(ARPOP_REPLY))
		return;
	if (arp->ar_hrd != htons(ARPHRD_ETHER))
		return;
	if (arp->ar_pro != htons(ETH_P_IP))
		return;
	if (arp->ar_hln != ETH_ALEN || arp->ar_pln != 4)
		return;

	ptr = (unsigned char *)(arp + 1);
	/* sender hardware address */
	memcpy(sender_mac, ptr, ETH_ALEN);
	ptr += ETH_ALEN;
	/* sender protocol address */
	memcpy(&sender_ip, ptr, 4);

	key = (__force u32)sender_ip;

	spin_lock_bh(&arp_lock);
	hash_for_each_possible(arp_table_ht, e, node, key) {
		if (e->ip == sender_ip) {
			if (memcmp(e->mac, sender_mac, ETH_ALEN) != 0) {
				/* MAC changed */
				unsigned long now = jiffies;
				bool do_alert = time_after(now,
					e->last_alert_jiffies + 6 * HZ);

				e->change_count++;
				atomic_inc(&arp_violations);

				if (do_alert) {
					e->last_alert_jiffies = now;
					pr_warn_ratelimited(
						"spectral: ARP poisoning? IP %pI4 "
						"changed MAC %pM -> %pM (changes=%u)\n",
						&sender_ip,
						e->mac, sender_mac,
						e->change_count);
				}
				memcpy(e->mac, sender_mac, ETH_ALEN);
				e->last_change = now;
			}
			found = true;
			break;
		}
	}
	spin_unlock_bh(&arp_lock);

	if (!found) {
		e = kmalloc(sizeof(*e), GFP_ATOMIC);
		if (!e)
			return;
		memset(e, 0, sizeof(*e));
		e->ip          = sender_ip;
		e->key         = key;
		e->last_change = jiffies;
		memcpy(e->mac, sender_mac, ETH_ALEN);

		spin_lock_bh(&arp_lock);
		hash_add(arp_table_ht, &e->node, key);
		spin_unlock_bh(&arp_lock);
	}
}

static int arp_show(struct seq_file *m, void *v)
{
	struct arp_entry *e;
	int bkt;

	seq_printf(m, "Total ARP violations: %d\n\n",
		   atomic_read(&arp_violations));
	seq_printf(m, "%-16s %-20s %-8s\n", "IP", "MAC", "Changes");

	spin_lock_bh(&arp_lock);
	hash_for_each(arp_table_ht, bkt, e, node) {
		seq_printf(m, "%-16pI4 %-20pM %-8u\n",
			   &e->ip, e->mac, e->change_count);
	}
	spin_unlock_bh(&arp_lock);
	return 0;
}

static int arp_open(struct inode *inode, struct file *file)
{
	return single_open(file, arp_show, NULL);
}

static const struct proc_ops arp_proc_ops = {
	.proc_open    = arp_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* ============================================================
 * Feature 4: TCP Steganography Detector
 * ============================================================ */

struct tcp_steg_entry {
	struct hlist_node node;
	__be32 saddr;
	u32 isn_buf[20];
	int isn_count;
	u32 flags_suspicious;
	u32 key;
};

#define TCP_STEG_BITS 10
static DECLARE_HASHTABLE(tcp_steg_table, TCP_STEG_BITS);
static DEFINE_SPINLOCK(tcp_steg_lock);

/*
 * Chi-squared uniformity test over high bytes of ISNs.
 * We divide ISN high-bytes (bits 24-31, i.e. top 8 bits) into 4 buckets.
 * Returns chi_sq * 100 (fixed point).
 */
static u32 isn_chi_sq(const u32 *isns, int count)
{
	u32 buckets[4] = {0, 0, 0, 0};
	int i;
	u32 expected;
	u64 chi_sq_100 = 0;

	if (count < 4)
		return 0;

	for (i = 0; i < count; i++) {
		u8 high = (u8)(isns[i] >> 24);
		buckets[high >> 6]++;  /* 4 buckets: 0-63, 64-127, 128-191, 192-255 */
	}

	expected = (u32)count / 4; /* expected per bucket */
	if (expected == 0)
		return 0;

	for (i = 0; i < 4; i++) {
		s32 diff = (s32)buckets[i] - (s32)expected;
		chi_sq_100 += (u64)((s64)diff * diff) * 100 / expected;
	}

	return (u32)(chi_sq_100 > 0xFFFFFFFF ? 0xFFFFFFFF : chi_sq_100);
}

static void tcp_steg_process(const struct iphdr *iph, const struct tcphdr *th)
{
	struct tcp_steg_entry *e;
	u32 key = (__force u32)iph->saddr;
	bool found = false;
	bool reserved_nonzero  = (th->res1 != 0);
	bool urgptr_abuse      = (th->urg_ptr != 0 && !th->urg);

	if (reserved_nonzero)
		pr_warn_ratelimited(
			"spectral: TCP reserved bits set from %pI4 (res1=%u)\n",
			&iph->saddr, th->res1);
	if (urgptr_abuse)
		pr_warn_ratelimited(
			"spectral: TCP urgent pointer abuse from %pI4 "
			"(urg_ptr=%u urg=0)\n",
			&iph->saddr, ntohs(th->urg_ptr));

	spin_lock_bh(&tcp_steg_lock);
	hash_for_each_possible(tcp_steg_table, e, node, key) {
		if (e->saddr == iph->saddr) {
			if (reserved_nonzero || urgptr_abuse)
				e->flags_suspicious++;

			if (th->syn && !th->ack) {
				int idx = e->isn_count % 20;
				e->isn_buf[idx] = ntohl(th->seq);
				e->isn_count++;

				if (e->isn_count >= 20) {
					u32 chi = isn_chi_sq(e->isn_buf, 20);
					/* chi is chi_sq * 100; threshold 30.0 => 3000 */
					if (chi > 3000) {
						pr_warn_ratelimited(
							"spectral: TCP ISN non-uniform from %pI4 "
							"(chi_sq=%u.%02u, pkts=%d)\n",
							&iph->saddr,
							chi / 100, chi % 100,
							e->isn_count);
						e->flags_suspicious++;
					}
				}
			}
			found = true;
			break;
		}
	}
	spin_unlock_bh(&tcp_steg_lock);

	if (!found) {
		e = kmalloc(sizeof(*e), GFP_ATOMIC);
		if (!e)
			return;
		memset(e, 0, sizeof(*e));
		e->saddr = iph->saddr;
		e->key   = key;

		if (reserved_nonzero || urgptr_abuse)
			e->flags_suspicious = 1;

		if (th->syn && !th->ack) {
			e->isn_buf[0] = ntohl(th->seq);
			e->isn_count  = 1;
		}

		spin_lock_bh(&tcp_steg_lock);
		hash_add(tcp_steg_table, &e->node, key);
		spin_unlock_bh(&tcp_steg_lock);
	}
}

static int tcp_steg_show(struct seq_file *m, void *v)
{
	struct tcp_steg_entry *e;
	int bkt;

	seq_printf(m, "%-16s %-10s %-10s\n",
		   "SrcIP", "ISN_Count", "Suspicious");

	spin_lock_bh(&tcp_steg_lock);
	hash_for_each(tcp_steg_table, bkt, e, node) {
		u32 chi = 0;

		if (e->isn_count >= 20)
			chi = isn_chi_sq(e->isn_buf, 20);

		seq_printf(m, "%-16pI4 %-10d %-10u chi_sq=%u.%02u\n",
			   &e->saddr,
			   e->isn_count,
			   e->flags_suspicious,
			   chi / 100, chi % 100);
	}
	spin_unlock_bh(&tcp_steg_lock);
	return 0;
}

static int tcp_steg_open(struct inode *inode, struct file *file)
{
	return single_open(file, tcp_steg_show, NULL);
}

static const struct proc_ops tcp_steg_proc_ops = {
	.proc_open    = tcp_steg_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* ============================================================
 * Feature 5: Network Covert Timing Channel Detector
 * ============================================================ */

#define TIMING_BUF_SZ 64

struct timing_entry {
	struct hlist_node node;
	u32  key;
	u64  timestamps[TIMING_BUF_SZ];
	int  ts_count;
	int  ts_head;
	u32  alert_count;
};

#define TIMING_BITS 10
static DECLARE_HASHTABLE(timing_table, TIMING_BITS);
static DEFINE_SPINLOCK(timing_lock);

static void timing_analyze(struct timing_entry *e)
{
	u64 deltas[TIMING_BUF_SZ - 1];
	int n = TIMING_BUF_SZ - 1;
	u64 mean = 0, variance = 0;
	int i;

	/* Reconstruct ordered timestamps from circular buffer */
	for (i = 0; i < n; i++) {
		int cur  = (e->ts_head - TIMING_BUF_SZ + 1 + i) & (TIMING_BUF_SZ - 1);
		int next = (cur + 1) & (TIMING_BUF_SZ - 1);
		u64 t0   = e->timestamps[cur];
		u64 t1   = e->timestamps[next];

		if (t1 >= t0)
			deltas[i] = t1 - t0;
		else
			deltas[i] = 0;
	}

	for (i = 0; i < n; i++)
		mean += deltas[i];
	mean /= n;

	for (i = 0; i < n; i++) {
		s64 d = (s64)(deltas[i] - mean);
		/* Scale down to avoid overflow: work in units of 1000ns */
		u64 ds = (u64)(d < 0 ? -d : d);
		/* Use 64-bit capped accumulation */
		if (ds < 1000000000ULL)
			variance += (ds * ds) / (u64)n;
	}

	/* Alert threshold: variance < 1,000,000 ns^2 (1 ms^2) */
	if (variance < 1000000ULL) {
		e->alert_count++;
		pr_warn_ratelimited(
			"spectral: timing covert channel? key=0x%08x "
			"variance=%llu ns^2 mean=%llu ns (alert #%u)\n",
			e->key, variance, mean, e->alert_count);
	}
}

static void timing_process(const struct iphdr *iph, const struct sk_buff *skb)
{
	struct tcphdr *th = NULL;
	__be16 sport = 0, dport = 0;
	u32 key;
	struct timing_entry *e;
	u64 now = ktime_get_ns();
	bool found = false;

	if (iph->protocol == IPPROTO_TCP) {
		u32 ihl = iph->ihl * 4;
		if (ihl + sizeof(*th) > skb->len)
			goto compute_key;
		th    = (struct tcphdr *)((u8 *)iph + ihl);
		sport = th->source;
		dport = th->dest;
	}

compute_key:
	key = (__force u32)(iph->saddr ^ iph->daddr ^
			    ((__force u32)sport << 16 | (__force u32)dport));

	spin_lock_bh(&timing_lock);
	hash_for_each_possible(timing_table, e, node, key) {
		if (e->key == key) {
			e->timestamps[e->ts_head] = now;
			e->ts_head = (e->ts_head + 1) & (TIMING_BUF_SZ - 1);
			if (e->ts_count < TIMING_BUF_SZ)
				e->ts_count++;
			if (e->ts_count == TIMING_BUF_SZ)
				timing_analyze(e);
			found = true;
			break;
		}
	}
	spin_unlock_bh(&timing_lock);

	if (!found) {
		e = kmalloc(sizeof(*e), GFP_ATOMIC);
		if (!e)
			return;
		memset(e, 0, sizeof(*e));
		e->key              = key;
		e->timestamps[0]    = now;
		e->ts_count         = 1;
		e->ts_head          = 1;

		spin_lock_bh(&timing_lock);
		hash_add(timing_table, &e->node, key);
		spin_unlock_bh(&timing_lock);
	}
}

static int timing_show(struct seq_file *m, void *v)
{
	struct timing_entry *e;
	int bkt;

	seq_printf(m, "%-12s %-8s %-8s\n",
		   "ConnKey", "Samples", "Alerts");

	spin_lock_bh(&timing_lock);
	hash_for_each(timing_table, bkt, e, node) {
		seq_printf(m, "0x%08x   %-8d %-8u\n",
			   e->key, e->ts_count, e->alert_count);
	}
	spin_unlock_bh(&timing_lock);
	return 0;
}

static int timing_open(struct inode *inode, struct file *file)
{
	return single_open(file, timing_show, NULL);
}

static const struct proc_ops timing_proc_ops = {
	.proc_open    = timing_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* ============================================================
 * Feature 6: BGP Route Anomaly Detector
 * ============================================================ */

static atomic_t route_changes_last_10s = ATOMIC_INIT(0);
static unsigned long window_start_jiffies;
static atomic_t bgp_total_add     = ATOMIC_INIT(0);
static atomic_t bgp_total_del     = ATOMIC_INIT(0);
static atomic_t bgp_total_replace = ATOMIC_INIT(0);
static bool bgp_hijack_warned = false;

static int spectral_fib_notifier_call(struct notifier_block *nb,
				      unsigned long event_type, void *arg)
{
	unsigned long now = jiffies;

	/* Reset window counter every 10 seconds */
	if (time_after(now, window_start_jiffies + 10 * HZ)) {
		atomic_set(&route_changes_last_10s, 0);
		window_start_jiffies = now;
		bgp_hijack_warned = false;
	}

	switch (event_type) {
	case FIB_EVENT_ENTRY_ADD:
		atomic_inc(&bgp_total_add);
		atomic_inc(&route_changes_last_10s);
		break;
	case FIB_EVENT_ENTRY_DEL:
		atomic_inc(&bgp_total_del);
		atomic_inc(&route_changes_last_10s);
		break;
	case FIB_EVENT_ENTRY_REPLACE:
		atomic_inc(&bgp_total_replace);
		atomic_inc(&route_changes_last_10s);
		break;
	default:
		return NOTIFY_DONE;
	}

	if (atomic_read(&route_changes_last_10s) > 50 && !bgp_hijack_warned) {
		bgp_hijack_warned = true;
		pr_warn("spectral: potential prefix hijacking detected! "
			"%d route changes in 10s window\n",
			atomic_read(&route_changes_last_10s));
	}

	return NOTIFY_DONE;
}

static struct notifier_block spectral_fib_nb = {
	.notifier_call = spectral_fib_notifier_call,
};

static int bgp_show(struct seq_file *m, void *v)
{
	unsigned long now = jiffies;
	unsigned long elapsed = (now - window_start_jiffies) / HZ;

	seq_printf(m, "Route changes in current 10s window: %d\n",
		   atomic_read(&route_changes_last_10s));
	seq_printf(m, "Window elapsed: %lus\n", elapsed);
	seq_printf(m, "Total ADD:     %d\n", atomic_read(&bgp_total_add));
	seq_printf(m, "Total DEL:     %d\n", atomic_read(&bgp_total_del));
	seq_printf(m, "Total REPLACE: %d\n", atomic_read(&bgp_total_replace));
	return 0;
}

static int bgp_open(struct inode *inode, struct file *file)
{
	return single_open(file, bgp_show, NULL);
}

static const struct proc_ops bgp_proc_ops = {
	.proc_open    = bgp_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* ============================================================
 * Netfilter hooks
 * ============================================================ */

static unsigned int spectral_ipv4_hook(void *priv,
				       struct sk_buff *skb,
				       const struct nf_hook_state *state)
{
	const struct iphdr *iph;

	if (!skb)
		return NF_ACCEPT;

	iph = ip_hdr(skb);
	if (!iph)
		return NF_ACCEPT;

	if (iph->version != 4)
		return NF_ACCEPT;

	if (iph->ihl < 5)
		return NF_ACCEPT;

	/* --- TCP processing --- */
	if (iph->protocol == IPPROTO_TCP) {
		u32 ihl = iph->ihl * 4;
		struct tcphdr *th;

		if (ihl + sizeof(*th) > skb->len)
			goto icmp_check;

		th = (struct tcphdr *)((u8 *)iph + ihl);

		if ((u32)(th->doff * 4) < sizeof(*th))
			goto icmp_check;

		if (ihl + th->doff * 4 > skb->len)
			goto icmp_check;

		/* OS Fingerprinting on SYN */
		if (th->syn && !th->ack)
			os_fp_process(iph, th);

		/* TCP Steganography detection */
		tcp_steg_process(iph, th);

		/* Timing channel */
		timing_process(iph, skb);

		return NF_ACCEPT;
	}

icmp_check:
	/* --- ICMP processing --- */
	if (iph->protocol == IPPROTO_ICMP) {
		u32 ihl = iph->ihl * 4;
		struct icmphdr *ich;

		if (ihl + sizeof(*ich) > skb->len)
			return NF_ACCEPT;

		ich = (struct icmphdr *)((u8 *)iph + ihl);
		icmp_process(iph, ich, skb);

		/* Also track timing for ICMP */
		timing_process(iph, skb);
	}

	return NF_ACCEPT;
}

static unsigned int spectral_arp_hook(void *priv,
				      struct sk_buff *skb,
				      const struct nf_hook_state *state)
{
	if (!skb)
		return NF_ACCEPT;

	arp_process(skb);
	return NF_ACCEPT;
}

static struct nf_hook_ops ipv4_ops[] = {
	{
		.hook      = spectral_ipv4_hook,
		.pf        = NFPROTO_IPV4,
		.hooknum   = NF_INET_PRE_ROUTING,
		.priority  = NF_IP_PRI_FIRST,
	},
};

static struct nf_hook_ops arp_ops[] = {
	{
		.hook      = spectral_arp_hook,
		.pf        = NFPROTO_ARP,
		.hooknum   = NF_ARP_IN,
		.priority  = NF_IP_PRI_FIRST,
	},
};

/* ============================================================
 * Hashtable cleanup helpers
 * ============================================================ */

static void os_fp_cleanup(void)
{
	struct os_fp_entry *e;
	struct hlist_node *tmp;
	int bkt;

	spin_lock_bh(&os_fp_lock);
	hash_for_each_safe(os_fp_table, bkt, tmp, e, node) {
		hash_del(&e->node);
		kfree(e);
	}
	spin_unlock_bh(&os_fp_lock);
}

static void icmp_cleanup(void)
{
	struct icmp_stats_entry *e;
	struct hlist_node *tmp;
	int bkt;

	spin_lock_bh(&icmp_lock);
	hash_for_each_safe(icmp_table, bkt, tmp, e, node) {
		hash_del(&e->node);
		kfree(e);
	}
	spin_unlock_bh(&icmp_lock);
}

static void arp_cleanup(void)
{
	struct arp_entry *e;
	struct hlist_node *tmp;
	int bkt;

	spin_lock_bh(&arp_lock);
	hash_for_each_safe(arp_table_ht, bkt, tmp, e, node) {
		hash_del(&e->node);
		kfree(e);
	}
	spin_unlock_bh(&arp_lock);
}

static void tcp_steg_cleanup(void)
{
	struct tcp_steg_entry *e;
	struct hlist_node *tmp;
	int bkt;

	spin_lock_bh(&tcp_steg_lock);
	hash_for_each_safe(tcp_steg_table, bkt, tmp, e, node) {
		hash_del(&e->node);
		kfree(e);
	}
	spin_unlock_bh(&tcp_steg_lock);
}

static void timing_cleanup(void)
{
	struct timing_entry *e;
	struct hlist_node *tmp;
	int bkt;

	spin_lock_bh(&timing_lock);
	hash_for_each_safe(timing_table, bkt, tmp, e, node) {
		hash_del(&e->node);
		kfree(e);
	}
	spin_unlock_bh(&timing_lock);
}

/* ============================================================
 * Module init / exit
 * ============================================================ */

static int __init spectral_init(void)
{
	int ret;

	/* Init hashtables */
	hash_init(os_fp_table);
	hash_init(icmp_table);
	hash_init(arp_table_ht);
	hash_init(tcp_steg_table);
	hash_init(timing_table);

	/* BGP window */
	window_start_jiffies = jiffies;

	/* Create /proc/spectral directory */
	proc_dir = proc_mkdir("spectral", NULL);
	if (!proc_dir) {
		pr_err("spectral: failed to create /proc/spectral\n");
		return -ENOMEM;
	}

	if (!proc_create("fingerprints", 0444, proc_dir, &os_fp_proc_ops)) {
		pr_err("spectral: failed to create fingerprints proc\n");
		ret = -ENOMEM;
		goto err_proc_dir;
	}

	if (!proc_create("icmp_stats", 0444, proc_dir, &icmp_proc_ops)) {
		pr_err("spectral: failed to create icmp_stats proc\n");
		ret = -ENOMEM;
		goto err_fp;
	}

	if (!proc_create("arp_table", 0444, proc_dir, &arp_proc_ops)) {
		pr_err("spectral: failed to create arp_table proc\n");
		ret = -ENOMEM;
		goto err_icmp;
	}

	if (!proc_create("tcp_steg", 0444, proc_dir, &tcp_steg_proc_ops)) {
		pr_err("spectral: failed to create tcp_steg proc\n");
		ret = -ENOMEM;
		goto err_arp;
	}

	if (!proc_create("timing_channels", 0444, proc_dir, &timing_proc_ops)) {
		pr_err("spectral: failed to create timing_channels proc\n");
		ret = -ENOMEM;
		goto err_tcpsteg;
	}

	if (!proc_create("bgp_anomalies", 0444, proc_dir, &bgp_proc_ops)) {
		pr_err("spectral: failed to create bgp_anomalies proc\n");
		ret = -ENOMEM;
		goto err_timing;
	}

	/* Register netfilter hooks */
	ret = nf_register_net_hooks(&init_net, ipv4_ops, ARRAY_SIZE(ipv4_ops));
	if (ret) {
		pr_err("spectral: failed to register IPv4 hooks: %d\n", ret);
		goto err_bgp;
	}

	ret = nf_register_net_hooks(&init_net, arp_ops, ARRAY_SIZE(arp_ops));
	if (ret) {
		pr_err("spectral: failed to register ARP hooks: %d\n", ret);
		goto err_ipv4_hooks;
	}

	/* Register FIB notifier */
	ret = register_fib_notifier(&init_net, &spectral_fib_nb,
				    NULL, NULL);
	if (ret) {
		pr_err("spectral: failed to register FIB notifier: %d\n", ret);
		goto err_arp_hooks;
	}

	pr_info("spectral: loaded — network covert channel detector active\n");
	return 0;

err_arp_hooks:
	nf_unregister_net_hooks(&init_net, arp_ops, ARRAY_SIZE(arp_ops));
err_ipv4_hooks:
	nf_unregister_net_hooks(&init_net, ipv4_ops, ARRAY_SIZE(ipv4_ops));
err_bgp:
	remove_proc_entry("bgp_anomalies", proc_dir);
err_timing:
	remove_proc_entry("timing_channels", proc_dir);
err_tcpsteg:
	remove_proc_entry("tcp_steg", proc_dir);
err_arp:
	remove_proc_entry("arp_table", proc_dir);
err_icmp:
	remove_proc_entry("icmp_stats", proc_dir);
err_fp:
	remove_proc_entry("fingerprints", proc_dir);
err_proc_dir:
	remove_proc_entry("spectral", NULL);
	return ret;
}

static void __exit spectral_exit(void)
{
	/* Unregister hooks and notifier first */
	unregister_fib_notifier(&init_net, &spectral_fib_nb);
	nf_unregister_net_hooks(&init_net, arp_ops, ARRAY_SIZE(arp_ops));
	nf_unregister_net_hooks(&init_net, ipv4_ops, ARRAY_SIZE(ipv4_ops));

	/* Remove proc entries */
	remove_proc_entry("bgp_anomalies",   proc_dir);
	remove_proc_entry("timing_channels", proc_dir);
	remove_proc_entry("tcp_steg",        proc_dir);
	remove_proc_entry("arp_table",       proc_dir);
	remove_proc_entry("icmp_stats",      proc_dir);
	remove_proc_entry("fingerprints",    proc_dir);
	remove_proc_entry("spectral",        NULL);

	/* Free all hashtable entries */
	os_fp_cleanup();
	icmp_cleanup();
	arp_cleanup();
	tcp_steg_cleanup();
	timing_cleanup();

	pr_info("spectral: unloaded\n");
}

module_init(spectral_init);
module_exit(spectral_exit);
