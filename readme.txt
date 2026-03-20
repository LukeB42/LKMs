Float64 Linux 6.x kernel security suite. Use at own risk.
Float64 2026. MIT License.

fugue.c - unified security runtime for security-sensitive kernel modules
------------------------------------------------------------------------
A. Load-Gate:           Ed25519 signature verification on every .ko before init runs
B. Build Provenance:    Signed ELF note carries compiler/header/git hash; reject
                        modules built outside an approved environment
C. Symbol Firewall:     Per-module declared symbol manifest enforced via kprobes;
                        undeclared kernel API calls are blocked at the call site
D. Text Integrity:      .text pages marked RO after load; periodic SHA-256
                        re-verification; mismatch → module kill or panic
E. Hook Registry:       HMAC-signed ledger of every netfilter/LSM/kprobe/ftrace
                        hook; any unledgered hook change is an immediate alert
F. Audit Log:           Append-only HMAC-chained ring in reserved physical RAM;
                        sealed on suspicious unload; exposed via /dev/fugue_log
G. Unload Guard:        delete_module requires a TPM2-sealed time-limited token
                        delivered via ioctl; root alone is not sufficient
H. Call Isolator:       Cross-module calls traverse a trampoline that checks
                        caller module identity against an allowed-callers manifest
I. Developer Sandbox:   Optional load-mode flag: I/O trapped, network namespaced
                        away, kmalloc red-zoned, quota-limited; graduates to
                        production only with a dual-signed clearance token
J. Canary Injector:     kretprobe every exported function for per-module 64-bit
                        stack canaries; kmalloc/kfree wrapped with guard pages

spectral.c - network traffic analysis & covert channel detection
----------------------------------------------------------------
1.  Passive OS Fingerprinter — inspect inbound TCP/IP stack behavior (window sizes, TTL, option ordering) to silently fingerprint remote hosts, p0f-style but in-kernel with no userspace round-trips.
2.  ICMP Covert Channel Detector — watch for data exfiltration hidden in ICMP echo payloads; flag sessions where payload entropy or size distribution looks like tunneled data rather than legitimate pings.
12. ARP Poisoning Detector — maintain a kernel-resident ARP table baseline and alert on IP-to-MAC mapping changes that match known MITM patterns, with rate-of-change heuristics to cut noise.
22. TCP Steganography Detector — look for data hidden in TCP reserved bits, ISN patterns, timestamp option fields, and urgent pointer abuse; flags sessions that statistically deviate from legitimate stack behavior.
28. Network Covert Timing Channel Detector — analyze inter-packet timing distributions on long-lived connections; statistically separates legitimate jitter from deliberately encoded timing signals.
34. BGP Route Anomaly Detector — hook into the kernel routing table and alert on sudden large-scale route changes consistent with prefix hijacking, before they propagate to traffic.

baffle.c - in-kernel network enforcement, interception & deception
-----------------------------------------------------------------
3.  Kernel-Level Port Knocker — implement port knocking entirely in netfilter; a cryptographically valid knock sequence (HMAC over source IP + timestamp) atomically opens a firewall rule, no userspace daemon required.
5.  Deceptive Network Responder — respond to probes on closed ports with convincing fake banners (SSH, Telnet, Modbus) to waste attacker time and generate high-confidence IOCs.
6.  In-Kernel DNS Interceptor — hook UDP port 53 traffic to enforce a sinklist/allowlist and rewrite responses, entirely below the resolver, so userspace can't trivially bypass it.
11. Per-Process Firewall — netfilter rules keyed on process identity (binary path hash, UID, cgroup) rather than just IP/port; stops a compromised service from opening connections its binary has no business making.
30. VPN Kill Switch — drop all non-loopback traffic the moment a designated VPN interface loses carrier, at the netfilter level, before any userspace process can react.

stride.c - syscall monitoring, profiling & dispatch-table hardening
-------------------------------------------------------------------
4.  Syscall Anomaly Detector — per-process syscall sequence baseline built at runtime; alert or kill when a process deviates significantly (e.g. a PDF renderer suddenly calling execve).
14. Seccomp Auto-Profiler — observe a process through its normal operation and emit a minimal seccomp allowlist based on actual syscall usage; removes the tedium of writing profiles by hand.
15. Syscall Table Integrity Monitor — periodically verify that the live syscall table matches expected function pointers; catches rootkits that hook syscalls after the module loads, even ones that try to hide themselves from /proc/modules.
20. Randomized Syscall Numbering — shuffle the syscall dispatch table at boot time and patch the VDSO accordingly; shellcode that hardcodes execve=59 calls the wrong thing, breaking a broad class of generic exploits without touching userspace.

dendrite.c - process memory, lineage, swap & credential integrity
-----------------------------------------------------------------
7.  Process Memory Canary Injector — insert secret canary pages into process address spaces and watch for reads/writes via userfaultfd or page table manipulation; catches shellcode groping around in memory.
18. Encrypted Swap Enforcer — intercept page eviction and refuse to write any page to swap unless a valid dm-crypt target is backing it; useful when you can't trust the host's swap configuration.
19. Process Lineage Recorder — maintain a kernel-resident fork/exec tree with timestamps, binary hashes, and argv snapshots; gives you a ground-truth provenance graph that userspace (including a compromised shell) cannot tamper with.
32. Live Memory Forensics Exporter — expose a read-only consistent snapshot of a target process's memory through a device file, usable by forensic tools without ptrace and without the target knowing.
35. Kernel Heap Spray Detector — instrument the slab allocator to recognize patterns consistent with heap spray: rapid allocation of many same-size objects with identical high-entropy content.
37. Credential Scrubber — zero out process credentials, environment, and argv pages immediately on exit so they can't be read from freed-but-not-yet-reclaimed memory by a racing process.
40. Kernel Credential Confusion Detector — watch for UID/GID transitions that don't go through the normal setuid/setresuid path, which is a reliable indicator of a privilege escalation exploit mid-flight.

lattice.c - filesystem integrity, auditing, deception & exfiltration detection
-------------------------------------------------------------------------------
8.  Filesystem Integrity Monitor — inotify/fanotify on steroids: track cryptographic hashes of watched files entirely in kernel, alert on modifications without any polling from userspace (kernel-resident Tripwire).
9.  Exfiltration Correlator — cross-references filesystem read events with outbound network connections in the same process; if a process reads /etc/shadow and opens a socket within N milliseconds, that is a high-confidence alert regardless of what the process claims to be.
10. Encrypted Overlay Filesystem with Network-Fetched Keys — a kernel overlay that keeps files encrypted at rest but retrieves per-file decryption keys from a remote KMS over a pinned TLS connection; keys are never written to disk and are evicted from memory on umount.
13. Ransomware Behavior Detector — watch for mass sequential write-then-rename patterns on the VFS layer; a process rewriting hundreds of files with high-entropy content in a short window gets suspended and flagged before it finishes.
16. Honeypot Filesystem — a fake VFS mount that looks like a real directory tree but logs every operation (open, stat, read, write, readdir) with full process lineage; anything that touches it is immediately suspicious.
33. Filesystem Slack Space Scanner — scan block device slack space (bytes between EOF and block boundary) for hidden data; mounts as a read-only overlay that makes slack space directly inspectable.
39. Container Write Auditor — sit beneath an overlay filesystem and record every write, rename, and delete a container makes to its upper layer, giving you a precise diff of what the container changed on disk, correlated with network activity during that window.

capsule.c - container escape detection & namespace isolation enforcement
-----------------------------------------------------------------------
17. Container Escape Detector — monitor for namespace boundary violations: a process attempting to access host-namespace resources (PIDs, network interfaces, mounts) it shouldn't be able to see.
29. Cross-Namespace Traffic Auditor — log all packets that traverse network namespace boundaries with full process context on both sides; essential visibility gap in containerized environments.
41. cgroup Escape Detector — monitor for processes attempting to write to cgroup hierarchy files outside their own subtree, or trying to move themselves into a less-restricted cgroup; a classic container breakout prerequisite.
42. Namespace Ancestry Enforcer — track the full namespace lineage of every process and enforce that children can never acquire capabilities exceeding their parent namespace's grants, closing gaps left by misconfigured clone() flags.
43. cgroup Memory Pressure Covert Channel Blocker — detect when a container is deliberately triggering memory pressure events to signal a process in a neighboring container; cross-cgroup timing oracle prevention.
44. Privileged Container Hardener — intercept clone() and unshare() calls requesting new user namespaces and enforce a policy (allowlist of permitted namespace combinations); stops the most common "rootless but not really" escalation paths.

torus.c - cgroup resource integrity & container policy drift auditing
---------------------------------------------------------------------
45. cgroup CPU Throttle Integrity Monitor — watch for containers manipulating their own CPU quota files to burst above allocated shares; detects noisy-neighbor abuse and resource limit tampering in real time.
46. Seccomp Profile Inheritance Enforcer — guarantee that child processes spawned inside a container inherit at least as restrictive a seccomp profile as their parent; prevents a compromised entrypoint from spawning an unconstrained child.
47. Device Cgroup Bypass Detector — sit beneath the device cgroup controller and alert when a process accesses a device node through a path not covered by its devices.list; catches bind-mount tricks that slip past the controller.
48. Overlay Filesystem Mount Auditor — log every mount() call that sets up an overlayfs inside a container, including the full upper/lower/work paths; containers creating nested overlays are a strong indicator of layer manipulation attacks.
49. PID Namespace Exhaustion Monitor — track PID namespace allocation rates per cgroup and throttle containers that are fork-bombing; stops both DoS attacks and the fork-spray technique used to win certain race condition exploits.
50. Capabilities Drift Detector — take a snapshot of every container's effective capability set at start time and continuously verify it hasn't grown; any capability appearing in a running container that wasn't in its initial set is an immediate alert.

phonon.c - hardware side-channel detection & CPU topology isolation
-------------------------------------------------------------------
26. PMU Side-Channel Detector — use hardware performance counters to watch for anomalous LLC miss rates and branch patterns that correlate with Spectre-style probing in neighboring processes.
36. NUMA Isolation Enforcer — pin sensitive processes to specific NUMA nodes and restrict cross-node memory access to mitigate cross-tenant side channels on multi-socket or cloud hosts.
38. Spectre Mitigation Integrity Checker — verify at runtime that IBRS, STIBP, SSBD and related mitigations are still active and haven't been disabled by a privileged attacker post-boot.

quorum.c - system-wide trust: modules, binaries, devices, time & entropy
------------------------------------------------------------------------
21. eBPF Program Auditor — intercept all eBPF program loads, verify they come from authorized binaries, and log the full bytecode; eBPF is increasingly abused by rootkits and this is the layer to catch it.
23. USB Device Enforcer — allowlist USB devices by vendor/product/serial at the kernel level before userspace sees them; anything not on the list gets immediately unbound and logged.
24. NTP Spoofing Detector — monitor for sudden large time adjustments and cross-reference against multiple sources; time manipulation is a prerequisite for cert bypass and log erasure attacks.
25. Binary Execution Integrity Checker — hook execve and verify an Ed25519 signature on every ELF before it runs; unsigned or tampered binaries are blocked before a single instruction executes.
27. Kernel Module Allowlist Enforcer — maintain a signed allowlist of permitted modules; any insmod for an unknown or tampered module is rejected at load time, even by root.
31. Entropy Pool Depletion Monitor — watch for processes hammering /dev/random in ways consistent with entropy exhaustion attacks against key generation; throttle and alert.
