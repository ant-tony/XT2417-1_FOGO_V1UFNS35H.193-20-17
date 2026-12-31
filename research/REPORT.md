# CVE-2026-98499 + CVE-2026-99491 on Motorola `fogo` 5.4.295

## Publication status

This is a laboratory record of a **partial, non-persistent port**, first
published after the test phone was lost and then updated after it was recovered
and its bootloader unlocked. It deliberately includes failed attempts and an
operational incident. No claim of persistent root is made.

Target:

- Motorola Moto G 5G (2024), codename `fogo`
- Android 15 / SDK 35, build `V1UFNS35H.193-20-17`
- kernel `5.4.295-moto-17290-gc9355f04a895`, arm64, 8 CPUs, 4 KiB pages
- starting domain: ADB `shell`, uid 2000, `u:r:shell:s0`, SELinux Enforcing

The phone was initially lost after the two missed AVC grant attempts recorded
in section 6. On 2026-12-30 it was recovered, wiped, and its bootloader was
unlocked using a key from Motorola. A fresh, settled boot then allowed the
unambiguous AVC cache grant described in section 11 to succeed. The phone
remained bootloader-unlocked and SELinux was restored to Enforcing immediately
after the grant.

## Result at a glance

| Stage | Result | Evidence |
|---|---|---|
| CVE-2026-98499 KASLR read via forged wacom ToolSerial array | **Worked** on repeated boots | `evidence/logs/leak-only-*.txt` |
| Per-CPU kmem trace to identify a post-exec `cred` and LSM blob | **Worked** after enlarging the 7 KiB default trace ring | `trace-only-*.txt` |
| Synthetic touch/pad pair and pad-to-touch switch delivery | **Worked** | `pad-path-run1.txt` |
| Free touch `input_dev`, reclaim it with 1664-byte skb payload | **Worked with the upstream all-CPU sweep** | raw trace under `evidence/kmem-traces/` |
| One controlled 8-byte write changes child `euid` 2000→0 | **Worked** on a clean boot | `single-shot-cleanboot-run.txt` |
| `setresuid(0,0,0)` on the temporary child | **Worked**; uid/euid/suid/fsuid became 0 | `root-probe-run1.txt` |
| Set effective then permitted DAC capability bits | **Worked**; valid `CapEff=CapPrm=0xe` | `grant-dac-clean-allcpu-run1.txt` |
| Use those capabilities to read a restricted file | **Denied by SELinux (EACCES)** | `cap-test-run1.txt` |
| Trigger denied `setenforce`, observe AVC allocation | **Worked observationally**; candidate captured | `avc-probe-run1.txt`, `avc-probe-v2-run1.txt` |
| Patch AVC node to allow `setenforce 0` | **First two attempts missed.** On 2026-12-30, after isolating the single write-only allocation, **one write succeeded**; Enforcing restored immediately | `avc-grant-run1/2.txt`, `avc-grant-v2-run1.txt` |
| Persistent root / KernelSU | **Not reached on 5.4** | out of scope of bounded tests |

The phone remained responsive and unprivileged (`uid=2000`) after each bounded
probe, including both initial AVC misses and the final successful grant.
Earlier misses/reboots are recorded below.

## 1. CVE-2026-98499 — KASLR disclosure

The wacom driver's serial-number enforcement copied a per-usage value out of
the report buffer without properly bounding the descriptor's forged usage
array. A synthetic uhid Wacom device using a crafted ToolSerial descriptor
therefore makes the kernel read beyond the report payload and deliver the
32-bit values as `EV_MSC/MSC_SERIAL` on the shell-readable evdev node.

For the 5.4 `uhid_device` layout, the leaked pointer is
`worker.func` at `uhid_device + 0x23f8`, reached through input2 data offsets.
The two dwords are at forged ToolSerial indices **2284 low32** and
**2285 high32**:

```
worker.func = leak(hi)<<32 | leak(lo)
slide       = worker.func - 0xffffffc01154bb34
```

The runtime pointer must produce a 2 MiB-aligned slide. Several independent
runs did:

| Boot/run | leaked `worker.func` | slide |
|---|---:|---:|
| first clean boot | `0xffffffe5a5d4bb34` | `0x2594800000` |
| after first reboot | `0xffffffe890f4bb34` | `0x287fa00000` |
| later boots | varied | 2 MiB aligned |

The leak was reproduced across fresh boots, including after the port's other
changes. Raw examples are in `evidence/logs/`. The uhid worker thunk address
and both indices were checked against the symbolized 5.4 ELF in Ghidra.

## 2. Root cause and controlled-write path

### Dangling pointer

`wacom_wac` shares a `wacom_shared` object between sibling touch and
pen/pad interfaces. Generic HID devices are exposed to userspace through
`/dev/uhid`; creating a Wacom-vendor touch device (product `0x1101`) and pad
device (`0x1102`) with the same physical path makes the driver pair them.

On the touch side, `wacom_allocate_inputs()` allocates three `input_dev`
objects in order: pen, touch, pad. Capability negotiation registers the touch
input and frees the two unused inputs. `wacom_set_shared_values()` stores that
live `touch_input` in `wacom_wac->shared->touch_input`.

Destroying the touch uhid device runs `wacom_remove_shared_data()`, which
clears `shared->touch`/`shared->pen` and drops a kref, but **does not clear
`shared->touch_input`**. The pad device holds its own kref to `shared`, so the
shared struct survives. The touch `input_dev` is devres-managed; release drops
its final reference and frees the kmalloc-2k object while the pad's shared
struct still contains its address.

The exploit-relevant reader is the generic pad event path in
`drivers/hid/wacom_wac.c`, `wacom_wac_pad_event()`. For the vendor usages
`WACOM_HID_WD_MUTE_DEVICE` (`0xff0d0981`) or `WACOM_HID_WD_TOUCHONOFF`
(`0xff0d0454`), it does:

```c
if (wacom_wac->shared->touch_input) {
    ...
    input_report_switch(wacom_wac->shared->touch_input, SW_MUTE_DEVICE, ...);
    input_sync(wacom_wac->shared->touch_input);
}
```

The pad descriptor maps TOUCHONOFF to `SW_MUTE_DEVICE` and delivers a value
that makes the switch report 0. The report is sent after the touch side is
destroyed. This generic path was distinguished from the non-generic
`wacom_intuos_pad()` path that the first notes over-focused on.

Static source inspection also confirmed the device freeing path. The actual
runtime free/reclaim was observed directly in the kmem trace only later; see
section 5.

### Fake `input_dev` and fixed writes

The freed `struct input_dev` is 0x618 bytes and lives in **kmalloc-2k**. An
AF_UNIX `SOCK_STREAM` skb with a 1664-byte data payload at this kernel's
allocation shape occupies the same kmalloc-2k cache:

```
1664-byte payload + SKB_DATA_ALIGN(sizeof(skb_shared_info)) 384 = 2048
```

The socket receive queues hold the payloads in memory while the pad report is
delivered. Spray pairs use large SO_SNDBUF/SO_RCVBUF and 24 pairs in the
reference code.

The payload is a fake `input_dev`. When `wacom_wac_pad_event()` calls
`input_report_switch()` → `input_event()` → `input_handle_event()`, the kernel
reads the fake object's bitmaps and eventually writes a `struct input_value`
to `dev->vals[dev->num_vals++]`. `vals` points at an arbitrary kernel target,
so this gives a fixed 8-byte write with no indirect call:

```
05 00 0e 00 00 00 00 00   = { type=EV_SW(5), code=SW_MUTE_DEVICE(14), value=0 }
```

With `sw[]` left clear instead, the switch event is dropped and a subsequent
`input_sync()` can append an EV_SYN/SYN_REPORT value, giving eight zero bytes.
The bounded experiments mostly used the first switch word.

### Critical 5.4 offsets

The most consequential discovery was an offset bug in our own first port:

| Field | Correct 5.4 offset | Notes |
|---|---:|---|
| `input_dev.evbit` | **0x28 (40)** | `input_event()` tests this before calling `input_handle_event()` |
| `input_dev.keybit` | **0x30 (48)** | Mistakenly used as `evbit` in the first build |
| `input_dev.swbit` | 0xc8 (200) | bit 14 for `SW_MUTE_DEVICE` |
| `input_dev.sw[]` | 0x1d0 (464) | need old state bit set for a 1→0 switch transition |
| `input_dev.num_vals` | 0x5e8 (1512) | `DEV_NUM_VALS` |
| `input_dev.max_vals` | 0x5ec (1516) | set large to avoid flush |
| `input_dev.vals` | 0x5f0 (1520) | controlled destination pointer |
| `sizeof(input_dev)` | 0x618 | kmalloc-2k |

`input_event()` in this build checks the bitmap at `dev+0x28`. Writing the
same bit at `dev+0x30` sets `keybit` and leaves `evbit` zero, so the kernel
returns silently from the wrapper. That produced a benign-looking no-op in
the first single-shot test. Correcting only `DEV_EVBIT` from 48 to 40 made the
next clean-boot attempt change the child's euid to 0. The running kernel was
not replaced; this is simply a field-offset correction in our fake object.

The original notes also corrected `sizeof(task_struct)` from `0xcc0` to
**`0xf80`** after realizing `0xcc0` was a GFP flags constant in
`dup_task_struct`, not a size argument. The current port uses known
`fork_init`/`arch_dup_task_struct` values and direct `cred` fields; the
task_struct size is recorded for completeness, not needed by the bounded
writes.

## 3. Credential discovery and trace handling

Shell is permitted to use tracefs's kmem events here. The exploit writes a
trigger under `events/kmem/rss_stat/trigger` to enable
`kmem:kmem_cache_alloc` and `kmem:kmalloc`, then reads the raw per-CPU trace
pipe. A wait-mode child is spawned: after the parent releases it with a byte,
it re-execs itself and reports a hello value. The allocations during exec are
parsed for the credential and its SELinux LSM blob.

On this device the default per-CPU trace ring was only **7 KiB**. That is
enough for unrelated events but not for the post-exec window; the first
trace-only test saw no matching credential records. The port enlarges
`/sys/kernel/tracing/buffer_size_kb` to 8192 KiB before reset/kick/read, and
restores 7 KiB afterwards. With the larger ring the credential/blob pairs
were observed in the raw trace.

5.4 constants used:

| Item | Value |
|---|---:|
| `sizeof(struct cred)` allocation request | `0xa8` |
| `prepare_creds` allocation return PC, low 21 bits | `0x100f5c` |
| LSM blob allocation site, low 21 bits | `0xa3f60` |
| LSM blob request size accepted | 24–32 bytes (SELinux blob size 24 for this build) |
| `task_struct.cred` / `real_cred` | `0x7f0` / `0x7e8` |
| `cred.suid, sgid, euid, egid, fsuid, fsgid` | `0x0c, 0x10, 0x14, 0x18, 0x1c, 0x20` |

The raw trace parser is included at `tools/parse_kmem_probe.py` and cred parser
is in `source/src/exp.c`. The first trace-only success showed two unique
credential pointers and repeated pair records. Later bounds-checked probing
showed candidate 0 allocated once while candidate 1 repeatedly reused the same
address; candidate 0 was used for the guarded write. The single-shot mode
requires both candidate lists to agree before writing.

## 4. What was achieved on-device

### 4.1 Euid write / oracle

The first successful corrected run on a clean boot produced:

```
[+] worker.func = 0xffffffddba34bb34  slide = 0x1da8e00000
[*] single-shot target cred = 0xffffffab01c46780
[*] single-shot baseline euid=2000
[*] single-shot direct_uaf_write returned 0
[*] single-shot post-write oracle euid=0
[+] SINGLE_SHOT_SUCCESS: child euid 0 after exactly one UAF write
```

The write targeted `cred+0x10`: the low four bytes become `0x000e0005`
(overwriting `sgid`) and the high four bytes zero **euid**. The child's
`geteuid()` is only a side-channel oracle; it returns to uid 2000 when the
temporary process exits. No file or module was installed.

### 4.2 Root-probe (`setresuid`)

After the euid write, the child called `setresuid(0,0,0)` and parsed its own
`/proc/self/status` and `getresuid/getresgid`:

```
setresuid(0,0,0) rc=0 errno=0
uid=0 euid=0 suid=0 fsuid=0
gid=2000 egid=2000 sgid=917509 fsgid=2000
CapInh=0 CapPrm=0 CapEff=0 CapBnd=0x8000c0 CapAmb=0
selinux_enforce=1
```

The odd `sgid=917509` (`0x000e0005`) is the low dword of the fixed EV_SW event
word. This is an inherent side effect of the 8-byte write, not a legitimate
gid. The effective and permitted capability sets were still zero; UID 0 alone
did not grant capabilities. SELinux was enforcing. The phone stayed
responsive and ADB shell remained uid 2000 after the child exited.

### 4.3 Minimal capability increment

Two more fixed writes were used, with a readback after each:

1. `cred+0x36` writes the event word. Its `0x0e` byte lands in the low
   `cap_effective` field at `cred+0x38`, setting bits 1,2,3. Its first two
   bytes also set only out-of-range reserved bits 48/50 in `cap_permitted`.
2. `cred+0x2e` writes the event word two bytes before `cap_permitted`. Its
   `0x0e` byte lands at `cap_permitted+0`, setting permitted bits 1,2,3. The
   leading bytes only touch reserved high bits of `cap_inheritable`.

The valid fields then read:

```
CapInh=0x0005000000000000
CapPrm=0x000500000000000e
CapEff=0x000000000000000e
CapBnd=0x00000000008000c0
CapAmb=0
```

The 5.4 UAPI header ends valid capabilities at `CAP_LAST_CAP` =
`CAP_AUDIT_READ` (bit 37); the audit helper in `exp.c` uses a conservative
wider mask through bit 40, but all bits above 3 are zero. Clearing reserved
bits 48/50 from the displayed values gives `CapInh=0`, `CapPrm=0xe`, `CapEff=0xe`;
effective is a subset of permitted for every valid bit. Only these three
capabilities are present:

- bit 1 `CAP_DAC_OVERRIDE`
- bit 2 `CAP_DAC_READ_SEARCH`
- bit 3 `CAP_FOWNER`

`CapBnd` was unchanged from the shell baseline `0x8000c0` (bits 6,7,23).
No `CAP_SYS_MODULE`, `CAP_MAC_ADMIN`, `CAP_DAC_READ_SEARCH` high, or module
load path was granted. The artificial credential contains reserved bits
outside the kernel's valid range that do not map to any capability; the
fixed word cannot clear them without erasing wanted bytes.

### 4.4 Practical DAC test

Inside that same child, after `setresuid`, we attempted:

```
open("/data/system/packages.xml", O_RDONLY)
```

This file is owned by `system:system` (uid/gid 1000) mode `0660`, labelled
`system_data_file`; the ordinary shell cannot open it. With uid/euid/suid/fsuid
0 and `CapEff=0xe`, the result was:

```
open(...) = DENIED, errno=13 (EACCES)
```

Open failed so no byte was read. The open is blocked by enforcing SELinux
(the capability-class check for the shell domain), not by absent DAC bits.
Only status/errno were logged; no file contents were displayed or read by the
test code beyond a conditional one-byte read that never executed.

## 5. Allocator findings — the spray tuning matters

This is one of the more reusable lessons of the port. The upstream `poc.c`
contains explicit tuning comments. Our port initially copied `exp.c`, which
pins the process to CPU0, then called a `spray_fire()` that divides its count
by 8 and only loops over CPUs in the inherited affinity mask. The result:

- upstream-intended default `n=4096`: **512 payloads per CPU across all 8
  CPUs = 4096 total**;
- our accidental shape: **only 512 payloads, all on CPU0**.

A larger CPU0-only spray (requested 32768 -> actually 4096 actual CPU0
payloads) did **not** reclaim the freed touch slot in a safe kmem probe. The
naive "more allocations on the pinned CPU" theory was wrong. The upstream
comments explain why:

* The freed `input_dev` is on the slab page associated with the asynchronous
  probe context, not necessarily the destroy CPU's per-CPU page. kfree is a
  slowpath put into that page's freelist.
* Socket skb payloads of the chosen length use kmalloc-2k. Filling must sweep
  all allowed CPUs so the allocator drains its per-CPU/frozen partial lists
  and reaches the freed object's page.
* Each chunk of 384 payloads fits one socket-pair buffer; the 300 ms spread
  lets sweeps continue while the actual `kfree` may be deferred tens of
  milliseconds (an evdev reference delay was observed for the reference
  devices; our trace measured actual free before first self allocation).

After restoring the all-CPU sweep in `spray_fire()` (capturing the process's
pre-pin affinity), the default values gave exactly 512 target-size allocations
on each of CPUs 0..7. The raw trace showed the real touch `input_dev`
allocation/free/reuse sequence. This was verified before the later write runs.

The trace also showed all six initial input_dev allocations (pen/touch/pad for
the touch device, then for pad device), which three were released during
probe and which one survived until `UHID_DESTROY`. The freed target was then
reallocated with gfp `0x482cc0` by our process. This is direct evidence for
the intended reclaim, not merely an inference from the euid oracle.

Raw and parsed evidence:

- `evidence/kmem-traces/kmem-probe-allcpu-run1/` — default 4096/300 all-CPU
  sweep; passed.
- `evidence/kmem-traces/kmem-probe-big/` — CPU0-only 4096 actual allocations;
  did not reclaim. Kept as a negative control.
- `evidence/kmem-traces/kmem-probe-run1/` — earlier default-bug capture.
- `evidence/logs/kmem-probe-*.txt`, `tools/parse_kmem_probe.py`.

## 6. SELinux AVC stage — initial observations and two misses (later resolved in section 11)

### 6.1 Read-only observation

After credential/capability elevation, a new child command opened
`/sys/fs/selinux/enforce` `O_WRONLY` with fsuid 0, then attempted to write
`"0"` while enforcing was already 1. `sel_write_enforce()` only calls
`avc_has_perm(..., SECCLASS_SECURITY, SECURITY__SETENFORCE, ...)` when the
requested value differs from current. The trace was armed around the open
and write and showed an allocation from `avc_alloc_node` at low21 `0xef924`.

Observation output (`avc-probe-run1.txt`):

```
open_ok=1 write_ret=-1 write_errno=13 fsuid=0
enforce_before=1 enforce_after=1 restore_attempted=0
candidate avc_node=0xffffff98b7d50a68
```

No node bytes were modified in this observation, and the phone stayed in
Enforcing. The same observation was performed during two later grant attempts
with candidates `0xffffff9b507597e0` and `0xffffff86d188d5a0`.

### 6.2 Offsets checked from 5.4 source

The 5.4 headers give:

```c
struct avc_entry { u32 ssid; u32 tsid; u16 tclass; struct av_decision avd;
                   struct avc_xperms_node *xp_node; };
struct av_decision { u32 allowed, auditallow, auditdeny, seqno, flags; };
struct avc_node { struct avc_entry ae; struct hlist_node list; struct rcu_head rhead; };
```

With natural alignment on arm64:

```
ssid=0x00 tsid=0x04 tclass=0x08
avd.allowed=0x0c auditallow=0x10 auditdeny=0x14 seqno=0x18 flags=0x1c
xp_node=0x20 list=0x28 rhead=0x38 total size=0x48 (72)
```

`AVD_FLAGS_PERMISSIVE` is `0x0001`. `avc_denied()` returns `-EACCES` while
Enforcing is on and the flags do not contain that bit. `avc_insert()` caches
denied decisions as well as allowed ones. The slab name `avc_node`, object
size 72, was observed in `/proc/slabinfo`.

The intended single write is the EV_SW word at `node+0x1c`:

```
bytes 05 00 0e 00 00 00 00 00
      ^^^^^^^^^^^^ ^^^^^^^^^^^^
      avd.flags = 0x000e0005     low dword of xp_node pointer -> 0
```

bit 0 of flags becomes permissive for that cached decision; the remaining
set bits are not defined as the permissive flag. The same store would zero
the low 32 bits of `xp_node`. The reference authors state this specific
denied `setenforce` decision has `xp_node == NULL`; we did not independently
read the pointer on this device.

### 6.3 Two bounded attempts missed

We attempted `direct_uaf_write(node+0x1c)` once per clean boot. Both times the
function returned normally and the child's follow-up write `"0"` was still
denied:

| run | node candidate | after flags write |
|---|---|---|
| 1 | `0xffffff9b507597e0` | `write0_ret=-1 errno=13`, enforce 1→1 |
| 2 | `0xffffff86d188d5a0` | `write0_ret=-1 errno=13`, enforce 1→1 |

No automatic retry was performed. The child had code to immediately reopen and
write `"1"` if the `"0"` write unexpectedly succeeded, but it was never
triggered. After both misses the phone remained stable, the shell remained
uid 2000 and SELinux remained Enforcing. We cannot say whether either
candidate node was modified; only that the desired decision did not become
permissive and no persistent state change was observed.

### 6.4 Likely reasons and other-device lessons

1. **Wrong node selection.** Our `trace_avc_ptr()` returns the last allocation
   from `avc_alloc_node` for the child pid while the trace covers both `open`
   and `write`. Other nodes can be allocated in the same window for other
   security classes. The Prague port reported exactly this failure mode:
   selecting a `tclass=7` process-class node caused a crash. It fixed the
   probe by tracing `avc_lookup` return values with kretprobe and accepting
   only `tclass=1` (`SECCLASS_SECURITY`), non-NULL, with `requested=128`
   (`SECURITY__SETENFORCE`) as a secondary check. The Moto shell could not use
   kprobes: `/sys/kernel/tracing/kprobe_events` and `dynamic_events` were
   permission denied and `/proc/kallsyms` was also denied. A safer next probe
   would arm tracing only around the `write` call (after opening the file),
   log every candidate allocation and repeat the denied call to see whether
   the cache returns without another allocation.
2. **A single UAF shot can miss.** The other ports report probabilistic misses
   and use bounded per-step validation/retry. Prague used a heavier tuned
   spray (48 pairs, wait ~100 ms after destroy, 8192 fills, 700 ms spread) and
   still calls it reliable-but-not-100%. The diting port recommends waiting
   5–10 minutes after boot before running; its first attempt around uptime
   90 s rebooted, while a retry at ~633 s succeeded. Our two AVC misses were at
   about 67 s and 135 s uptime. This is a hypothesis, not a proven cause on
   fogo.
3. **The same primitive and cache layout are plausible.** The 5.4 source
   offsets, avc_node size and raw node allocation were consistent. The issue
   is likely target identification/liveness or a fourth-shot reclaim miss,
   not an obvious struct-layout error.

References (public, other devices):

- https://github.com/woshigenm/CVE-2026-99491 — 5.15 reference and `poc.c`
  allocator tuning comments.
- https://github.com/ChaYeWuu/prague-CVE-2026-99491 — Prague docs:
  `docs/stage-P4-caps.md`, `docs/stage-P5-avc-enforce.md`, `HANDOFF.md`.
- https://github.com/KrisTHL181/diting-temp-root — 5.10.246 Redmi K50 Ultra
  port; README status, boot timing and spray notes.
- https://github.com/MaheshSharan/T3Ultra-CVE-2026-99491 — vivo T3 Ultra port;
  README says UAF misses are expected and recommends fresh boot per attempt.
- https://github.com/Shiho-Patch/cve-2026-99491-kernel-elevate — another
  Android-side research tool describing restricted root capabilities and an
  AVC permissive window.

Their code was referenced from public documentation only and is not included.
Licensing and firmware compatibility differ.

## 7. Negative results and operational incidents

- **First trace-only attempt found no credential hits.** The 7 KiB per-CPU
  ring was too small; increasing it to 8 MiB fixed it. Do not interpret the
  first failure as a wrong credential offset.
- **First euid single-shot was a no-op.** The fake `evbit` was written at
  offset 0x30 (`keybit`) instead of 0x28 (`evbit`); the wrapper returned
  before `input_handle_event`.
- **Corrected write on a contaminated boot reset the phone.** Immediately
  after the kmem/pad diagnostics on the same boot, the corrected write caused
  an ADB drop and watchdog reboot before the oracle returned. On a fresh boot
  with only the write path the identical binary succeeded. This supports a
  clean boot before each attempt; it also shows failed UAF states can be
  destabilizing.
- **Bigger CPU0-only spray failed its safe probe.** 4096 payloads all on CPU0
  did not reuse the freed touch slot. Restoring the upstream all-CPU sweep at
  4096/300 did.
- **Accidental legacy full-chain execution.** A command-line parsing mistake
  passed `--spread 300 --kmem-probe` to a binary whose parser consumed two
  arguments after `--spread`; `--kmem-probe` became milliseconds 0 and the
  diagnostic flag was lost. The old diagnostic binary had the legacy full
  chain as its default. It executed multiple euid probes with only 300 spray
  units/0 ms; printed oracles all stayed 2000, then the device reset with
  `bootreason=watchdog`. The device rebooted healthy. We treat this as a
  failed/unsafe run; logs are preserved as
  `evidence/logs/incident-accidental-fullpath-run.txt`. The CLI was then
  changed to strict numeric parsing, `--spread` one value, no default full
  chain, explicit `--full-chain` only, and bounded modes required for every
  later run. No persistent root or SELinux change occurred.
- **Two AVC grant misses.** See section 6. The phone remained stable and
  Enforcing after both. No further phone testing was possible after it was
  lost.

## 8. Scope and limitations

- All successful root/credential effects were confined to a disposable child
  process created by the exploit. The ADB shell remained uid 2000 after the
  child exited. No persistent root, module, manager app, boot image, or
  partition modification was made by our bounded experiments.
- We did not install the helper backup APK or any KernelSU zip on the final
  research build; the earlier backup helper is unrelated to exploit findings
  and is not published.
- The upstream 5.15 chain depends on a specific KernelSU module/symbols for
  another Android generation. Those pieces were not ported or validated for
  5.4. Do not interpret reaching `CapEff=0xe` or reading a candidate AVC node
  as proof of full root.
- Reserved high bits in printed capability fields are artifacts of packing
  fixed-width event words into adjacent credential fields. Kernel capability
  tests only recognize valid bits; the report shows both raw and masked values.
- The raw evidence is stdout/stderr captured over ADB and raw ftrace buffers.
  No packet capture, formatter reprocessing or synthetic reconstruction was
  applied to make a failed run look successful. Some logs include retried
  anchor probes that ultimately succeeded (e.g. one printed evdev warning on
  an earlier leak attempt); the success lines that follow are reported as-is.
- Pointers are per-boot runtime values and are not expected to persist. They
  are published only as evidence of the tested behavior.

## 9. Repository artifact map

| Path | Contents |
|---|---|
| `README.md` | This report |
| `LAB-NOTES.md` | Sanitized chronological engineering notebook with detailed raw calculations and corrections |
| `source/` | Patched `exp.c`, upstream support files, GPL license, build notes, unified diff |
| `tools/parse_kmem_probe.py` | Decodes raw ftrace ring pages and reports input_dev/skb allocations and reuse |
| `tools/ghidra/*.java` | Headless scripts used for symbol/offset analysis |
| `evidence/logs/` | Device output for leak, trace, pad, kmem, euid, capabilities, cap read, AVC observation, misses and incident |
| `evidence/kmem-traces/` | Raw per-CPU kmem traces for positive and negative reclaim controls |
| `evidence/decompilation/` | Selected decompiler extracts used to derive 5.4 offsets (see evidence README) |

The repository's original firmware/kernel files are unchanged. Personal data
and raw phone backups are intentionally absent.

## 10. References

- woshigenm, *CVE-2026-99491 — wacom HID sibling UAF LPE*, commit `fbcf84c`:
  https://github.com/woshigenm/CVE-2026-99491
- Linux 5.4 wacom HID driver, `drivers/hid/wacom_sys.c`, `drivers/hid/wacom_wac.c`
- Linux 5.4 input core, `drivers/input/input.c`, `include/linux/input.h`
- Linux 5.4 SELinux AVC, `security/selinux/avc.c`,
  `security/selinux/include/security.h`, `security/selinux/selinuxfs.c`
- Linux 5.4 credentials, `include/linux/cred.h`, `kernel/cred.c`,
  `security/commoncap.c`
- Linux 5.4 skbuff and Unix sockets, `net/core/skbuff.c`,
  `net/unix/af_unix.c`, `include/linux/skbuff.h`
- Public device ports listed in section 6.4 (documentation consulted for
  comparison; no code copied from those ports into this repository)

## 11. Addendum, 2026-12-30 — recovery, unlock, and successful AVC grant

### Recovery and recovery capability

The same `fogo` phone was recovered. It was still the same build and kernel,
and SELinux was Enforcing. The full factory package on the PC
(`XT2418-1_V1UFNS35H.193-20-17.xml.zip`, 5,139,946,016 bytes, SHA-256
`9647df5e777e27a4e4ffd4cc19135502a7ae560818dc938230091479d1bd23a3`) passed
7-Zip's full CRC test over all 31 files. Its `boot.img` and `bootloader.img`
hashes match the files in this repository. The archive name contains
`XT2418-1`, but its entries are `FOGO_G` build `V1UFNS35H.193-20-17`.

The owner then enabled OEM unlocking, obtained the Motorola unlock key, and
unlocked the bootloader (an operation that wipes user data). ADB was
re-enabled and verified after the wipe:

```
flash.locked=0
ro.boot.verifiedbootstate=orange
ro.boot.vbmeta.device_state=unlocked
sys.oem_unlock_allowed=1
ro.product.device=fogo
ro.build.display.id=V1UFNS35H.193-20-17
uname -r=5.4.295-moto-17290-gc9355f04a895
SELinux=Enforcing, shell=uid 2000, u:r:shell:s0
```

`/data/local/tmp` was empty after the wipe. This gives a fastboot recovery
route using the stock firmware if a later experiment causes a soft brick.
It does not make hard bricking impossible. The stock package was verified but
not flashed.

### Better target identification

In the earlier probe, tracing covered both `open("/sys/fs/selinux/enforce")`
and the denied `write`. We changed the child to open the file first, then reset
and arm the kmem trace immediately before `write("0")`. The parser records
every allocation at low21 `0xef924` during that call, not just the last one.
If the first write is denied, the child repeats it under a fresh trace to test
whether the decision is cached.

On a fresh post-wipe boot settled to >10 minutes uptime, the read-only improved
probe (`avc-probe-v2-run1.txt`) produced:

```
open_ok=1 write_ret=-1 write_errno=13 fsuid=0
write-only first trace hits=1 candidate[0]=0xffffffbeda5ff828
second identical denied write hits=0, second_node=0
enforce_before=1 enforce_after=1
```

The first deny allocated exactly one `avc_node`. The second identical deny
allocated none, showing the request hit the cached decision. No bytes were
modified by this probe. This was a much more specific target than the earlier
last-allocation candidate.

### Successful single-write grant and immediate restoration

After another clean ADB reboot, uptime was allowed to reach >620 seconds. The
phone was bootloader-unlocked, SELinux Enforcing. The verified binary
`exp-5.4-avcprobe-v2` (SHA-256
`58760f3df7ce4ec5f294a74a1374a03d71dc7720d2869456d2f2d8c0785d3ca3`) was run
with `--avc-grant --spray 4096 --spread 300`.

The credential path succeeded first:

```
worker.func=0xffffffea2bf4bb34 slide=0x2a1aa00000
trace try1: bytes=49152 pidhits=885 reqhits=27 sitehits=27
            cred_matches=2 pairs=8
target cred=0xffffff98cfc52cc0
euid 2000 -> 0
CapEff after W2 = 0xe, after W3 still 0xe
setresuid(0,0,0) rc=0: uid=euid=suid=fsuid=0
CapInh=0x0005000000000000 CapPrm=0x000500000000000e
CapEff=0x000000000000000e CapBnd=0x00000000008000c0
valid CapPrm=0xe valid CapEff=0xe, eff subset prm=yes
packages.xml read test: DENIED errno=13
```

The improved observation again produced one candidate:

```
first write-only trace hits=1 candidate=0xffffff98d339f9d8
second denied write hits=0
enforce before/after observation = 1 / 1
```

The parent then made **one** UAF write to `node+0x1c` =
`0xffffff98d339f9f4`:

```
[*] avc-grant: ONE UAF write to observed node+0x1c; no retry
[*] avc-grant: direct_uaf_write(node+0x1c) returned 0
[child] avc-grant:
    open=1 errno=0
    write0_ret=1 errno=0
    enforce_mid=0
    restore_attempted=1
    restore_ret=1 errno=0
    enforce_final=1
[+] AVC_GRANT_SUCCESS
exit=0
```

Interpretation: setting bit 0 of `avd.flags` in the single cached denied
decision made `avc_denied()` allow that permission check. The child's
`setenforce 0` then succeeded and global SELinux actually became permissive
(`enforce_mid=0`). The child immediately reopened enforce and wrote `"1"` with a
fresh fd; that returned 1 and `selinux_enforce_now()` reported 1. After the
process exited, independent ADB checks confirmed:

```
boot_completed=1, uptime~637s, no reboot
ro.boot.flash.locked=0
getenforce=Enforcing
ADB shell uid=2000(shell), u:r:shell:s0
no exp54 process
tracing_on=0, buffer_size_kb=7, rss_stat enable=0
```

This is a **real successful AVC-cache bypass for the observed decision** and a
successful temporary global `setenforce 0` → `setenforce 1` round trip. It is
still not persistent root: no module was loaded, no file or partition was
modified, and the child had only the three DAC capabilities. The unlocked
bootloader and verified factory archive now provide a recovery path for further
bounded research if desired.

New evidence:

- `evidence/logs/avc-probe-v2-run1.txt` — write-only unique candidate and cache hit.
- `evidence/logs/avc-grant-v2-run1.txt` — successful single-write grant and restore.
- `source/src/exp.c` and `source/exp-5.4.patch` — updated probe implementation
  and binary hash notes.
