# Evidence index

All logs here were captured from the author's test device over ADB using the
native Windows platform-tools (the older 35.0.2 binary for early runs and the
winget ADB 37.0.4 starting late on 2026-12-18). `stdout` and `stderr` were
teed to files during the run; line endings are normalized by the publishing
step. No run was edited to change pass/fail. Kernel pointers, PIDs, and
capability values are per-boot runtime data.

The test phone was initially lost after these runs, then recovered, wiped, and
bootloader-unlocked on 2026-12-30. Two later `-v2` logs record the successful
continuation on the recovered device.

## `logs/`

Chronological exploration, including failed attempts. Names are descriptive
of the binary mode that produced them.

| File | Meaning |
|---|---|
| `leak-only-run1.txt`, `leak-only-after-reboot.txt` | CVE-2026-98499 forged-wacom-ToolSerial KASLR leak before and after a reboot |
| `trace-only-run1.txt` | First credential trace, before enlarging the 7 KiB per-CPU ring; no cred matches |
| `trace-only-run2.txt` | Same checkpoint after setting the trace ring to 8192 KiB; cred and blob pairs observed |
| `trace-candidates-run.txt`, `trace-candidates-debug.txt` | Candidate ordering with CHAIN_DEBUG; shows one allocation of candidate 0 and repeated reuse of candidate 1 |
| `pad-path-run1.txt` | Both synthetic devices alive; pad reports produce EV_SW events on touch's evdev; no UAF |
| `kmem-probe-run1.txt` | Early heap diagnostic with the port's accidental CPU0-only default |
| `single-shot-run1.txt` | First guarded euid attempt, made with the wrong `evbit` offset and before the all-CPU spray fix; oracle stayed euid 2000, exit 1 |
| `single-shot2-run.txt` | Corrected `evbit`, but run after diagnostics on same boot; write caused watchdog reboot before oracle returned |
| `single-shot-cleanboot-run.txt` | **Success:** clean boot, euid 2000→0 after one write, exit 0 |
| `root-probe-run1.txt` | **Success:** `setresuid(0,0,0)` on temporary child; uid/euid/suid/fsuid 0; UID root without caps; CapEff still 0 |
| `grant-dac-run1.txt` | **Success:** first effective DAC capability store, CapEff=0xe, CapBnd unchanged |
| `grant-dac-clean-run1.txt` | First attempt at aligning CapPrm; euid write missed on that boot, later phone reset, exit1 |
| `grant-dac-clean-allcpu-run1.txt` | **Success:** all three stores hit with restored upstream all-CPU 4096/300ms spray; CapPrm and CapEff valid bits both 0xe; root-probe |
| `cap-test-run1.txt` | **Success then SELinux boundary:** child uid/euid/suid/fsuid 0 and CapEff=0xe; `open(/data/system/packages.xml,O_RDONLY)` denied errno13. Only status reported |
| `avc-probe-run1.txt` | **Read-only observation:** `open(enforce,O_WRONLY)` succeeds with fsuid0; write0 denied EACCES; enforce stays1; candidate canonical avc node |
| `avc-grant-run1.txt` | First single flags write to observed candidate returned normally, follow-up setenforce0 still EACCES; enforce1→1; no retry; phone stable |
| `avc-grant-run2.txt` | Fresh-boot repeat with new node candidate; identical miss; enforce1→1; phone stable |
| `kmem-probe-big-run.txt` | Negative control: increased spray count while only CPU0 allowed (4096 actual CPU0 allocs); freed target not reused; no pad trigger |
| `kmem-probe-allcpu-run1.txt` | Positive control: restored upstream all-CPU sweep with requested4096/300ms; target input_dev freed and reused by skb payload |
| `incident-accidental-fullpath-run.txt` | CLI parsing mistake caused legacy multi-shot chain with spray300/0ms; no successful oracle output, watchdog reset. Kept for completeness |
| `avc-probe-v2-run1.txt` | **Recovered unlocked phone, read-only improved probe:** tracing armed only around write; first denied write allocated exactly one `avc_node`; second identical denial allocated none, confirming cached decision |
| `avc-grant-v2-run1.txt` | **Recovered unlocked phone, success:** one flags write to the unique cached node made `setenforce 0` return 1 with enforce_mid=0; immediate fresh-fd write of `1` returned 1 with enforce_final=1; exit0, phone stable, independent getenforce=Enforcing |

Some logs include a benign earlier probe retry message such as
`no evdev node for anchor index 2285` followed by a successful leak. The
outcome lines and exit status in each file are authoritative for that run.

`logs/single-shot-run1.txt`: the original single-shot was run before the
`evbit` fix and before the all-CPU spray restoration; its oracle stayed 2000.

## `kmem-traces/`

Raw buffers are the eight per-CPU `trace_pipe_raw` ring dumps written by the
diagnostic mode plus `kmem_probe.meta`. They contain kmalloc/kmem_cache_alloc
and kfree/kmem_cache_free events only. Decode with
`../tools/parse_kmem_probe.py <directory>`.

- `kmem-probe-run1/` — early default-CPU0 diagnostic.
- `kmem-probe-big/` — negative result for a CPU0-only large spray. The real
  touch input_dev was freed but none of 4096 CPU0 payload allocations matched.
- `kmem-probe-allcpu-run1/` — positive result after restoring the upstream
  all-CPU shape. Exactly 512 requests of 2048 bytes appear under the exp pid
  on each CPU. The touch input_dev freed by the exp pid was then reallocated
  with `bytes_req=2048 bytes_alloc=2048 gfp=0x482cc0`.

The captures are unmodified binary ftrace ring pages; no normalization was
applied. They are provided as raw evidence for the allocator conclusions in
the report.

## `decompilation/`

Selected plain-text outputs from native Windows Ghidra 12.2 against the
symbolized kernel ELF already present at repository root:

- `decomp-input_handle_event.txt` — key offsets used by the fake input object.
- `ghidra-decomp-input_event.log` — wrapper check at `dev+0x28`; this exposed
  the `DEV_EVBIT` error in the earlier port.
- `decomp-commit_creds.txt` — credential layout confirmation.
- `decomp-wacom_raw_event.txt` — report parser relevant to the forged HID
  descriptor.

Tool log prefixes are retained. ASCII/dash encoding in these raw extracts is
not significant to the numeric offsets.

## Not published

The phone backup, restored contacts/messages, application exports, installer
APKs, signing material, and unrelated workspace files are private and are
deliberately excluded. Kernel sources and firmware already in the repository
are unchanged by this research release.
