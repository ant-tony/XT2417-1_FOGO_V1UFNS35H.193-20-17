What is this?
A boot image and the extracted kernel

What will it be?
Hopefully a Jailbreak root for this firmware version.

How did we get here?
Saw someone on reddit talking about a jailbreak, saw CVE-2026-99491, then in another post, then another. Thought hey, let's see if this is present on my own device.
Started pulling the thread. Adb, looks good. Cool, maybe there's something. So I found a FW DL, and got to work. After ripping the kernel, I used kernelkatana 
to re symbolize and confirmed the patch was in fact not back ported. Next, we must use disassembly to find the memory access patterns of the target structure, 
where "base address + fixed immediate" corresponds to field offsets. IDK. I don't know what I'm doing. Will update (probably).

*3 hours later*
Learning how to use Ghidra on the fly is certainly... fun. No But seriously, it kind of is. A bit overwhelming at first, but LLMs explained everything well enough. 
Word to the wise, if your going to have Ghidra auto analyze a large file, set your java runtime with an increased RAM allocation. Or you might lose an hour of progress.
It's past 1 am here, hopefully I remember this exists tomorrow. We are getting closer, slowly but surely.

NVM, sleep is for the weak. Anyways, I info dumped to an LLM for this summary because I cannot be articulate. I'm to bleary-eyed to check it so hopefully it makes snese.


---

## Technical Summary

### Target
- **Device**: Motorola Moto G 5G (2024), codename `fogo` (Qualcomm)
- **Build**: `V1UFNS35H.193-20-17`
- **Kernel**: `5.4.295-moto-17290-gc9355f04a895`
- **Firmware source**: Motorola `boot.img` for build `193-20-17` (mirror)

### Phase 1 — CVE-2026-99491 (wacom HID UAF): present but unpatched
A use-after-free in `wacom_intuos_pad` (TOCTOU race between `wacom_remove_shared_data` clearing `touch_input` and an interrupt-context reader).

**Reachability confirmed** (aShell/Shizuku, shell uid 2000):
- `CONFIG_HID_WACOM=y`, `CONFIG_UHID=y`
- `/dev/uhid` present, mode `660 uhid:uhid`, label `u:object_r:uhid_device:s0`
- `exec 3<>/dev/uhid` from shell (`u:r:shell:s0`): **open ok**
- From Termux (`u:r:untrusted_app`): denied (expected — exploit runs in shell domain)

**Patch status confirmed via disassembly** (kernel image from `193-20-17` boot.img):
- `wacom_remove_shared_data` (`0xffffffc010dbabe8`): NULLs `touch_input`, then `kfree` — **no `synchronize_rcu()`**
- `wacom_intuos_irq` (`0xffffffc010db3488`): reads `shared->touch_input` locklessly — **no `rcu_read_lock` / `rcu_dereference`**
- Full unfixed signature → **CVE-2026-99491 is live on this kernel**

### Phase 3 — Static offset derivation (from `kernel-symbolized.elf`)

**Toolchain**: `magiskboot` → KernelKatana → embedded ELF at `0x14D2000` → `vmlinux-to-elf` (1,000,058 functions, 174,775 symbols) → Ghidra on Windows (WSL OOM'd).

**Credential path offsets** (from `commit_creds` decompilation):
- `real_cred` offset: `0x7e8`
- `cred` offset: `0x7f0`

**Addresses (link-time, pre-KASLR)**:

| Symbol | Address |
|---|---|
| `init_task` | `0xffffffc0126ebac0` |
| `init_cred` | `0xffffffc0126f8758` |
| `commit_creds` | `0xffffffc0103013c0` |
| `prepare_kernel_cred` | `0xffffffc0103017f0` |
| `wacom_remove_shared_data` | `0xffffffc010dbabe8` |
| `wacom_intuos_irq` | `0xffffffc010db3488` |
| `kmem_cache_alloc` | `0xffffffc0104d5b9c` |
| `kmem_cache_free` | `0xffffffc0104d6238` |

**`sizeof(task_struct)`**: `0xcc0` (3264 bytes) — immediate argument in `dup_task_struct`'s `kmem_cache_alloc` call.

Note: the `init_task` scan for `init_cred` pointers returned nothing — `init_task`'s cred fields aren't statically equal to `init_cred` in this build. The `commit_creds` disassembly gave the offsets directly and reliably instead.

### What's complete

| Item | Status |
|---|---|
| Bug presence in kernel | ✅ confirmed (both writer and reader sides) |
| Reachability (uhid from shell domain) | ✅ confirmed |
| Unpatched status on `193-20-17` | ✅ confirmed |
| Symbol recovery from stripped kernel | ✅ done |
| Credential-write offsets | ✅ `0x7e8` / `0x7f0` |
| `task_struct` size | ✅ `0xcc0` |
| `prepare_kernel_cred` / `commit_creds` addresses | ✅ derived |

### Remaining roadmap

1. **Runtime primitive engineering** — how the wacom UAF is shaped into a controlled write to `task + 0x7e8`. Read the existing CVE-2026-99491 PoCs (woshigenm's 5.15 Redmi K70 port, gsmchen's Samsung S25 PoC) for the primitive design.
2. **KASLR bypass / kernel base leak** — needed to turn link-time addresses into runtime addresses.
3. **KSU LKM ko-syms** (if building a Shark-en-style handoff) — extract from `__ksymtab_*` in the ELF.
4. **Profile assembly** — write the 5.4 Moto profile in the format the exploit runner expects.
5. **Testing** — on a spare device (not the daily driver, lol maybe); the bug is an interrupt-context race and can panic the kernel.

### Notes for future-me
- Ghidra needs `VMARGS=-Xmx4G`+ for this kernel (690 MB ELF, 1M functions) — or run natively on Windows.
- `pyelftools` lives in a pipx venv: `~/.local/pipx/venvs/pyelftools/bin/python3`.
- `objdump` must be `aarch64-linux-gnu-objdump` (Debian's x86 objdump can't parse AArch64).
- Mangled symbols like `wacom_remove_shared_data$0cf2820a...` need escaping in `--disassemble=`; ignore `.cfi_jt` stubs.
- The `wacom_intuos_pad` symbol doesn't exist separately — it's inlined into `wacom_intuos_irq`.

---

> **Update, 2026-12-29:** My original notes are kept verbatim above. The findings below supersede several early assumptions; see the corrected report in [research/REPORT.md](research/REPORT.md).

# Moto G 5G (2024) `fogo` — CVE-2026-99491 / CVE-2026-98499 research

This repository contains firmware/kernel material for the Motorola Moto G 5G
(2024), codenamed `fogo`, on Android 15 build `V1UFNS35H.193-20-17`
(`5.4.295-moto-17290-gc9355f04a895`), together with the resulting exploit-port
research.

The research is **unfinished**, but the recovered phone (subsequently wiped and
reunlocked through Motorola's bootloader-unlock process) let us complete one
more major stage on 2026-12-30. On that phone, the port reached a temporary
child process with:

- real/effective/saved/filesystem UID 0 (`uid=euid=suid=fsuid=0`);
- valid permitted and effective capabilities bits `0xe`
  (`CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`);
- an observed, denied `setenforce` attempt and a canonical `avc_node` candidate;
- after isolating the single AVC allocation caused by that write, one 8-byte
  UAF write to `node+0x1c` allowed the child's `setenforce 0` to succeed. The
  child immediately wrote `1` back, restoring Enforcing before it exited.

This was a controlled AVC-cache bypass for one cached decision, not a persistent
SELinux disable. It **did not obtain persistent root**. The earlier enforcing
capability-based file read was denied with `EACCES`, and the first two bounded
AVC attempts missed because the candidate had not been isolated precisely
enough. The successful second-generation probe armed tracing only around the
write, found exactly one cached allocation, and the single follow-up patch
succeeded. See the report's 2026-12-30 addendum and the `avc-*-v2` logs.

The full technical report, raw lab notebook, modified source, tools, and
successful and failed run logs are in [`research/`](research/REPORT.md).

Start with:

- [Technical report](research/REPORT.md) — corrected root cause, on-device
  results, offsets, what worked, what failed, and open questions.
- [Engineering lab notebook](research/LAB-NOTES.md) — chronological notes,
  including dead ends and corrections.
- [Patched port sources](research/source/README.md) — GPL-2.0-only derivative of
  the public 5.15 reference, with build notes and an upstream diff.
- [Evidence](research/evidence/README.md) — serial-console logs from the
  device-side probes and raw ftrace kmem captures.

## Important corrections to the earlier README

The repository's initial notes were written during early reverse engineering.
They are preserved in git history, but several statements were superseded:

- `sizeof(task_struct)` is **`0xf80`**, not `0xcc0`. The `0xcc0` value was
  mistakenly taken from a GFP flags argument, not a size argument.
- The exploit-relevant dangling pointer is the generic HID
  `wacom_wac->shared->touch_input`, consumed by `wacom_wac_pad_event()` when a
  pad TOUCHONOFF/MUTE report is delivered. Focusing only on the non-generic
  `wacom_intuos_pad()`/`wacom_intuos_irq()` path was incomplete.
- The `input_dev.evbit` offset is **`0x28`**, not `0x30`. Offset `0x30` is
  `keybit`. Writing the fake `evbit` at `0x30` made `input_event()` reject the
  event silently; correcting it to `0x28` made the write primitive work.
- No persistent KernelSU/root stage was reached or validated on this device.
  The bundled upstream KernelSU path targets a different Android/kernel
  generation and was deliberately excluded from the bounded tests.

## Scope and safety

This is vulnerability research on a device owned by the author. Exploiting a
use-after-free in the kernel can panic or corrupt the device. The experiments
produced several watchdog reboots before the successful bounded stages, and
the phone was later lost. Do not run this code on hardware you cannot afford
to lose.

No device backup, contacts, messages, application data, personal files,
signing keys, or device serial number are published here. Those materials are
outside this repository and are not part of the research release.

## Upstream work and attribution

This port follows the public work of
[woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491)
(GPL-2.0-only). The patched [source](research/source/README.md) retains the
upstream license and copyright. Public ports for other devices that helped
frame the unresolved AVC stage are cited in the report; their code is not
redistributed here.
