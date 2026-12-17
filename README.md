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
