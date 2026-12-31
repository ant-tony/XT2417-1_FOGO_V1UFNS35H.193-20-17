# Port sources

These files are the working source of the Moto `fogo` 5.4.295 research port.
They are a GPL-2.0-only derivative of
[woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491),
commit `fbcf84ccb2c3e94cbe9cb5460a8e40b17c46f6ee`. The original `LICENSE`,
`THIRD_PARTY_NOTICES.md`, and upstream README/design document are retained.

## What changed

Only `src/exp.c` was modified relative to that upstream commit in our working
copy. `exp-5.4.patch` is the unified diff of that file at publication time.
The other files in `src/` are upstream files retained for a complete build and
for the allocator/tuning rationale (`poc.c`). The upstream files other than
`exp.c` still describe or target its original 5.15 environment; in particular
`ko_patch.c`, `ksu_boot.c`, `ko_syms_5.15.178.txt`, and the `--full-chain`
path remain the legacy KernelSU endgame and were **not** validated on this
5.4.295 device.

The upstream header comments at the top of `exp.c` describe the original 5.15
chain and its `bytes_req`/offset values. They are not an accurate status or
offset table for this port. The authoritative, corrected findings are in
`../REPORT.md`.

Our `exp.c` modifications include:

- 5.4.295 constants for `uhid_device`, `input_dev`, `cred`, AVC node,
  `prepare_creds`, LSM blob, and `avc_alloc_node`.
- `--leak-only`, `--trace-only`, `--pad-path`, `--kmem-probe`,
  `--single-shot`, `--root-probe`, `--grant-dac`, `--grant-dac-clean`,
  `--avc-probe`, and `--avc-grant` bounded modes.
- Larger temporary trace ring for the credential trace; restoration to the
  vendor default afterwards.
- Correct `input_dev.evbit` at `0x28` instead of `0x30`.
- Captured pre-pin CPU affinity so `spray_fire()` performs the upstream
  all-CPU sweep even though the main process is pinned for its oracle.
- Strict numeric CLI parsing and explicit `--full-chain`; the legacy chain is
  no longer the default and cannot be combined with a bounded mode.
- Guarded per-step validation: each capability readback, `setresuid`, SELinux
  probe, or AVC result must match before the next risky action.

`src/poc.c` is the pristine upstream proof-of-concept kept for reference. Its
comments are the best documentation of why the spray uses 4096 fills over
300 ms across all CPUs. It was not the binary run in our bounded logs.

## Build

We used Android NDK r26.3 (`aarch64-linux-android24-clang`) on native Windows:

```powershell
$cc = '<ANDROID_SDK>\ndk\26.3.11579264\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android24-clang.cmd'
& $cc -O2 -g -Wall -Wextra -Wno-unused-parameter -fPIE -fstack-protector-strong -pie `
    -o build\exp-5.4-avcgrant src\exp.c src\ko_patch.c src\ksu_boot.c
```

Other build names in the evidence correspond to the same command with a
different output name. The binary used for the two initial AVC grant misses was
`exp-5.4-avcgrant`, SHA-256
`ae9d50b97b31831f9e9328c3f8583501c34d7543c79d9ec8dc2f85db07d478e4`.
The updated source adds write-only AVC allocation enumeration and is built as
`exp-5.4-avcprobe-v2`, SHA-256
`58760f3df7ce4ec5f294a74a1374a03d71dc7720d2869456d2f2d8c0785d3ca3`.
That updated binary was hash-verified on the recovered unlocked phone and used
both for the final successful read-only probe and the successful single-write
AVC grant. Compiled binaries are not committed because they are
device/build-specific.

## Status

This source is an experimental research artifact, not a supported rooting
tool. The successful work reached a temporary child with uid/euid/suid/fsuid 0
and effective/permitted DAC capability bits, and on the recovered unlocked
phone the isolated AVC-cache write made `setenforce 0` succeed for that child.
Enforcing was immediately restored and no persistent root or module was
installed. See `../REPORT.md` and `../LAB-NOTES.md` for the complete evidence
and open next steps.
