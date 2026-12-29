# Moto G 5G (2024) `fogo` — CVE-2026-99491 / CVE-2026-98499 research

This repository contains firmware/kernel material for the Motorola Moto G 5G
(2024), codenamed `fogo`, on Android 15 build `V1UFNS35H.193-20-17`
(`5.4.295-moto-17290-gc9355f04a895`), together with the resulting exploit-port
research.

The research is **unfinished**. On a rooted-working copy owned by the author,
the port reached a temporary child process with:

- real/effective/saved/filesystem UID 0 (`uid=euid=suid=fsuid=0`);
- valid permitted and effective capabilities bits `0xe`
  (`CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`);
- an observed, denied `setenforce` attempt and a canonical `avc_node` candidate;

but it **did not bypass SELinux or obtain persistent root**. A capability-based
file read was denied by enforcing SELinux, and two bounded attempts to set
`AVD_FLAGS_PERMISSIVE` in the observed AVC cache node did not make
`setenforce 0` succeed. The phone was subsequently lost, so the AVC stage was
not completed and the device is no longer available for further testing.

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
