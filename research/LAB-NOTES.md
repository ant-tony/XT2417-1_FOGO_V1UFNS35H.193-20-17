# Engineering lab notebook (sanitized publication copy)

> This is the chronological working notebook from the port. Local paths were
> replaced with placeholders and personal identifiers removed. It intentionally
> retains false starts, corrections, tentative inference and notes written
> before later evidence. Where it disagrees with the final report, the report
> and the raw evidence logs take precedence.

# Native-Windows progress checkpoint — 2026-12-18

## UPDATE after first-pass port constant derivation

- The missing 5.4 `uhid_device` layout is now derived from Ghidra:
  - `uhid_char_open` allocates the object (request 0x2410) and initializes
    `worker` at `uhid + 0x23e0`; `worker.func` is stored at **`uhid + 0x23f8`**
    with value `uhid_device_add_worker.cfi_jt = 0xffffffc01154bb34`.
  - `uhid_char_write` confirms `input_buf` starts at `uhid + 0x40`;
    for UHID_INPUT2, `size` is at `+0x44` and `data` starts at `+0x46`.
  - The OOB read base (from the ToolSerial descriptor index) is therefore
    `data + 2 = uhid + 0x48`, so the worker.func pointer is at indices
    **2284 (low 32)** and **2285 (high 32)**. This is 4 lower than 5.15's
    2288/2289 because of the 16-byte uhid layout shift.
- Confirmed the 5.4 binary really has the CVE-2026-98499 bug: decompiled
  `wacom_raw_event$0cf2820a...` at `0xffffffc010db7dbc` contains the inlined
  loop bounded by `field->maxusage` (`*(uint *)(field+0x18)`) and calls
  `hid_field_extract(hdev, raw_data+1, report_offset+j*report_size)` for
  every entry. Not the fixed/clamped version. Source line
  `drivers/hid/wacom_sys.c:90-156` matches.
- Confirmed 5.4 `input_handle_event` offsets from decomp saved at
  `decomp-input_handle_event.txt`: swbit@0xc8, sw@0x1d0,
  num_vals@0x5e8, max_vals@0x5ec, vals@0x5f0. **CORRECTION 2026-12-18 evening:**
  the earlier claim evbit@0x30 was wrong: input_handle_event's EV_KEY branch
  reads keybit at+0x30. Fresh Ghidra decompile of input_event
  (`ghidra-decomp-input_event.log`) shows is_event_supported checks the bitmap
  at **dev+0x28 (40)**; event_lock raw spinlock at +0x200. DEV_EVBIT was 48 and
  is now corrected to 40 in port-5.4/src/exp.c.
- Confirmed cred layout matches standard unrandomized offsets via
  `commit_creds` decompile (`decomp-commit_creds.txt`): euid@0x14, egid@0x18,
  fsuid@0x1c, fsgid@0x20; cap_permitted@0x30 (checked by commit_creds);
  `cap_capable` reads effective capabilities at cred+0x38. cap_bset@0x40
  from source/layout. The existing writes R+0x36/0x3a/0x3e and R+0x1c are
  still appropriate. AVC `av_decision.flags` is at node+0x1c = node+28
  (source offsets), same as 5.15.
- Confirmed trace record field order from 5.4 `include/trace/events/kmem.h`
  matches parser: call_site@8, ptr@16, bytes_req@24. `kmem_cache_alloc` and
  `__kmalloc` source show `_RET_IP_` is the return address; CRED_SITE uses
  return PC 0xffffffc010300f5c; BLOB site uses return into kzalloc clone
  0xffffffc0100a3f60. Blob runtime size is 24 from selinux_blob_sizes; allowed
  range 24..32. (Nothing was run on-device for runtime confirmation.)
- **Applied first-pass patch to `port-5.4/src/exp.c`**:
  5.4 input_dev offsets, CRED_REQ=0xa8, CRED_SITE_LOW21=0x100f5c,
  BLOB_SITE_LOW21=0xa3f60, AVC_SITE_LOW21=0xef924,
  SYM_UHID_WORKER=0xffffffc01154bb34, KASLR indices 2284/2285;
  replaced hard-coded sw offset literal with DEV_SW; debug format uses CRED_REQ.
  Added trace fallback: accept `g_tr_npts > 0` if no cred/blob pairs were
  collected, so blob pairing is not mandatory. Added `--leak-only` (prints
  leaked pointer/slide, validates 2MiB slide alignment, exits before proof
  file cleanup or trace/UAF stages). Added slide alignment sanity check.
- Compiled successfully with native Windows NDK 26.3:
  `port-5.4/build/exp-5.4-firstpass`, 181384 bytes, SHA-256
  `02B1BF4B916296A9C86DA55B25462726EFB70C0847E16DDB4F0AFFCEDDF33951`.
  No on-device execution. Device was not attached (`adb devices` empty).
- Original repo untouched. Working copy `port-5.4` has uncommitted diffs.
- Still not solved: bundled KernelSU is Android 13 / 5.15-specific and no
  `ksu-a13.ko` is in the repo. Full default exp path will reach KSU and fail
  to load a 5.15 module on 5.4. A root-credential/SELinux primitive may still
  be testable without KSU, but no root-only mode implemented yet. Next safe
  device step is `exp-5.4-firstpass --leak-only` to validate indices/slide;
  then review trace pairs and direct-write offsets before any exploit stage.

Rule from user: stay on native Windows. Ask before anything WSL-related.
Everything below used PowerShell/Windows Python/Ghidra Windows/Git for Windows/Windows NDK.

## Environment / tools that work

- Ghidra 12.2: `<ghidra>`
- JDK 25: `C:\Program Files\Eclipse Adoptium\jdk-25.0.5.10002-hotspot`
- Workspace analyzed project copy: `ghidra-work\moto_decomp.gpr` / `.rep`
- Headless needs per-process `APPDATA=<workspace>\ghidra-appdata` and
  `LOCALAPPDATA=<workspace>\ghidra-localappdata` so Ghidra settings are writable.
- GhidraScripts: `QueryKernel.java`, `DecompileKernel.java`, `ReadKernelData.java`.
  Raw/extracted logs: `ghidra-query*.log`, `ghidra-summary*.txt`, `ghidra-full-*.txt`,
  `ghidra-decomp-*.log`.
- Windows NDK 26.3:
  `<ndk-clang>`
- Baseline compile of the **unmodified 5.15 exp** succeeded with the NDK:
  `port-5.4\build\exp-original` (180808 bytes); log `port-5.4\build\baseline-compile.log`.
- Windows native adb at `<adb>`
  reported no attached devices.

## Working copies

- `port-5.4\` = clean copy of `<upstream-working-copy>`.
  Original untouched. No offset edits applied yet.
- `kernel-src-5.4\` = selected source files extracted with Windows `git show` from
  `<kernel-source-repo>` at HEAD
  `427686f1ab4a5b3c2f5d672caffd7fa9c2c4c459`, annotated tag
  `MMI-V1UFNS35H.193-20-2` (closest source tag; device ELF is build -17).
  Working tree checkout was broken on Windows, but `.git` objects are complete and
  `git show <commit>:<path>` works.

## Corrections to old handoff / earlier findings

1. `sizeof(task_struct)` is **0xf80**, not 0xcc0. `kmem_cache_alloc(s, gfpflags)`
   takes only two args; `w1=0xcc0` is GFP flags. `fork_init` calls
   `kmem_cache_create_usercopy("task_struct", 0xf80, 0x40, 0x4040000, 0xbd0, 0x220, 0)`;
   `arch_dup_task_struct` has `memcpy(dst, src, 0xf80)`.
   `sizeof(cred)=0xa8` and `sizeof(input_dev)=0x618` are still confirmed
   (`cred_init` passes 0xa8 to cache create; input_allocate_device passes w2=0x618).
2. **Earlier "CVE-2026-98499 absent because no wacom_wac_pen_serial_enforce symbol"
   was wrong.** The function exists in 5.4 source at
   `drivers/hid/wacom_sys.c:90`, called by `wacom_raw_event` at line 169. Compiler
   inlined it, so no standalone symbol. `wacom_raw_event$...` is present at
   `ffffffc010db7dbc` (plus `.cfi_jt` at `ffffffc011533568`).
   The full 5.15 exp DOES use the CVE-2026-98499 KASLR path: `leak_word(2288/2289)`
   gives `worker.func`, slide = worker - SYM_UHID_WORKER. We must now derive the
   5.4 leak indices and expected worker pointer.
3. Exploit is much more 5.15-specific than old handoff suggested. `src/exp.c` has
   many offsets for input_dev, evdev, uhid_device, cred capabilities and avc_node.
   Full inventory is in progress.

## Confirmed constants from last Ghidra pass

(full evidence in `ghidra-work/FINDINGS.md`; old Handoff.txt is stale)

```c
DEV_EVBIT       0x30   // inferred from input_handle_event decomp
DEV_SWBIT       0xc8
DEV_SW          0x1d0
DEV_NUM_VALS    0x5e8
DEV_MAX_VALS    0x5ec
DEV_VALS        0x5f0
SIZEOF_INPUT_DEV 0x618
SIZEOF_CRED       0xa8
SIZEOF_TASK_STRUCT 0xf80
CRED_SITE_LOW21 0x100f5c  // return PC of bl kmem_cache_alloc at ...300f58; trace uses return PC
BLOB_SITE_LOW21 0xa3f60   // inside kzalloc clone at ...100a3f60; needs runtime validation
AVC_SITE_LOW21  0xef924   // return PC after bl kmem_cache_alloc in avc_alloc_node
selinux_state   0xffffffc0128a2000
```

Useful symbols: prepare_creds 0xffffffc010300f38, cred_init
0xffffffc01226d1a4, fork_init 0xffffffc01226afac, security_prepare_creds
0xffffffc0106e8e1c, avc_alloc_node 0xffffffc0106ef8e8, uhid_device_add_worker
0xffffffc010daa9f8, uhid_device_add_worker.cfi_jt 0xffffffc01154bb34,
evdev_events 0xffffffc010175c48, wacom_raw_event 0xffffffc010db7dbc.
`selinux_blob_sizes` at 0xffffffc012131de4 has first word 0x18 (24).
`blob_sizes.0` 0xffffffc012131dc8 is zero on disk, updated at boot.

## Next concrete work (native only)

1. Audit `src/exp.c` defines and every raw `+0x...` that refers to kernel struct
   fields. Do not assume 5.15 cred capability offsets (`R+0x36/+0x3a/+0x3e`) apply
   to 5.4; derive actual `struct cred` layout from `commit_creds`/source.
2. Derive 5.4 `uhid_device` offsets from binary (`uhid_dev_create2`,
   `uhid_device_add_worker`, `uhid_char_read`, etc.). Need:
   input_buf (type/size/data), waitq/head/tail/outq, worker.func offset and its
   stored pointer (`*.cfi_jt`?) to compute leak indices for KASLR.
   Formula on 5.15 was read = uhid_device + 88 + 4*index. Confirm/rederive on 5.4.
3. Confirm compiled `wacom_raw_event` actually has the OOB loop (source matches old
   code, so likely unfixed). Determine correct leak index for worker pointer.
4. Derive remaining input_dev/evdev offsets used by build_direct_uaf etc.
   Many top constants might only be for old dormant anchor path.
5. Derive `struct avc_node` avd.flags offset (5.15 write is node+28), and verify
   only `AVC_SITE_LOW21`/offset needed.
6. Consider endgame: bundled KSU module/symbols are Android 13 / 5.15-specific and
   cannot load on this 5.4.295 Moto. Credential grant stage can be ported separately;
   do not assume the old KSU bootstrap works. Need discuss scope before attempting to
   load anything on device.

No commands were run inside WSL. The only WSL mention was an already-denied
`wsl -l -v` environment probe before the user's rule was given.

## Runtime checkpoints (phone later connected; ADB, no WSL)

- Backups completed under `<private-backup>`; see its
  RESTORE.md/manifest. Temporary exporter app was uninstalled after verified copy.
- `--leak-only` succeeded twice (before and after one reboot):
  first boot worker=`0xffffffe5a5d4bb34` slide=`0x2594800000`;
  post-reboot worker=`0xffffffe890f4bb34` slide=`0x287fa00000` (2MiB aligned).
  Confirms leak indices 2284/2285 and SYM_UHID_WORKER.
- `--trace-only` (new mode in `port-5.4/src/exp.c`, build
  `exp-5.4-tracecheck`, SHA256 FA355C...3323A3D) was added. First run failed to
  find cred matches because the Moto trace ring defaults to only 7 KB per CPU
  (reads returned exactly 8192 bytes). Fix: `trace_prepare()` writes 8192 to
  `/sys/kernel/tracing/buffer_size_kb`; trace-only restores 7 at cleanup.
  Second run succeeded try1: bytes49152 pidhits881 reqhits27 sitehits27
  cred_matches2 pairs8; first cred=`0xffffff9e5e4089c0`,
  first blob=`0xffffff9e2cb7a880`. Then tracing_on restored0, rss_stat enable0,
  buffer_size_kb7. No UAF/spray code ran (trace-only returns before those).
- Logs saved in `backup/logs/leak-only-after-reboot.txt`, trace-only-run1/2.
- Not yet validated on-device: direct UAF trigger/reclaim, fixed 8-byte writes,
  credential/capability patches, AVC node patch. KSU endgame remains 5.15-specific.

### Single-shot UAF checkpoint result (2026-12-18 evening)

- Rebooted again with `adb reboot`, waited for authorized boot; fresh leak:
  worker.func=`0xffffffd0ebd4bb34`, slide=`0x10da800000` (aligned).
- Allocator audit: 5.4 `__alloc_skb` rounds payload 1664 to1664 + aligned
  `skb_shared_info` (estimated344 -> 64-byte aligned384), total2048=kmalloc-2k.
  5.4 `__GFP_ACCOUNT` does not add a separate kmalloc cache type (only NORMAL,
  RECLAIM, DMA enum). GFP_KERNEL=0xcc0, input_alloc flags0xdc0=GFP_KERNEL|ZERO.
- Built `exp-5.4-singleshot`, SHA256 588691a18a5fb3f98388ff8a68513012ef2406454763434710a9147c05c75228.
  Mode `--single-shot` performs leak+trace, requires `g_pair_cred[0]==g_tr_ptrs[0]`
  and canonical pointer, reads baseline euid, calls direct_uaf_write ONCE to
  cred+0x10, drains spray, reads euid from child, then exits. No retry/caps/AVC/KSU.
- Result: trace success try1 hello=1 bytes258048 pidhits1005 reqhits27 sitehits27
  cred_matches3 pairs8 target=`0xffffffa3ebd06b40`, baseline euid2000,
  direct_uaf_write returned0, post-write euid still2000, process exit1.
  Phone responsive, tracing_on0,buffer7,rss disabled. Log
  backup/logs/single-shot-run1.txt. No crash, no privilege change.
- Failure is in UAF free/reclaim/event path (or callback not delivered), not in
  leak/trace. Next step must be static audit of 5.4 wacom teardown/free timing and
  whether pad MUTE report actually reaches shared->touch_input; do not retry blind.

### Post-single-shot static audit (native source via git show)

- 5.4 `drivers/hid/wacom_wac.c` DOES have the dangling-pointer reader used by the
  generic descriptors: `wacom_wac_pad_event()` lines 2168-2180, for
  WACOM_HID_WD_MUTE_DEVICE(0xff0d0981) or TOUCHONOFF(0xff0d0454), checks
  `wacom_wac->shared->touch_input` then calls input_report_switch()/input_sync().
  The earlier focus on wacom_intuos_pad/intuos_irq was a different (non-generic)
  report path; these descriptors are HID_GENERIC so pad_event is relevant.
- rdesc_pad: usage ff0d0986 is WACOM_HID_WD_BUTTONCONFIG -> wacom_wac_pad_usage_mapping
  maps it to pad_input and sets WACOM_DEVICETYPE_PAD. usage ff0d0454 TOUCHONOFF sets
  has_mute_touch_switch and usage->type EV_SW. Outer digitizer usage0x39 is
  HID_DG_TABLETFUNCTIONKEY, nested logical usage0x20 is HID_DG_STYLUS, so field is
  also classified PEN. rdesc_touch top usage0x04 is HID_DG_TOUCHSCREEN -> FINGER ->
  TOUCH|DIRECT. wacom_get_hdev_data first compares paths with '/', and both uhid
  devices use PHYS_COMMON "uhidpair/99", so pairing may happen before sibling
  heuristics. Needs runtime confirmation but code path is plausible.
- Linux 5.4 `wacom_remove_shared_data` clears shared->touch and kref_put only; does
  NOT clear shared->touch_input. Touch input_dev is devm-managed (devm_input...);
  devres release drops reference -> kfree. Likely synchronous during destroy but
  not directly observed.
- `/proc/slabinfo` is readable from shell. Current caches: kmalloc-2k objsize2048,
  kmalloc-rcl-2k separate reclaim cache, NO kmalloc-cg-* cache. cred_jar objsize192
  with 2544 active, task_struct3968, avc_node72. So target/skb cache plausibly same
  kmalloc-2k; size math: 1664 payload + aligned skb_shared_info(344=>384)=2048.
- Single-shot output cred_matches=3. It wrote ONLY candidate0 (the first allocation),
  but exec can allocate multiple creds (prepare_exec_creds plus LSM/capability hooks).
  Original exploit probes up to12 candidates because candidate0 is not guaranteed live.
  Therefore the silent miss may be a wrong candidate, not a broken UAF. Need next a
  safe trace-only diagnostic to list all candidate addresses/order and/or inspect
  kmem_cache_free events, before requesting another one-shot target attempt.

### Trace candidate-order diagnostic after another clean reboot

- Rebooted again; fresh leak worker=`0xffffffedec74bb34`, slide=`0x2ddb200000`.
- Instrumented trace-only prints all candidates/pairs; ran twice.
  - candidates always 2 unique: candidate[0] appears ONCE in allocation order,
    candidate[1] repeats many times (same pointer and same blob pointer).
  - first run: [0]=0xffffff89d0b0b000 once, [1]=0xffffff89d0b0bf00 repeated;
    first blob=0xffffff89de1c8300.
  - debug run: [0]=0xffffff8a573193c0 once, [1]=0xffffff8a57319540 repeated
    (CHAIN_DEBUG shows one req hit for candidate0 then >=11 for candidate1).
  - g_npairs=8 comes from candidate1 repeated 7 times reusing same blob pointer.
- Inference: candidate0 is likely the once-allocated bprm exec cred; candidate1 is
  likely short-lived repeated override creds. Single-shot targeted candidate0, so
  "wrong candidate" is now less likely though not proven. Main suspicion returns
  to UAF free/reclaim/pad event delivery.
- Logs: backup/logs/trace-candidates-run.txt, trace-candidates-debug.txt.
  tracing_on=0,buffer7,rss disabled confirmed. No UAF attempt in this diagnostic.

### Root cause found: wrong DEV_EVBIT offset (fixed, not yet re-run)

- Built `--kmem-probe` (exp-5.4-kmemprobe SHA FE93CEA1...): enlarged kmem
  events including kfree/kmem_cache_free, created T+P, destroyed T, performed
  same spray, sent NO pad report. Raw per-CPU trace saved in
  phone-backup/kmem-probe-run1 and decoded by phone-backup/parse_kmem_probe.py.
- Heap trace: 6 input_dev allocations req1560->2048 by kworker pid7 on CPU0
  (site KASLR runtime ...dcecb8) = three for T then three for P. T alloc order
  pen A=`...aa9e8800`, touch B=`...aa9ee800`, pad C=`...aa9e9800`.
  A,C freed by kworker as unused during probe. B remained until our
  uhid_destroy(fd_t), then kfree by pid19031. After that B was reallocated by
  our process with req2048 bytes_alloc2048 gfp0x482cc0 at kmalloc site
  ...3b7dfc (the skb payload allocation). So the real touch_input slot was
  reclaimed by the spray. Also C happened to be reused by spray after earlier
  reuse. Note main pins exp to CPU0; spray_fire sees only CPU0 in saved mask, so
  all 512? Actually perCPU512 x one CPU=512 req2048 allocations self; all CPU0.
  That is well matched to freed slot on CPU0.
- Built `--pad-path` (exp-5.4-padprobe SHA 9E76639D...): kept both devices
  alive, opened T's new evdev event13 before creating P, sent pad reports
  {02,02},{02,00},{02,02},{02,00}, observed EV_SW SW_MUTE_DEVICE values 1,0,1
  on touch node. PASS: descriptors/pairing/pad_event delivery work. No free.
- Then audited fake input_dev vs 5.4 decompiled input_event at
  ffffffc010bcd718: it checks `*(u64*)(dev+0x28)` bit type before locking and
  calling input_handle_event. Our build_direct_uaf wrote evbit=0x20 at offset48,
  which is keybit, leaving real evbit zero. Thus input_event returned silently
  every time. Reclaim+delivery already worked; fake object was never entered.
  Fixed DEV_EVBIT from48 to40. Rebuilt `exp-5.4-singleshot2` SHA256
  63765f62eda817ae49293434cd7e09573ff8c9bf0971f28d4c29baea6a7073d2.
  NOT pushed/run yet; next step needs fresh explicit go for second one-shot.
- Logs to backup: pad-path-run1.txt, kmem-probe-run1.txt.

### Corrected single-shot run (second write attempt) - PHONE REBOOTED

- User approved; pushed exp-5.4-singleshot2 to /data/local/tmp/exp54, verified
  sha256 host=device 63765f62...7073d2. Ran same boot as diagnostics.
- Output: leak worker=`0xffffffedec74bb34`, slide=`0x2ddb200000`;
  trace try1 hello=1 bytes73728 pidhits1760 reqhits27 sitehits27 cred_matches2
  pairs8; target cred=`0xffffff8a55c25c00`; baseline euid2000; about to make one write.
  Then NO return from adb shell, exit255, device vanished. User confirmed phone
  rebooted. Fresh boot after ~55s: boot_completed1, uptime~59s, shell adb works,
  tracing_on0 buffer7. `getprop ro.boot.bootreason`/sys.boot.reason = watchdog.
  `/sys/fs/pstore` permission denied; logcat crash buffer only an unrelated app
  boot crash (encrypted storage), dmesg denied. Could not capture kernel panic.
- Therefore corrected fake object reached kernel event path but caused an apparent
  kernel panic/hang/watchdog reboot before post-write euid oracle. Unknown whether
  write landed. Possible causes to investigate statically (NO retry yet):
  1) target candidate0 may be stale not child's live cred; writing cred+0x10 to a
     freed/reused object could corrupt pointer and crash. Trace showed candidate0
     allocated once and candidate1 repeatedly; earlier inference candidate0 was
     live is now doubtful. Need determine live cred robustly without destructive
     probing.
  2) fake input_dev reached deeper path and faulted after write (e.g. spinlock or
     another field expected valid); inspect panic impossible due pstore denied.
  Phone now on fresh boot, /data/local/tmp binary is corrected singleshot2.
  Log local phone-backup/logs/single-shot2-run.txt; NOT yet copied to backup.

### CLEAN-BOOT RETRY SUCCEEDED: single UAF write changed child euid 2000 -> 0

- After the crash reboot, no diagnostic modes were run. Only read-only checks;
  then pushed exp-5.4-singleshot2 again (on-device exp54 had reverted to old
  padprobe after reset), verified SHA256 63765f62...7073d2, ran `--single-shot`.
- Fresh boot leak: worker.func=`0xffffffddba34bb34`, slide=`0x1da8e00000`.
- Trace: try1 hello1 bytes49152 pidhits907 reqhits27 sitehits27 cred_matches2
  pairs8. target cred=`0xffffffab01c46780` (pair/cred lists agree).
- baseline euid=2000; direct_uaf_write returned0; post-write oracle euid=0;
  `SINGLE_SHOT_SUCCESS`; process exit0. Phone stayed responsive (uptime ~254s,
  no reboot during run).
- After success: adb shell id still uid=2000(shell), `pidof exp54` none.
  tracing_on0,buffer_size_kb7,rss_enable0,triggers clean. No caps/AVC/KSU stage,
  no SELinux change, no persistence. Only child was transiently euid0.
- Confirms fixed DEV_EVBIT=40 made fake input_dev reach input_event/
  input_handle_event and UAF 8-byte write landed on candidate cred+0x10.
  Earlier corrected-attempt reboot likely because prior kmem/pad diagnostics on
  same boot changed heap/reclaim state; clean boot immediately before write works.
- Log saved workspace phone-backup/logs/single-shot-cleanboot-run.txt; copied to
  backup/logs/single-shot-cleanboot-run.txt.

### Root-probe after fresh ADB reboot: euid0 -> setresuid(0,0,0) succeeds, no caps

- Built `--root-probe` / exp-5.4-rootprobe, SHA256
  2052163622d8643c46f46c166f20f20a0c35b475ef01d3e6604e4b892fabd994.
  Uses same single euid UAF write, then tells temporary child to call
  setresuid(0,0,0) and report getresuid/getresgid/fsuid, /proc/self/status
  capability sets, SELinux enforce. No extra kernel writes.
- User approved ADB reboot; waited fresh authorized boot. No diagnostics run.
  Pushed hash-verified rootprobe and ran on fresh boot.
- Leak worker=`0xffffffe376d4bb34` slide=`0x2365800000`; trace try1 bytes65536
  pidhits962 reqhits27 sitehits27 cred_matches2 pairs8; target cred
  `0xffffff9118936180`; baseline euid2000 -> after one direct_uaf_write euid0;
  direct_uaf_write returned0; process exit0; phone stable.
- root-probe output:
  setresuid(0,0,0) rc=0 errno=0
  uid=0 euid=0 suid=0 fsuid=0
  gid=2000 egid=2000 sgid=917509 fsgid=2000
  CapInh=0 CapPrm=0 CapEff=0 CapBnd=0x8000c0 CapAmb=0 selinux_enforce=1
- sgid=0xe0005 (917509) is the low4 bytes of EV_SW event word written at
  cred+0x10; euid was upper4 zero. gids otherwise unchanged; no caps gained
  (CapEff/Prm 0), SELinux enforcing. setresuid only set UIDs+fsuid0.
- After probe: shell remains uid2000, no exp54 process, tracing_on0 buffer7
  rss disabled. Log workspace phone-backup/logs/root-probe-run1.txt copied to
  backup/logs/root-probe-run1.txt.
- Next possible stage if desired: capability grants via additional 8-byte UAF
  writes (original R+0x36/+0x3a/+0x3e attempts CapEff/Prm/Bnd); higher risk,
  multiple firings; SELinux still enforcing and will limit actions. No KSU.

### Bounded DAC capability increment succeeded (two UAF writes total)

- After another approved ADB reboot and fresh boot with no diagnostics, built
  exp-5.4-grantdac SHA256 81c47cdfcfad996253eea8c8508776f02f202231f42cc44f6e2b2d9ab6511a61.
  Mode `--grant-dac`: same euid write R+0x10, confirm euid0, then ONE additional
  direct_uaf_write(R+0x36) while child cred R still live (no setresuid yet).
  Then read CapEff/Bnd via child 'C', then root-probe 'U' setresuid/report.
- Fresh boot leak worker=`0xffffffdeab54bb34`, slide=`0x1e9a000000`;
  trace try1 bytes167936 pidhits980 reqhits27 sitehits27 cred_matches2 pairs8;
  target R=`0xffffffbf93129cc0`; baseline euid2000->0; first write rc0.
- Second direct_uaf_write(R+0x36) rc0. CapEff=0xe exactly bits1,2,3 =
  CAP_DAC_OVERRIDE,CAP_DAC_READ_SEARCH,CAP_FOWNER. CapBnd=0x8000c0 unchanged
  (no SYS_MODULE/MAC_ADMIN etc). No caps/bset original later writes executed.
- Then setresuid(0,0,0) rc0: uid=euid=suid=fsuid0; gids unchanged except sgid
  corrupted low4 of event word=917509 from euid write. After setresuid new cred
  retained CapEff=0xe. CapInh=0, CapPrm=0x5000000000000 (only invalid high bits
  48,50 from leading bytes of word at0x36; no valid permitted bits <=40,
  effective not subset of permitted but capable() checks effective), CapBnd
  unchanged0x8000c0, CapAmb0, selinux_enforce1.
- Phone stable no reboot: shell still uid2000, exp54 process gone, trace clean.
  Log workspace phone-backup/logs/grant-dac-run1.txt copied to backup/logs.
- Next if desired: harmless practical test of DAC capability inside temporary
  child before exit (e.g. read a chosen non-sensitive root-owned/special file)
  and/or make permitted consistent with a second overlapping store, then
  consider SELinux separately. No persistent work.

### Clean permitted/effective attempt (3 stores planned) - first write missed, phone rebooted

- Added `--grant-dac-clean`: after euid write + effective store atR+0x36,
  third store at R+0x2e to set CapPrm bits1,2,3; expects valid CapPrm=0xe,
  CapEff=0xe, eff subset permitted; high reserved bits48/50 remain.
- Built exp-5.4-grantdac-clean SHA256
  abae167f68544734167c6a23ec6f1079fda333efd9b8f12b0fd5da40db9ec04a.
- Rebooted via ADB, waited fresh unlocked boot. Ran --grant-dac-clean.
  Leak worker=`0xffffffe76714bb34`, slide=`0x2755c00000`; trace try1 bytes57344
  pidhits1047 reqhits27 sitehits27 cred_matches2 pairs8; target R
  `0xffffffb2a4d989c0`; baseline euid2000; first direct_uaf_write returned0;
  post-write oracle still euid2000; exit1. stderr also had an earlier leak
  retry warning "no evdev node for anchor index 2285" but leak ultimately worked.
- Guarded code correctly SKIPPED both capability stores (none attempted).
  Phone initially printed failure normally but then ADB vanished; after ~30s it
  was back boot_completed1 uptime44s bootreason=watchdog. So even the miss
  (likely missed reclaim or stale candidate0) left enough corruption/hang to
  watchdog reset after command returned. No retry was made.
- Log workspace phone-backup/logs/grant-dac-clean-run1.txt copied to backup/logs.
  Next: pause; retry same clean build only after explicit approval/fresh boot;
  consider improving reclaim reliability or reducing damage on a miss before
  repeated attempts. Note candidate0 has worked on two clean boots but may be
  probabilistic under heap state; this run target didn't respond.

### INCIDENT: accidental legacy full-chain run due CLI parse mistake (2026-12-18 ~20:40)

- User pointed out winget-installed newer adb. New path:
  <winget-adb-link> (Get-Command adb)
  resolves to WinGet\Packages\Google.PlatformTools_Microsoft...\platform-tools\adb.exe,
  version 37.0.4-17106620. Old path was 35.0.2. All future commands use Get-Command adb.
- While trying `--spray 32768 --spread 300 --kmem-probe`, parser treated
  `--spread` as taking TWO args, consumed `--kmem-probe` as spread_ms=0,
  overwriting spray_n=300. kmem_probe remained0, so the old kmemprobe binary
  (which also contains legacy full chain as default) ran the FULL LEGACY CHAIN.
- Observed output: spray=300 spread=0ms; leak worker=`0xffffffda0ed4bb34`
  slide=`0x19fd800000`; trace pairs8; child21443 cred=`0xffffffa43a716000`;
  candidates [1]=`...6000`, [2..8]=`...6780`; it performed euid attempts:
  cand1 tries1-4, cand2 tries1-2, cand3 tries1-2, cand4 tries1-2, cand5
  tries1-2, ALL reported euid=2000; then ADB dropped/exit255. At least12
  completed failed writes; did not print live cred success, no caps/AVC/KSU
  output observed. Phone auto-rebooted, returned uptime47s bootreason=watchdog.
  Again confirms failed UAF writes are NOT harmless and repeated auto-retry is bad.
- New boot stable. We removed all our /data/local/tmp artifacts: exp54,
  kmem_probe.meta/raw cpu0..7, cve99491.{out,exec.out,sh.out,ksu.out} (zero-byte
  files created by legacy cleanup). No exp54 process. Log preserved at
  workspace phone-backup/logs/incident-accidental-fullpath-run.txt and copied
  backup/logs/incident-accidental-fullpath-run.txt.
- Root cause/fix in source: `--spread MS` now takes exactly ONE strict integer
  arg (strtol endptr validated); --spray validates1..1000000; --spread validates
  0..600000. There is NO implicit full-chain default: user must pass explicit
  `--full-chain`, incompatible with bounded modes. Missing mode prints usage and
  exits2. Rebuilt safe binary `build\exp-5.4-grantdac-clean-v2` SHA256
  d1b664b8811c714f35220a70c9fdc3ceb2ef23aaf54c467d6c3231e535edb7f1
  (not yet pushed/run). Work paused to disclose incident; need fresh user go.

### Validated larger CPU0 spray (4096 payloads): did NOT reclaim touch slot

- User approved continuing. Pushed safe v2 (same hash d1b664...) to fresh boot
  from accidental-run reboot, only read-only/cleanup had been done. Ran:
  `exp54 --spray 32768 --spread 300 --kmem-probe` using new adb37.0.4.
  Output header correctly `[*] spray=32768 spread=300ms`, then kmem-probe only;
  no leak/trace/UAF trigger. Confirms fixed CLI parser works.
- Raw trace decoded: self pid19730 allocations req2048,bytes_alloc2048 on CPU0
  = exactly4096. Total raw events56618. But exact freed touch pointer
  B=`0xffffffa8ed944000` (allocated wacom worker pid17755 at site ...dcecb8;
  freed by exp pid19730 at rec1354 before first self req2048 at rec2071) had
  ZERO realloc hits among all4096 self allocations or any other alloc event.
  None of the six input_dev candidates was reused by self; kworker reused A,C,E
  for other req sizes. So more allocations did not help this run.
- Freed slot goes to a slab page not chosen by the CPU0 allocation stream within
  4096 allocations; allocator is not deterministic LIFO across slab pages. This
  invalidates "increase spray count = more reliable reclaim". No actual UAF
  write attempt was made this boot. Phone healthy: uptime~332s, tracing_on0,
  buffer7,rss disabled, shell uid2000.
- Logs: workspace phone-backup/logs/kmem-probe-big-run.txt copied backup/logs.
  Raw in workspace phone-backup/kmem-probe-big (not backup; ~2MB).
- Need next: study SLUB per-CPU/page selection or tune spray shape empirically
  with kmem probe on fresh boots (maybe fewer/more targeted, drain interleaving,
  cache active-slab manipulation) BEFORE any more write attempts. Do not run
  grant-dac-clean until reclaim confirmed in safe probe.

### User insight correct: restore upstream ALL-CPU sweep, original 4096/300 works

- Inspected pristine origin HEAD `src/poc.c` (not our modified exp.c). Its
  comments explain tuned spray: `poc` default cpu=-1 (all allowed CPUs);
  spray_fire with n>=8 does per_cpu=n/8 across every allowed CPU. Freed
  input_dev's slab page is where async probe ran; kfree slowpath returns object
  to that page's freelist, often not current CPU. Chunks of384 are one full
  all-CPU sweep; spread window exists because evdev reference may defer kfree
  ~30..35ms after UHID_DESTROY. Original exp.c pins cpu0 by default, so our
  copied exp spray only hitCPU0 =512 not intended4096. Increasing n on CPU0
  was wrong shape. User was right.
- Patch in port exp.c: capture initial sched_getaffinity mask into
  g_spray_mask/g_spray_mask_valid before main pins; spray_fire selects CPUs
  from that captured mask, temporarily pins each CPU per chunk, restores the
  caller's pinned mask afterward. Same default n4096 spread300 ->512 each on
  CPUs0..7.
- Built safe allCPU binary `exp-5.4-grantdac-clean-v3` SHA256
  a4f82e59d9408d675d7707096e964cdb2059814a30ae04d72b46623136d2bff0.
  ADB now winget37.0.4 via Get-Command adb exclusively.
- Fresh boot safe `--spray 4096 --spread 300 --kmem-probe`: parser correct,
  self req2048 allocs exactly512 on each CPU0..7 =4096. Raw trace showed real
  touched input_dev pointer B `0xffffff92a7085800` (second of six input allocs
  from wacom kworker pid5) freed by exp pid5247 then reallocated by self
  req2048,bytes_alloc2048,gfp0x482cc0. Also candidate C `...92a8fab000` was
  earlier reused/re-freed then reclaimed by self. Reclaim CONFIRMED.
  Raw workspace phone-backup/kmem-probe-allcpu-run1; log
  kmem-probe-allcpu-run1.txt copied backup/logs.
- Rebooted clean again. Ran `exp54 --grant-dac-clean --spray 4096 --spread 300`
  on v3 hash verified. Leak worker=`0xffffffd83114bb34`, slide=`0x181fc00000`
  (one leak retry warning benign); trace try1 bytes65536 pidhits1015 reqhits27
  sitehits27 cred_matches3 pairs8 target R=`0xffffff971da6d9c0`.
  W1 euid: baseline2000 -> post0, rc0.
  W2 R+0x36: rc0, CapEff=0xe, CapBnd=0x8000c0 unchanged.
  W3 R+0x2e: rc0, CapEff still0xe; after setresuid(0,0,0) rc0 uid/euid/suid/
  fsuid=0; gid=egid=fsgid=2000, sgid=917509 corrupted by W1 word;
  CapInh=0x5000000000000, CapPrm=0x500000000000e, CapEff=0xe,
  CapBnd=0x8000c0, CapAmb0, selinux_enforce1.
  Valid bits: CapPrm=0xe, CapEff=0xe, eff subset permitted YES. Reserved invalid
  bits48/50 remain in CapInh/CapPrm from word shape; no valid unexpected bits.
  All three writes hit first attempt, no crash, exit0.
- After success phone stable uptime129s, no exp54 process, shell uid2000, trace
  clean. Logs backup/logs/grant-dac-clean-allcpu-run1.txt and kmem-probe-allcpu-run1.txt.
- Next potential: practical harmless capability test inside same temporary child
  after W3, or discuss SELinux. Persistent root not goal. Keep using safe probe
  on fresh boots to tune, never blind retry after misses.

### Practical DAC capability read test: SELinux denies with EACCES (expected boundary)

- Built v4 `exp-5.4-grantdac-clean-v4` SHA256
  899ea58a6f3cae6e33dac546486b0c589cbe1b00c388a4d233321568ebb02666.
  Adds child command 'T' after root-probe U: open("/data/system/packages.xml",
  O_RDONLY), if opened read1 byte and zero/discard it; returns only ok/errno,
  never content. Target owned system:system (1000:1000) mode0660 label
  system_data_file, baseline adb shell cannot read (rc1).
- Rebooted clean via new adb, verified hash, ran `--grant-dac-clean --spray4096
  --spread300`. All three writes hit first attempt, exit0:
  leak worker=`0xffffffde8c14bb34` slide=`0x1e7ac00000`; trace try1 bytes90112
  pidhits1007 reqhits27 sitehits27 cred_matches2 pairs8; target R
  `0xffffffadab823a80`; baseline euid2000->0; W2 rc0 CapEff0xe; W3 rc0 CapEff0xe;
  after setresuid rc0 uid/euid/suid/fsuid0; CapInh0x5000000000000
  CapPrm0x500000000000e CapEff0xe CapBnd0x8000c0; valid Prm0xe/Eff0xe subset yes.
- cap-test: open("/data/system/packages.xml",O_RDONLY)=DENIED errno=13 (EACCES);
  no byte read because open failed. This is expected SELinux enforcing boundary
  for shell capability use (upstream docs also found capability-class check
  denies CAP_DAC_OVERRIDE for shell). Effective Cap bits remain present; failure
  is not missing bits. No contents shown/logged.
- Phone stable, no exp54 process, shell uid2000, trace clean. Log
  workspace phone-backup/logs/cap-test-run1.txt copied backup/logs.
- Next original route: SELinux permissive AVC-node work (original exp stage uses
  SYN zero store at R+0x1c to fsuid/fsgid0 then setenforce attempt; but note
  setresuid already sets fsuid0 here, still AVC capability deny). Higher-risk
  writes require fresh approval/increments. No KSU-compatible module yet.

### Non-patching AVC observation succeeded; candidate node found, nothing modified

- User approved safer first AVC increment (observe denied setenforce + node
  only, no AVC write). Added `--avc-probe` to v5 exp-5.4-avcprobe SHA256
  c06d2cb2150ced75b7dedc649d404dc17dc1b19b04c233014cc1a929cbb65335.
  Mode runs same euid + two cap stores + setresuid + cap read test, then parent
  trace_prepare re-arms kmem trace (8MB, on all? parent pinned0; child pinned0)
  and sends child command 'A'. Child with fsuid0 opens enforce O_WRONLY, writes
  "0" while enforce=1; if write unexpectedly succeeds it immediately reopens
  and writes "1" to restore. It captures trace_avc_ptr(pid) using low21
  0xef924, returns node and results. NO direct_uaf_write to node/flags.
- Fresh adb reboot, hash verified on device. Run:
  leak worker=`0xffffffddd074bb34` slide=`0x1dbf200000`; trace try1 bytes53248
  pidhits915 reqhits27 sitehits27 cred_matches2 pairs8; R=`0xffffff98a4332840`;
  W1 baseline2000->0; W2 CapEff0xe; W3 CapEff0xe; valid Prm0xe/Eff0xe consistent;
  root UID/euid/suid/fsuid0 gids same as prior; CapBnd0x8000c0 selinux_enforce1.
  cap-test packages.xml still EACCES13.
- AVC observation: open_ok=1 open_err=0, write_ret=-1 write_err=13 EACCES,
  fsuid=0, enforce_before=1, restore_attempted=0, enforce_after=1.
  trace candidate node=`0xffffff98b7d50a68` canonical high0xffff.
  `[+] AVC_PROBE_DENIED_NODE_FOUND`: denied write allocated node as expected;
  nothing patched, SELinux remained enforcing.
- Phone stable no exp54, shell uid2000, enforce=1, tracing clean buffer7 rss0.
  Log archived backup/logs/avc-probe-run1.txt.
- IMPORTANT correctness note: original full path calls direct_uaf_write_syn
  R+0x1c to zero fsgid (and fsuid) before opening enforce. Our child already had
  fsuid0 from setresuid and open succeeded, so no SYN store was needed for this
  probe. Only eventual risky write would be direct_uaf_write(node+28,...), which
  sets avd.flags permissive and clears xp_node low half. Upstream says decision
  has xp_node NULL; not yet checked on5.4. Need fresh user approval for patch.

### First single-write AVC grant attempt MISSED; no state change, phone stable

- Built `exp-5.4-avcgrant` SHA256
  ae9d50b97b31831f9e9328c3f8583501c34d7543c79d9ec8dc2f85db07d478e4
  with `--avc-grant`: same three cred stores, A denied-write observation, then
  exactly ONE direct_uaf_write(node+28, spray4096/300 all-CPU). Then child
  command G tries setenforce0; if write succeeds immediately reopens and
  writes1 to restore Enforcing. No retry.
- Phone fresh reboot (uptime135) and hash verified. Run1:
  leak worker=`0xffffffd8f894bb34` slide=`0x18e7400000`; trace try1 bytes102400
  pidhits973 reqhits27 sitehits27 cred2 pairs8; R=`0xffffff9b6a0c9540`.
  W1 euid0, W2 CapEff0xe, W3 consistent, U uid/euid/suid/fsuid0 caps good;
  packages read still EACCES; A observation open1 write-1 errno13 node
  `0xffffff9b507597e0` canonical enforce1→1.
  Parent wrote once to node+0x1c=`0xffffff9b507597fc`, function returned0.
  Child G: open1, write0_ret=-1 errno=13, enforce_mid=1, restore_attempted0,
  enforce_final=1. Program exit1, `single flags write missed, NOT retrying`.
  Phone stayed same boot stable, shell uid2000 enforce1 trace clean.
- Source audit5.4: `struct avc_entry {u32 ssid;u32 tsid;u16 tclass; struct
  av_decision avd; struct avc_xperms_node *xp_node;}`; `struct av_decision
  {u32 allowed;u32 auditallow;u32 auditdeny;u32 seqno;u32 flags;}`; so offsets
  ssid0 tsid4 tclass8 pad2 avd.allowed12 auditallow16 auditdeny20 seqno24
  flags28 xp_node32 -> +0x1c for flags correct. avc_node adds hlist16+rcu16 =
  72 bytes, matches slabinfo. `AVD_FLAGS_PERMISSIVE 0x0001`. `avc_denied`
  returns EACCES only if enforcing && !(avd->flags &1). `avc_insert` caches
  denied decisions too; node should persist until reclaim/eviction. So offset
  and semantics confirmed. Miss likely UAF reclaim miss (4th fire) OR node
  evicted during direct_uaf_write's virtual-device/SELinux activity before the
  write. Upstream original retried AVC up to4 rounds; first miss not unexpected.
- Log archived backup/logs/avc-grant-run1.txt. Need decide whether retry same
  bounded mode on a fresh boot (user approval), optionally investigate cache
  eviction pressure. No AVC/SELinux change occurred in miss.

### Second AVC single-write attempt also missed; research into other-device ports

- Rebooted fresh (uptime67s), same exp-5.4-avcgrant hash ae9d50... on device.
  Run2: worker=`0xffffffd972f4bb34` slide=`0x1961a00000`; R=`0xffffff8742ce19c0`;
  W1/W2/W3 + U all succeeded; cap-test EACCES13 as before.
  A observation node=`0xffffff86d188d5a0`, open1 deny EACCES13 enforce1.
  W4 to node+0x1c returned0 but G write0 still denied EACCES13; enforce_mid1,
  restore_attempted0, enforce_final1; exit1 no retry. Phone stable same boot,
  enforce1, tracing cleaned, shell uid2000. Log backup/logs/avc-grant-run2.txt.
- User prior instruction: if second miss, stop retrying and study other-device work.
  git clone failed with Windows schannel credential error; used raw.githubusercontent
  web_fetch for public README/docs (external untrusted reference only).
  Public ports found: KrisTHL181/diting-temp-root (5.10.246); Shiho-Patch/
  cve-2026-99491-kernel-elevate; MaheshSharan/T3Ultra-CVE-2026-99491;
  ChaYeWuu/prague-CVE-2026-99491 (also XRING-CVE-2026-99491 referenced).
- KEY: Prague docs/stage-P5-avc-enforce.md: their earlier v2 crashed because they
  patched the LAST avc_lookup node which was tclass=7 (SECCLASS_PROCESS),
  corrupting process decisions. Fixed by kretprobe `r:irq/vnode avc_lookup
  node=$retval:x64 ssid=$arg1:u32 tclass=$arg3:u32 comm=$comm:string`, accepting
  only tclass=1 SECCLASS_SECURITY, node!=0; requested=128 SECURITY__SETENFORCE
  secondary check. First two trace lines had node0 misses; third was real.
  Same process writing enforce multiple times only first hits SECURITY check;
  later writes only tclass7/8. They used different writable-value primitive
  (value=1 word via sw_state initial opposite; writes sequence with sw bit).
  Our 5.4 Moto lacks shell kprobe access: /sys/kernel/tracing/kprobe_events and
  dynamic_events Permission denied; /proc/kallsyms Permission denied. So cannot
  directly reuse kretprobe filter; need emulate by tracing only the write call
  and/or enumerating all kmem avc candidates.
- OTHER KEY: diting README says fresh boot initially unreliable; first attempt
  at uptime~90s panicked, retry at uptime633s succeeded; recommends wait 5-10min
  after boot and restart before every run. T3Ultra README: unreliable UAF write,
  multiple attempts normal, restart before every run, direct adb shell more
  reliable than app UI load. Prague uses tuned SPRAY_PAIRS=48, wait100ms after
  destroy, spray8192, spread700ms to lower miss->panic probability; validates
  and retries each shot up to3. Our successful writes all at uptime~60-130s;
  two AVC misses also early. Next attempt should wait until uptime>=600s.
- Possible cause of both misses: our trace_avc_ptr returns last kmalloc at
  avc_alloc_node callsite while child A had tracing active across open(O_WRONLY)
  AND write; open may allocate allowed AVC nodes for other classes. Last may not
  be the SECCLASS_SECURITY node. Need improve observation to arm trace only
  immediately before write(enforce) and report all candidate allocations/count,
  then use strongest candidate; cannot filter tclass without kprobe/read.
  Do not do another flags write until node identification improved.

## 2026-12-30 — recovered phone, bootloader unlocked, improved AVC probe

- User recovered the same fogo. Same build/kernel, SELinux Enforcing.
- Stock factory archive on PC:
  `XT2418-1_V1UFNS35H.193-20-17.xml.zip`, 5,139,946,016 bytes, SHA256
  `9647df5e777e27a4e4ffd4cc19135502a7ae560818dc230091479d1bd23a3`,
  passes full 7z CRC test, 31 files. Extracted boot.img/bootloader.img match
  repo copies. Entries are FOGO_G build 193-20-17; archive basename says XT2418-1.
- User enabled OEM unlocking and obtained Motorola unlock key; bootloader is now
  unlocked and phone wiped. Verified flash_locked=0, verifiedbootstate=orange,
  vbmeta device_state=unlocked, sys.oem_unlock_allowed=1. `/data/local/tmp`
  empty after wipe. Stock recovery is now a realistic fallback for soft bricks.
- Improved non-patching AVC probe:
  - trace_avc_ptr also fills g_avc_hit_count / g_avc_hit_ptrs[8].
  - avc_probe_result extended with hits_first, hits_second, write2_ret/err,
    node_second, candidates[8].
  - child command A opens enforce O_WRONLY before arming trace. Arms trace only
    around first write0. Drains trace. If denied, resets/rearms and repeats the
    denied write to test cache. Unexpected success would restore enforce1.
  - No AVC patch in this probe.
- Built exp-5.4-avcprobe-v2 SHA256
  `58760f3df7ce4ec5f294a74a1374a03d71dc7720d2869456d2f2d8c0785d3ca3`.
- Safe probe on settled fresh post-wipe boot: all three cred writes + root-probe
  + cap-test succeeded/consistent as before. AVC observation:
  `first_hits=1 candidate=0xffffffbeda5ff828`, second denied write
  `hits_second=0`, enforce1->1. Exactly one allocation inside write and cache
  hit on retry. No node bytes modified. Phone stable.

## 2026-12-30 — explicit single-write AVC grant SUCCESS

- Rebooted fresh, waited uptime >=620s. Still bootloader unlocked, Enforcing.
  Device binary hash verified as avcprobe-v2 above.
- Run `--avc-grant --spray 4096 --spread 300`:
  - leak worker=`0xffffffea2bf4bb34`, slide=`0x2a1aa00000`; trace try1
    bytes49152 pidhits885 reqhits27 sitehits27 cred_matches2 pairs8.
  - target cred=`0xffffff98cfc52cc0`; W1 euid2000->0; W2 CapEff0xe;
    W3 CapEff0xe; valid CapPrm0xe/CapEff0xe; setresuid rc0 all UID/fsuid0.
  - improved write-only observation: first_hits=1 candidate
    `0xffffff98d339f9d8`; second denied hits0; enforce1->1.
  - parent ONE direct_uaf_write(node+0x1c = 0xffffff98d339f9f4) returned0.
  - child G: open1 errno0, write0_ret=1 errno0, enforce_mid=0,
    restore_attempted1 restore_ret1 errno0, enforce_final=1.
  - `[+] AVC_GRANT_SUCCESS`, process exit0. Phone stable same boot no reboot.
    Post-check uptime636s locked0 getenforce=Enforcing shelluid2000 noexp54
    tracing_on0 buffer7 rss0.
- Meaning: one exact cached decision's avd.flags bit0 patched; child setenforce0
  succeeded and global SELinux actually permissive briefly; immediate fresh-fd
  setenforce1 succeeded before exit. Not persistent root, no module loaded.
- Logs copied: `avc-probe-v2-run1.txt`, `avc-grant-v2-run1.txt`.
  Published repository updated with this addendum and new evidence/source.
