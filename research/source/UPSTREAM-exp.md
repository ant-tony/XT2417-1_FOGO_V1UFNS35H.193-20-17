# EXP 设计说明（5.15 移植）

本文记录最终利用链、试过的路线及弃用原因。代码入口见 `src/exp.c`，验证输出见
`README.md`。

## 1. 最终链路

二进制无子命令，直接运行完整链路：

```bash
/data/local/tmp/exp [--spray N] [--spread N MS] [--cpu N] [--syms PATH]
```

前置资产（设备侧）：

- `/data/local/tmp/ksu-a13.ko`：KernelSU 管理器 APK 里的 `android13-5.15_kernelsu.ko`；
  缺失时由管理器 APK 经 `ksud debug extract-binary` 现场提取。
- `/data/local/tmp/ko-syms-5.15.178.txt`：本内核的符号表（`make push` 会推送）。

步骤：

1. **KASLR**：uhid 描述符伪造 ToolSerial 数组，触发
   `wacom_wac_pen_serial_enforce` 的 OOB 读（CVE-2026-98499），经
   `EV_MSC/MSC_SERIAL` 读出 `uhid_device_add_worker.cfi_jt`，减链接地址得到
   slide。
2. **cred 发现**：shell 属于 `readtracefs`，且 `kmem/rss_stat/trigger` 可写；
   子进程 exec 后，其 committed cred 与 SELinux blob 以配对形式出现在
   per-CPU 原始 trace 里（cred `bytes_req=0xb0`，分配点低 21 位 `0x18a128`）。
3. **写原语**：CVE-2026-99491 释放相邻 touch `input_dev`（kmalloc-2k）；pad 的
   MUTE 报告仍对其调用 `input_event()`。用 skb 回收该槽位得到 `vals` 指针任意
   的假 `input_dev`，`input_handle_event()` 会写入固定 8 字节、无间接调用
   （classic CFI 不参与）：
   - 开关词 `05 00 0e 00 00 00 00 00`；
   - SYN 词：`sw[]` 状态位留空，开关事件被丢弃，`input_sync()` 的
     `EV_SYN/SYN_REPORT` 追加 `input_value(0,0,0)` —— 8 个干净零字节。
4. **凭据**：euid oracle 写 `cred+0x10`（euid=0、sgid=0x000e0005），子进程经
   status 管道回报 `geteuid()`，首个命中即 live cred；再用 `R+0x36/+0x3a/+0x3e`
   三次重叠写把 `CapEff/CapBnd` 钉到 `0x0005000e0005000e` 并用
   `/proc/self/status` 校验。
5. **permissive 窗口（不写 `selinux_state`）**：SYN 词把 `fsuid/fsgid` 置 0，
   子进程按 owner 权限位打开 root 属主 `0644` 的 selinuxfs `enforce`；被拒的
   `write` 分配 72 字节 `avc_node`，由 tracefs kmem trace 抓分配点（低 21 位
   `0xaca00`）。开关词写 `node+28` 置 `AVD_FLAGS_PERMISSIVE`（`avd.flags` bit0），
   `avc_denied()` 对这条缓存决策返回 0，子进程自己的 `setenforce` 写被放行。
6. **KernelSU**：父进程先把 `kernelsu.ko` 按本 boot 的 slide 打补丁到
   `/data/local/tmp/ksu-patched.ko`（子进程 fsuid 0 无法在该目录建文件），子进程
   在窗口内 `finit_module`，立即恢复 Enforcing，执行 `ksud install` 和
   `GRANT_ROOT`。之后 `su -c id` 得到 uid 0 / `u:r:ksu:s0`。

所有目标都走 `dev->vals` 直接指针，不再需要 anchor 搜索或 24 字节记录链。

## 2. 试过的路线与弃用原因

| 路线 | 机制 | 结果 |
|---|---|---|
| anchor + 24 字节记录链 | 伪造 evdev client，`__pass_event` 写 `input_event` | 移除：只能从 anchor 向上寻址，需要额外的布局/回收配合；直接 vals 写已足够，减少风险面 |
| `selinux_state-6` pad 写 | 清 `enforcing(+0)` 开 permissive | 弃用：8 字节词破坏 `sel_netport_hash[255].list.prev`；port-255 bind 或 KSU 的 `sel_netport_flush` 会 panic（`md_history` #344–#346 实证） |
| blob SID 改 init + 合法 `module_load` | 把 cred blob 的 SID 指到可加载模块的域 | 弃用：stock 策略没有任何域拥有 `setenforce`/`module_load` 路径；`ksu_file` 类型在模块加载前不存在 |
| selfperm（子进程自己开窗） | 加载前由子进程执行 pad 写 | 弃用：仍依赖 `selinux_state-6`，同样破坏 netport |
| CAP_DAC_OVERRIDE 打开 enforce | 补 DAC 位后直接打开 | 失败：capability class 检查对 `shell` 拒绝；改走 fsuid 0 的 owner DAC 位 |
| AVC 决策节点改写 | 置 `AVD_FLAGS_PERMISSIVE` | **保留**：本机验证，无 `selinux_state`/netport 副作用 |
| reexec / forkexec 布局 | 自拷贝后 exec / fork 后 exec | 移除：本机 real_cred 布局下 inline 已验证；其它布局分支未在本机验证，增加代码面 |
| feature set `su_compat`/`shell_su_adb_only` | 调 ksud feature | 移除：`allow_shell=1` + `GRANT_ROOT` 已给 adb shell su；exec'd ksud 只继承 cap_bset，kset 会 EPERM |
| `permhold` 120s 对照 | 只开窗、不加载 | 删除：已证明不存在 ROM permissive 看门狗；重启来自 netport 损坏 |
| pair / leak / chain 等调试阶段 | 分阶段自检 | 删除：只保留完整链路 |

## 3. 关键细节

- **AVC 节点布局**：`ssid@0 tsid@4 tclass@8 avd.allowed@12 auditallow@16
  auditdeny@20 seqno@24 flags@28 xp_node@32 hash@40 rhead@56`（72 B）。
  pad 词写 `flags=0x000e0005`（bit0 = `AVD_FLAGS_PERMISSIVE`），同一 8 字节把
  `xp_node` 低 4 字节清零；该决策没有 xperms（`xp_node == NULL`），不会被解引用。
- **fsuid 0 的边界**：`enforce` 为 `0644 root:root`，owner 写位足够；selinuxfs
  的 `file write` 在 stock 策略里已授予 shell，缺的只是 `security:setenforce`。
- **子进程日志**：fsuid 0 在 0771 的 `/data/local/tmp` 下不能建文件（other 只有
  x），四个 proof 文件由父进程预创建为 0666。
- **KSU 打补丁**：230 处（vermagic + 229 个未定义符号 → 链接地址 + slide，
  `track_throne` 的 `ksu_cred` 改 `init_cred`）；模块缺失时用管理器 APK 的
  `ksud debug extract-binary` 提取。
- **失败处理**：KASLR 泄漏 4 次重试；trace 窗口要求 ≥2 对 cred/blob，否则换子
  进程重来（最多 96 个）；euid oracle 逐候选探测（首个 4 次、其余 2 次）。
  每次直接写都是独立的 UAF，会偶发未命中：caps 阶段按回读的 `CapEff/CapBnd`
  逐写补射（8 轮，W3 最后跑以保证 `cap_bset=0xe`）；AVC 阶段 SYN 写和节点
  重抓各 4 轮。未命中本身也可能触发 kernel panic（回收失败后 pad 报告命中
  垃圾对象），属于该写原语的固有风险。
- **panic 后的资产**：`adb push` 不保证落盘，设备 panic 重启后
  `/data/local/tmp` 里的二进制可能变成同尺寸的全零文件（exec 会静默失败）。
  重推后务必 `adb shell md5sum /data/local/tmp/exp` 与宿主校验一致再运行。

## 4. 验证

2026-11-21，clean boot（5.15.178，Enforcing，无模块）：

```
[*] cand 1/8 try 1 euid=2000
[*] cand 1/8 try 2 euid=0
[+] live cred 0xffffff8007773540 via euid oracle
[*] cap_effective=0xe0005000e cap_bnd=0x800000     (W3 未命中)
[*] cap_effective=0x5000e0005000e cap_bnd=0xe      (补射收敛)
[+] avc: shell setenforce granted
[ksu] finit_module=0 errno=0 enforce=1
[ksu] enforcing restored after finit_module: 1
[ksu] module live
[ksu] GRANT_ROOT ioctl: rc=0 errno=0
KSU_DONE rc=0
```

同一次运行里 AVC 第一轮 SYN 写也撞上未命中（`open=0 errno=13 fsuid=2000`），
第二轮补射后拿到 fsuid=0 与节点地址。`su -c id` → `uid=0 ...
context=u:r:ksu:s0`；`getenforce` → `Enforcing`；`/proc/modules` →
`kernelsu ... Live`。同一 boot 内对 port 20479（`pnum & 0xff == 255`）做
bind 不再 panic，确认 netport bucket 未被破坏。
