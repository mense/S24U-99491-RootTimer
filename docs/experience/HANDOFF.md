# CVE-2026-99491 移植主线 · 交接单

> 用途：旧会话已达 44 MiB / 12603 行，断网必触发界面跳动。本文件用于在**新会话**中无损续接。
> 更新：2026-12-03 02:30

## 1. 目标与环境

- 目标机：三星 SM-S9280ZCS6DZK2，内核 `6.1.145-android14-11-3254743-abS9280ZCS6DZK2`
- 漏洞：CVE-2026-99491（Wacom uhid touch/pad UAF）
- 工程目录：`<repo>/cve99491_port`
- 源码：`port/exp_dzk2_sw.c`（主）、`port/ksu_boot.c`、`port/ko_patch.c`
- adb：`<sdk>/platform-tools/adb`（序列号 `<device-serial>`）
- 编译：
  ```
  cd /d/workbuddy/WorkBuddy/cve99491_port
  ./node_modules/@oven/zig-win32-x64/zig.exe cc -target aarch64-linux-musl -O2 -static -w \
    -o exp_dzk2_sw port/exp_dzk2_sw.c port/ksu_boot.c port/ko_patch.c -lpthread
  ```
- 参考实现（方法论已验证一致）：`CrackerCat/CVE-2026-99491`（5.15 红米 K70）、
  `CrackerCat/Yunnijian-CVE-2026-99491`（6.18 一加 16）
- 详细过程记录：`<workspace>/24u-chc/DZJ3_99491_主线索引与路径审计_20261202.md`

## 2. 已证死的环节（1~5）

| # | 环节 | 证据 |
|---|---|---|
| 1 | UAF 可达：touch 注销只清 `wacom_wac.touch_input`，不清 `shared->touch_input` | kprobe 抓到 24 条 EV_SW 走 fake dev |
| 2 | 打败 booster：裁剪描述符后 evbit 0x2b→0x21，`sec_input_boost` 不 attach | 对象被真 kfree |
| 3 | reclaim 命中 | 同一 hash `f7d433ca` 前后对照 |
| 4 | 门禁全过（evbit/swbit/sw 翻转/num_vals/vals） | kprobe：nv 0→1→2，vals=目标地址 |
| 5 | 任意 8 字节写原语 | `core_pattern` 首字节变 `05`，两次独立复现 |

写出的字：`05 00 0e 00 00 00 00 00`（= `struct input_value{type=EV_SW, code=0x0e, value=0}`）。

## 3. 卡点（环节 6）：写没打到活 cred

已排除：
- **偏移**：`vmlinux.btf` 权威确认 `struct cred`（size 0xb0）：
  `usage@0x0, uid@0x4, gid@0x8, suid@0xc, sgid@0x10, euid@0x14, egid@0x18,
   fsuid@0x1c, fsgid@0x20, securebits@0x24, cap_inh@0x28, cap_per@0x30,
   cap_eff@0x38, cap_bset@0x40, cap_amb@0x48`
  → 写 `cred+0x10` 就是 sgid+euid，语义正确，不用改。
- **input_dev 偏移**（BTF）：`evbit@0x28, swbit@0xc8, sw@0x1d0, h_list@0x5d0,
  num_vals@0x5f0, vals@0x5f8`
- **地址发现方式**：改为 `SELF_TARGET`——`fork()` 时 `copy_creds()` 必然
  `prepare_creds()` 分配一条 cred，按**父进程 pid** 过滤 trace，只接受唯一候选。
  实测拿到 `0xffffff887678cf00` 这样的真实 cred_jar 地址（相邻两次差 0xc0，
  与 cred_jar 对齐一致）。

未解决的事实：
- 三次 fire（a1/a2/a3），子进程 `Uid:` 全部保持 2000。
- 但 `mark.txt` 显示 a3 **完整跑完**（`rep1/2/3 → self-fired → self-done`，02:23），
  手机在 **02:24** 才重启 → **延迟崩溃**。
- 所以"没崩"不能证明"没写"，"没效果"也不能证明"打偏"。判据必须换成**确定性可观测**。

## 4. 当前正在做的事

新增 `CALIB_UTS` 自校验分支（已编译，`md5=2430e3a37c4e1f3495bc50e45238cef1`）：
把同一个写原语打到 `init_uts_ns.name.nodename`（`.data`，普通进程可读回），
打完在进程内 `uname()` 读结果：

```
init_uts_ns 链接地址 0xffffffc00a3e1cb8，new_utsname.nodename 偏移 0x41
target = 0xffffffc00a3e1cb8 + slide + 0x41
slide  = g_cred_site_full - CRED_SITE_LINK(0xffffffc0080e5158)
```

- 命中 → `nodename` 首字节变 `05`，`uname -n` 立刻可见 → **写落地，问题在地址/对象**
- 未命中 → 无任何可观测变化 → **问题在 reclaim 命中率**

运行（**不需要 root**）：
```
cd /data/local/tmp && SELF_TARGET=1 CALIB_UTS=1 WB_MARK=1 ./exp_dzk2_sw --cpu 4
```

## 5. 铁律（务必继续遵守）

1. **判据必须在非 root 上下文验证**。`su -c` 下 child 继承 root，`geteuid()==0`
   是假阳性（已烧过一次）。`SELF_TARGET` 已硬性拒绝在 root 下运行。
2. `ONE_SHOT` 下**没有外部地址就绝不开火**，禁止回退到 trace 里的旧地址
   （这条兜底已直接导致 2 次死机）。
3. 不得自行改换交付目标；不得自行升级基线、改版本号、删除任何文件。
4. 任何软重启/重启操作必须先经用户确认。
5. 推送二进制后必须 `md5sum` 校验（panic 后 `adb push` 可能留下同尺寸全零文件）。
6. trace 观测用**独立实例** `/sys/kernel/tracing/instances/<x>/`，且 EXP 会关
   `tracing_on`，必须传 `KPROBE_WATCH=1`；kprobe 参数：`commit_creds` 入参在 **x0**。
7. 手机 root 不持久，重启后需用户用 98260 工具重新 root。

## 6. 下一步（按顺序）

1. 跑 `CALIB_UTS` 3 次，统计命中率 → 决定是修 reclaim 还是修地址。
2. 若命中率低：优先怀疑 **free 落在哪个 CPU 的 freelist**（wacom remove 可能在
   其他 CPU/工作队列执行），考虑多核并行 spray 或 `ORIG_ORDER + UAF_FREE_DELAY_MS`。
3. 若命中率高：说明写到了正确地址但对象不对，回头核对 trace 候选与
   `/proc/<pid>/status` 的对应关系。
4. 环节 6 通过后，7~9（caps 三连写 `cred+0x36/+0x3a/+0x3e`、AVC 节点 permissive、
   加载 KSU）都是同一原语换地址，参考 6.18 移植文档：**故意不写 uid/euid**，
   只写 caps，避开三星 Defex 的"未 setuid 变 0"检测。
