# A55 vs S25 POC：99491 利用方式源码级对比

> 2026-12-15 02:2x。均基于本地克隆源码：`ref_a55/`（minhmc2007，6.1.162 GKI，9863 行）
> 与 `ref_s25_gsmchen/`（gsmchen，6.6.127，3070 行）。目标机：S24U / 6.1.145 / DZK2。

## 一句话

两者是**两种完全不同的利用架构**：S25 是"冻结 victim 在 exec 窗口、写 bprm->cred"的
精简外科手术；A55 是"任意内核读 + 伪造 cred + setcon"的通用重型框架。
**对我们的 6.1.145，A55 架构更对口（同内核、偏移逐字一致、不依赖 kcmp），
S25 的具体写序列/DEFEX 步是最佳参考补丁。**

## 八维度对比表

| 维度 | S25 POC (gsmchen, 6.6.127) | A55 (minhmc2007, 6.1.162) |
|---|---|---|
| **架构** | exec 窗口内写 `bprm->cred`，冻结 victim 在 `exec_mmap` | real_cred 模式：任意读 → 从 `init_cred` 伪造 cred → 写 `task->cred`/`real_cred` → `setcon` |
| **victim 冻结** | `kcmp(KCMP_VM)` + 60000 VMA mprotect 车队卡 `exec_update_lock`（hold.c 408 行）| **不用 kcmp**；ptrace attach + 独立 holder，靠 exec/bprm 窗口或自产 cred |
| **写原语** | skb spray 假 input_dev，每笔 `store_verified()` 读回 num_vals 验证 | uinput 链 `uchain_re()`：grab 指向 anchor handle，每次写只改 outq+注入 evdev 事件，**不重造 UAF 窗口** |
| **KASLR** | raw ftrace `call_site`（`input_allocate_device` 内 kmalloc），需 tracefs | CVE-2026-98499 风格 `leak_word()` OOB 读 waitq self ptr（uhid worker），**不依赖 tracefs**（另有 tracefs 模式）|
| **cred 定位** | exec 窗口 raw ring 扫 `prepare_creds+0x20` 分配，多次扫描+校验 | 任意读走 `__per_cpu_offset[] → rq->curr → task`，comm marker 验证；或 tracefs ring |
| **cred 改写** | 5×zero 写（uid/suid/euid/fsuid/gid @0x8..0x28）+ caps fixed 写；可选 `ROOTW` 段 | `evict_zero` 清 5 个 id 字段+securebits，`evict_caps` 填 5 个 cap 字段（`0x0000ffffffffffff`）；bprm 窗口内完成 |
| **DEFEX/KDP** | DEFEX features 写 `0xffffffc081811534+slide`（可选 `DEFEX` 开关）；KDP 主开关先清（实为 perf_event_paranoid 校准锚点，注释笔误）；`prepare_ro_creds` RO 副本处理 | profile 字段 `sym_defex_creds_fast_hash`，写 `hash+slide+pid*8`（pid≤32768），与反汇编铁证一致；**不写 features**，靠清 hash 走 no-record |
| **SELinux** | 可选 `SELINUX` 开关写 `selinux_state-7` 置 permissive；AVC 缓存路线另备 | `selinux_off_uchain()` 写 `selinux_state+enforcing-7` + `+4`，回读 `selinux_enforce_now()` 确认，6 次重试；收尾恢复 Enforcing |
| **KSU 收尾** | file-based：patch kernelsu.ko 符号→insmod `allow_shell=1`→late-load→`su` 验证；需外部提供 ksud+kernelsu.bin（不内嵌）| 内嵌 `ksu_boot.c`(1484行)+`ko_patch.c`(1179行) 全链路；`ksud late-load` 或 relink/insmod 双路；从管理器 APK 抽 libksud.so；绑定 Shizuku |
| **稳定性工程** | 每笔写回读验证；无重试无 park；失败即 `ROOT FAIL` 退出 | PARKED 机制（每 boot 只打一发）、armed holder 防二次 kfree、guard page 安全 copy、6 次重试、每字段回读 |
| **可移植性** | 常量全硬编码在 exp.c，换机型手改所有站点 | **profile.json 驱动**（100+ 字段），`scripts/adapt.py` 从 vmlinux+BTF 自动生成；三种模式可选 |
| **代码体量** | 3070 行，纯 C，易读 | 9863 行 C+Java App，复杂但完整 |

## 各自的优劣势

### S25 POC 优
- **最短、最可读**，3070 行纯 C，链路每步都能看懂；5/5 冷启动实证。
- `store_verified()` 每笔写回读 num_vals——最可靠的写验证，值得直接抄。
- DEFEX features 清零（`0xffffffc081811534+slide`）是 A55 没有的额外一道保险。
- KDP `prepare_ro_creds` RO 副本处理思路完整（虽然"清主开关"实际是校准锚点）。

### S25 POC 劣
- **kcmp+60000 VMA 车队**是重型内核锁竞态，6.6 上验证过，6.1 上 `exec_update_lock` 语义/字段可能不同，移植风险高。
- 常量硬编码，换 build 要手改全部站点。
- 依赖 tracefs ftrace（cred 定位）。
- 需要外部提供 KSU 二进制，无 manager 集成。

### A55 优
- **6.1 内核、偏移与我们逐字段一致**（cred_euid=0x14/securebits=0x24/cap_eff=0x38、input_dev num_vals=0x5f0）——移植校准量最小。
- **不依赖 kcmp exec 窗口**，用任意读+伪造 cred+setcon，规避 6.1 上 exec 锁的不确定性。
- profile 驱动 + adapt.py 自动定标，换机型有标准流程。
- 完整稳定性工程（PARKED/holder/guard page/重试）——正是我们反复重启缺的。
- DEFEX hash 清零用 `pid*8`，与本机反汇编 100% 一致。
- 内嵌 KSU 全链路 + Shizuku App 集成。

### A55 劣
- 重（9863 行），依赖 KCFI hash、`sym_input_dev_list`、`sym_ihe_default` 等大量 profile 字段，
  我们的 kallsyms 里需逐个确认存在。
- real_cred 模式要伪造 cred（init_cred 模板 + 5 cap 字段 + setcon），比 S25 直接改 bprm cred 复杂。
- 无 features 清零（只清 hash），若 6.1.145 的 DEFEX 还查 features 需补 S25 那步。
- adapt.py 要 vmlinux.elf，我们只有 raw Image+kallsyms+BTF，需改造定标脚本。

## 结论：组合用，不要二选一

- **主体架构选 A55**：6.1 同内核、偏移一致、不依赖 kcmp、稳定性工程完整。
- **从 S25 移植两个补丁**：① `store_verified()` 的写回读验证；② DEFEX features 清零
  （`0xffffffc081811534+slide`，A55 只清 hash 不清 features）。
- **DEFEX hash 清零两者一致**（`hash+slide+pid*8`），我们已反汇编独立确认算法，照抄即可。

## 符号可用性核对（已做，2026-12-15）

A55 profile 依赖符号 vs 我们的 `analysis/dzk2.kallsyms`：

| A55 字段 | 我们 kallsyms | 说明 |
|---|---|---|
| `init_cred` | ✅ `0xffffffc0097af018` | 任读/伪造 cred 模板核心，齐全 |
| `selinux_state` | ✅ `0xffffffc00a521588` | 齐全 |
| `runqueues` | ✅ 有 | rq->curr 任读链核心 |
| `input_dev_list` | ✅ `0xffffffc00a39bb30` | uchain 找 uinput dev 用 |
| `__per_cpu_offset` | ✅ `0xffffffc00a23b650` | A55 字段名 `sym_per_cpu_offset`，需映射 |
| `uhid_worker`/`inject_event`/`ihe_default` | ⚠ 名字对不上 | A55 profile 别名，需从 uhid_device 结构/KCFI 推导；间接可得 |
| `defex_creds_fast_hash` | ⚠ 名字对不上 | 我们已反汇编独立定位 `0xffffffc00a5a5c90`，直接填 |
| KCFI hash（3 个） | ⚠ kallsyms 仅 3 条 cfi_ | 需从 raw Image/BTF 反推，或用 no-tracefs 模式绕开 |

**结论：任读链条核心符号（init_cred/runqueues/per_cpu/input_dev_list/selinux_state）全部齐全，
无硬阻塞。** 缺的是 4 个别名符号 + KCFI hash，可从 kallsyms+raw Image 推导或直接替换成我们反汇编值。

## 未决（上机前静态核对）
- A55 依赖 6.1.162 的 cred_jar_ro/KDP 行为是否在我们 6.1.145 一致（同 android14-11 分支，大概率一致）。
- KCFI hash 若推不出，优先走 A55 的 `no-tracefs` 模式（不依赖 KCFI ids？需再核）。

## 建议路线
主体=A55（同内核架构+稳定性工程），补丁=从 S25 抄 `store_verified()` 写回读 + DEFEX features 清零。
定标=手工映射 profile 字段到我们的 kallsyms（无需从零造轮子）。全程离线，不上机。
