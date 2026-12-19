# 1Root-S26 PR #21 情报分析与 DZK2 对标

## 1. 情报来源

- 项目：`jonrazta89/1Root-S26` PR #21（Fexture69）
- 合并：2026-12-18，2 commits
- 设备：Galaxy S24+ `SM-S926B`，固件 `S926BXXSJEZK1`，内核 `6.1.162-android14-11`，Android 17 / One UI 9.0
- 关键原文：
  - `verified on a real device through the CVE-2026-99491 (Wacom HID UAF) path`
  - `ROOT DONE, su -c id -u = 0, SELinux Enforcing restored`，profile `tested=1`
- 意义：**6.1 线首台 S24 系列真机跑通 99491**（此前 6.1 线只有 A55）
- 欧版 S24U `S928BXXS6EZK1` / `S928BXXU6EZIF` profile 已入库，但 `tested=0`（只入库未验证）

## 2. 结构偏移对标：DZK2 定标方向正确

S926B（已验证）profile 与我们的 DZK2 profile 在**所有结构性偏移上完全一致**：

| 字段 | S926B (tested=1) | DZK2 (ours) | 一致 |
|---|---|---|---|
| `input_dev_req` | 1608 | 1608 (`input_dev_size`) | ✅ |
| `input_dev_alloc` | 2048 | 2048 | ✅ |
| `cred_req` | 176 | 176 | ✅ |
| `cred_alloc` | 192 | 176 (`cred_bytes`) | ⚠️ 见下 |
| `signal_struct_size` | 1128 | n/a（我们用别的方式） | — |
| `dev_evbit` | 0x28 | 40 = 0x28 | ✅ |
| `dev_swbit` | 0xc8 | 200 = 0xc8 | ✅ |
| `dev_num/max/vals` | 0x5f0/0x5f4/0x5f8 | 1520/1524/1528 | ✅ |
| `cred_uid/euid` | 0x4/0x14 | 4/20 | ✅ |
| `cred_cap_prm/eff/bset` | 0x30/0x38/0x40 | 48/56/64 | ✅ |

> `cred_alloc` 差异（192 vs 176）是两套 exp 实现不同：S926B 那套是 `kmalloc-192` 伪造 cred，我们 DZK2 定标是 `cred_bytes=176`（`kmalloc-192` 的 object size 仍是 192，req=176）。A55 原版也是 176/192 组合，DZK2 已实战命中过，不是问题。

**结论**：DZK2 的 profile 结构偏移没有系统性错误，绝对地址（`site_*` / `addr_*`）已在 DZK2 上实战验证过命中（run.log 有 `cap-only cred installed`）。

## 3. 成功率机制对标：我们没有落后

PR 描述点名的四项 `exp.c` 成功率修复，逐条核对我们的 `ref_a55/src/exp.c`：

| 机制 | 1Root-S26 (S926B) | 我们 (DZK2) | 差距 |
|---|---|---|---|
| minimal touch rdesc 规避 `sec_input_booster` pin 住 input_dev | `rdesc_touch[]` 21 字节，无 EV_KEY/EV_ABS | `exp.c:1537` 已有同样注释与实现，26 字节 | ✅ 已有 |
| `learn_value` fallback → value=0 | 有 | 我们路线不同（cap-only 不需要 EV_SW 值学习） | — |
| 按真实在线 CPU 数做 per-CPU trace/spray | `sysconf(_SC_NPROCESSORS_ONLN)` + `ncpu()` | 硬编码 `c < 8`（S24U 正好 8 核） | ✅ 无实质差距 |
| slide-leak 重试窗口 | 5 次 | 我们多处 3/4/5/6/12/20 次 | ✅ 更多 |

**结论**：之前诊断的 `cand=0,0,0` 偶发失败，不是这几项机制缺失，而是堆状态污染（已记在 `RECLAIM_SUCCESS_RATE_DIAGNOSIS.md`）。这轮对标没有推翻那个结论。

## 4. 唯一真实差距：far-jump RKP（确定性隐患）

### 我们的问题

`<repo>/KernelSU-v332-samsung/kernel/compat/samsung_rkp.c:88-100`：

```c
/* A B instruction, or 0 when @to is out of the +/-128 MB a B can reach. */
static u32 ksu_rkp_encode_b(void *from, void *to)
{
    s64 delta = (s64)(unsigned long)to - (s64)(unsigned long)from;
    s64 imm26 = delta >> 2;
    if (delta & 0x3)
        return 0;
    if (imm26 < -(1LL << 25) || imm26 > (1LL << 25) - 1)
        return 0;
    return KSU_RKP_INSN_B_OPC | ((u32)imm26 & 0x3FFFFFFu);
}
```

`379` 行：超范围直接 `return -ERANGE` → **拒绝安装 hook**，打印 `out of branch range`。

三星 RKP 下 `module_alloc()` 可能落到 2GB fallback 区，kernel text → module 的 `B` 就超 ±128MB。我们 Main 版 ko 从没上机，这是最大的确定性风险点。

### 1Root-S26 的解法（`onesu-rkp-far-jump.patch`，485 行）

```c
#define KSU_STUB_SIZE 32
#define KSU_INSN_BR_X16 0xD61F0200u

static bool ksu_encode_adrp_add(void *slot, void *target, u32 out[2])
{
    s64 pages = (s64)(((u64)(unsigned long)target >> 12) -
                      ((u64)(unsigned long)slot >> 12));
    u32 immlo, immhi, imm12;
    if (pages < -(1LL << 20) || pages > (1LL << 20) - 1)
        return false;
    immlo = (u32)pages & 3u;
    immhi = (u32)(((u64)pages >> 2) & 0x7ffffu);
    out[0] = 0x90000000u | (immlo << 29) | (immhi << 5) | 16u;  // adrp x16
    imm12 = (u32)((unsigned long)target & 0xfffu);
    out[1] = 0x91000000u | (imm12 << 10) | (16u << 5) | 16u;    // add x16
    return true;
}

static int ksu_build_far_jump(void *slot, void *target, u32 out[3])
{
    if (!ksu_encode_adrp_add(slot, target, out))
        return -ERANGE;
    out[2] = KSU_INSN_BR_X16;                                    // br x16
    return 0;
}
```

- 直接 `B` 可用 → 1 条指令（`patch_words=1`）
- 不可用 → 3 指令绝对跳转（`patch_words=3`），覆盖 ±4GB
- stub 返回跳转也改成绝对 `adrp/add/br`，module 在 2GB fallback 也能回到 kernel text
- `far-nostub`：被替换的指令是 PC-relative（如 `__arm64_sys_ni_syscall` 的 ftrace `BL`）时不能重放到 stub，装 veneer 但 `get_stub()` 返回 NULL
- fail-safe：`ksu_syscall_table_hook()` 从 `void` 改 `int`（`-ENOENT/-EINVAL/-ENOSPC/ret/0`），dispatcher 装不上就 `ksu_dispatcher_nr=-1` 并禁用 syscall event hooks，不再带病运行

S926B 实测两种落地都成功：
- near-placement：`(b, stub[…])`，dispatcher slot 42，`ROOT DONE`
- far-placement（module 距 `_stext` 400–750MB）：`(far, stub[…])` / `(far-nostub, stub[-1])`，dispatcher slot 42，`ROOT DONE`，uid 0，SELinux Enforcing，稳定 >6min

## 5. 待决策：两条路线

### 路线 A — 移植 far-jump 到我们的独立 v3.3.2 ko

- 优点：保持我们独立移植的 v3.3.2 主线路线，前面所有工作不浪费
- 代价：改 `samsung_rkp.c` + `syscall_hook.c`，重新编译 ko + ksud，静态校验后仍需干净 boot 上机
- 注意：我们的 `samsung_rkp.c` 比 OneSU 版更精细（有 stub 回收、`synchronize_rcu_tasks` drain、PAC 处理），移植要保留这些，不能照抄

### 路线 B — 借力 1Root-S26 已验证的 OneSU 6.1 ko + 定标 DZK2 profile

- 优点：ko 是 S926B 真机验证过的（near + far 双场景），far-jump 已内置
- 代价：
  - 换 ko 来源（OneSU 而非主线 v3.3.2），我们主线适配工作暂停
  - `app/assets/99491_ksu_module_6.1.bin` 是 490,104 字节预编译 bin，vermagic 需匹配 `6.1.162-android14-11`；DZK2 是 `6.1.145-android14-11-...`，**vermagic 不一致，需重新编译或 patch vermagic**
  - DZK2 的 site/addr 绝对地址要自己定标（S928B `tested=0` 说明连欧版 S24U 都没验证，可直接抄的只有结构偏移）
- 风险：跨固件小版本（6.1.162 → 6.1.145）用别人的 ko，符号地址全要重定位

## 6. 建议

结构偏移已确认一致，成功率机制没落后。真正值得动手的只有 far-jump。

- 若坚持独立路线：走 A，我先做源码移植 + 静态校验，产物备好，上机另议
- 若要最快拿到能用的成品：走 B，但 vermagic 和定标是硬门槛，不是"下载即用"

**两版 App 与现有 payload 均未改动。**
