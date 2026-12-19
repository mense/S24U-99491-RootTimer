# 99491 payload 成功率诊断与提升可行性评估

日期：2026-12-19 01:2x
对象：SM-S9280/e3q/DZK2，KernelSU samsung-v2.2 正式版 payload

## 1. 实测成功率基线

| 项 | 数值 | 来源 |
|---|---|---|
| 98260 成熟工具 | ~99%（单次） | 用户长期实机 |
| 99491 正式版（cap-only + diabl0w ko） | ~2/3（单次干净 boot） | checklist 15.22/15.23 |
| 99491 Main（v3.3.2 三星 ko） | 未知，0 次开火 | 只做静态校验 |
| reclaim-probe spray=64 | 3 hit / 1 miss（75%） | checklist 步骤 D |

失败点集中在**唯一的不确定步骤**：`deterministic reclaim`（堆竞争）。
- 命中 → cred plant → KSU late-load → root，全链通。
- 未命中 → `self cell read rc=1 errno=11` 反复 → RWC571 Oops 重启。

## 2. 根因诊断（本轮只读，未开火）

### 2.1 先纠正两个错误判断
1. 早期把 `echo 1 > rss_stat/trigger` 返回非 0 判成"SELinux 拒绝"——**错**。
   "1" 不是合法 trigger 命令。正确命令 `enable_event:kmem:kmalloc` 实测 `rc=0`，
   trigger 内容变为 `enable_event:kmem:kmalloc:unlimited`。
2. 由此推定"oracle 因权限失效、全程盲喷"——**错**。

### 2.2 真实观测能力（只读实测）
- shell 身份：`uid=2000`，_groups 含 `3011(uhid)` / `3012(readtracefs)`。
- `/sys/kernel/tracing` 属组 `readtracefs`；`tracing_on` 0666 可写；
  `per_cpu/cpuN/trace_pipe_raw` `r--r----- root:readtracefs`，shell 可读。
- `buffer_size_kb` = **8195 KB**（不是 A55 注释里的 7 KB），shell 写 8192 成功。
- 三个 kmem tracepoint（kmalloc/kmem_cache_alloc/kfree）enable 命令均生效，
  实测 `grep kmalloc /sys/kernel/tracing/trace` 有完整记录：
  `call_site=... ptr=... bytes_req=... bytes_alloc=...`，格式正常。

### 2.3 决定性证据：oracle 本身是通的
设备历史日志 `exp2.log` 明确记录 oracle **成功过**：
```
oracle cand=0xffffff88589c2800,0xffffff88d9977800,0xffffff88d9974800
oracle touch free touch=0xffffff88d9977800 cpu=0 sniff_hit=1
oracle hit touch=0xffffff88d9977800 depth=64        ← 定点命中成功
```
后半段才退化为：
```
pair live victim=1 anchor=0 cand=0,0,0
oracle capture failed; deterministic spray
```
结论：**oracle 机制可用，失败是连续插拔后 kmalloc-2k cands 凑不齐 3 条同 site 记录
（cand=0,0,0）的偶发堆状态污染，不是一个可被静态修复的确定性 bug。**

### 2.4 候选匹配条件
`oracle_collect()` (exp.c:3388) 只收 `req == TRACE_PROBE_INPUT_REQ` 且 `alloc == 2048`；
`TRACE_PROBE_INPUT_REQ = g_prof.input_dev_size = 1608`（A55 定标值，checklist 设备 profile 一致）。
`oracle_capture_cands()` (exp.c:3490) 要求连续 3 条记录 `site` 相同。
DZK2 的 wacom 若三兄弟分配的 call_site 不完全一致，或 ring 里被噪声插入，就凑不齐 → cand=0,0,0。
注：`exp trace-probe` 单独跑打印 `req=0` 是子命令不解析 `--profile` 导致的测试假象
（机上 profile 实为 1608，md5 与本地一致），不是定标错误。

## 3. 提升可行性与决策

三条杠杆（按现实性排序）：

1. **纯用户态 proof 重试（gsmchen 5/5 机制）**
   - `spray_verify()` 6 次 / `store_verified()` 8 次，靠 socketpair `recv()`
     回读 skb 的 num_vals 判断"假对象是否真被用上"，命中才继续。
   - 优点：不依赖 tracefs、不需 root、不碰 KDP。当前 exp 已有
     `build_chain_uaf`（num_vals 预置）+ `spray_drain`（回读通路），基础设施现成。
   - 风险：gsmchen 的 endgame 是 kcmp 冻结 exec + 每步独立 UAF，与当前
     "tier-1 持久链 + 一 boot 一枪 + PARKED holder" 时序完全不同；硬拼进来，
     arm 后错误重试会触发 `uhid_char_release()` kfree 假指针崩机（exp.c:2611 警告）。
   - **决策：不在无真机验证条件下改已验证的 67% 主路径。**

2. **修 oracle 候选匹配**
   - oracle 可用，但需要真机反复抓 ring 才能确定是 site 匹配过严还是噪声插入；
     属于重写候选识别，收益不确定、风险中高。
   - **决策：暂不做，作为后续专项。**

3. **spray 参数调优**
   - `spray_burst_min=512`、`respray_rounds=3`、`trigger_rounds=4`、`spray_cpu=0`。
     checklist 已记 A55 默认值"经过验证"，probe `--spray` 语义不同，乱调可能更差。
   - `spray_cpu` 本地 CPU 优化只在 oracle 命中时走得到，盲喷态无效。
   - **决策：边际收益，不单独做。**

## 4. 结论

- 99491 单枪 ~67% 的瓶颈是**偶发堆竞争**，不是实现缺陷、不是权限、不是定标错误。
- 在无真机开火验证的条件下，任何核心改造都可能把已验证的 67% 搞砸，
  因此**保持正式版 payload 字节级不变**（改造前已备份到
  `backups/.../pre_proof_src/`，哈希 `cd37afee...`）。
- 真正能提高的路径是 gsmchen 式纯用户态 proof，但必须在**干净未 root boot 上
  真机 A/B 实测**后才可采信；需用户确认后另行推进。

## 5. 现状（未改变）
- 设备上 `/data/local/tmp/cve99491/` 的 exp/profile/ko-syms/ksud 均未改动。
- 仅临时 enable 了 kmem tracepoint 并做过 mkdir 分配的 trace 观测，
  未触发 UAF、未加载新 ko、未重启。
- 当前 boot：shell uid=2000，`kernelsu` 模块 live，`su -c id`=uid=0。
