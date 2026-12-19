# CVE-2026-99491 / SM-S9280 DZK2 —— 开火前方案审查

生成时间：2026-12-18 21:12
状态：**未开火**。所有操作均为静态分析 / 只读实验 / 编译 / 缓存提取，未触发 UAF、未写内核内存。

---

## 1. 目标

在 SM-S9280 (e3q) / DZK2 / 6.1.145-android14-11-3254743 / One UI 6.1 上，
用 CVE-2026-99491 从 shell 域独立提权（不依赖 98260），最终由 KernelSU 提供 root。

## 2. 关键结论：为什么之前 3 次开火失败（都已定性）

| 开火 | 结果 | 根因 |
|---|---|---|
| real_cred（ksu=0） | `bprm cred planted` 后 watchdog（L3 STUCK / 0x776655ee / TZBSP WDT） | cred plant 把 uid/euid 清零成 0，触发三星 KDP EL2 的 `uid_checking` → `priv_escalation_abort` |
| tracefs ×2 | `cred leak failed (R=0 hello=0)` | KDP 下 exec 的 cred 由 `prepare_creds(176B)` + `commit_creds` → `prepare_ro_creds(208B ro cred)` 产出；176 临时 cred 的内容在 commit 时被复制，raw ring 定位也受 6.1 记录格式影响 |
| no-tracefs | 走到 `forged cred 0xffffff88a53b0c0e` 后 `KDP CRED PROTECTION VIOLATION` panic（RWC 568） | 伪造整块 cred 换 `task->cred` 指针，DFI 不变量（bp_task/bp_pgd/security 反向指针）全失效，被 `security_integrity_current+0x3a0` 抓住 |

共同根因：**伪造整块 cred / 把 uid 清零**这两件事，三星 KDP 都不接受。

## 3. 公开成功项目的正确路线（一手来源已核对）

woshigenm / CrackerCat / gsmchen S25+ / xiaowan12 全部一致：

1. 8 字节写原语（与我们完全相同：`05 00 0e 00 00 00 00 00` 开关词 + 全零 SYN 词）。
2. 在 exec 出的 live cred 上**最小改字段**，且 **uid/euid 保持非零**（`0x000e0005` 或 2000），避开 `uid_checking`。
3. 开 AVC permissive 窗口（成功项目改 `avc_node.flags`；我们沿用已有的 selinux_state 写，装完即恢复）。
4. 窗口内 `finit_module` 加载 KDP 兼容 kernelsu.ko，root 由 KSU 的 `u:r:ksu:s0` su 提供。
5. gsmchen S25+（同固件家族）5/5 冷启成功；RootMyS24 列有 SM-S9280 / android14-6.1 实测。

关键点：`0x000e0005 = input_event{EV_SW, SW_MUTE, 0}` 的 8 字节内存值——固定写词本来就是用来写非零 uid 的。

## 4. 已实施的代码改动（ref_a55/src/exp.c）

目标：给 real_cred 模式加 `--uid-nonzero`，cred plant 时写 0xe0005 而非清零。

1. `struct exp_opts` 加 `int uid_nonzero`；main 加局部变量与 CLI `--uid-nonzero`；opts 填充。
2. 新增 `evict_id_nonzero()`：EV_ABS 写 4 字节 `0x000e0005` 到 cred 字段（kuid_t 正好 4 字节）。
3. real_cred cred plant：原 `evict_zero` 清零全部 id 后，若 `uid_nonzero` 再写 `CR_UID`/`CR_EUID` = 0xe0005。
4. child id 校验：`uid_nonzero` 时接受 0xe0005，否则仍要求 0。
5. wait-child 'K' 分支 pre 检查：读 env `CVE99491_UID_NONZERO`，期望 uid 由 0 改 0xe0005；fork 前 setenv。
6. usage 文本补充选项说明。

`profile.h` 曾短暂加过 `cred_site_kdp_low21`，已**完整回退**；profile.json 未改。

## 5. 编译与推送状态

- 编译：`build/exp` = 502872 B，ELF64 AArch64 PIE。三个 .o 全部重新编译、链接成功。
- 推送：`/data/local/tmp/cve99491/exp_uidnz`，chmod 755。
- 验证：`--help` 正确显示新选项；二进制内确认含 `uid-nonzero` / `0xe0005` / `UID_NONZERO` 字符串。

## 6. KSU 资产链路（开火前已安全验证）

- KernelSU manager APK 已安装：`me.weishu.kernelsu`（v3.2.5）。
- `--cache` 模式（不触发漏洞）成功提取 `android14-6.1_kernelsu.ko`（380192 B）到 `/data/local/tmp/cve99491/cache/`。
- `cache/ksud`（4556352 B）就绪；`/system/bin/su` 由 KSU 提供，context `u:r:ksu:s0`。
- 结论：endgame 加载 KSU 所需依赖全部齐备。

## 7. 设备当前状态

- boot_id = `2a7543e4-...`（与上次 no-tracefs 崩溃后的 boot 相同，期间未再重启）。
- SELinux = Enforcing；`/proc/modules` 当前无 kernelsu 行（KSU 通过其他机制提供 su）。
- 当前处于临时 root 状态。
- adb 通道已恢复（之前卡死是并发 su 会话导致，已重启 adb server 解决）。

## 8. 待开火命令与前置条件

**前置**：设备需处于合适的 root 状态（见下方"待决问题"）。

```
cd /data/local/tmp/cve99491
./exp_uidnz --mode=real_cred --profile ./profile.json --uid-nonzero --ksu --force-fire
```

若从 shell 域运行去掉 su。RUN guard：`--force-fire` 用于绕过一 boot 一 fire 限制。

## 9. 风险与缓解

- 仍可能撞 KDP 其他 EL2 校验（非 uid_checking）或 watchdog；headless 无 JTAG，崩了只能重启。
- 概率评估：比前 3 次更低，因为 cred 处理贴合公开成功项目。
- 缓解：开火前确保能抓 pstore（`/sys/fs/pstore` 或 `dumpstate_lastkmsg`），崩后可定性。
- 本 app 会 `setcon`/恢复 Enforcing，理论上不持久破坏系统。

## 10. 待你决定的问题（开火前）

1. **root 状态**：当前已临时 root。若要严格验证"99491 独立提权"，需重启到未 root 再跑；
   若在当前 root 下跑，成功时无法区分是 98260 残留还是 99491 生效，但更便于抓 dmesg 诊断。
2. **ksu=1 vs ksu=0**：建议首次用 `--uid-nonzero --ksu`（直接验证完整链路）；
   若想先缩小变量，可先 `--uid-nonzero` 不带 ksu，看 cred plant 后是否还 watchdog。
3. **失败回退**：若仍 watchdog/panic，下一步是改用 avc_node 方案（改 permissive 不碰 selinux_state）
   或 kcmp(KCMP_VM) 冻结 exec 窗口，需要更多开发。

## 11. 相关文件

- 交接主文档：`UPLOAD_CHECKLIST_DZK2.md`（第 15.6–15.11 节为本次新增诊断）
- 崩溃日志：`analysis/lastkmsg_568_out/dumpstate_lastkmsg.lst`（RWC 568 KDP panic 全文）
- 源码改动：`ref_a55/src/exp.c`
- 编译产物：`ref_a55/build/exp`
- 新二进制（机上）：`/data/local/tmp/cve99491/exp_uidnz`
