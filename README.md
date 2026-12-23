# S24U 99491 Root · 源码级开源

CVE-2026-99491（Wacom HID sibling `touch_input` UAF）在 **Samsung Galaxy S24 Ultra（SM-S9280 / e3q）** 上的完整移植：**利用源码 + KernelSU 三星适配 + 一键 App 壳 + 研究经验文档**。v3.0 起支持多版本 ROM 共存，App 按系统构建自动加载对应定标资产。

> **源码级开源**：本仓库含源代码、patch、文档与 **已定标 profile（`profile_main.json` / `profile_ezk5.json`）**，**不含任何编译好的二进制载荷**（exp / kernelsu.ko / ksud / 符号表）。构建可运行成品需自行准备这些二进制并放入 `app/src/main/assets/`（见下文）；现成成品 APK 见 Releases。
>
> ⚠️ 仅供自有设备的授权安全研究。触发 UAF 可能导致内核 panic / 死机 / 重启；Root 为临时性（重启即失效），不写分区、不持久化。使用风险自负。

## 仓库结构

```
.
├── app/                          App 壳源码（Compose / Shizuku，包名 com.k.roottimer）
│   └── src/main/
│       ├── java/com/k/roottimer/  入口、提权状态机、设备门禁、运行记录
│       ├── aidl/                   ShellService AIDL
│       ├── res/                    图标 / 主题 / 字符串
│       └── assets/                 ⚠️ 载荷二进制（本仓库不含，仅 profile_main.json / profile_ezk5.json + .gitkeep）
├── payload/                      漏洞利用源码（C）
│   ├── src/
│   │   ├── exp.c                  ★ 最终版：DZK2 UAF 提权（全链 + cap-only cred + KSU late-load）
│   │   ├── ksu_boot.c/.h          ★ KernelSU 用户态安装（syscall 直写 /data/adb + 内核 magic su）
│   │   ├── ko_patch.c             ko 符号重定位 / vmlinux 补丁
│   │   ├── exp_dzk2_sw.c          早期 DZK2 软件路径版本
│   │   ├── exp_dzk2.c             早期 DZK2 版本
│   │   ├── poc*.c                 各阶段 PoC（hold / close / swonly）
│   │   └── vuln_precheck.h        漏洞前置检查
│   └── build/arm_cc.sh            aarch64 交叉编译辅助脚本
├── kernel_samsung/               KernelSU 主线 v3.3.2 三星适配
│   ├── patch/samsung-v332-adaptation.patch   对主线 tag v3.3.2 的完整 diff（20 文件，+386/-106）
│   ├── new-files/                 git diff 未覆盖的新增源码
│   │   ├── compat/                 samsung_defex.c/.h、samsung_kdp.c、samsung_rkp.c
│   │   ├── feature/                selinux_hide_rkp.c/.h（kprobe 版，绕 RKP 检测）
│   │   └── include/                ksu_samsung_kdp.h、ksu_samsung_rkp.h
│   └── build_dzk2_v332_samsung.sh   ko 构建脚本
└── docs/experience/              研究经验（7 篇，已脱敏）
    ├── UPLOAD_CHECKLIST_DZK2.md   ★ 主线全记录：从 PoC 到提权的逐步验证 + 网上调研 + 公开项目梳理
    ├── RECLAIM_SUCCESS_RATE_DIAGNOSIS.md    reclaim 成功率诊断
    ├── REVIEW_BEFORE_FIRE.md      开火前审查
    ├── PORT_DEFEX_FROM_COOLAPK.md  DEFEX 清除移植（酷安 df.root99491）
    ├── COMPARE_A55_vs_S25.md       A55 / S25 利用方式源码级对比
    ├── S26U_1ROOT_INTELLIGENCE.md  S26 / 1Root 情报
    └── HANDOFF.md                 会话交接单
```

## 关键技术点

| 项目 | 说明 |
|---|---|
| 漏洞 | CVE-2026-99491，Wacom uhid 悬垂 sibling `touch_input` UAF，受约束 8 字节写 |
| 写原语 | 受约束写 + 定时 reclaim，落到 cred 相关站点 |
| 规避检测 | cap-only cred（规避三星 KDP 对 uid 写入的拦截）；内核态符号直读 |
| Root 加载 | KernelSU LKM late-load，kprobe 版 selinux_hide 绕过 RKP 对 rodata 函数槽写的检测 |
| 用户态安装 | `ksu_boot.c` 全部文件操作走进程内 syscall（cp/mkdir/chmod/symlink），避开 cap-only 路线 fork+exec 丢 caps 的问题；内核 magic su 直接读 `/data/adb/ksud`，不依赖预装管理器 |
| 降级路径 | oracle（tracefs kmem 探针）不可用自动切 deterministic reclaim + MUTE 功能验证；不阻塞提权 |
| 架构 | arm64，SELinux 常态 Enforcing，shell domain 下 uhid 写 + evdev 读 + tracefs |
| 验证 | `su -c id` → uid 0 / `u:r:ksu:s0`；重启即失效 |

## 支持的内核版本（v3.0 多版本共存）

App 读取 `ro.build.version.incremental` 与 `uname -r`，**双源命中同一变体**后自动加载对应 profile 与 ko 符号表；`exp99491_main` / `kernelsu_v332.ko` / `ksud_v332` 两版共用，ko 不随 ROM 版本改动。

| 变体 | 内核 | 构建号 | ROM | profile | 状态 |
|---|---|---|---|---|---|
| DZK2 | `6.1.145-android14-11-3254743-abS9280ZCS6DZK2` | `S9280ZCS6DZK2` | OneUI 8 | `profile_main.json` | 已实测跑通 |
| EZK5 | `6.1.162-android14-11-3610365-abS9280ZCU6EZK5` | `S9280ZCU6EZK5` | OneUI 9 / Android 17 | `profile_ezk5.json` | 已实测跑通 |

新增固件须先从 `boot.img` 离线提取 kallsyms + BTF 重定标出 profile 与 256 项 ko 符号表（含 `init_cred`），再在 `DeviceInfo.SUPPORTED_VARIANTS` 增加一项；不能只往白名单加字符串。

## 构建

### 1. payload（exp）

需 aarch64 交叉编译器（NDK r29 clang 或 aarch64-linux-android）：

```bash
cd payload
CC=aarch64-linux-android24-clang   # NDK r29
FLAGS="-O2 -g -fPIE -fstack-protector-strong"
$CC $FLAGS -c -o exp.o      src/exp.c
$CC $FLAGS -c -o ko_patch.o src/ko_patch.c
$CC $FLAGS -c -o ksu_boot.o src/ksu_boot.c
$CC -pie -o exp99491 exp.o ko_patch.o ksu_boot.o
# 或参考 build/arm_cc.sh
```

### 2. KernelSU 三星适配 ko

基于主线 `tiann/KernelSU` tag `v3.3.2`（HEAD `fdd2012`）建 worktree，应用 patch 并补入 `new-files/`，再用三星 DZK2 内核源码树构建：

```bash
git clone https://github.com/tiann/KernelSU.git
cd KernelSU && git worktree add ../KernelSU-v332-samsung v3.3.2
cd ../KernelSU-v332-samsung
git apply <本仓库>/kernel_samsung/patch/samsung-v332-adaptation.patch
cp -r <本仓库>/kernel_samsung/new-files/* .
# 配置内核源码路径后运行
./kernel_samsung/build_dzk2_v332_samsung.sh
```

### 3. App 壳

JDK 17+、Android SDK platform 37、Gradle wrapper 8.13（已随仓库）。

```bash
# 先把除 profile 外的 4 个载荷二进制（及对应变体的 ko 符号表）放入 app/src/main/assets/（文件名见下）
./gradlew :app:assembleRelease
```

`Engine.kt` 的 `deploy()` 从 assets 读取并落地到 `/data/local/tmp/cve99491/`。**通用资产不带 ROM 版本后缀，按版本适配的资产带版本号**：

| asset 文件名 | 适用范围 | 落地路径 | 说明 |
|---|---|---|---|
| `exp99491_main` | 通用 | `$DIR/exp99491` | 利用主程序（aarch64） |
| `ksud_v332` | 通用 | `$DIR/prebuilt/ksud` | KernelSU 用户态 CLI |
| `kernelsu_v332.ko` | 通用 | `$DIR/prebuilt/kernelsu.ko` | KernelSU v3.3.2 三星适配模块 |
| `profile_main.json` | DZK2 | `$DIR/profile.json` | 内核偏移/符号配置（6.1.145 定标） |
| `ko-syms-v332-6.1.145-...-DZK2.txt` | DZK2 | `$DIR/` | ko 符号表（256 项，含 `init_cred`） |
| `profile_ezk5.json` | EZK5 | `$DIR/profile.json` | 内核偏移/符号配置（6.1.162 定标） |
| `ko-syms-v332-6.1.162-...-EZK5.txt` | EZK5 | `$DIR/` | ko 符号表（256 项，含 `init_cred`） |

## 参考与致谢

- 漏洞研究：woshigenm / CrackerCat / gsmchen 等公开的 CVE-2026-99491 项目；社区在 S24 上"不直接写 cred"的共识路线。
- KernelSU：主线 v3.3.2（tiann/KernelSU），三星 KDP/RKP/DEFEX 适配与 kprobe selinux_hide。
- 液滴底栏：Kyant0/AndroidLiquidGlass 移植。
- 详细调研过程、试错与公开项目梳理见 `docs/experience/`。

## 免责声明

本项目仅供授权安全研究与教育用途，不得用于你未拥有的设备或未经明确授权测试的硬件。触发此 UAF 具有概率性，可能导致内核 panic、冻结或重启；请勿在主用设备或存有重要数据的设备上运行。Root 为临时性，重启后失效。使用风险完全自负。
