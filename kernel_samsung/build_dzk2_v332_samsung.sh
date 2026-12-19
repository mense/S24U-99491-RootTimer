#!/usr/bin/env bash
# ===========================================================================
# SM-S9280 (e3q) DZK2 KernelSU v3.3.2 + 三星 KDP/RKP/DEFEX 适配 编译脚本
#
#   基座 : tiann/KernelSU v3.3.2 (tag v3.3.2)
#   适配 : yettocom 三星补丁（从 v3.3.1 手工移植到 v3.3.2）
#            · KDP/RKP/DEFEX 内核侧（compat/samsung_*.c + 9 个挂载点）
#            · ksud late-load stage_daemon_from
#   目标 : 6.1.145-android14-11-3254743-abS9280ZCS6DZK2
#
#   编译环境：WSL Ubuntu-2404 + DDK 容器 ghcr.io/ylarod/ddk-min:android14-6.1
#   注意：不 strip —— late-load 要靠 .symtab 在运行时解析符号
# ===========================================================================
set -e

SRC=/mnt/d/workbuddy/ksu/KernelSU-v332-samsung
OUT=/mnt/d/workbuddy/ksu/out-v332-dzk2
IMG=ghcr.io/ylarod/ddk-min:android14-6.1-20260828
KDIR=/opt/ddk/kdir/android14-6.1

# vermagic 必须和真机内核逐字一致
REL=6.1.145-android14-11-3254743-abS9280ZCS6DZK2
# 主线 v3.3.2 管理器 versionCode = 32767，三方（管理器/ko/ksud）必须一致
KSU_VERSION=32767
KO_NAME=kernelsu-android14-6.1-DZK2-v332-samsung.ko

mkdir -p "$OUT"

echo "=============================================="
echo " 目标内核 : $REL"
echo " 源码     : $SRC"
echo " KSU 版本 : $KSU_VERSION (v3.3.2)"
echo "=============================================="

echo ""
echo "[1/3] 清理旧产物"
docker run --rm -v "$SRC:/ksu" "$IMG" sh -c '
  make -C /opt/ddk/kdir/android14-6.1 M=/ksu/kernel ARCH=arm64 LLVM=1 LLVM_IAS=1 clean >/dev/null 2>&1 || true
  rm -f /ksu/kernel/kernelsu.ko
'

echo ""
echo "[2/3] 编译 kernelsu.ko"
docker run --rm -e REL="$REL" -e KSU_VERSION="$KSU_VERSION" -e KO_NAME="$KO_NAME" \
    -v "$SRC:/ksu" -v "$OUT:/out" "$IMG" sh -c '
set -e
KDIR=/opt/ddk/kdir/android14-6.1
printf "%s\n" "$REL" > "$KDIR/include/config/kernel.release"
printf "#define UTS_RELEASE \"%s\"\n" "$REL" > "$KDIR/include/generated/utsrelease.h"

make -C "$KDIR" M=/ksu/kernel ARCH=arm64 LLVM=1 LLVM_IAS=1 \
  CONFIG_KSU=m \
  CONFIG_KSU_SAMSUNG_KDP=y \
  CONFIG_KSU_SAMSUNG_DEFEX=y \
  KSU_VERSION="$KSU_VERSION" \
  KBUILD_MODPOST_WARN=1 \
  modules -j$(nproc)

cp /ksu/kernel/kernelsu.ko "/out/$KO_NAME"
llvm-nm /ksu/kernel/kernelsu.ko > "/out/${KO_NAME%.ko}.symbols.txt" 2>/dev/null || true
echo BUILD_KO_OK
'

echo ""
echo "[3/3] 校验产物"
KO="$OUT/$KO_NAME"
if [ -f "$KO" ]; then
    echo "  大小 : $(stat -c%s "$KO") bytes"
    echo "  vermagic:"
    readelf -p .modinfo "$KO" 2>/dev/null | grep -i vermagic || echo "    (readelf 不可用)"
    echo "  三星符号:"
    llvm-nm "$KO" 2>/dev/null | grep -i samsung | head -10 || true
    echo "✓ 编译成功"
else
    echo "✗ 没有产出 ko"
    exit 1
fi
