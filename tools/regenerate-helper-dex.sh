#!/usr/bin/env bash
# regenerate-helper-dex.sh — 一键重新生成并内嵌 Android helper dex
#
# 背景：去特征把 helper 的 Java 包名 re.frida -> re.gsvc，但 droidy-host-session.vala
#       里内嵌的 HELPER_DEX 字节数组仍是旧包名。本脚本在【Linux 构建机】上重新编译
#       Helper.java -> dex，并内嵌回 vala，修复 spawn 模式的 ClassNotFound。
#
# 依赖：JDK 8+（javac）、Android SDK（build-tools 里的 d8 或 dx）、android.jar
# 用法：
#   export ANDROID_HOME=/path/to/android-sdk
#   ./tools/regenerate-helper-dex.sh
#
# 产物：subprojects/frida-core/src/droidy/droidy-host-session.vala 的 HELPER_DEX 被覆盖

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HELPER_DIR="$ROOT/subprojects/frida-core/src/droidy/helper"
VALA_PATH="$ROOT/subprojects/frida-core/src/droidy/droidy-host-session.vala"
JAVA_SRC="$HELPER_DIR/re/gsvc/Helper.java"

# 1. 定位 android.jar（Android API >= 21）
ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$ANDROID_HOME" ]; then
  echo "请先 export ANDROID_HOME=/path/to/android-sdk" >&2
  exit 1
fi
PLATFORMS="$ANDROID_HOME/platforms"
ANDROID_JAR="$(ls "$PLATFORMS"/android-*/android.jar 2>/dev/null | sort -V | tail -1)"
if [ -z "$ANDROID_JAR" ]; then
  echo "找不到 android.jar（$PLATFORMS/android-*/android.jar）" >&2
  exit 1
fi
echo "[1/4] android.jar = $ANDROID_JAR"

# 2. 定位 d8 / dx（优先 d8）
D8="$(command -v d8 || true)"
if [ -z "$D8" ]; then
  D8="$(ls "$ANDROID_HOME"/build-tools/*/d8 2>/dev/null | sort -V | tail -1 || true)"
fi
if [ -z "$D8" ]; then
  echo "找不到 d8（请安装 Android build-tools）" >&2
  exit 1
fi
echo "[2/4] d8 = $D8"

# 3. 编译 Java -> classes
BUILD="$HELPER_DIR/build"
rm -rf "$BUILD"
mkdir -p "$BUILD/classes"
echo "[3/4] javac 编译 $JAVA_SRC"
javac \
  -cp "$ANDROID_JAR" \
  -bootclasspath "$ANDROID_JAR" \
  -source 1.8 -target 1.8 \
  -Xlint:-deprecation -Xlint:-unchecked \
  -d "$BUILD/classes" \
  "$JAVA_SRC"

# 4. 打 jar 后 d8 出 dex
jar cfe "$BUILD/helper.jar" re.gsvc.Helper -C "$BUILD/classes" .
"$D8" --output "$BUILD" "$BUILD/helper.jar"
DEX="$BUILD/classes.dex"
[ -f "$DEX" ] || { echo "d8 未产出 classes.dex" >&2; exit 1; }
echo "[4/4] dex = $DEX"

# 5. 内嵌回 vala
python3 "$ROOT/tools/regenerate-helper-dex.py" "$DEX"
echo "完成。请重新编译 frida-server（含 spawn 支持）。"
