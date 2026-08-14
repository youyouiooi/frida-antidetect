#!/usr/bin/env bash
# build.sh — 在 Linux（或 GitHub Actions runner）上构建去特征版 Frida
#
# 产出：
#   - android-arm64  : frida-server（设备端，去特征）
#   - linux-x86_64   : 客户端（frida-python / frida-tools，匹配新的 D-Bus 名）
#
# 依赖：git、python3、JDK8+（仅 helper dex 需要）、Android SDK build-tools（d8，仅 helper 需要）
# 用法：
#   bash build.sh [android-arm64|linux-x86_64|all]   # 默认 all
set -euo pipefail

FRIDA_VERSION="16.7.19"
GLIB_COMMIT="b9f6f85b99e98ae7e1cef633577458c818f7a836"   # 与 releng/deps.toml 一致
TARGET="${1:-all}"

ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$ROOT/work"
FRIDA_DIR="$WORK/frida"

echo "===== 1/6 拉取 frida ${FRIDA_VERSION} 源码 ====="
if [ ! -d "$FRIDA_DIR/.git" ]; then
  git clone --depth 1 --branch "$FRIDA_VERSION" https://github.com/frida/frida.git "$FRIDA_DIR"
fi
cd "$FRIDA_DIR"

echo "===== 2/6 初始化子模块（frida-core / frida-gum / releng）====="
# 用固定 tag 拉取 core/gum，避免依赖主仓库的 pin
for sub in frida-core frida-gum; do
  d="$FRIDA_DIR/subprojects/$sub"
  if [ ! -d "$d/.git" ]; then
    git clone --depth 1 --branch "$FRIDA_VERSION" "https://github.com/frida/$sub.git" "$d"
  fi
done
if [ ! -f "$FRIDA_DIR/releng/meson/meson.py" ]; then
  git clone --depth 1 https://github.com/frida/releng.git "$FRIDA_DIR/releng"
fi

echo "===== 3/6 应用去特征补丁（frida-core / frida-gum）====="
cp "$ROOT/de-frida.py" "$FRIDA_DIR/de-frida.py"
python3 "$FRIDA_DIR/de-frida.py"

# Android helper 目录重命名（re/frida -> re/gsvc）
helper_dir="$FRIDA_DIR/subprojects/frida-core/src/droidy/helper"
if [ -d "$helper_dir/re/frida" ]; then
  mv "$helper_dir/re/frida" "$helper_dir/re/gsvc"
fi

echo "===== 4/6 重新生成并内嵌 Android helper dex ====="
if command -v d8 >/dev/null 2>&1 || ls "${ANDROID_HOME:-/nonexistent}"/build-tools/*/d8 >/dev/null 2>&1; then
  mkdir -p "$FRIDA_DIR/tools"
  cp "$ROOT/tools/regenerate-helper-dex.py" "$FRIDA_DIR/tools/"
  cp "$ROOT/tools/regenerate-helper-dex.sh" "$FRIDA_DIR/tools/"
  ( cd "$FRIDA_DIR" && bash tools/regenerate-helper-dex.sh ) || \
    echo "  [!] helper dex 重生成失败（仅影响 spawn 模式；attach 可忽略）"
else
  echo "  [!] 未找到 d8，跳过 helper dex 重生成（仅影响 spawn 模式；attach 可忽略）"
fi

echo "===== 5/6 给 glib 打去特征补丁（deps.toml 构建路径）====="
export FRIDA_DEPS="$FRIDA_DIR/deps"
GLIB_SRC="$FRIDA_DEPS/src/glib"
mkdir -p "$FRIDA_DEPS/src"
if [ ! -d "$GLIB_SRC/.git" ]; then
  git clone https://github.com/frida/glib.git "$GLIB_SRC"
  git -C "$GLIB_SRC" fetch --depth 1 origin "$GLIB_COMMIT"
  git -C "$GLIB_SRC" checkout -q "$GLIB_COMMIT"
fi
# 幂等：只在未打补丁时应用
if grep -q 'g_thread_new ("gmain"' "$GLIB_SRC/glib/gmain.c"; then
  git -C "$GLIB_SRC" apply "$ROOT/patches/glib-defrida.patch"
  echo "  glib 补丁已应用"
else
  echo "  glib 补丁已存在，跳过"
fi

echo "===== 6/6 构建 ====="
build_target () {
  local host="$1"
  echo "----- ./configure --host=$host -----"
  ./configure --host="$host"
  make
}

case "$TARGET" in
  android-arm64) build_target android-arm64 ;;
  linux-x86_64)  build_target linux-x86_64 ;;
  all)
    build_target linux-x86_64
    build_target android-arm64
    ;;
  *) echo "未知 target: $TARGET"; exit 1 ;;
esac

echo ""
echo "构建完成。产物位置："
echo "  frida-server (android) : $FRIDA_DIR/build/frida-android-arm64/bin/frida-server"
echo "  host client            : $FRIDA_DIR/build/frida-linux-x86_64/..."
