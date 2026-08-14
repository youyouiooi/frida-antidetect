#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
regenerate-helper-dex.py — 将编译好的 Android helper dex 重新内嵌到
droidy-host-session.vala 的 HELPER_DEX 字节数组里。

背景：去特征补丁把 Android helper 的 Java 包名从 re.frida 改成了 re.gsvc，
     因此 droidy-host-session.vala 里预编译内嵌的 HELPER_DEX 字节数组（旧包名）
     必须用重新编译后的 dex 覆盖，否则 spawn 模式的 helper 会 ClassNotFound。

用法：
  1. 编译 helper（需要 Android SDK）：
       cd subprojects/frida-core/src/droidy/helper
       make            # 产出 build/gsvc-helper.dex（需 ANDROID_SDK_ROOT 与 dx/d8）
  2. 重新内嵌：
       python tools/regenerate-helper-dex.py \
           subprojects/frida-core/src/droidy/helper/build/gsvc-helper.dex

注意：
  - 仅 Android SPAWN 模式需要 helper；ATTACH 模式不加载 helper，可跳过本步骤。
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VALA_PATH = os.path.join(
    ROOT, "subprojects", "frida-core", "src", "droidy",
    "droidy-host-session.vala")

BYTES_PER_LINE = 16


def format_bytes(data: bytes) -> str:
    lines = []
    for i in range(0, len(data), BYTES_PER_LINE):
        chunk = data[i:i + BYTES_PER_LINE]
        lines.append("\t\t" + ", ".join("0x%02x" % b for b in chunk) + ",")
    if lines:
        lines[-1] = lines[-1].rstrip(",")
    return "\n".join(lines)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 1

    dex_path = sys.argv[1]
    if not os.path.isfile(dex_path):
        print(f"找不到 dex 文件: {dex_path}", file=sys.stderr)
        return 1
    if not os.path.isfile(VALA_PATH):
        print(f"找不到目标 vala 文件: {VALA_PATH}", file=sys.stderr)
        return 1

    data = open(dex_path, "rb").read()
    array_text = format_bytes(data)

    text = open(VALA_PATH, "r", encoding="utf-8").read()
    pattern = re.compile(
        r"private const uint8\[\] HELPER_DEX = \{.*?\n\t\t\};", re.S)
    replacement = "private const uint8[] HELPER_DEX = {\n" + array_text + "\n\t\t};"

    new_text, n = pattern.subn(replacement, text)
    if n != 1:
        print("未能在 vala 中定位到 HELPER_DEX 数组，替换失败。", file=sys.stderr)
        return 1

    open(VALA_PATH, "w", encoding="utf-8", newline="").write(new_text)
    print(f"OK: 已将 {len(data)} 字节的 dex 内嵌到 {VALA_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
