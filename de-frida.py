#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
de-frida.py — Frida 16.7.19 全量去特征补丁脚本（HLuda 风格）

原理：只替换「运行时可见的字符串字面量」，不触碰 C/Vala 符号名、文件名、头文件，
      因此不会破坏编译，也不会破坏 frida 的 JS API（`frida.Interceptor` 等）。

覆盖目标：
  1. 监听端口          27042 -> 49374 (0xC0DE)
  2. 协议字符串        frida:rpc / frida:stdout / frida:stderr
  3. D-Bus 总线名/路径  re.frida.* 与 /re/frida/*
  4. 线程名            frida-* 前缀、gum-js-loop、gmain、gdbus
  5. 进程名(prgname)   "frida" -> "gsvc"  (同时消除 glib 的 pool-frida 线程名)
  6. D-Bus 认证回包     REJECTED -> DENIED  (glib gdbus)
  7. CModule 虚拟路径/段 /frida, .frida
  8. 其它杂项           frida-error-quark、gadget 配置键、默认脚本名

用法：
  python de-frida.py            # 应用全部补丁（frida-core/frida-gum + glib-src）
  python de-frida.py --verify   # 只检查，报告残留的 frida 特征，不做修改
"""

import os
import sys
import argparse

ROOT = os.path.dirname(os.path.abspath(__file__))

# 参与替换的源码树（glib 单独处理，走 glib.wrap 补丁机制）
TREES = [
    os.path.join(ROOT, "subprojects", "frida-core"),
    os.path.join(ROOT, "subprojects", "frida-gum"),
]

GLIB_SRC = os.path.join(
    ROOT, "subprojects", "frida-gum", "subprojects", "glib-src")

# 需要递归扫描的源码扩展名（二进制/资源文件不处理）
EXTENSIONS = {".c", ".h", ".vala", ".js", ".py", ".meson", ".build",
              ".rs", ".md", ".txt", ".cpp", ".cc", ".hpp", ".java"}

# 无扩展名但也需要处理的文件名（如 Android helper 的 Makefile）
BARE_FILENAMES = {"Makefile", "meson.build", "meson.options"}

# 需要跳过的目录（相对路径片段）
SKIP_DIRS = {".git", "glib-src", "tests", "test"}

# ---------------------------------------------------------------------------
# 全量替换表：old 为「精确子串」，new 为替换结果。
# 这些 old 均为足够长的特征串，不会误伤标识符/头文件名。
# ---------------------------------------------------------------------------
REPLACEMENTS = [
    # --- 协议字符串（agent <-> server / 控制台消息）---
    ("frida:rpc",    "gsvc:rpc"),
    ("frida:stdout", "gsvc:stdout"),
    ("frida:stderr", "gsvc:stderr"),

    # --- D-Bus 总线名（含点号）与对象路径（含斜杠）---
    ("re.frida.", "re.gsvc."),
    ("/re/frida/", "/re/gsvc/"),

    # --- 线程名（引号内，精确匹配，避免误伤 frida-agent.h 之类）---
    ('"frida-eternal-agent"',      '"gsvc-eternal-agent"'),
    ('"frida-agent-emulated"',     '"gsvc-agent-emulated"'),
    ('"frida-agent-container"',    '"gsvc-agent-container"'),
    ('"frida-generate-certificate"', '"gsvc-generate-certificate"'),
    ('g_thread_new ("frida-gadget"', 'g_thread_new ("gsvc-gadget"'),
    ('"frida-gadget-tcp-%u"',      '"gsvc-gadget-tcp-%u"'),
    ('"frida-gadget-unix"',        '"gsvc-gadget-unix"'),
    ('"frida-server-main-loop"',   '"gsvc-main-loop"'),
    ('"frida-error-quark"',        '"gsvc-error-quark"'),
    ('"gum-js-loop"',              '"js-loop"'),

    # --- 进程名 / 杂项 ---
    ('g_set_prgname ("frida")', 'g_set_prgname ("gsvc")'),
    ('options.name = "frida"',  'options.name = "gsvc"'),

    # --- 默认端口 ---
    ("DEFAULT_CONTROL_PORT = 27042", "DEFAULT_CONTROL_PORT = 49374"),

    # --- gadget 配置键（gadget.config 运行时协议）---
    ("frida_dylib_range=",   "gsvc_dylib_range="),
    ("frida_gadget_config=", "gsvc_gadget_config="),

    # --- CModule 虚拟 include 路径与 ELF 段名 ---
    ("-isystem /frida ",        "-isystem /gsvc "),
    ("-isystem /frida/capstone ", "-isystem /gsvc/capstone "),
    ('"/frida/"',               '"/gsvc/"'),
    ("--only-section=.frida",   "--only-section=.gsvc"),
    (".frida 0x%zx",            ".gsvc 0x%zx"),

    # --- Android 注入器抽象 unix socket 名 (frida:<package>) ---
    ('"frida:"',               '"gsvc:"'),

    # --- Android SELinux 类型 (仅字符串字面量，避免误伤 C 标识符) ---
    ('"frida_file"',        '"gsvc_file"'),
    ('"frida_memfd"',       '"gsvc_memfd"'),
    ("frida_file:s0",       "gsvc_file:s0"),
    ("frida_memfd:s0",      "gsvc_memfd:s0"),

    # --- Android helper (Java 辅助进程) 的包名 / socket / dex 路径 ---
    ("package re.frida;",       "package re.gsvc;"),
    ('"Usage: frida-helper ',   '"Usage: gsvc-helper '),
    ('"/data/local/tmp/frida-helper-"', '"/data/local/tmp/gsvc-helper-"'),
    ('"/frida-helper-"',        '"/gsvc-helper-"'),
    ("localabstract:/frida-helper-", "localabstract:/gsvc-helper-"),
    ("re/frida/Helper.java",    "re/gsvc/Helper.java"),
    ("build/frida-helper.",     "build/gsvc-helper."),
    ("re.frida.Helper",         "re.gsvc.Helper"),
]

# ---------------------------------------------------------------------------
# glib 专用替换（仅字符串字面量，不碰 g_main_* / g_dbus_* / *REJECTED 标识符）
# ---------------------------------------------------------------------------
GLIB_REPLACEMENTS = [
    ('g_thread_new ("gmain"', 'g_thread_new ("evtloop"'),   # glib/gmain.c
    ('g_thread_new ("gdbus"', 'g_thread_new ("ipcbus"'),    # gio/gdbusprivate.c
    ('"REJECTED "', '"DENIED "'),                            # gio/gdbusauth.c 线协议
]


def iter_source_files(trees, skip_dirs=SKIP_DIRS, exts=EXTENSIONS):
    for tree in trees:
        for dirpath, dirnames, filenames in os.walk(tree):
            # 剪枝：跳过 .git / glib-src / tests
            dirnames[:] = [d for d in dirnames
                           if d not in skip_dirs and ".git" not in d]
            for fn in filenames:
                if os.path.splitext(fn)[1].lower() not in exts \
                        and fn not in BARE_FILENAMES:
                    continue
                yield os.path.join(dirpath, fn)


def apply_replacements(trees, repls, label):
    changed_files = 0
    total_hits = 0
    for path in iter_source_files(trees):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue

        new_text = text
        hits = 0
        for old, new in repls:
            c = new_text.count(old)
            if c:
                hits += c
                new_text = new_text.replace(old, new)

        if hits:
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(new_text)
            changed_files += 1
            total_hits += hits
            rel = os.path.relpath(path, ROOT)
            print(f"[{label}] {rel}: {hits} 处")

    print(f"\n[{label}] 共修改 {changed_files} 个文件，{total_hits} 处替换\n")
    return changed_files, total_hits


def verify(trees):
    """报告残留的 frida / gum / gmain / gdbus 字符串特征。"""
    patterns = ["frida", "gum-js-loop", "gmain", "gdbus", "27042"]
    print("=" * 70)
    print("残留特征检查（仅列运行时可影响检测的源码，跳过 tests/glib-src）")
    print("=" * 70)
    total = 0
    for path in iter_source_files(trees):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        for pat in patterns:
            if pat in text:
                # 打印匹配行
                for i, line in enumerate(text.splitlines(), 1):
                    if pat in line:
                        rel = os.path.relpath(path, ROOT)
                        print(f"  {rel}:{i}: {line.strip()[:110]}")
                        total += 1
    print(f"\n残留匹配行总数: {total}")
    return total


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true",
                    help="只检查残留特征，不做修改")
    ap.add_argument("--no-glib", action="store_true",
                    help="不处理 glib-src")
    args = ap.parse_args()

    trees = [t for t in TREES if os.path.isdir(t)]

    if args.verify:
        verify(trees)
        return

    if not trees:
        print("未找到 frida-core / frida-gum 源码树，请先 clone 子模块。")
        sys.exit(1)

    print("开始对 frida-core / frida-gum 应用去特征补丁...\n")
    apply_replacements(trees, REPLACEMENTS, "frida")

    if os.path.isdir(GLIB_SRC) and not args.no_glib:
        print("开始对 glib 应用去特征补丁...\n")
        apply_replacements([GLIB_SRC], GLIB_REPLACEMENTS, "glib")

    print("补丁应用完成。可运行  python de-frida.py --verify  复查残留。")
    print("提示：glib 由 releng/deps.toml 从源码构建（非 meson wrap），")
    print("      需用 patches/glib-defrida.patch 对 deps 源码打补丁，")
    print("      见 build.sh / .github/workflows/build.yml / 魔改说明.md。")


if __name__ == "__main__":
    main()
