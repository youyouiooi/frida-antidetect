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
  6. 其它杂项           frida-error-quark、gadget 配置键、默认脚本名

用法：
  python de-frida.py            # 应用全部补丁（frida-core/frida-gum + glib-src）
  python de-frida.py --verify   # 只检查，报告残留的 frida 特征，不做修改
"""

import os
import sys
import argparse

ROOT = os.path.dirname(os.path.abspath(__file__))

# 参与替换的源码树（glib 单独处理，走 glib.wrap 补丁机制）
# 注: 必须包含 frida-python! 其 frida/core.py 硬编码了 "frida:rpc" (客户端 RPC 收发标记),
#     不 patch 会导致客户端与 server/agent 的 RPC 协议不匹配 (rpc.exports 挂起)。
TREES = [
    os.path.join(ROOT, "subprojects", "frida-core"),
    os.path.join(ROOT, "subprojects", "frida-gum"),
    os.path.join(ROOT, "subprojects", "frida-python"),
]

GLIB_SRC = os.path.join(
    ROOT, "subprojects", "frida-gum", "subprojects", "glib-src")

# 需要递归扫描的源码扩展名（二进制/资源文件不处理）
EXTENSIONS = {".c", ".h", ".vala", ".js", ".ts", ".m", ".mm", ".plist",
              ".xcent", ".py", ".meson", ".build", ".rs", ".md", ".txt",
              ".cpp", ".cc", ".hpp", ".java"}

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

    # --- gadget 专用（对抗银行 app 的附加特征）---
    # 注1: lolcathost 是 TLS 连接 origin/SNI 的默认主机名, 出现在 gadget + server + client 共 7 处,
    #      必须全部替换(客户端/服务端/gadget 用同一源码补丁, 保持一致, 否则 TLS 握手 origin 不匹配)
    ("lolcathost",           "gsvchost"),
    # 注2: gadget 的进程显示名 (enumerate_processes 里可见), 顺带去掉 frida 味
    ('"Gadget"',             '"Gsvc"'),
    # 注3: gadget 运行时错误串 + server 侧 gadget 相关路径/错误 (portal-client 嵌入 gadget, 必须改)
    ("Emulated realm is not supported by frida-gadget",
     "Emulated realm is not supported by gsvc-gadget"),
    ("frida-gadget.so to use", "gsvc-gadget.so to use"),
    ("frida-gadget.dylib to use", "gsvc-gadget.dylib to use"),
    ("/data/local/tmp/frida-gadget-", "/data/local/tmp/gsvc-gadget-"),
    # 注4: 覆盖 frida-gadget-tcp- 全部出现(线程名格式串 + fruity 的线程名匹配正则, 必须一致改)
    ("frida-gadget-tcp-",    "gsvc-gadget-tcp-"),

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

    # --- BUG-3: abstract socket 名 (frida-<uuid>) ---
    # 注1: 只改 "frida-"(TemporaryFile.make_name)。不能加 "frida-helper-32/64"(会改 embed-helper.py
    #      生成的 get_frida_helper_32_blob 方法名, 与调用处不一致导致编译错), 也不能加 "frida-helper"
    #      (会改 compat/build.py 的 HELPER_TARGET meson 目标名)
    # 注2: 不能加 '"/frida"' 裸前缀(会误伤 gumcmodule.c 的 CModule 虚拟路径 "/frida/", 破坏 Java
    #      bridge include 路径)。必须带连字符 '"/frida-"' 精确匹配 socket 路径。
    ('"frida-"',                '"gsvc-"'),            # TemporaryFile.make_name -> frida-<uuid>
    ('"/frida-"',               '"/gsvc-"'),           # helper/backend 抽象 socket: "/frida-" + Uuid (BUG-3 残留)

    # --- BUG-4: User-Agent / Server 头 (Frida/ -> Gsvc/) ---
    # 注: 不能加 '"Frida"' (裸软件名), 会改 gumquickcore.c 的 JS_DefinePropertyValueStr("Frida",...)
    #     —— 那是 agent 的 JS 全局名, 改了会导致运行时 "Frida is not defined"
    ('"Frida/"',                '"Gsvc/"'),            # User-Agent / Server 头

    # --- BUG-7: agent memfd 名 (frida-agent-<arch>.so) —— 读 /proc/self/maps 的 app 会检测 ---
    ("frida-agent-<arch>.so",   "gsvc-agent-<arch>.so"),
    ("frida-agent-32.so",       "gsvc-agent-32.so"),
    ("frida-agent-64.so",       "gsvc-agent-64.so"),
    ("frida-agent-arm.so",      "gsvc-agent-arm.so"),
    ("frida-agent-arm64.so",    "gsvc-agent-arm64.so"),
    ("frida-agent-raw.so",      "gsvc-agent-raw.so"),
]

# ---------------------------------------------------------------------------
# glib 专用替换（仅字符串字面量，不碰 g_main_* / g_dbus_* 标识符）
# 注：REJECTED（D-Bus 认证回包）刻意不改，以保持客户端/服务端握手一致
# ---------------------------------------------------------------------------
GLIB_REPLACEMENTS = [
    ('g_thread_new ("gmain"', 'g_thread_new ("evtloop"'),   # glib/gmain.c
    ('g_thread_new ("gdbus"', 'g_thread_new ("ipcbus"'),    # gio/gdbusprivate.c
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
