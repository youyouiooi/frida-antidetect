# Frida 16.7.19 去特征版（frida-server）

一套已经去特征（HLuda 风格）的 **Android frida-server**，以及源码补丁和编译工具。

> ⚠️ 仅用于**授权的安全测试 / 红队演练**。

## 这个目录里有什么

```
frida-server            最终产物：去特征版 frida-server（arm64，root 设备用，30M）
frida-server-raw        同上，未 strip 的版本（调试用，可忽略）
frida-16.7.19-*.whl     ★ 配套客户端（去特征版 frida-python，pip 安装）
README.md               本文件
使用说明.md              ★ 怎么用（部署、连接、常见问题）
魔改说明.md              改了什么 + 怎么自己编译
de-frida.py             去特征补丁脚本（幂等）
build.sh                Linux 一键编译脚本
patches/                 glib 去特征补丁
tools/                   helper dex 重生成工具
.github/workflows/       GitHub Actions 编译流程
```

## 30 秒上手

```bash
# 电脑：先装配套客户端（去特征版 frida，Windows 用 win_amd64 / Linux 用 linux_x86_64）
pip install frida-16.7.19-cp37-abi3-win_amd64.whl    # Windows
pip install frida-tools

# 设备（需 root）
adb push frida-server /data/local/tmp/
adb shell
su
mv /data/local/tmp/frida-server /data/local/tmp/fs
chmod 755 /data/local/tmp/fs
/data/local/tmp/fs -l 0.0.0.0:8888 &

# 电脑：连接
adb forward tcp:8888 tcp:8888
frida -H 127.0.0.1:8888 -n com.example.app
```

> 详细步骤、spawn/attach 区别、常见问题 → 看 **`使用说明.md`**。

## 去除了哪些特征

| 特征 | 原值 | 改为 |
|------|------|------|
| 默认端口 | `27042` | `49374` |
| 协议串 | `frida:rpc` | `gsvc:rpc` |
| D-Bus 总线名 | `re.frida.*` | `re.gsvc.*` |
| 线程名 | `gmain`/`gdbus`/`gum-js-loop`/`pool-frida` | `evtloop`/`ipcbus`/`js-loop` |
| 进程名 | `frida` | `gsvc` |

完整清单见 **`魔改说明.md`**。

## 已实测验证（OnePlus 8T / Android 13）

- ✅ **attach + 原生 Hook + `Java.perform()` + CModule**：全部可用（Java bridge 已修好）
- ✅ **目标 App `/proc/self/maps`**：无 `frida`/`gum` 字符串，agent memfd = `gsvc-agent-64.so`
- ✅ **线程名**：`js-loop`/`ipcbus`/`evtloop`/`pool-gsvc`
- ⚠️ **spawn / enumerateThreads**：在该设备上不可用，但**官方原版同样如此**（环境兼容问题，非去特征引入）

## 重要提醒

1. **frida-server 是 ELF 二进制，不是 APK**（详见 `使用说明.md`）。
2. **客户端必须配套**：改了 D-Bus 名，官方 frida 客户端连不上，需用本仓库源码重编客户端。
3. **运行时反调试**（ptrace、Inline Hook/CRC）不在此源码补丁范围内，需在你的 hook 脚本里处理。
