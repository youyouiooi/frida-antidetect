# Frida 16.7.19 Defeatured (Anti-Detection) Build

HLuda-style source patches to strip Frida's detectable signatures, plus a GitHub Actions workflow that builds the de-featured `frida-server` for Android.

> ⚠️ For authorized security research / red-team engagements only. Rebuild the client **and** the server from this source, or the D-Bus bus names won't match and a stock client won't connect.

## What it removes

| Signature | Replaced with |
|-----------|---------------|
| Default port `27042` | `49374` |
| Protocol string `frida:rpc` | `gsvc:rpc` |
| D-Bus names `re.frida.*`, `/re/frida/*` | `re.gsvc.*`, `/re/gsvc/*` |
| D-Bus auth reply `REJECTED` | `DENIED` |
| Thread names `gum-js-loop` / `gmain` / `gdbus` / `pool-frida` | `js-loop` / `evtloop` / `ipcbus` |
| `g_set_prgname("frida")` | `gsvc` |
| SELinux types `frida_file` / `frida_memfd` | `gsvc_file` / `gsvc_memfd` |
| Injector socket `frida:<package>` | `gsvc:<package>` |
| Android helper package `re.frida` | `re.gsvc` |

## Files

- `de-frida.py` — idempotent de-signature patch (frida-core / frida-gum). Run `python3 de-frida.py --verify` to check residuals.
- `patches/glib-defrida.patch` — glib de-signature patch (gmain / gdbus / REJECTED).
- `tools/regenerate-helper-dex.{py,sh}` — regenerate + re-embed the Android helper dex (spawn mode only).
- `build.sh` — local Linux build script.
- `.github/workflows/build.yml` — GitHub Actions build (android frida-server + linux client).
- `魔改说明.md` — full documentation (Chinese).

## Build on GitHub Actions

1. Push this repo to GitHub.
2. **Actions → build-defeatured-frida → Run workflow**.
3. Download `frida-defeatured` from **Summary → Artifacts** (contains `frida-server`).

The workflow clones Frida 16.7.19, applies the patches, builds glib from source (`--without-prebuilds=sdk:host`), and produces the de-featured `frida-server`.

## Usage

```bash
adb push frida-server /data/local/tmp/
adb shell
su
mv /data/local/tmp/frida-server /data/local/tmp/fs
chmod +x /data/local/tmp/fs
/data/local/tmp/fs -l 0.0.0.0:8888 &   # default port is now 49374
```

```bash
adb forward tcp:8888 tcp:8888
frida -H 127.0.0.1:8888 -f com.example.target   # spawn
frida -H 127.0.0.1:8888 -n com.example.target    # attach
```

## Notes

- The client and server must be rebuilt together from this source (D-Bus names changed).
- `ptrace` anti-debug and inline-hook / CRC checks are runtime concerns, handled in your hook scripts — not by these source patches.
- The helper dex must be regenerated for `-f` spawn mode; attach mode doesn't need it.

## Reference

- 《Frida 常见检测与绕过 — Android 安全》(see `魔改说明.md`)
