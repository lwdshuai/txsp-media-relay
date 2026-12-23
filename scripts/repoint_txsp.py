#!/usr/bin/env python3
"""
腾讯视频 App / 云视听极光 TV / 极光极速版 TV / 鸿蒙腾讯视频 HAP 一键替换中转 Host 与 Relay Key 脚本。

用法示例：
  # 将占位符版替换为自己的服务器地址和 Key
  python3 scripts/repoint_txsp.py \
      --input dist/opensource_placeholder/txsp_tv_placeholder.apk \
      --output dist/txsp_tv_mine.apk \
      --new-host 1.2.3.4 \
      --new-key rk_your_32hex_relay_key_here

  # 仅替换鸿蒙 HAP 中的 librelayhook.so 占位符（等长二进制替换；需自行用 DevEco/hap-sign-tool 重签名）
  python3 scripts/repoint_txsp.py \
      --input dist/opensource_placeholder/txsp_harmony_placeholder.hap \
      --output dist/txsp_harmony_mine.hap \
      --new-host 1.2.3.4 \
      --new-key rk_your_32hex_relay_key_here
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

DEFAULT_OLD_HOST = "YOUR_RELAY_HOST"
DEFAULT_OLD_KEY = "rk_00000000000000000000000000000000"


def find_tool(name: str, extra_dirs=()):
    p = shutil.which(name)
    if p:
        return p
    for d in extra_dirs:
        cand = os.path.join(d, name)
        if os.path.exists(cand):
            return cand
    return None


def find_android_build_tool(name: str):
    sdk_bt = os.path.expanduser("~/Library/Android/sdk/build-tools")
    dirs = []
    if os.path.isdir(sdk_bt):
        for ver in sorted(os.listdir(sdk_bt), reverse=True):
            dirs.append(os.path.join(sdk_bt, ver))
    return find_tool(name, dirs)


def repoint_apk(
    in_apk: str,
    out_apk: str,
    old_host: str,
    new_host: str,
    old_key: str,
    new_key: str,
    so_overrides: dict | None = None,
    keystore: str | None = None,
    ks_pass: str = "pass:android",
    key_pass: str = "pass:android",
):
    apktool = find_tool("apktool", ["/opt/homebrew/bin", "/usr/local/bin"])
    zipalign = find_android_build_tool("zipalign")
    apksigner = find_android_build_tool("apksigner")
    if not apktool or not zipalign or not apksigner:
        raise RuntimeError(f"缺少工具: apktool={apktool}, zipalign={zipalign}, apksigner={apksigner}")
    if not keystore:
        keystore = os.path.expanduser("~/.android/debug.keystore")
    if not os.path.exists(keystore):
        raise FileNotFoundError(f"未找到签名密钥: {keystore}")

    old_host_b = old_host.encode("utf-8")
    old_key_b = old_key.encode("utf-8")
    so_overrides = so_overrides or {}

    work = tempfile.mkdtemp(prefix="repoint_txsp_")
    try:
        hit_dexes = []
        with zipfile.ZipFile(in_apk, "r") as zin:
            for info in zin.infolist():
                if info.filename.startswith("classes") and info.filename.endswith(".dex"):
                    raw = zin.read(info.filename)
                    if old_host_b in raw or old_key_b in raw:
                        hit_dexes.append(info.filename)

        patched_dex_map = {}
        if hit_dexes:
            mini_in = os.path.join(work, "mini_in.apk")
            # 将不连续的 classesN.dex 临时映射为连续的 classes.dex, classes2.dex, ...，避免 apktool 忽略或重编号
            mini_to_orig = {}
            with zipfile.ZipFile(in_apk, "r") as zin, zipfile.ZipFile(mini_in, "w", compression=zipfile.ZIP_DEFLATED) as zmini:
                zmini.writestr("AndroidManifest.xml", zin.read("AndroidManifest.xml"))
                for idx, dn in enumerate(hit_dexes):
                    mini_name = "classes.dex" if idx == 0 else f"classes{idx + 1}.dex"
                    mini_to_orig[mini_name] = dn
                    zmini.writestr(mini_name, zin.read(dn))

            dec_dir = os.path.join(work, "dec")
            subprocess.run([apktool, "d", "-f", "-r", mini_in, "-o", dec_dir], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            replaced_files = 0
            for root, _, files in os.walk(dec_dir):
                for fn in files:
                    if not fn.endswith(".smali"):
                        continue
                    fp = os.path.join(root, fn)
                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                        txt = f.read()
                    nt = txt.replace(old_host, new_host).replace(old_key, new_key)
                    if nt != txt:
                        with open(fp, "w", encoding="utf-8") as f:
                            f.write(nt)
                        replaced_files += 1

            mini_out = os.path.join(work, "mini_out.apk")
            subprocess.run([apktool, "b", dec_dir, "-o", mini_out], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            with zipfile.ZipFile(mini_out, "r") as zout:
                for mini_name, orig_dn in mini_to_orig.items():
                    patched_dex_map[orig_dn] = zout.read(mini_name)
            print(f"  [DEX] 重汇编 {len(hit_dexes)} 个 DEX，修改 {replaced_files} 个 smali 文件")

        unsigned_apk = os.path.join(work, "unsigned.apk")
        with zipfile.ZipFile(in_apk, "r") as zin, zipfile.ZipFile(unsigned_apk, "w") as zout:
            for info in zin.infolist():
                fn = info.filename
                if fn.startswith("META-INF/") and (
                    fn.endswith(".SF") or fn.endswith(".RSA") or fn.endswith(".DSA") or fn.endswith(".EC") or fn == "META-INF/MANIFEST.MF"
                ):
                    continue
                if fn in patched_dex_map:
                    data = patched_dex_map[fn]
                elif fn in so_overrides and os.path.exists(so_overrides[fn]):
                    with open(so_overrides[fn], "rb") as sf:
                        data = sf.read()
                    print(f"  [SO]  替换 {fn} ({len(data)}B)")
                else:
                    data = zin.read(fn)
                    if fn.endswith(".so") and (old_host_b in data or old_key_b in data):
                        old_url_tpl = f"http://{old_host}:8601/_rk/{old_key}/_p/txsp/app/vv/%s"
                        new_url_tpl = f"http://{new_host}:8601/_rk/{new_key}/_p/txsp/app/vv/%s"
                        if (old_url_tpl.encode("utf-8") + b"\x00") in data:
                            data = patch_c_str_in_so(data, old_url_tpl, new_url_tpl, "")
                        if (f"{old_host}:".encode("utf-8") + b"\x00") in data:
                            data = patch_c_str_in_so(data, old_host, new_host, ":")
                        if old_host_b in data or old_key_b in data:
                            raise ValueError(f"{fn} 中仍有未替换的占位符，请通过 --txspcurl-so 传入重新编译的 .so")
                        print(f"  [SO]  原地安全替换 {fn} 中的 Host/Key")

                ni = zipfile.ZipInfo(fn)
                ni.date_time = info.date_time
                ni.compress_type = info.compress_type
                ni.external_attr = info.external_attr
                zout.writestr(ni, data, compress_type=info.compress_type)

        aligned_apk = os.path.join(work, "aligned.apk")
        subprocess.run([zipalign, "-f", "-p", "4", unsigned_apk, aligned_apk], check=True)
        os.makedirs(os.path.dirname(os.path.abspath(out_apk)), exist_ok=True)
        subprocess.run(
            [apksigner, "sign", "--ks", keystore, "--ks-pass", ks_pass, "--key-pass", key_pass, "--out", out_apk, aligned_apk],
            check=True,
        )
        subprocess.run([apksigner, "verify", out_apk], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        print(f"  [OK]  已输出并验签: {out_apk}")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def patch_c_str_in_so(data: bytes, old_s: str, new_s: str, suffix: str = "") -> bytes:
    """在 ELF .rodata 中安全原地替换 C 字符串（以 \\0 结尾，支持新串长度 <= 旧串，尾部自动补 \\0）。"""
    old_full = (old_s + suffix).encode("utf-8") + b"\x00"
    new_full = (new_s + suffix).encode("utf-8") + b"\x00"
    if len(new_full) > len(old_full):
        raise ValueError(
            f"新值 '{new_s}' ({len(new_s)}B) 超过占位符 '{old_s}' ({len(old_s)}B) 长度，请通过 --harmony-so 传入重新编译的 .so"
        )
    padded = new_full + b"\x00" * (len(old_full) - len(new_full))
    if old_full not in data:
        raise ValueError(f"未在 .so 中找到占位符字符串: {old_s + suffix}")
    return data.replace(old_full, padded)


def repoint_hap(
    in_hap: str,
    out_hap: str,
    old_host: str,
    new_host: str,
    old_key: str,
    new_key: str,
    so_override: str | None = None,
):
    """替换鸿蒙 HAP 中的 librelayhook.so（支持外部编译好的 .so 或安全原地 C 字符串替换，兼容所有 <=15B 的 IPv4），输出未签名 HAP。"""
    os.makedirs(os.path.dirname(os.path.abspath(out_hap)), exist_ok=True)

    with zipfile.ZipFile(in_hap, "r") as zin, zipfile.ZipFile(out_hap, "w") as zout:
        for info in zin.infolist():
            fn = info.filename
            data = zin.read(fn)
            if fn == "libs/arm64-v8a/librelayhook.so":
                if so_override and os.path.exists(so_override):
                    with open(so_override, "rb") as sf:
                        data = sf.read()
                    print(f"  [SO]  替换 {fn} ({len(data)}B)")
                else:
                    data = patch_c_str_in_so(data, old_host, new_host, ":8601")
                    data = patch_c_str_in_so(data, old_key, new_key, "")
                    print(f"  [SO]  原地安全替换 {fn} 中的 Host/Key")
            ni = zipfile.ZipInfo(fn)
            ni.date_time = info.date_time
            ni.compress_type = info.compress_type
            ni.external_attr = info.external_attr
            zout.writestr(ni, data, compress_type=info.compress_type)
    print(f"  [OK]  已输出 HAP（请使用 DevEco / hap-sign-tool 签名后安装）: {out_hap}")


def main():
    ap = argparse.ArgumentParser(description="txsp / 云视听极光 APK & HAP 一键替换中转 Host 与 Relay Key")
    ap.add_argument("--input", required=True, help="输入 APK 或 HAP 路径")
    ap.add_argument("--output", required=True, help="输出 APK 或 HAP 路径")
    ap.add_argument("--old-host", default=DEFAULT_OLD_HOST, help=f"旧中转 Host（默认 {DEFAULT_OLD_HOST}）")
    ap.add_argument("--new-host", required=True, help="新中转 Host（IP 或域名）")
    ap.add_argument("--old-key", default=DEFAULT_OLD_KEY, help=f"旧 Relay Key（默认 {DEFAULT_OLD_KEY}）")
    ap.add_argument("--new-key", required=True, help="新 Relay Key")
    ap.add_argument("--txspcurl-so", default="", help="可选：自定义编译的 arm64 libtxspcurl.so 路径")
    ap.add_argument("--harmony-so", default="", help="可选：自定义编译的 arm64 librelayhook.so 路径")
    ap.add_argument("--keystore", default="", help="可选：Android 签名 keystore 路径")
    args = ap.parse_args()

    if args.input.endswith(".hap"):
        repoint_hap(args.input, args.output, args.old_host, args.new_host, args.old_key, args.new_key, args.harmony_so or None)
    else:
        so_map = {}
        if args.txspcurl_so:
            so_map["lib/arm64-v8a/libtxspcurl.so"] = args.txspcurl_so
        repoint_apk(args.input, args.output, args.old_host, args.new_host, args.old_key, args.new_key, so_map, args.keystore or None)


if __name__ == "__main__":
    main()
