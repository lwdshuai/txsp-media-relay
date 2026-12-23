#!/usr/bin/env python3
"""
通用 APK 域名替换与重打包脚本：
1. 使用 apktool 解包
2. 在 smali / xml 中批量替换目标域名或前缀 URL
3. 开启 AndroidManifest.xml android:usesCleartextTraffic="true"
4. apktool 回编 + zipalign + apksigner (debug.keystore) 重签名
"""
import argparse
import os
import subprocess
import sys

ZIPALIGN = os.path.expanduser("~/Library/Android/sdk/build-tools/36.0.0/zipalign")
APKSIGNER = os.path.expanduser("~/Library/Android/sdk/build-tools/36.0.0/apksigner")
KEYSTORE = os.path.expanduser("~/.android/debug.keystore")


def run(cmd):
    print("+", " ".join(cmd))
    subprocess.run(cmd, check=True)


def replace_in_tree(root_dir, replacements):
    exts = (".smali", ".xml", ".json", ".properties", ".txt")
    changed = 0
    for dirpath, _, filenames in os.walk(root_dir):
        for fn in filenames:
            if not fn.endswith(exts):
                continue
            p = os.path.join(dirpath, fn)
            try:
                with open(p, "r", encoding="utf-8") as f:
                    txt = f.read()
            except Exception:
                continue
            new_txt = txt
            for old, new in replacements:
                if old in new_txt:
                    new_txt = new_txt.replace(old, new)
            if new_txt != txt:
                with open(p, "w", encoding="utf-8") as f:
                    f.write(new_txt)
                changed += 1
    return changed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk", required=True, help="输入 APK 路径")
    ap.add_argument("--out", required=True, help="输出签名后 APK 路径")
    ap.add_argument("--workdir", required=True, help="临时解包目录")
    ap.add_argument("--map", action="append", required=True, help="替换规则 old=new，可多次指定")
    args = ap.parse_args()

    repls = []
    for m in args.map:
        if "=" not in m:
            sys.exit(f"无效映射: {m}")
        old, new = m.split("=", 1)
        repls.append((old, new))

    run(["apktool", "d", "-f", "-r", args.apk, "-o", args.workdir])
    n = replace_in_tree(args.workdir, repls)
    print(f"已修改 {n} 个文件")

    manifest = os.path.join(args.workdir, "AndroidManifest.xml")
    if os.path.exists(manifest):
        with open(manifest, "r", encoding="utf-8") as f:
            mf = f.read()
        if "usesCleartextTraffic" not in mf:
            mf = mf.replace("<application ", '<application android:usesCleartextTraffic="true" ', 1)
            with open(manifest, "w", encoding="utf-8") as f:
                f.write(mf)

    unsigned = args.out + ".unsigned.apk"
    aligned = args.out + ".aligned.apk"
    run(["apktool", "b", args.workdir, "-o", unsigned])
    run([ZIPALIGN, "-f", "-p", "4", unsigned, aligned])
    run([
        APKSIGNER, "sign",
        "--ks", KEYSTORE,
        "--ks-pass", "pass:android",
        "--key-pass", "pass:android",
        "--out", args.out,
        aligned,
    ])
    for tmp in (unsigned, aligned):
        if os.path.exists(tmp):
            os.remove(tmp)
    print("完成:", args.out)


if __name__ == "__main__":
    main()
