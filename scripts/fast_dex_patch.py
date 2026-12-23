#!/usr/bin/env python3
"""
零资源解压、秒级增量替换 DEX 的 APK 重打包工具：
彻底解决 macOS 大小写不敏感文件系统导致 apktool 解包覆盖混淆资源 (如 res/Phb.xml vs res/phb.xml) 引发的崩溃！
原理：
1. 直接以原版官方 APK 为 ZIP 模板，保留全部原版 res/、assets/、lib/、resources.arsc（原压缩方式与对齐原封不动），
   剔除旧 META-INF 签名文件。
2. 仅用 apktool / smali 把改过的那几个 classes*.dex 替换或新增进 ZIP。
3. zipalign + apksigner 签名，全程仅需 ~5 秒且 100% 零资源损坏！
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile
import zipfile

def _find_build_tool(name: str) -> str:
    base = os.path.expanduser("~/Library/Android/sdk/build-tools")
    for ver in ("36.1.0", "36.0.0", "35.0.1", "35.0.0", "34.0.0"):
        cand = os.path.join(base, ver, name)
        if os.path.exists(cand):
            return cand
    if os.path.isdir(base):
        for ver in sorted(os.listdir(base), reverse=True):
            cand = os.path.join(base, ver, name)
            if os.path.exists(cand):
                return cand
    raise FileNotFoundError(f"build-tool not found: {name} under {base}")


ZIPALIGN = _find_build_tool("zipalign")
APKSIGNER = _find_build_tool("apksigner")
KEYSTORE = os.path.expanduser("~/.android/debug.keystore")


def repack_dex_only(orig_apk: str, patched_apk_from_apktool: str, out_apk: str, replace_files: dict[str, bytes] | None = None, exclude_files: set[str] | None = None):
    """从 patched_apk_from_apktool 中仅取出 classes*.dex + (未被排除的) libsigkiller.so / assets/origin_sig.apk，与自定义替换文件一并覆盖回 orig_apk 的纯净 ZIP 骨架！"""
    replace_files = replace_files or {}
    exclude_files = exclude_files or set()
    with zipfile.ZipFile(patched_apk_from_apktool, "r") as z_new:
        new_dex = {n: z_new.read(n) for n in z_new.namelist() if re.match(r"^classes\d*\.dex$", n)}
        extra_files = {
            n: z_new.read(n)
            for n in z_new.namelist()
            if (n == "assets/origin_sig.apk" or n.endswith("/libsigkiller.so")) and n not in exclude_files
        }
    print(
        f"提取新 DEX 共 {len(new_dex)} 个 + Native SigKiller 附件 {list(extra_files.keys())}"
        + (f" + 自定义替换 {list(replace_files.keys())}" if replace_files else "")
        + (f" + 排除 {sorted(exclude_files)}" if exclude_files else "")
    )

    unsigned = out_apk + ".unsigned.apk"
    aligned = out_apk + ".aligned.apk"
    with zipfile.ZipFile(orig_apk, "r") as z_orig, zipfile.ZipFile(unsigned, "w") as z_out:
        written = set()
        for info in z_orig.infolist():
            name = info.filename
            # 跳过旧签名文件及需要替换/排除的附件或重复条目
            if (
                name.startswith("META-INF/")
                and (name.endswith((".SF", ".RSA", ".DSA", ".EC")) or name == "META-INF/MANIFEST.MF")
            ) or name in extra_files or name in replace_files or name in exclude_files or name in written:
                continue
            written.add(name)
            if name in new_dex:
                zi = zipfile.ZipInfo(name)
                zi.compress_type = info.compress_type
                z_out.writestr(zi, new_dex[name])
            else:
                # 原样保留压缩方式（重要：resources.arsc 和 lib/*.so 必须保持原 STORED 不压缩！）
                zi = zipfile.ZipInfo(name)
                zi.compress_type = info.compress_type
                zi.external_attr = info.external_attr
                z_out.writestr(zi, z_orig.read(name))
        # 追加新增的 classesN.dex (例如 SigKiller 独立 dex)
        for name, raw in sorted(new_dex.items()):
            if name not in written:
                zi = zipfile.ZipInfo(name)
                zi.compress_type = zipfile.ZIP_DEFLATED
                z_out.writestr(zi, raw)
                written.add(name)
        # 写入手动指定替换的二进制文件（.so 一律 STORED，满足 Android 11+ zipalign -p 4）
        for name, raw in sorted(replace_files.items()):
            zi = zipfile.ZipInfo(name)
            zi.compress_type = zipfile.ZIP_STORED if name.endswith(".so") else zipfile.ZIP_DEFLATED
            z_out.writestr(zi, raw)
            written.add(name)
        # 追加 Native SigKiller 附件（.so 与 origin_sig.apk 采用 STORED 不压缩，确保 zipalign -p 4 对齐与直接读取兼容）
        for name, raw in sorted(extra_files.items()):
            if name in replace_files:
                continue
            zi = zipfile.ZipInfo(name)
            zi.compress_type = zipfile.ZIP_STORED if name.endswith((".so", ".apk")) else zipfile.ZIP_DEFLATED
            z_out.writestr(zi, raw)

    subprocess.run([ZIPALIGN, "-f", "-p", "4", unsigned, aligned], check=True)
    with zipfile.ZipFile(orig_apk, "r") as zchk:
        has_v1_sig = any(re.match(r"^META-INF/.*\.(RSA|DSA|EC)$", n, re.I) for n in zchk.namelist())
    sign_cmd = [
        APKSIGNER, "sign",
        "--ks", KEYSTORE,
        "--ks-pass", "pass:android",
        "--key-pass", "pass:android",
    ]
    if not has_v1_sig:
        # 原包仅使用 V2/V3 签名时禁止生成 V1 .RSA，防止原生自检扫描 META-INF/*.RSA
        sign_cmd += ["--v1-signing-enabled", "false", "--v2-signing-enabled", "true", "--v3-signing-enabled", "true"]
    sign_cmd += ["--out", out_apk, aligned]
    subprocess.run(sign_cmd, check=True)
    for tmp in (unsigned, aligned):
        if os.path.exists(tmp):
            os.remove(tmp)
    print("纯净零资源损伤重打包完成:", out_apk)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--orig-apk", required=True)
    ap.add_argument("--patched-apk", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument(
        "--replace-file",
        action="append",
        default=[],
        help="覆盖 ZIP 内指定路径的文件，格式: zip_path=local_path",
    )
    ap.add_argument(
        "--exclude-file",
        action="append",
        default=[],
        help="排除 ZIP 内指定路径的文件（如移除 SigKiller 时填 assets/origin_sig.apk）",
    )
    args = ap.parse_args()
    replace_files = {}
    for spec in args.replace_file:
        if "=" not in spec:
            raise ValueError(f"invalid --replace-file spec (expected zip_path=local_path): {spec}")
        zpath, lpath = spec.split("=", 1)
        with open(lpath, "rb") as f:
            replace_files[zpath] = f.read()
    repack_dex_only(args.orig_apk, args.patched_apk, args.out, replace_files=replace_files, exclude_files=set(args.exclude_file))


if __name__ == "__main__":
    main()
