#!/usr/bin/env python3
"""
通用 APK 原签名还原自动注入脚本：
1. 使用 keytool / openssl / Python 从原版 APK 的 META-INF/*.RSA|DSA|EC 中提取真实 X.509 签名证书 DER -> Base64
2. 将编译好的 SigKiller smali 复制到解包目录，并填入真实包名与证书 Base64
3. 解析原版 APK 的 AndroidManifest.xml 找到 Application 类，在 attachBaseContext() 入口自动注入：
     invoke-static {p1}, Lcom/relay/sig/SigKiller;->install(Landroid/content/Context;)V
"""
import argparse
import base64
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SMALI_TEMPLATE_DIR = os.path.join(BASE_DIR, "sigkiller", "smali")
NATIVE_LIBS_DIR = os.path.join(BASE_DIR, "sigkiller", "libs")


def _inject_v2_sig_block(orig_apk: str, dst_apk: str) -> bool:
    """若原版 APK 带有 APK Sig Block 42，将其完整附加到精简壳 APK 的 Central Directory 之前并修正 EOCD 偏移。"""
    import struct
    with open(orig_apk, "rb") as f:
        orig_data = f.read()
    eocd = orig_data.rfind(b"PK\x05\x06")
    if eocd < 0 or eocd + 20 > len(orig_data):
        return False
    orig_cd_off = struct.unpack_from("<I", orig_data, eocd + 16)[0]
    if orig_cd_off < 24 or orig_data[orig_cd_off - 16:orig_cd_off] != b"APK Sig Block 42":
        return False
    blk_sz = struct.unpack_from("<Q", orig_data, orig_cd_off - 24)[0]
    blk_start = orig_cd_off - 8 - blk_sz
    if blk_start < 0:
        return False
    v2_block = orig_data[blk_start:orig_cd_off]

    with open(dst_apk, "rb") as f:
        dst_data = f.read()
    eocd2 = dst_data.rfind(b"PK\x05\x06")
    if eocd2 < 0 or eocd2 + 20 > len(dst_data):
        return False
    dst_cd_off = struct.unpack_from("<I", dst_data, eocd2 + 16)[0]
    new_cd_off = dst_cd_off + len(v2_block)
    new_data = (
        dst_data[:dst_cd_off]
        + v2_block
        + dst_data[dst_cd_off:eocd2 + 16]
        + struct.pack("<I", new_cd_off)
        + dst_data[eocd2 + 20:]
    )
    with open(dst_apk, "wb") as f:
        f.write(new_data)
    return True


def build_origin_sig_apk(orig_apk: str, workdir: str):
    """从原版 APK 提取签名块（含纯 V2/V3 签名块及 Manifest）构建精简 assets/origin_sig.apk，并拷贝匹配的 libsigkiller.so。"""
    assets_dir = os.path.join(workdir, "assets")
    os.makedirs(assets_dir, exist_ok=True)
    out_sig_apk = os.path.join(assets_dir, "origin_sig.apk")
    copied = 0
    has_v1 = False
    with zipfile.ZipFile(orig_apk, "r") as zin:
        has_v1 = any(re.match(r"^META-INF/.*\.(RSA|DSA|EC)$", n, re.I) for n in zin.namelist())
        with zipfile.ZipFile(out_sig_apk, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                if info.filename.startswith("META-INF/") or (not has_v1 and info.filename == "AndroidManifest.xml"):
                    zout.writestr(info.filename, zin.read(info.filename))
                    if info.filename.startswith("META-INF/"):
                        copied += 1
            # 若原包无 v1 META-INF 文件，仍写入一个合法占位，保证 ZIP 有效
            if copied == 0:
                zout.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n")
    has_v2 = _inject_v2_sig_block(orig_apk, out_sig_apk)

    lib_root = os.path.join(workdir, "lib")
    abi_copied = []
    if os.path.isdir(lib_root):
        for abi in os.listdir(lib_root):
            abi_dir = os.path.join(lib_root, abi)
            if not os.path.isdir(abi_dir):
                continue
            src_abi = abi if abi in ("arm64-v8a", "armeabi-v7a") else ("armeabi-v7a" if abi == "armeabi" else "")
            if src_abi:
                src_so = os.path.join(NATIVE_LIBS_DIR, src_abi, "libsigkiller.so")
                if os.path.exists(src_so):
                    shutil.copy2(src_so, os.path.join(abi_dir, "libsigkiller.so"))
                    abi_copied.append(abi)
    print(f"  已生成精简原签名壳 assets/origin_sig.apk ({copied} META-INF项) 并注入 libsigkiller.so 至 ABI={abi_copied}")


def extract_v2_v3_cert_der(orig_apk: str) -> bytes:
    """从 APK Signing Block (v2=0x7109871a / v3=0xf05368c0) 提取第一张 X.509 DER 证书。"""
    import struct
    with open(orig_apk, "rb") as f:
        data = f.read()
    # 定位 ZIP End of Central Directory (EOCD)
    eocd_pos = data.rfind(b"PK\x05\x06")
    if eocd_pos < 0:
        raise RuntimeError("无效 APK：未找到 ZIP EOCD")
    cd_offset = struct.unpack_from("<I", data, eocd_pos + 16)[0]
    if cd_offset < 24 or data[cd_offset - 16 : cd_offset] != b"APK Sig Block 42":
        raise RuntimeError("未找到 APK Signing Block (v2/v3)")
    block_size = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    block_start = cd_offset - block_size - 8
    pos = block_start + 8
    end = cd_offset - 24
    while pos + 12 <= end:
        pair_len = struct.unpack_from("<Q", data, pos)[0]
        pair_id = struct.unpack_from("<I", data, pos + 8)[0]
        val_start = pos + 12
        val_end = pos + 8 + pair_len
        if pair_id in (0x7109871A, 0xF05368C0):  # v2 / v3
            # signers -> signer[0] -> signed_data -> digests(skip) -> certificates -> cert[0]
            p = val_start
            signers_len = struct.unpack_from("<I", data, p)[0]; p += 4
            signer_len = struct.unpack_from("<I", data, p)[0]; p += 4
            signed_data_len = struct.unpack_from("<I", data, p)[0]; p += 4
            digests_len = struct.unpack_from("<I", data, p)[0]; p += 4 + digests_len
            certs_len = struct.unpack_from("<I", data, p)[0]; p += 4
            cert0_len = struct.unpack_from("<I", data, p)[0]; p += 4
            return data[p : p + cert0_len]
        pos = val_end
    raise RuntimeError("APK Signing Block 中未找到 v2/v3 签名项")


def extract_apk_cert_b64(orig_apk: str) -> str:
    """从原版 APK 提取第一张签名证书的 X.509 DER Base64（自动兼容 v1 / v2 / v3）。"""
    with zipfile.ZipFile(orig_apk, "r") as z:
        sig_files = [n for n in z.namelist() if re.match(r"^META-INF/.*\.(RSA|DSA|EC)$", n, re.I)]
        if sig_files:
            pkcs7 = z.read(sig_files[0])
            p1 = subprocess.run(
                ["openssl", "pkcs7", "-inform", "DER", "-print_certs"],
                input=pkcs7,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=True,
            )
            pem_blocks = re.findall(
                rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                p1.stdout,
                re.S,
            )
            if pem_blocks:
                p2 = subprocess.run(
                    ["openssl", "x509", "-inform", "PEM", "-outform", "DER"],
                    input=pem_blocks[0],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=True,
                )
                return base64.b64encode(p2.stdout).decode("ascii")
    # 回退到 APK Signature Scheme v2/v3 解析
    der = extract_v2_v3_cert_der(orig_apk)
    return base64.b64encode(der).decode("ascii")


def get_pkg_and_app_class(orig_apk: str):
    """通过 aapt2 dump badging / xmltree 获取包名和 Application 类名。"""
    aapt2 = os.path.expanduser("~/Library/Android/sdk/build-tools/36.0.0/aapt2")
    out = subprocess.check_output(
        [aapt2, "dump", "xmltree", orig_apk, "--file", "AndroidManifest.xml"],
        stderr=subprocess.STDOUT,
    ).decode("utf-8", "ignore")
    pkg_m = re.search(r'A: package="([^"]+)"', out)
    pkg = pkg_m.group(1) if pkg_m else ""

    # 找 <application> 节点的 android:name
    app_sec = out.split("E: application", 1)[1] if "E: application" in out else out
    app_sec = app_sec.split("E: activity", 1)[0]
    name_m = re.search(r'A: http://schemas\.android\.com/apk/res/android:name\(0x[0-9a-f]+\)="([^"]+)"', app_sec)
    app_cls = name_m.group(1) if name_m else ""
    if app_cls.startswith("."):
        app_cls = pkg + app_cls
    return pkg, app_cls


def find_smali_file(workdir: str, fqcn: str) -> str:
    rel = fqcn.replace(".", "/") + ".smali"
    for entry in sorted(os.listdir(workdir)):
        if entry == "smali" or entry.startswith("smali_classes"):
            cand = os.path.join(workdir, entry, rel)
            if os.path.exists(cand):
                return cand
    return ""


def inject_into_application(workdir: str, smali_path: str):
    cur_path = smali_path
    visited = set()
    hook_call = "    invoke-static {p1}, Lcom/relay/sig/SigKiller;->install(Landroid/content/Context;)V\n"

    # 沿父类继承链查找真正定义 attachBaseContext 的类（避免覆写父类 final attachBaseContext 报 LinkageError）
    while cur_path and cur_path not in visited:
        visited.add(cur_path)
        txt = open(cur_path, "r", encoding="utf-8").read()
        if "Lcom/relay/sig/SigKiller;->install" in txt:
            print("  已注入过 SigKiller，跳过重复注入:", cur_path)
            return
        m = re.search(
            r"(\.method[^\n]*attachBaseContext\(Landroid/content/Context;\)V\n(?:\s*\.locals\s+\d+\n|\s*\.registers\s+\d+\n)?)",
            txt,
        )
        if m:
            idx = m.end()
            new_txt = txt[:idx] + "\n" + hook_call + txt[idx:]
            open(cur_path, "w", encoding="utf-8").write(new_txt)
            print("  已注入 attachBaseContext:", cur_path)
            return
        super_m = re.search(r"^\.super\s+L([^;]+);", txt, re.M)
        if not super_m:
            break
        super_fqcn = super_m.group(1).replace("/", ".")
        if super_fqcn.startswith(("android.", "androidx.", "java.")):
            break
        next_path = find_smali_file(workdir, super_fqcn)
        if not next_path:
            break
        cur_path = next_path

    # 继承链上都没有自定义 attachBaseContext，再在原类新增覆写
    txt = open(smali_path, "r", encoding="utf-8").read()
    super_m = re.search(r"^\.super\s+(L[^;]+;)", txt, re.M)
    super_cls = super_m.group(1) if super_m else "Landroid/app/Application;"
    new_method = f"""
.method protected attachBaseContext(Landroid/content/Context;)V
    .locals 0

    invoke-static {{p1}}, Lcom/relay/sig/SigKiller;->install(Landroid/content/Context;)V

    invoke-super {{p0, p1}}, {super_cls}->attachBaseContext(Landroid/content/Context;)V

    return-void
.end method
"""
    open(smali_path, "w", encoding="utf-8").write(txt + new_method)
    print("  已新增 attachBaseContext 并注入:", smali_path)


def copy_sigkiller_smali(workdir: str, pkg: str, cert_b64: str):
    # 放入最后一个 smali_classesN 目录或新建一个独立 smali_classes 目录，避免原 dex 65535 方法数超限！
    smali_dirs = [d for d in os.listdir(workdir) if d == "smali" or d.startswith("smali_classes")]
    max_idx = 1
    for d in smali_dirs:
        if d.startswith("smali_classes"):
            try:
                max_idx = max(max_idx, int(d.replace("smali_classes", "")))
            except ValueError:
                pass
    target_dex_dir = os.path.join(workdir, f"smali_classes{max_idx + 1}")
    dst_pkg_dir = os.path.join(target_dex_dir, "com", "relay", "sig")
    if os.path.exists(dst_pkg_dir):
        shutil.rmtree(dst_pkg_dir)
    os.makedirs(dst_pkg_dir, exist_ok=True)

    for fn in os.listdir(SMALI_TEMPLATE_DIR):
        if not fn.endswith(".smali"):
            continue
        src = os.path.join(SMALI_TEMPLATE_DIR, fn)
        dst = os.path.join(dst_pkg_dir, fn)
        txt = open(src, "r", encoding="utf-8").read()
        txt = txt.replace("__TARGET_PKG__", pkg).replace("__ORIG_CERT_B64__", cert_b64)
        open(dst, "w", encoding="utf-8").write(txt)
    print(f"  已写入 SigKiller smali 至 {target_dex_dir} (pkg={pkg}, cert_b64_len={len(cert_b64)})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--orig-apk", required=True, help="原版官方 APK 路径")
    ap.add_argument("--workdir", required=True, help="apktool 解包后的工作目录")
    ap.add_argument("--app-class", default="", help="可选：手动指定 Application 全限定类名")
    args = ap.parse_args()

    cert_b64 = extract_apk_cert_b64(args.orig_apk)
    pkg, app_cls = get_pkg_and_app_class(args.orig_apk)
    if args.app_class:
        app_cls = args.app_class
    print(f"[SigKiller] pkg={pkg}, app={app_cls}")

    copy_sigkiller_smali(args.workdir, pkg, cert_b64)
    build_origin_sig_apk(args.orig_apk, args.workdir)
    if not app_cls:
        sys.exit("未能自动解析 Application 类名，请通过 --app-class 手动指定")
    smali_file = find_smali_file(args.workdir, app_cls)
    if not smali_file:
        sys.exit(f"未在 {args.workdir} 中找到 Application smali: {app_cls}")
    inject_into_application(args.workdir, smali_file)


if __name__ == "__main__":
    main()
