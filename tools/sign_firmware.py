#!/usr/bin/env python3
"""
sign_firmware.py — 给固件加 IDF 官方 Secure Boot V2 签名扇区，并生成设备端公钥头文件

==================================================================
这是什么
==================================================================
本工程的 OTA 已有 SHA256/MD5 校验，但它只能防"传输损坏 / 单点篡改"：
攻击者若能同时改固件和摘要，就绕过去了。签名解决的是这个问题 ——
摘要谁都能算，**签名只有持私钥的人能做**。

这里刻意采用 **ESP-IDF 官方 Secure Boot V2 签名扇区格式**，而不是自制格式：
  * 与 IDF 生态一致，将来若要升级到真 Secure Boot（efuse 锁公钥），
    已签好的镜像可以直接复用；
  * 签名块里的 image_digest 由官方的 espsecure 计算，减少自研算错的机会。

但本工程**不烧 efuse、不启用 Secure Boot** —— 那不可逆，且本 Arduino core
的 sdkconfig 也没开 CONFIG_SECURE_BOOT。验签发生在应用层（见 esp32_ota_lab.ino
的 verifyImageSignature()）：设备内置公钥，下载完自己验。

==================================================================
签名扇区长什么样（读懂这段才能改代码）
==================================================================
    [ 原始镜像 940832 B ]
    [ 补齐到 4096 边界，补 0xFF（flash 擦除态） ]   -> 共 942080 B
    [ 4096 B 签名扇区 ]                            -> 总 946176 B

签名扇区里第一个 1216 字节是 ets_secure_boot_sig_block_t：
    offset 0    : magic      = 0xE7
    offset 1    : version    = 0x03（ECDSA）
    offset 2..3 : reserved
    offset 4    : image_digest[32]   对"镜像起始 ~ 签名扇区起始"做 SHA256
    offset 36   : ecdsa.key.curve_id (1 字节) 2 = P-256
    offset 37   : ecdsa.key.point[64]  X||Y，各 32 字节，**小端**
    offset 101  : ecdsa.signature[64]  r||s，各 32 字节，**小端**
    offset 165  : block_crc 等
    （余下 4096-1216 字节为 padding）

⚠ 两个反直觉点，实测确认过：
  1. 补齐字节是 **0xFF** 而不是 0x00 —— 用 0x00 算出的摘要对不上；
  2. 公钥坐标与签名在 flash 中**小端**存储，需要逐字节反转后才能验签。

==================================================================
用法
==================================================================
    # 首次：生成签名密钥（私钥！不要提交、不要外传）
    python sign_firmware.py keygen

    # 给固件池里的每个 .bin 签名（生成 *.signed.bin）
    python sign_firmware.py sign --dir .\\firmware

    # 只签一个文件
    python sign_firmware.py sign --in .\\firmware\\firmware.bin

    # 从私钥导出公钥头文件，给固件编译用（覆盖 esp32_ota_lab 的公钥）
    python sign_firmware.py pubkey --out .\\ota_pubkey.h

    # 验证一个已签名镜像（不依赖 espsecure，用内置 P-256 实现交叉校验）
    python sign_firmware.py verify --in .\\firmware\\firmware.signed.bin

依赖：
    * 签名/生成密钥需要 espsecure（esptool_py 自带，本机在
      "D:\\Arduino IDE\\Arduino15\\packages\\esp32\\tools\\esptool_py\\5.3.1\\espsecure.exe"）
    * verify 子命令是纯 Python，不依赖任何第三方库，可离线交叉校验
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys

# ------------------------------------------------------------------ 常量

# 签名扇区大小（IDF 固定 4096）
SIG_SECTOR = 4096
# 单个签名块大小（ets_secure_boot_sig_block_t）
SIG_BLOCK = 1216
# ESP32-S3 用 SHA-256
DIGEST_LEN = 32
PADDING_BYTE = 0xFF   # ⚠ 必须是 0xFF，不是 0x00
MAGIC = 0xE7
CURVE_P256 = 2

# P-256 参数（verify 子命令的纯 Python 实现用）
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = -3 % P
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5


def find_espsecure():
    """找一个可用的 espsecure.exe。按候选路径 + PATH 顺序找。"""
    env = os.environ.get("ESPSECURE")
    if env and os.path.isfile(env):
        return env
    candidates = [
        r"D:\Arduino IDE\Arduino15\packages\esp32\tools\esptool_py\5.3.1\espsecure.exe",
        r"C:\Program Files\Arduino IDE\resources\app\lib\backend\resources\espsecure.exe",
    ]
    # 也扫一下 esptool_py 下的版本目录，避免写死版本号
    base = r"D:\Arduino IDE\Arduino15\packages\esp32\tools\esptool_py"
    if os.path.isdir(base):
        for ver in sorted(os.listdir(base), reverse=True):
            p = os.path.join(base, ver, "espsecure.exe")
            if os.path.isfile(p):
                candidates.insert(0, p)
                break
    for c in candidates:
        if os.path.isfile(c):
            return c
    found = shutil.which("espsecure") or shutil.which("espsecure.py")
    return found


def run(cmd):
    """跑一条外部命令，失败就抛异常并把输出带出来。"""
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("命令失败: %s\nstdout=%s\nstderr=%s"
                           % (" ".join(cmd), r.stdout, r.stderr))
    return r.stdout


# ------------------------------------------------------------------ keygen

def cmd_keygen(args):
    espsecure = find_espsecure()
    if not espsecure:
        print("找不到 espsecure.exe，请用 --esps 指定，或设置环境变量 ESPSECURE")
        return 2
    key = args.key
    if os.path.exists(key) and not args.force:
        print("私钥已存在，拒绝覆盖：%s（确需重生成请加 --force）" % key)
        return 1
    run([espsecure, "generate-signing-key", key,
         "--version", "2", "--scheme", "ecdsa256"])
    print("[keygen] 私钥已生成：%s" % key)
    print("[keygen] ⚠ 这个文件就是签名凭据，不要提交到仓库、不要外传；"
          "丢了它就无法再给固件签名。")
    return 0


# ------------------------------------------------------------------ sign

def sign_one(espsecure, key, src, dst):
    run([espsecure, "sign-data", "--version", "2", "--keyfile", key,
         "--output", dst, src])
    return os.path.getsize(dst)


def cmd_sign(args):
    espsecure = find_espsecure()
    if not espsecure:
        print("找不到 espsecure.exe，请用 --esps 指定，或设置环境变量 ESPSECURE")
        return 2
    if not os.path.isfile(args.key):
        print("找不到私钥：%s（先跑 keygen 生成）" % args.key)
        return 1

    targets = []
    if args.input:
        targets = [args.input]
    else:
        for n in sorted(os.listdir(args.dir)):
            if not n.lower().endswith(".bin"):
                continue
            if n.lower().endswith(".signed.bin"):
                continue  # 别对已签名的再签一遍
            targets.append(os.path.join(args.dir, n))
    if not targets:
        print("没有找到可签名的 .bin")
        return 1

    rc = 0
    for src in targets:
        dst = src[:-4] + ".signed.bin" if src.lower().endswith(".bin") else src + ".signed"
        try:
            size = sign_one(espsecure, args.key, src, dst)
            print("[sign] %-28s -> %-32s %d B"
                  % (os.path.basename(src), os.path.basename(dst), size))
        except RuntimeError as e:
            print("[sign] 失败：%s\n%s" % (src, e))
            rc = 1
    return rc


# ------------------------------------------------------------------ pubkey

def der_from_pem(pem_text):
    """PEM -> DER 原始字节。"""
    import base64
    body = "".join(ln for ln in pem_text.splitlines() if "-----" not in ln)
    return base64.b64decode(body)


def cmd_pubkey(args):
    """从私钥导出公钥，写成设备能直接用的 C 头文件（DER 形式）。

    为什么用 DER 而不是裸的 X||Y：mbedtls 的 mbedtls_pk_parse_public_key()
    能直接吃 DER 的 SubjectPublicKeyInfo，省掉手写 SEQUENCE 解析。
    """
    espsecure = find_espsecure()
    if not espsecure:
        print("找不到 espsecure.exe")
        return 2
    if not os.path.isfile(args.key):
        print("找不到私钥：%s" % args.key)
        return 1

    tmp = args.out + ".pub.pem"
    run([espsecure, "extract-public-key", "--version", "2",
         "--keyfile", args.key, tmp])
    with open(tmp, "r", encoding="utf-8") as f:
        pem = f.read()
    os.remove(tmp)
    der = der_from_pem(pem)

    # 末尾 65 字节应是 0x04 || X(32) || Y(32)
    if len(der) < 65 or der[-65] != 0x04:
        print("公钥格式不符合预期（末 65 字节不是未压缩点）：%d 字节" % len(der))
        return 1
    point = der[-65:]
    x = point[1:33]
    y = point[33:65]

    lines = []
    lines.append("/* ota_pubkey.h — 自动生成，勿手改")
    lines.append(" *")
    lines.append(" * 由 tools/sign_firmware.py pubkey 从签名私钥导出。")
    lines.append(" * 这是 ECDSA P-256 公钥的 DER(SubjectPublicKeyInfo) 形式，")
    lines.append(" * 设备用 mbedtls_pk_parse_public_key() 直接解析，无需手写 ASN.1。")
    lines.append(" *")
    lines.append(" * 换密钥时重新生成本文件并重新编译固件；否则新旧公钥对不上，")
    lines.append(" * 验签会一直失败（这是刻意的：换钥必须连固件一起换）。")
    lines.append(" */")
    lines.append("#pragma once")
    lines.append("")
    lines.append("#include <stddef.h>")
    lines.append("#include <stdint.h>")
    lines.append("")
    lines.append("static const uint8_t kOtaPublicKeyDer[] = {")
    for i in range(0, len(der), 12):
        chunk = ", ".join("0x%02x" % b for b in der[i:i + 12])
        lines.append("    " + chunk + ",")
    lines.append("};")
    lines.append("static const size_t kOtaPublicKeyDerLen = sizeof(kOtaPublicKeyDer);")
    lines.append("")
    lines.append("/* 便于人工核对的指纹（SHA256 的前 8 字节）：")
    lines.append(" *   %s" % hashlib.sha256(der).hexdigest()[:16])
    lines.append(" * 对应的 X/Y：")
    lines.append(" *   X = %s" % x.hex())
    lines.append(" *   Y = %s" % y.hex())
    lines.append(" */")

    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print("[pubkey] 已写出 %s（DER %d 字节，指纹 %s）"
          % (args.out, len(der), hashlib.sha256(der).hexdigest()[:16]))
    return 0


# ------------------------------------------------------------------ verify

def _ec_add(Pt, Qt):
    if Pt is None:
        return Qt
    if Qt is None:
        return Pt
    if Pt[0] == Qt[0] and (Pt[1] + Qt[1]) % P == 0:
        return None
    if Pt == Qt:
        lam = (3 * Pt[0] * Pt[0] + A) * pow(2 * Pt[1], -1, P) % P
    else:
        lam = (Qt[1] - Pt[1]) * pow(Qt[0] - Pt[0], -1, P) % P
    xr = (lam * lam - Pt[0] - Qt[0]) % P
    return (xr, (lam * (Pt[0] - xr) - Pt[1]) % P)


def _ec_mul(k, Pt):
    R = None
    while k:
        if k & 1:
            R = _ec_add(R, Pt)
        Pt = _ec_add(Pt, Pt)
        k >>= 1
    return R


def parse_signed(path):
    """解析签名扇区，返回 (镜像有效长度, digest, curve_id, X, Y, r, s)。

    镜像有效长度 = 签名扇区起点，也就是"被签名覆盖的字节数"。
    """
    data = open(path, "rb").read()
    n = len(data)
    sig_off = (n - SIG_SECTOR)          # 签名扇区在最后 4096 字节
    if sig_off <= 0 or sig_off % SIG_SECTOR != 0:
        raise ValueError("文件长度不是 4096 的对齐倍数+扇区：%d" % n)
    blk = data[sig_off:sig_off + SIG_BLOCK]
    if blk[0] != MAGIC:
        raise ValueError("签名块 magic 不是 0xE7（0x%02x）" % blk[0])
    digest = blk[4:4 + DIGEST_LEN]
    off = 4 + DIGEST_LEN
    curve_id = blk[off]
    point = blk[off + 1:off + 1 + 64]
    sig = blk[off + 1 + 64:off + 1 + 64 + 64]
    # 小端 -> 大端
    X = int.from_bytes(point[0:32][::-1], "big")
    Y = int.from_bytes(point[32:64][::-1], "big")
    r = int.from_bytes(sig[0:32][::-1], "big")
    s = int.from_bytes(sig[32:64][::-1], "big")
    return sig_off, digest, curve_id, X, Y, r, s


def cmd_verify(args):
    try:
        sig_off, digest, curve_id, X, Y, r, s = parse_signed(args.input)
    except (ValueError, OSError) as e:
        print("[verify] 解析失败：%s" % e)
        return 1

    data = open(args.input, "rb").read()
    covered = data[:sig_off]
    calc = hashlib.sha256(covered).digest()

    print("[verify] 文件        : %s" % args.input)
    print("[verify] 总长        : %d B" % len(data))
    print("[verify] 签名覆盖    : 0 .. %d（%d B）" % (sig_off, sig_off))
    print("[verify] curve_id    : %d（2 = P-256）" % curve_id)
    print("[verify] digest(块内) : %s" % digest.hex())
    print("[verify] digest(实算) : %s" % calc.hex())

    ok = True
    if calc != digest:
        print("[verify] ✗ digest 不一致 —— 镜像在签名之后被改过")
        ok = False
    else:
        print("[verify] ✓ digest 一致")

    if curve_id != CURVE_P256:
        print("[verify] ✗ 不是 P-256，本工具只验 P-256")
        return 1

    if ok:
        d = int.from_bytes(digest, "big")
        w = pow(s, -1, N)
        Xp = _ec_add(_ec_mul(d * w % N, (GX, GY)), _ec_mul(r * w % N, (X, Y)))
        if Xp is not None and Xp[0] % N == r:
            print("[verify] ✓ ECDSA 签名有效")
        else:
            print("[verify] ✗ ECDSA 签名无效")
            ok = False

    print("[verify] 结果：%s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


# ------------------------------------------------------------------ main

def main():
    ap = argparse.ArgumentParser(
        description="ESP32 OTA 固件签名工具（IDF Secure Boot V2 扇区格式，应用层验签）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="生成签名私钥（ECDSA P-256）")
    k.add_argument("--key", default=os.path.join("keys", "ota_signing_key.pem"))
    k.add_argument("--force", action="store_true")
    k.set_defaults(func=cmd_keygen)

    s = sub.add_parser("sign", help="给固件加签名扇区")
    s.add_argument("--dir", default="firmware")
    s.add_argument("--in", dest="input", default=None)
    s.add_argument("--key", default=os.path.join("keys", "ota_signing_key.pem"))
    s.add_argument("--esps", default=None)
    s.set_defaults(func=cmd_sign)

    p = sub.add_parser("pubkey", help="导出公钥头文件供固件编译")
    p.add_argument("--key", default=os.path.join("keys", "ota_signing_key.pem"))
    p.add_argument("--out", default="ota_pubkey.h")
    p.set_defaults(func=cmd_pubkey)

    v = sub.add_parser("verify", help="校验已签名镜像（纯 Python，可离线）")
    v.add_argument("--in", dest="input", required=True)
    v.set_defaults(func=cmd_verify)

    args = ap.parse_args()
    if getattr(args, "esps", None):
        os.environ["ESPSECURE"] = args.esps
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
