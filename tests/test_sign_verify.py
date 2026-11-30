#!/usr/bin/env python3
"""
test_sign_verify.py — 对 tools/sign_firmware.py 的签名/验签逻辑做离线回归

为什么需要：签名验签的正确性靠"上板实测"验证代价太高（每次要烧录+OTA），
而这些逻辑（解析签名扇区、算 digest、ECDSA 验签）绝大多数是纯数据运算，
完全可以离线覆盖。真机只验证"链路通不通"这一次。

覆盖：
  1. 正确签名 -> PASS
  2. 改镜像内容 -> digest 不一致
  3. 改签名 r 值 -> ECDSA 无效
  4. 换另一把密钥签 -> 用正确公钥验必失败
  5. 未签名镜像 -> 解析失败（无签名块）
  6. 签名块 magic 不对 -> 解析失败

用法：python tests\\test_sign_verify.py
需要先跑过 tools/sign_firmware.py 生成密钥与签名样本，否则脚本会自行创建。
"""

import importlib.util
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True  # 别在工程里留 __pycache__

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, "tools", "sign_firmware.py")

if not os.path.isfile(TOOL):
    print("找不到 tools/sign_firmware.py")
    sys.exit(2)

spec = importlib.util.spec_from_file_location("sign_fw", TOOL)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

PASS = 0
FAIL = 0


def check(name, expect_ok, fn):
    """跑一个用例，fn 返回 bool（True = 验签通过）。"""
    global PASS, FAIL
    try:
        got = fn()
    except Exception as e:  # 解析失败也算"没通过"
        got = False
        err = str(e)
    else:
        err = ""
    if got == expect_ok:
        PASS += 1
        print("[ OK ] %s" % name)
    else:
        FAIL += 1
        print("[FAIL] %s：期望 %s 实得 %s %s"
              % (name, "PASS" if expect_ok else "FAIL",
                 "PASS" if got else "FAIL", ("（%s）" % err) if err else ""))


def verify_bytes(path):
    """返回 (digest_ok, ecdsa_ok)，均要求为 True 才算整体通过。"""
    sig_off, digest, curve_id, X, Y, r, s = mod.parse_signed(path)
    data = open(path, "rb").read()
    calc = __import__("hashlib").sha256(data[:sig_off]).digest()
    if calc != digest:
        return False
    d = int.from_bytes(digest, "big")
    w = pow(s, -1, mod.N)
    Xp = mod._ec_add(mod._ec_mul(d * w % mod.N, (mod.GX, mod.GY)),
                     mod._ec_mul(r * w % mod.N, (X, Y)))
    return Xp is not None and Xp[0] % mod.N == r


def main():
    tmp = tempfile.mkdtemp(prefix="sigtest_")
    key = os.path.join(tmp, "key.pem")
    rogue = os.path.join(tmp, "rogue.pem")

    espsecure = mod.find_espsecure()
    if not espsecure:
        print("找不到 espsecure，跳过需要真实签名的用例")
        print("（设置环境变量 ESPSECURE 或用 --esps 指定）")
        return 2

    # 造一个小样本镜像（内容无所谓，只要像固件）
    sample = os.path.join(tmp, "img.bin")
    with open(sample, "wb") as f:
        f.write(bytes([0xE9]) + bytes(range(256)) * 40)  # ~10 KB

    subprocess.run([espsecure, "generate-signing-key", key, "-v", "2",
                    "-s", "ecdsa256"], check=True, capture_output=True)
    subprocess.run([espsecure, "generate-signing-key", rogue, "-v", "2",
                    "-s", "ecdsa256"], check=True, capture_output=True)

    good = os.path.join(tmp, "good.signed.bin")
    subprocess.run([espsecure, "sign-data", "-v", "2", "-k", key,
                    "-o", good, sample], check=True, capture_output=True)

    # 1) 正确签名
    check("正确签名通过", True, lambda: verify_bytes(good))

    # 2) 改镜像内容（digest 会不符）
    def tamper_content():
        p = os.path.join(tmp, "t_content.bin")
        b = bytearray(open(good, "rb").read())
        b[100] ^= 0xFF
        open(p, "wb").write(bytes(b))
        return verify_bytes(p)
    check("改镜像内容 -> 拒绝", False, tamper_content)

    # 3) 改签名 r
    def tamper_sig():
        p = os.path.join(tmp, "t_sig.bin")
        b = bytearray(open(good, "rb").read())
        sig_off = len(b) - mod.SIG_SECTOR
        r_start = sig_off + 4 + 32 + 1 + 64
        b[r_start] ^= 0xFF
        open(p, "wb").write(bytes(b))
        return verify_bytes(p)
    check("改签名 -> 拒绝", False, tamper_sig)

    # 4) 另一把密钥签的固件：用正确公钥验应失败
    def rogue_key():
        p = os.path.join(tmp, "rogue.signed.bin")
        subprocess.run([espsecure, "sign-data", "-v", "2", "-k", rogue,
                        "-o", p, sample], check=True, capture_output=True)
        sig_off, digest, curve_id, X, Y, r, s = mod.parse_signed(p)
        data = open(p, "rb").read()
        if __import__("hashlib").sha256(data[:sig_off]).digest() != digest:
            return False
        # 用**正确密钥**的公钥去验它
        pub = os.path.join(tmp, "good.pub.pem")
        subprocess.run([espsecure, "extract-public-key", "-v", "2", "-k", key,
                        pub], check=True, capture_output=True)
        der = mod.der_from_pem(open(pub).read())
        pt = der[-65:]
        gX = int.from_bytes(pt[1:33], "big")
        gY = int.from_bytes(pt[33:65], "big")
        d = int.from_bytes(digest, "big")
        w = pow(s, -1, mod.N)
        Xp = mod._ec_add(mod._ec_mul(d * w % mod.N, (mod.GX, mod.GY)),
                         mod._ec_mul(r * w % mod.N, (gX, gY)))
        return Xp is not None and Xp[0] % mod.N == r
    check("另一把密钥签的固件 -> 用正确公钥验必须拒绝", False, rogue_key)

    # 5) 未签名镜像：解析应当失败
    check("未签名镜像 -> 解析失败", False,
          lambda: verify_bytes(sample))

    # 6) magic 被改：解析应当失败
    def bad_magic():
        p = os.path.join(tmp, "bad_magic.bin")
        b = bytearray(open(good, "rb").read())
        b[len(b) - mod.SIG_SECTOR] = 0x00
        open(p, "wb").write(bytes(b))
        return verify_bytes(p)
    check("magic 不对 -> 解析失败", False, bad_magic)

    print()
    print("=== 通过 %d / 失败 %d ===" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
