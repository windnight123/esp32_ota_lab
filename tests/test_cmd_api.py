#!/usr/bin/env python3
"""
test_cmd_api.py — 验证 /api/cmd 的指令校验规则

为什么需要：`/api/cmd` 早先只允许单字符，导致带参数的 `x700000` 没法从网页发。
改成允许指令串之后，**校验边界变成安全关键点** —— 串口是裸字节流，一旦放行
任意内容，等于把设备命令面完全暴露给网页。这个测试把"放行什么、拒绝什么"钉死。

另外顺带验证网页「⑤ 跨重启续传」用的掉电点算法（suggestPowerAt）：
点必须落在 [64 KB, 总长-64 KB] 内，否则大固件会在触发前就下完。

用法：python tests\\test_cmd_api.py
"""

import importlib.util
import os
import re
import sys

sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRV = os.path.join(ROOT, "tools", "ota_http_server.py")
PAGE = os.path.join(ROOT, "tools", "demo_page.html")

if not os.path.isfile(SRV):
    print("找不到 ota_http_server.py: " + SRV)
    sys.exit(2)

spec = importlib.util.spec_from_file_location("ota_srv", SRV)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

PASS = 0
FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("[ OK ] %s" % name)
    else:
        FAIL += 1
        print("[FAIL] %s" % name)


def main():
    # 直接取 Handler 上的校验正则与长度上限，确保测的是真实实现
    pat = mod.Handler.CMD_PATTERN
    maxlen = mod.Handler.CMD_MAX_LEN

    def accepted(c):
        return bool(c) and len(c) <= maxlen and bool(pat.match(c))

    print("--- 应当放行 ---")
    for c in ["u", "s", "p", "r", "c", "+", "-",
              "U", "S", "P", "R", "C",
              "x", "x0", "x700000", "x400000", "X960000"]:
        check("放行 %r" % c, accepted(c))

    print("--- 应当拒绝 ---")
    # 空、超长、任意字符、带参数的其他指令都不该放行
    for c in ["", " ", "a", "uu", "z", "u700000", "s123",
              "x-1", "x1.5", "x 700000", "x70000a", "x" * 20,
              "rm -rf", "$(reboot)", ";reboot", "u;s", "x700000\n"]:
        check("拒绝 %r" % c, not accepted(c))

    # 长度上限必须真的起作用
    check("超长指令被拒（len > MAX）", not accepted("x" + "7" * (maxlen + 5)))

    print("--- 网页端掉电点算法 ---")
    # 复刻 demo_page.html 里的 suggestPowerAt，验证边界行为
    src = open(PAGE, "r", encoding="utf-8").read()
    check("页面含 suggestPowerAt", "function suggestPowerAt" in src)
    check("preset5 使用 x<N> 指令", "cmd('x' + at)" in src)
    check("页面不再写死 400000 掉电点", "drop?after=400000" not in src)

    def suggest(size):
        if not size or size <= 0:
            size = 960000
        at = int(size * 0.4 // 4096) * 4096
        lo, hi = 64 * 1024, size - 64 * 1024
        if hi < lo:
            return max(4096, int(size / 2 // 4096) * 4096)
        if at < lo:
            at = lo
        if at > hi:
            at = hi
        return at

    for size in [200 * 1024, 960000, 966656, 3 * 1024 * 1024]:
        at = suggest(size)
        ok = (64 * 1024) <= at <= (size - 64 * 1024)
        check("固件 %d B -> 掉电点 %d B 在合理区间" % (size, at), ok)

    # 极端小固件：hi<=lo 时退回"总量一半"，仍须为正
    for tiny_size in [64 * 1024, 100 * 1024, 120 * 1024]:
        t = suggest(tiny_size)
        check("极小固件 %d B -> 掉电点 %d 为正" % (tiny_size, t), t > 0)

    print()
    print("=== 通过 %d / 失败 %d ===" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
