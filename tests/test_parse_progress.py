#!/usr/bin/env python3
"""
test_parse_progress.py — 对 ota_http_server.parse_progress 做离线单元验证

为什么需要：网页进度条的正确性完全取决于这个解析函数。
设备不可能每次都正好停在"倒计时进行中"给我抓，所以用构造的串口片段
覆盖各分支：空闲 / 下载中 / 续传 / 哈希失败 / 暂停等待 / 成功 / 永不确认。

用法：python test_parse_progress.py
"""

import importlib.util
import os
import sys

sys.dont_write_bytecode = True  # 别在工程里留下 __pycache__

HERE = os.path.dirname(os.path.abspath(__file__))
SRV = os.path.join(HERE, "..", "tools", "ota_http_server.py")
if not os.path.isfile(SRV):
    print("找不到 ota_http_server.py: " + SRV)
    sys.exit(2)

spec = importlib.util.spec_from_file_location("ota_srv", SRV)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
parse = mod.parse_progress

PASS = 0
FAIL = 0


def check(name, text, expect):
    global PASS, FAIL
    got = parse(text)
    bad = []
    for k, v in expect.items():
        cur = got
        for part in k.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        if cur != v:
            bad.append(f"{k}: 期望 {v!r} 实得 {cur!r}")
    if bad:
        FAIL += 1
        print(f"[FAIL] {name}")
        for b in bad:
            print("       " + b)
    else:
        PASS += 1
        print(f"[ OK ] {name}")
        if name.startswith(("暂停", "成功", "哈希失败")):
            print("       msg   : " + got["message"])
            print("       阶段  : " + " ".join(
                f"{s['label']}={s['state']}" for s in got["stages"]))


# ---------------------------------------------------------------- 用例

# 1) 空闲：缓冲里没有 "OTA 开始"
check("空闲（无 OTA 记录）", "ESP-ROM:esp32s3\n[分区] 运行 app0 @0x010000 状态 VALID\n", {
    "result": "idle",
    "active": False,
    "download.percent": 0,
})

HDR = ("==================== OTA 开始 ====================\r\n"
       "[OTA] 目标分区 app1 @0x310000，容量 3145728 B\r\n")

# 2) 第一轮下载中
t2 = HDR + (
    "[OTA] 第 1 轮：已写入 0 B，请求 offset=0\r\n"
    "[OTA] 服务器声明：总长 934416 B，SHA256 aa…，MD5 bb…\r\n"
    "[OTA] 本轮 HTTP 200 全量\r\n"
    "[OTA] 进度 1024/934416\r\n"
    "[OTA] 进度 216320/934416\r\n"
)
check("下载中（第 1 轮 23%）", t2, {
    "result": "running",
    "stage": "download",
    "download.attempt": 1,
    "download.written": 216320,
    "download.total": 934416,
    "download.percent": 23,
    "download.resumed": False,
})

# 3) 断连后第 2 轮续传
t3 = HDR + (
    "[OTA] 第 1 轮：已写入 0 B，请求 offset=0\r\n"
    "[OTA] 本轮 HTTP 200 全量\r\n"
    "[OTA] 进度 402000/934416\r\n"
    "[OTA] 第 1 轮中断：连接已关闭；已写 400000 / 934416 B（差 534416）\r\n"
    "[OTA] 第 2 轮：已写入 400000 B，请求 offset=400000\r\n"
    "[OTA] 本轮 HTTP 206 续传\r\n"
    "[OTA] 进度 601000/934416\r\n"
)
check("续传中（第 2 轮 64%，已中断 1 次）", t3, {
    "result": "running",
    "download.attempt": 2,
    "download.resumed": True,
    "download.interrupted": 1,
    "download.percent": 64,
})

# 4) 哈希不匹配 -> 拒绝
t4 = HDR + (
    "[OTA] 第 1 轮：已写入 0 B，请求 offset=0\r\n"
    "[OTA] 本轮 HTTP 200 全量\r\n"
    "[OTA] 进度 934416/934416\r\n"
    "[OTA] 下载完成：934416 B，共 1 轮\r\n"
    "[校验] SHA256 不匹配！\r\n"
    "[校验] MD5 不匹配！\r\n"
    "[校验] 固件内容与服务器声明不一致 -> 拒绝升级（不切换分区）\r\n"
)
check("哈希失败（应停在哈希校验并标红）", t4, {
    "result": "failed",
    "stage": "hash",
    "hash.sha256": "mismatch",
    "hash.md5": "mismatch",
    "image": None,
    "download.percent": 100,
})

# 5) 暂停进行中：关键点等待应出现且为 active，带倒计时
t5 = HDR + (
    "[OTA] 第 1 轮：已写入 0 B，请求 offset=0\r\n"
    "[OTA] 本轮 HTTP 200 全量\r\n"
    "[OTA] 进度 934416/934416\r\n"
    "[OTA] 下载完成：934416 B，共 1 轮\r\n"
    "[校验] SHA256 匹配\r\n"
    "[校验] MD5 匹配\r\n"
    "[校验] esp_ota_end 通过（镜像结构合法）\r\n"
    "[测试] 15 秒后改写启动标志位（otadata）。\r\n"
    "[测试] 倒计时 15 ...\r\n"
    "[测试] 倒计时 14 ...\r\n"
    "[测试] 倒计时 13 ...\r\n"
)
check("暂停等待中（倒计时 13，暂停格 active）", t5, {
    "result": "running",
    "stage": "pause",
    "pause.present": True,
    "pause.countdown": 13,
    "image": "ok",
})

# 6) 暂停结束 -> 切换
t6 = t5 + (
    "[测试] 窗口结束，继续切换\r\n"
    "[OTA] 启动标志位已切到 app0，即将重启\r\n"
)
check("暂停结束 + 已切换（切换完成，下一阶段=重启）", t6, {
    "stage": "reboot",
    "pause.countdown": None,
    "target": "app0",
})

# 7) 完整成功（重启 + 确认）
t7 = t6 + (
    "ESP-ROM:esp32s3-20210327\r\n"
    "Build:Mar 27 2021\r\n"
    "rst:0xc (RTC_SW_CPU_RST)\r\n"
    " ESP32 A/B OTA 实验台\r\n"
    " 固件版本 : 1.0.0-A\r\n"
    "[确认] 本镜像标记为 VALID，不再处于待验证状态\r\n"
)
check("成功（全部 done，target=app0）", t7, {
    "result": "success",
    "stage": "confirm",
    "target": "app0",
    "image": "ok",
})

# 8) 坏固件永不确认：应停在"新固件确认"不前进
t8 = HDR + (
    "[OTA] 第 1 轮：已写入 0 B，请求 offset=0\r\n"
    "[OTA] 本轮 HTTP 200 全量\r\n"
    "[OTA] 进度 934288/934288\r\n"
    "[OTA] 下载完成：934288 B，共 1 轮\r\n"
    "[校验] SHA256 匹配\r\n"
    "[校验] esp_ota_end 通过（镜像结构合法）\r\n"
    "[OTA] 启动标志位已切到 app1，即将重启\r\n"
    "ESP-ROM:esp32s3-20210327\r\n"
    "[固件] 版本 9.9.9-noconfirm\r\n"
    "[分区] 运行 app1 @0x310000  状态 PENDING_VERIFY\r\n"
    "[确认] 本分区 app1 处于 PENDING_VERIFY（OTA 后首次启动）\r\n"
    "[确认] OTA_TEST_NEVER_CONFIRM=1：故意不确认。\r\n"
)
check("永不确认（停在 confirm，不判成功）", t8, {
    "result": "running",
    "stage": "confirm",
    "target": "app1",
})

# 9) 下载失败（重试耗尽）
t9 = HDR + (
    "[OTA] 第 1 轮：已写入 0 B，请求 offset=0\r\n"
    "[OTA] 进度 1000/934416\r\n"
    "[OTA] 失败：1000 / 934416 B，重试 10 轮已用尽。放弃，不切换分区。\r\n"
)
check("下载失败（下载格标红）", t9, {
    "result": "failed",
    "stage": "download",
    "download.percent": 0,
    "message": "✕ 测试失败：下载失败（重试轮次用尽）",
})

# 10) 多轮历史：只取最后一次 OTA
t10 = t4 + HDR + (
    "[OTA] 第 1 轮：已写入 0 B，请求 offset=0\r\n"
    "[OTA] 本轮 HTTP 200 全量\r\n"
    "[OTA] 进度 500000/934416\r\n"
)
check("多轮历史只认最后一次（应回到 running）", t10, {
    "result": "running",
    "stage": "download",
    "hash.sha256": None,
})

# 11) 跨重启续传：重启后第 1 轮就带非 0 偏移（这是"接着上次写"的直接证据）
t11 = HDR + (
    "[续传] NVS 里有上次的下载记录：\r\n"
    "[续传] 记录：分区 app1，已写 400000 / 934416 B（42.8%），下一分片 #391\r\n"
    "[续传] ✓ 指纹一致，从 400000 B 处继续（不擦分区，esp_ota_resume）\r\n"
    "[OTA] 服务器声明：总长 934416 B，SHA256 aa…，MD5 bb…\r\n"
    "[OTA] 第 1 轮：已写入 400000 B，请求 offset=400000\r\n"
    "[OTA] 本轮 HTTP 206 续传\r\n"
    "[OTA] 进度 700000/934416\r\n"
)
check("跨重启续传中（第 1 轮 offset=400000，crossBoot）", t11, {
    "result": "running",
    "stage": "download",
    "download.crossBoot": True,
    "download.resumed": True,
    "download.attempt": 1,
    "resume.adoptedAt": 400000,
})

# 12) 跨重启续传走完全程：续写路径靠回读分区重算摘要，依然判"匹配"
t12 = t11 + (
    "[OTA] 进度 934416/934416\r\n"
    "[OTA] 下载完成：934416 B，共 1 轮\r\n"
    "[校验] SHA256 匹配\r\n"
    "[校验] MD5 匹配\r\n"
    "[校验] esp_ota_end 通过（镜像结构合法）\r\n"
    "[OTA] 启动标志位已切到 app1，即将重启\r\n"
    "ESP-ROM:esp32s3-20210327\r\n"
    "[确认] 本镜像标记为 VALID，不再处于待验证状态\r\n"
)
check("跨重启续传成功（回读重算摘要后通过）", t12, {
    "result": "success",
    "stage": "confirm",
    "download.crossBoot": True,
    "hash.sha256": "match",
    "image": "ok",
    "target": "app1",
})

# 13) 账本指纹不符 -> 设备拒绝采纳、从 0 开始，此时不应误报"跨重启续传"
t13 = HDR + (
    "[续传] NVS 里有上次的下载记录：\r\n"
    "[续传] 记录：分区 app1，已写 400000 / 934416 B（42.8%），下一分片 #391\r\n"
    "[续传]   SHA256 不符（服务器换了固件）\r\n"
    "[续传] ✗ 记录与本次固件/分区不匹配，作废，从 0 开始\r\n"
    "[OTA] 第 1 轮：已写入 0 B，请求 offset=0\r\n"
    "[OTA] 本轮 HTTP 200 全量\r\n"
    "[OTA] 进度 8000/934416\r\n"
)
check("指纹不符则重下（不显示跨重启续传）", t13, {
    "result": "running",
    "stage": "download",
    "download.crossBoot": False,
    "download.resumed": False,
    "resume.rejected": "记录与本次固件/分区不匹配，作废，从 0 开始",
})

print()
print(f"=== 通过 {PASS} / 失败 {FAIL} ===")
sys.exit(1 if FAIL else 0)