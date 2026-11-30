#!/usr/bin/env python3
"""
ota_http_server.py — ESP32 A/B OTA 实验台的 HTTP 固件服务器 + 网页演示控制台
                    （Range 断点续传 / 双哈希 / 故障注入 / 串口桥接 / 阶段进度）

==================================================================
这是什么
==================================================================
一个"测试夹具"，不是通用 HTTP 服务器。它同时干四件事：

  1) 当**固件服务器**：支持 HTTP Range（断点续传的前提），
     响应头带 X-Firmware-SIZE / X-Firmware-SHA256 / X-Firmware-MD5。

  2) 当**故障注入器**：把"断网""篡改"做成接口，
     这样三个测试可以一键复现，而不是手动拔网线、手动改文件。

  3) 当**网页演示控制台**：内置串口桥接（默认 COM4@115200），
     浏览器里能直接给设备发指令、并**实时看到设备串口输出**。

  4) 当**进度解析器**：把设备串口里的关键行（开始/下载/校验/切换/确认…）
     解析成结构化的阶段状态，网页据此画流水线进度条，实时推进。

页面的 HTML 在同目录的 demo_page.html（用 --page 可改路径），
每次请求都会按 mtime 重新加载，改完刷新浏览器即可看到，不用重启服务器。

==================================================================
用法
==================================================================
    python ota_http_server.py --dir .\firmware --port 8081
    python ota_http_server.py --dir .\firmware --port 8081 --serial COM4
    python ota_http_server.py --dir .\firmware --no-serial      # 不开串口

    --dir      放 *.bin 固件的目录（默认当前目录）
    --port     监听端口（默认 8081；8080 在本机被系统进程占了）
    --bind     绑定地址（默认 0.0.0.0）
    --serial   串口（默认 COM4）
    --baud     波特率（默认 115200）
    --no-serial  不桥接串口（网页仍可演示服务器侧行为）
    --page     页面路径（默认 <脚本目录>/demo_page.html）

然后用浏览器打开 http://127.0.0.1:8081/

⚠ 串口同一时刻只能被一个程序占用：
  本服务器开着时，Arduino IDE 的串口监视器和 monitor.ps1 都会报 Access denied。
  演示完 Ctrl+C 退出即可释放。

==================================================================
HTTP 接口
==================================================================
    GET /                      网页演示控制台
    GET /health                健康检查
    GET /firmware.bin          当前选中的固件（支持 Range: bytes=start-[end]）

    --- 控制台 JSON ---
    GET /api/state             固件列表/选中/注入/串口/设备解析/**进度阶段**
    GET /api/logs?ss=&es=      增量拉取：设备串口日志 + 服务器事件
    GET /api/cmd?c=u           给设备发一条指令（u s p c + - r / x<N>，白名单校验）
    GET /api/select?name=      切换当前固件（必须是 --dir 里的 *.bin）

    --- 故障注入 ---
    GET /_test/drop?after=N[&mode=close|stall][&seconds=S]
    GET /_test/drop?off=1      只关掉断连注入（不动篡改）
    GET /_test/tamper?on=1[&offset=N]
    GET /_test/reset           全部清除
    GET /_test/state

==================================================================
注意
==================================================================
* 只用于局域网实验，无鉴权、明文 HTTP。
* 篡改模式**不改动磁盘文件**，只改发送出去的内存副本；摘要仍按原始文件上报。
* 摘要按 (文件名, mtime, 大小) 缓存，避免每次请求都重算 1 MB。
"""

import argparse
import hashlib
import json
import os
import re
import socket
import threading
import time
import urllib.parse
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import serial  # pyserial
    HAVE_SERIAL = True
except ImportError:  # 没装也能跑，只是没有串口面板
    HAVE_SERIAL = False


# ================================================================ 事件日志

class EventLog:
    """服务器侧事件（请求、注入、发指令），供网页"服务器事件"面板增量拉取。"""

    def __init__(self, cap=600):
        self.lock = threading.Lock()
        self.items = deque(maxlen=cap)
        self.seq = 0

    def add(self, text):
        with self.lock:
            self.seq += 1
            self.items.append({
                "id": self.seq,
                "t": time.strftime("%H:%M:%S"),
                "text": text,
            })
            return self.seq

    def since(self, sid):
        with self.lock:
            out = [i for i in self.items if i["id"] > sid]
            return out, self.seq


# ================================================================ 串口桥接

class SerialBridge:
    """
    后台线程读串口，字节进环形缓冲；网页按"绝对偏移"增量取。

    为什么用绝对偏移而不是"清空缓冲"：
    网页轮询和串口读取是两条独立的时间线，用偏移可以保证**不丢不重**。
    """

    def __init__(self, port, baud=115200, enabled=True):
        self.port = port
        self.baud = baud
        self.enabled = bool(enabled and port)
        self.lock = threading.Lock()
        self.buf = bytearray()
        self.base = 0          # buf[0] 对应的绝对偏移
        self.total = 0         # 已收到的总字节
        self.cap = 256 * 1024
        self.ser = None
        self.status = "未启用"
        self._stop = False

        if not self.enabled:
            self.status = "未启用（--no-serial）"
            return
        if not HAVE_SERIAL:
            self.status = "不可用（未安装 pyserial: pip install pyserial）"
            return
        self.status = "正在打开..."
        threading.Thread(target=self._run, daemon=True).start()

    # ---------- 后台读线程 ----------
    def _run(self):
        while not self._stop:
            try:
                self.ser = serial.Serial(
                    self.port, self.baud, timeout=0.05,
                    dsrdtr=False, rtscts=False, xonxoff=False)
                # 明确置为"无效"电平，避免把板子按在复位状态
                try:
                    self.ser.dtr = False
                    self.ser.rts = False
                except Exception:
                    pass
                self.status = f"已连接 {self.port} @ {self.baud}"
                while not self._stop:
                    n = self.ser.in_waiting
                    if n:
                        data = self.ser.read(n)
                        if data:
                            self._append(data)
                    else:
                        time.sleep(0.03)
            except Exception as e:
                self.status = f"打开失败: {e}"
                self.ser = None
                time.sleep(3)  # 可能是 IDE 占着，稍后重试

    def _append(self, data):
        with self.lock:
            self.buf += data
            self.total += len(data)
            over = len(self.buf) - self.cap
            if over > 0:
                del self.buf[:over]
                self.base += over

    # ---------- 供 HTTP 线程调用 ----------
    def send(self, ch) -> bool:
        with self.lock:
            s = self.ser
        if not s:
            return False
        try:
            s.write(ch.encode("utf-8"))
            s.flush()
            return True
        except Exception as e:
            self.status = f"写入失败: {e}"
            return False

    def read_since(self, off):
        with self.lock:
            if off < self.base:
                off = self.base  # 太旧了，从还能拿到的最早位置开始
            idx = off - self.base
            chunk = bytes(self.buf[idx:])
            return chunk.decode("utf-8", "replace"), self.total

    def tail(self, nbytes=65536):
        with self.lock:
            return bytes(self.buf[-nbytes:]).decode("utf-8", "replace")

    def info(self):
        return {
            "enabled": self.enabled,
            "port": self.port,
            "baud": self.baud,
            "status": self.status,
            "total": self.total,
        }


# ================================================================ 全局状态

class State:
    lock = threading.Lock()

    firmware_dir = "."
    active_name = None

    # 一次性注入钩子
    drop_after = None
    drop_mode = "close"
    drop_seconds = 8

    tamper = False
    tamper_offset = 4096

    bridge = None
    events = EventLog()

    # 摘要缓存：(name, mtime, size) -> meta
    hash_cache = {}

    @classmethod
    def reset_hooks(cls):
        with cls.lock:
            cls.drop_after = None
            cls.drop_mode = "close"
            cls.drop_seconds = 8
            cls.tamper = False
            cls.tamper_offset = 4096

    @classmethod
    def snapshot(cls):
        with cls.lock:
            return {
                "drop_after": cls.drop_after,
                "drop_mode": cls.drop_mode,
                "drop_seconds": cls.drop_seconds,
                "tamper": cls.tamper,
                "tamper_offset": cls.tamper_offset,
            }

    @classmethod
    def take_drop(cls):
        with cls.lock:
            v = cls.drop_after
            cls.drop_after = None
            return v


# ================================================================ 固件

def list_firmwares():
    d = State.firmware_dir
    try:
        names = [n for n in os.listdir(d) if n.lower().endswith(".bin")]
    except OSError:
        return []
    return sorted(names)


def firmware_meta(name):
    """返回 {name,size,sha256,md5,signed}，按 mtime 缓存。文件不存在返回 None。"""
    path = os.path.join(State.firmware_dir, name)
    if not os.path.isfile(path):
        return None
    st = os.stat(path)
    key = (name, st.st_mtime_ns, st.st_size)
    with State.lock:
        for k, v in list(State.hash_cache.items()):
            if k[1:] == key[1:]:
                return v
    with open(path, "rb") as f:
        data = f.read()
    # 判定是否带 IDF Secure Boot V2 签名扇区：最后 4096 字节的首字节是 magic 0xE7。
    # 只做展示用途；真正验签在设备侧（内置公钥）。
    signed = len(data) > 8192 and data[len(data) - 4096] == 0xE7
    meta = {
        "name": name,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "signed": signed,
    }
    with State.lock:
        State.hash_cache[key] = meta
    return meta


def active_meta():
    name = State.active_name
    if not name:
        return None
    return firmware_meta(name)


def active_bytes():
    name = State.active_name
    if not name:
        return None
    path = os.path.join(State.firmware_dir, name)
    if not os.path.isfile(path):
        return None
    with open(path, "rb") as f:
        return f.read()


# ================================================================ 设备状态解析

# 只解析几行关键信息用于仪表盘；解析不到就是 None，界面显示 "-"。
RE_VERSION = re.compile(r"版本\s*:?\s*(\S+)")
RE_RUN = re.compile(r"运行\s+(app\d+)\s+@0x[0-9A-Fa-f]+\s+状态\s+(\w+)")
RE_BOOT = re.compile(r"启动\s+(app\d+)\s+下一目标\s+(\S+)")
RE_SLOT = re.compile(r"槽\s+(app\d+)\s+@0x[0-9A-Fa-f]+\s+\d+\s*B\s+状态\s+(\w+)")
RE_PAUSE = re.compile(r"关键点暂停：(已开启|已关闭)")


def parse_device(text):
    d = {"version": None, "run": None, "state": None,
         "boot": None, "next": None, "pause": None, "slots": {}}
    for m in RE_VERSION.finditer(text):
        d["version"] = m.group(1)
    for m in RE_RUN.finditer(text):
        d["run"], d["state"] = m.group(1), m.group(2)
    for m in RE_BOOT.finditer(text):
        d["boot"], d["next"] = m.group(1), m.group(2)
    for m in RE_SLOT.finditer(text):
        d["slots"][m.group(1)] = m.group(2)
    for m in RE_PAUSE.finditer(text):
        d["pause"] = (m.group(1) == "已开启")
    return d


# ================================================================ OTA 阶段进度

# 这些正则对应 esp32_ota_lab.ino 里固定的打印格式。改动设备打印时要同步这里。
RE_ROUND = re.compile(r"\[OTA\] 第 (\d+) 轮：已写入 (\d+) B，请求 offset=(\d+)")
RE_PROG = re.compile(r"\[OTA\] 进度 (\d+)/(\d+)")
RE_ROUND_BREAK = re.compile(r"\[OTA\] 第 (\d+) 轮中断：")
RE_HTTP = re.compile(r"\[OTA\] 本轮 HTTP (\d+) (续传|全量)")
RE_DL_DONE = re.compile(r"\[OTA\] 下载完成：(\d+) B，共 (\d+) 轮")
RE_SHA = re.compile(r"\[校验\] SHA256 (不匹配|匹配)")
RE_MD5 = re.compile(r"\[校验\] MD5 (不匹配|匹配)")
RE_IMG_OK = re.compile(r"\[校验\] esp_ota_end 通过")
RE_IMG_BAD = re.compile(r"\[校验\] esp_ota_end 失败")
RE_REJECT = re.compile(r"拒绝升级")
RE_FAIL = re.compile(r"\[OTA\] 失败")
RE_CD = re.compile(r"\[测试\] 倒计时 (\d+)")
RE_CD_END = re.compile(r"窗口结束")
# 跨重启续传：设备启动时/开始 OTA 时打印的账本与采纳结论
RE_RESUME_ADOPT = re.compile(r"\[续传\] ✓ 指纹一致，从 (\d+) B 处继续")
RE_RESUME_DROP = re.compile(r"\[续传\] ✗ ([^\r\n]+)")
RE_RESUME_DONE = re.compile(r"\[续传\] 账本已清除（本次升级完成）")
# 目标分区：设备打印 "[OTA] 启动标志位已切到 app1，即将重启"。
# 只精确捕获 appN，避免把后面的中文逗号吃进来（之前 \S+? 只吃到 1 个字符）。
RE_SWITCH = re.compile(r"启动标志位已切到\s*(app\d+)")
RE_REBOOT = re.compile(r"ESP-ROM|rst:0x")
RE_CONFIRMED = re.compile(r"本镜像标记为 VALID")

STAGE_DEFS = [
    ("start", "开始"),
    ("download", "下载"),
    ("hash", "哈希校验"),
    ("image", "镜像校验"),
    ("pause", "关键点等待"),
    ("switch", "切换启动"),
    ("reboot", "重启"),
    ("confirm", "新固件确认"),
]


def _last(rx, seg):
    m = None
    for x in rx.finditer(seg):
        m = x
    return m


def parse_progress(text):
    """
    把"最近一次 OTA"的串口输出解析成阶段状态。

    只看最后一次 "OTA 开始" 之后的文本 —— 这样多轮实验不会互相污染。
    """
    idle_stages = [{"id": i, "label": l, "state": "pending"}
                   for i, l in STAGE_DEFS if i != "pause"]
    idle = {
        "active": False,
        "result": "idle",
        "stage": None,
        "message": "空闲 —— 点「开始升级」或下方一键演示",
        "stages": idle_stages,
        "download": {"written": 0, "total": 0, "percent": 0,
                     "attempt": 0, "resumed": False, "interrupted": 0,
                     "crossBoot": False},
        "hash": {"sha256": None, "md5": None},
        "image": None,
        "pause": {"countdown": None, "present": False},
        "target": None,
        "failReason": None,
    }

    start = text.rfind("OTA 开始")
    if start < 0:
        return idle
    seg = text[start:]

    rounds = [(int(m.group(1)), int(m.group(2)), int(m.group(3)))
              for m in RE_ROUND.finditer(seg)]
    progs = [(int(m.group(1)), int(m.group(2)))
             for m in RE_PROG.finditer(seg)]
    interrupted = len(RE_ROUND_BREAK.findall(seg))
    dl_done = _last(RE_DL_DONE, seg)
    sha = _last(RE_SHA, seg)
    md5 = _last(RE_MD5, seg)
    img_ok = _last(RE_IMG_OK, seg)
    img_bad = _last(RE_IMG_BAD, seg)
    rejected = bool(RE_REJECT.search(seg))
    failed = bool(RE_FAIL.search(seg))
    cd = _last(RE_CD, seg)
    cd_end = bool(RE_CD_END.search(seg))
    switch_m = _last(RE_SWITCH, seg)
    confirmed = bool(RE_CONFIRMED.search(seg))

    # 重启判定：必须在"切换启动"之后出现复位/ROM 横幅
    rebooted = False
    sw_idx = seg.rfind("启动标志位已切到")
    if sw_idx >= 0:
        rebooted = bool(RE_REBOOT.search(seg[sw_idx:]))

    # 下载量：以"下载完成"为准，否则取最后一条进度行
    if dl_done:
        total = int(dl_done.group(1))
        written = total
    else:
        total = progs[-1][1] if progs else 0
        written = progs[-1][0] if progs else 0

    percent = 100 if dl_done else (int(written * 100 / total) if total else 0)

    attempt = rounds[-1][0] if rounds else 0
    resumed = any(off > 0 for _, _, off in rounds) or \
        any(m.group(2) == "续传" for m in RE_HTTP.finditer(seg))

    # 跨重启续传：本轮第 1 轮就带非 0 偏移，说明进度来自上一次上电。
    # 判定依据是设备自己打印的账本采纳行，而不是靠猜。
    adopt = _last(RE_RESUME_ADOPT, seg)
    cross_boot = bool(adopt)
    # 第 1 轮请求的 offset 若 >0，也直接说明是跨重启接着下
    if rounds and rounds[0][2] > 0:
        cross_boot = True
    resume_drop = _last(RE_RESUME_DROP, seg)

    sha_res = sha.group(1) if sha else None
    md5_res = md5.group(1) if md5 else None
    hash_mismatch = ("不匹配" in (sha_res or "")) or ("不匹配" in (md5_res or ""))

    # ---- 逐阶段判定 ----
    st = {}

    st["start"] = "done"

    if dl_done:
        st["download"] = "done"
    elif failed:
        st["download"] = "fail"
    else:
        st["download"] = "active"

    if sha_res or md5_res:
        st["hash"] = "fail" if hash_mismatch else "done"
    elif dl_done:
        st["hash"] = "active"
    else:
        st["hash"] = "pending"

    if img_ok:
        st["image"] = "done"
    elif img_bad:
        st["image"] = "fail"
    elif st["hash"] == "done":
        st["image"] = "active"
    else:
        st["image"] = "pending"

    pause_present = bool(cd or cd_end)
    if pause_present:
        st["pause"] = "done" if cd_end else "active"

    if switch_m:
        st["switch"] = "done"
    elif st["image"] == "done" and st.get("pause") != "active":
        st["switch"] = "active"
    else:
        st["switch"] = "pending"

    if rebooted:
        st["reboot"] = "done"
    elif switch_m:
        st["reboot"] = "active"
    else:
        st["reboot"] = "pending"

    if confirmed:
        st["confirm"] = "done"
    elif rebooted:
        st["confirm"] = "active"
    else:
        st["confirm"] = "pending"

    # 一旦某阶段失败，后面的阶段不应再显示"进行中"
    failed_seen = False
    for sid, _label in STAGE_DEFS:
        if sid not in st:
            continue
        if failed_seen and st[sid] in ("active", "done"):
            st[sid] = "pending"
        if st[sid] == "fail":
            failed_seen = True

    stages = []
    for sid, label in STAGE_DEFS:
        if sid == "pause" and not pause_present:
            continue
        stages.append({"id": sid, "label": label, "state": st.get(sid, "pending")})

    # ---- 整体结果 ----
    fail_reason = None
    if hash_mismatch:
        which = []
        if sha_res == "不匹配":
            which.append("SHA256")
        if md5_res == "不匹配":
            which.append("MD5")
        fail_reason = "摘要不匹配（" + "/".join(which) + "），拒绝升级"
    elif img_bad:
        fail_reason = "镜像结构不合法，拒绝升级"
    elif rejected:
        fail_reason = "校验未通过，拒绝升级"
    elif failed:
        fail_reason = "下载失败（重试轮次用尽）"

    if fail_reason:
        result = "failed"
    elif confirmed:
        result = "success"
    else:
        result = "running"

    cur = "start"
    for s in stages:
        if s["state"] in ("active", "fail"):
            cur = s["id"]
            break
    if result == "success":
        cur = "confirm"

    # ---- 一行状态文案 ----
    resume_txt = "·Range 续传" if resumed else ""
    if cross_boot:
        resume_txt = "·跨重启续传"
    if result == "failed":
        message = "✕ 测试失败：" + fail_reason
    elif result == "success":
        message = "✓ 升级完成：新固件已启动并确认为 VALID"
    elif st["download"] == "active" and total:
        extra = f"（已中断 {interrupted} 次）" if interrupted else ""
        message = (f"第 {attempt} 轮{resume_txt} 下载中 {percent}%"
                   f"　{written}/{total} B{extra}")
    elif st["hash"] == "active":
        message = "下载完成，正在比对 SHA256 / MD5 …"
    elif st["image"] == "active":
        message = "摘要匹配，正在校验镜像结构（esp_ota_end）…"
    elif st.get("pause") == "active":
        sec = int(cd.group(1)) if cd else 0
        message = f"关键点等待：倒计时 {sec} 秒 —— 此时拔电/按 RST 可测掉电保护"
    elif st["switch"] == "active":
        message = "正在改写启动标志位（otadata）…"
    elif st["reboot"] == "active":
        message = "已切换启动分区，正在重启进入新固件 …"
    elif st["confirm"] == "active":
        message = "新固件已启动，等待确认（PENDING_VERIFY）…"
    else:
        message = "进行中 …"

    return {
        "active": True,
        "result": result,
        "stage": cur,
        "message": message,
        "stages": stages,
        "download": {
            "written": written,
            "total": total,
            "percent": percent,
            "attempt": attempt,
            "resumed": resumed,
            "interrupted": interrupted,
            "crossBoot": cross_boot,
        },
        "resume": {
            "adoptedAt": (int(adopt.group(1)) if adopt else None),
            "rejected": (resume_drop.group(1) if resume_drop else None),
        },
        "hash": {"sha256": ("match" if sha_res == "匹配"
                            else "mismatch" if sha_res == "不匹配" else None),
                 "md5": ("match" if md5_res == "匹配"
                         else "mismatch" if md5_res == "不匹配" else None)},
        "image": ("ok" if img_ok else "bad" if img_bad else None),
        "pause": {"countdown": (int(cd.group(1)) if cd and not cd_end else None),
                  "present": pause_present},
        "target": (switch_m.group(1) if switch_m else None),
        "failReason": fail_reason,
    }


# ================================================================ 页面加载

PAGE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "demo_page.html")
_page_cache = {"mtime": None, "text": ""}


def load_page():
    """每次按 mtime 检查，改完 HTML 刷新浏览器即生效，无需重启服务器。"""
    try:
        stt = os.stat(PAGE_PATH)
        if _page_cache["mtime"] != stt.st_mtime_ns:
            with open(PAGE_PATH, "r", encoding="utf-8") as f:
                _page_cache["text"] = f.read()
            _page_cache["mtime"] = stt.st_mtime_ns
        return _page_cache["text"]
    except OSError as e:
        return ("<html><body style='background:#111;color:#eee;font:14px sans-serif'>"
                "<h1>demo_page.html 缺失</h1><p>" + str(e) + "</p></body></html>")


# ================================================================ HTTP

class Handler(BaseHTTPRequestHandler):
    server_version = "ota-lab/2.1"
    protocol_version = "HTTP/1.1"

    def _say(self, msg):
        try:
            print(msg, flush=True)
        except (BrokenPipeError, OSError, ValueError):
            pass

    def log_message(self, fmt, *args):
        pass  # 访问日志太吵；有价值的信息都进事件面板

    # ---- 路由 ----
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/":
            return self._send_text(200, load_page(), "text/html; charset=utf-8")
        if path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/health":
            return self._send_text(200, "ok")
        if path == "/firmware.bin":
            return self._firmware()

        if path == "/api/state":
            return self._api_state()
        if path == "/api/logs":
            return self._api_logs(qs)
        if path == "/api/cmd":
            return self._api_cmd(qs)
        if path == "/api/select":
            return self._api_select(qs)

        if path == "/_test/state":
            return self._json(State.snapshot())
        if path == "/_test/reset":
            State.reset_hooks()
            State.events.add("注入已清空")
            return self._json({"ok": True, "msg": "hooks cleared"})
        if path == "/_test/drop":
            return self._set_drop(qs)
        if path == "/_test/tamper":
            return self._set_tamper(qs)

        return self._send_text(404, "404 Not Found")

    # ---- 输出小工具 ----
    def _send_text(self, code, body, ctype="text/plain; charset=utf-8"):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, obj):
        self._send_text(200, json.dumps(obj, ensure_ascii=False, indent=2),
                        "application/json; charset=utf-8")

    # ---- API: 状态（含进度）----
    def _api_state(self):
        names = list_firmwares()
        if names and State.active_name not in names:
            State.active_name = names[0]
        metas = []
        for n in names:
            m = firmware_meta(n)
            if m:
                metas.append(m)

        bridge = State.bridge
        tail = bridge.tail() if bridge else ""
        device = parse_device(tail)
        progress = parse_progress(tail)

        self._json({
            "firmwares": metas,
            "active": State.active_name,
            "hooks": State.snapshot(),
            "serial": bridge.info() if bridge else {"status": "未启用"},
            "device": device,
            "progress": progress,
            "cursor": {
                "serial": bridge.total if bridge else 0,
                "event": State.events.seq,
            },
        })

    # ---- API: 增量日志 ----
    def _api_logs(self, qs):
        bridge = State.bridge
        try:
            ss = int(qs.get("ss", ["0"])[0])
        except ValueError:
            ss = 0
        try:
            es = int(qs.get("es", ["0"])[0])
        except ValueError:
            es = 0
        text, cursor = (bridge.read_since(ss) if bridge else ("", 0))
        items, ecursor = State.events.since(es)
        self._json({
            "serial": {"text": text, "cursor": cursor},
            "events": {"items": items, "cursor": ecursor},
        })

    # ---- API: 发指令 ----
    #
    # 早期这里只允许"单个字符"，导致带参数的指令（如掉电注入 `x700000`）
    # 没法从网页发，只能开串口工具或 Python 脚本。现在允许**指令串**：
    #
    #   c=u            单字符（原有行为不变）
    #   c=x700000      带参数的指令
    #
    # 校验用**白名单正则**而不是逐字符集合判断，因为 `x` 后面可以跟数字，
    # 但绝不能放行任意字节 —— 串口是裸字节流，放行任意内容等于把设备
    # 命令面完全暴露给网页。
    #
    # 允许的形式：
    #   usprc+-            单字符指令（u=OTA s=状态 p=暂停 r=重启 c=清账本）
    #   x / x<N>           掉电注入，N 为十进制数字（如 x700000）
    #
    # ⚠ 用 \A...\Z 而不是 ^...$：Python 的 $ 会匹配"末尾换行之前"，
    #   所以 "x700000\n" 能通过 ^...$，但那会在串口上多送一个换行字节。
    CMD_PATTERN = re.compile(r"\A(?:[usprcUSPRC+\-]|x\d*|X\d*)\Z")
    CMD_MAX_LEN = 16  # 指令串长度上限，防止误传超长内容

    def _api_cmd(self, qs):
        c = qs.get("c", [""])[0]
        if not c or len(c) > self.CMD_MAX_LEN or not self.CMD_PATTERN.match(c):
            State.events.add(f"→ 设备指令 '{c}'  被拒绝（格式不合法）")
            return self._send_text(400, "invalid cmd")
        bridge = State.bridge
        ok = bridge.send(c) if bridge else False
        State.events.add(f"→ 设备指令 '{c}'  " + ("已发送" if ok else "失败（串口未连接）"))
        if not ok:
            return self._json({"ok": False, "msg": "串口不可用"})
        return self._json({"ok": True, "cmd": c})

    # ---- API: 选固件 ----
    def _api_select(self, qs):
        name = qs.get("name", [""])[0]
        names = list_firmwares()
        if name not in names:
            return self._send_text(404, "no such firmware")
        State.active_name = name
        State.events.add(f"当前固件 → {name}")
        self._say(f"[fw  ] 选中 {name}")
        return self._json({"ok": True, "active": name})

    # ---- 故障注入设置 ----
    def _set_drop(self, qs):
        if qs.get("off", ["0"])[0] in ("1", "true", "yes"):
            with State.lock:
                State.drop_after = None
            State.events.add("断连注入 已关闭")
            return self._json({"ok": True, "drop_after": None})

        try:
            after = int(qs.get("after", ["0"])[0])
        except ValueError:
            return self._send_text(400, "after 必须是整数")
        mode = qs.get("mode", ["close"])[0]
        if mode not in ("close", "stall"):
            return self._send_text(400, "mode 只能是 close 或 stall")
        try:
            seconds = int(qs.get("seconds", ["8"])[0])
        except ValueError:
            return self._send_text(400, "seconds 必须是整数")

        with State.lock:
            State.drop_after = after
            State.drop_mode = mode
            State.drop_seconds = seconds
        State.events.add(f"断连注入：发到 {after} B 后 {mode} {seconds}s")
        self._say(f"[test] 注入断连 after={after} mode={mode} {seconds}s")
        return self._json({"ok": True, "drop_after": after, "mode": mode,
                           "seconds": seconds})

    def _set_tamper(self, qs):
        on = qs.get("on", ["1"])[0] in ("1", "true", "yes")
        try:
            off = int(qs.get("offset", ["4096"])[0])
        except ValueError:
            return self._send_text(400, "offset 必须是整数")
        with State.lock:
            State.tamper = on
            State.tamper_offset = off
        State.events.add(f"篡改模式 {'开启' if on else '关闭'} offset={off}")
        self._say(f"[test] 篡改 {'on' if on else 'off'} offset={off}")
        return self._json({"ok": True, "tamper": on, "offset": off})

    # ---- 固件本体 ----
    def _firmware(self):
        meta = active_meta()
        data = active_bytes()
        if meta is None or data is None:
            State.events.add("固件请求 404（选中的 .bin 不存在）")
            return self._send_text(404, "firmware not found")

        size = len(data)
        start, end = 0, size - 1
        is_partial = False
        rng = self.headers.get("Range")
        if rng:
            parsed = self._parse_range(rng, size)
            if parsed is None:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                State.events.add(f"固件请求 416（Range 越界: {rng}）")
                return
            start, end = parsed
            is_partial = True

        body = data[start:end + 1]

        tampered_at = None
        with State.lock:
            tamper = State.tamper
            tamper_off = State.tamper_offset
        if tamper and start <= tamper_off <= end:
            body = bytearray(body)
            body[tamper_off - start] ^= 0xFF
            body = bytes(body)
            tampered_at = tamper_off

        total = len(body)
        self.send_response(206 if is_partial else 200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(total))
        self.send_header("Accept-Ranges", "bytes")
        if is_partial:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("X-Firmware-SIZE", str(meta["size"]))
        self.send_header("X-Firmware-SHA256", meta["sha256"])
        self.send_header("X-Firmware-MD5", meta["md5"])
        self.end_headers()

        self._say(f"[fw  ] {'206' if is_partial else '200'} "
                  f"bytes={start}-{end}/{size} send={total}"
                  + (f"  **篡改 offset={tampered_at}**" if tampered_at is not None else ""))
        State.events.add(
            f"固件 {'206 Range' if is_partial else '200 全量'} "
            f"{start}-{end}/{size}（{total} B）"
            + (f"  ⚠篡改@{tampered_at}" if tampered_at is not None else ""))

        # 一次性注入（drop/stall）只应被"真正的下载请求"消费，探测请求不能吃掉它。
        #
        # 为什么：设备每次 OTA 开始前都会先发 `Range: bytes=0-0` 探测服务器，
        # 拿固件总长与 SHA256/MD5（用于判断能否跨重启续写）。该请求的 body
        # 只有 1 字节（total == 1）。若这里无条件 take_drop()，探测就把一次性
        # 注入消费掉了，紧接着的下载请求拿到 drop_at=None —— 断连/超时注入
        # 静默失效（2026-11-18 实测复现：设置注入后单发一次探测即变 null）。
        # 历史上能用，是因为 2026-11-08 加入探测步骤之前没有这个请求。
        drop_at = State.take_drop() if total > 1 else None
        drop_mode = State.drop_mode
        drop_seconds = State.drop_seconds

        sent = 0
        chunk = 1024
        try:
            while sent < total:
                take = min(chunk, total - sent)
                if drop_at is not None and sent + take >= drop_at:
                    want = max(0, drop_at - sent)
                    if want:
                        self.wfile.write(body[sent:sent + want])
                        sent += want
                    self._say(f"[fw  ] 注入断连 @ {sent} B（mode={drop_mode}）")
                    State.events.add(f"⚠ 注入断连：只发了 {sent} B（{drop_mode}）")
                    if drop_mode == "stall":
                        time.sleep(drop_seconds)
                    self.close_connection = True
                    return
                self.wfile.write(body[sent:sent + take])
                sent += take
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            self._say(f"[fw  ] 客户端提前断开（已发 {sent}/{total}）")
            State.events.add(f"⚠ 客户端提前断开：已发 {sent}/{total} B")
            self.close_connection = True

    @staticmethod
    def _parse_range(value, size):
        try:
            spec = value.split("=", 1)[1].strip()
            a, _, b = spec.partition("-")
            start = int(a) if a else 0
            end = int(b) if b else size - 1
        except (ValueError, IndexError):
            return None
        if start < 0 or start >= size:
            return None
        if end < start:
            return None
        return start, min(end, size - 1)


# ================================================================ 主程序

def local_ips():
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    return sorted(i for i in ips if not i.startswith("127."))


def main():
    global PAGE_PATH

    ap = argparse.ArgumentParser(
        description="ESP32 A/B OTA 实验台：HTTP 固件服务器 + 网页演示控制台",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__)
    ap.add_argument("--dir", default=".", help="*.bin 固件所在目录")
    ap.add_argument("--port", type=int, default=8081, help="监听端口（默认 8081）")
    ap.add_argument("--bind", default="0.0.0.0", help="绑定地址（默认 0.0.0.0）")
    ap.add_argument("--serial", default="COM4", help="串口（默认 COM4）")
    ap.add_argument("--baud", type=int, default=115200, help="波特率（默认 115200）")
    ap.add_argument("--no-serial", action="store_true", help="不桥接串口")
    ap.add_argument("--page", default=None, help="页面路径（默认 <脚本目录>/demo_page.html）")
    args = ap.parse_args()

    if args.page:
        PAGE_PATH = os.path.abspath(args.page)

    State.firmware_dir = os.path.abspath(args.dir)
    names = list_firmwares()
    if names:
        State.active_name = "firmware.bin" if "firmware.bin" in names else names[0]
    else:
        State.active_name = None

    State.bridge = SerialBridge(args.serial, args.baud, enabled=not args.no_serial)

    httpd = ThreadingHTTPServer((args.bind, args.port), Handler)
    httpd.daemon_threads = True

    print()
    print(f"[srv ] 监听     {args.bind}:{args.port}")
    print(f"[srv ] 固件目录 {State.firmware_dir}")
    for n in names:
        m = firmware_meta(n)
        mark = " *当前*" if n == State.active_name else ""
        if m:
            print(f"[srv ]   - {n}  {m['size']} B  sha256={m['sha256']}{mark}")
    if not names:
        print("[srv ]   (目录里没有 *.bin，先把编译产物拷进来)")
    print(f"[srv ] 页面     {PAGE_PATH}"
          f"  {'(存在)' if os.path.isfile(PAGE_PATH) else '(缺失!)'}")
    print(f"[srv ] 串口     {State.bridge.status}")
    if not HAVE_SERIAL and not args.no_serial:
        print("[srv ]   提示: pip install pyserial 才有设备串口面板")
    print()
    print(f"[srv ] 演示控制台: http://127.0.0.1:{args.port}/")
    for ip in local_ips():
        print(f"[srv ] 设备侧 URL: http://{ip}:{args.port}/firmware.bin")
    print("[srv ] Ctrl+C 退出（退出后才释放串口）")
    print(flush=True)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[srv ] 退出")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()