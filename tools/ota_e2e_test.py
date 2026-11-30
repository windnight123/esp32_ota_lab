#!/usr/bin/env python3
"""ota_e2e_test.py - esp32_ota_lab 硬件在环（HIL）端到端测试

只走 ota_http_server.py 的 HTTP API（服务器独占 COM4 并做串口桥接），不需要另开串口。

    python tools/ota_http_server.py --dir ./firmware --port 8081 --serial COM4
    python tools/ota_e2e_test.py --base http://127.0.0.1:8081

关键时序约定：
  * 每次开跑前先记录串口文本位置（mark），再发 u，并等待**新的** “OTA 开始”，
    避免读到上一轮残留的 result=success/failed；
  * 重启/回滚类判定只看 mark 之后的新增文本（ESP-ROM、PENDING_VERIFY 等）；
  * 服务器会保留最后一次进度结果，所以不能拿 progress.active 判“设备空闲”。

场景：S1 断点续传 / S2 防篡改 / S3 未签名 / S4 跨重启续传 / S5 坏固件回滚 / S6 指令白名单。
仅用标准库；每个断言 PASS/FAIL，退出码表示结果。
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


class Ctx:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.serial_cursor = 0
        self.event_cursor = 0
        self.text = ""
        self.pos = 0
        self.results = []
        self.lines = []

    def log(self, line):
        print(line, flush=True)
        self.lines.append(line)

    def get(self, path, timeout=10):
        try:
            with urllib.request.urlopen(self.base + path, timeout=timeout) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")

    def json(self, path, timeout=10):
        code, body = self.get(path, timeout)
        if code != 200:
            raise RuntimeError(path + " -> HTTP " + str(code))
        return json.loads(body)

    def state(self):
        return self.json("/api/state")

    def pull_logs(self):
        d = self.json("/api/logs?ss=" + str(self.serial_cursor) + "&es=" + str(self.event_cursor))
        s = d.get("serial", {})
        if s.get("text"):
            self.text += s["text"]
            self.serial_cursor = s.get("cursor", self.serial_cursor)
        self.event_cursor = d.get("events", {}).get("cursor", self.event_cursor)

    def mark(self):
        self.pull_logs()
        self.pos = len(self.text)

    def new_text(self):
        self.pull_logs()
        return self.text[self.pos:]

    def wait_new(self, desc, patterns, timeout=40.0, interval=0.3):
        t0 = time.time()
        while time.time() - t0 < timeout:
            seg = self.new_text()
            for p in patterns:
                if p in seg:
                    return seg
            time.sleep(interval)
        raise TimeoutError("等待新串口输出超时：" + desc + "（" + str(patterns) + "）")

    def cmd(self, c, expect=200):
        q = urllib.parse.quote(c, safe="")
        code, body = self.get("/api/cmd?c=" + q)
        if expect is not None and code != expect:
            raise RuntimeError("cmd " + repr(c) + " -> HTTP " + str(code) + ": " + body[:120])
        return code, body

    def select(self, name):
        code, body = self.get("/api/select?name=" + urllib.parse.quote(name))
        if code != 200:
            raise RuntimeError("select " + name + " -> HTTP " + str(code) + ": " + body[:120])

    def hooks_reset(self):
        self.get("/_test/reset")

    def drop(self, after, mode="close", seconds=8):
        self.get("/_test/drop?after=" + str(after) + "&mode=" + mode + "&seconds=" + str(seconds))

    def tamper(self, on, offset=4096):
        self.get("/_test/tamper?on=" + ("1" if on else "0") + "&offset=" + str(offset))

    def wait(self, desc, pred, timeout=120.0, interval=0.4):
        t0 = time.time()
        last = None
        while time.time() - t0 < timeout:
            try:
                st = self.state()
                self.pull_logs()
                last = st
                if pred(st):
                    return st
            except Exception as e:
                last = {"error": str(e)}
            time.sleep(interval)
        raise TimeoutError("等待超时（" + desc + "）；"
                           + json.dumps(last, ensure_ascii=False)[:400])

    def reboot_and_settle(self):
        """发 r，并确认设备真的重启完成（只看新增文本）。"""
        self.mark()
        self.cmd("r")
        self.wait_new("设备重启", ["ESP-ROM", "rst:0x"], timeout=40)
        self.wait_new("启动横幅", ["串口指令："], timeout=40)
        time.sleep(1.5)
        self.mark()


def stage(st, sid):
    for x in st["progress"].get("stages", []):
        if x["id"] == sid:
            return x["state"]
    return None


def check(ctx, name, ok, detail=""):
    ctx.log("  [" + ("PASS" if ok else "FAIL") + "] " + name +
            (("  (" + str(detail) + ")") if detail else ""))
    ctx.results.append((name, bool(ok), str(detail)))


def fw_size(ctx, name):
    for f in ctx.state()["firmwares"]:
        if f["name"] == name:
            return f["size"]
    raise RuntimeError("固件不在池里：" + name)


def reset_to(ctx, firmware):
    ctx.hooks_reset()
    ctx.reboot_and_settle()
    ctx.select(firmware)
    ctx.cmd("c")
    time.sleep(0.8)
    ctx.pull_logs()


def start_ota(ctx):
    """记录位置 → 发 u → 等新的 OTA 开始，避免读到上一轮残留结果。"""
    ctx.mark()
    ctx.cmd("u")
    ctx.wait_new("OTA 开始", ["OTA 开始"], timeout=30)


def s1_resume(ctx):
    ctx.log("")
    ctx.log("[S1] 断点续传（drop@400000）→ 完整升级成功（A→B）")
    reset_to(ctx, "1.1.0-B.bin")
    size = fw_size(ctx, "1.1.0-B.bin")
    ctx.drop(400000)
    start_ota(ctx)
    st = ctx.wait("出现中断并进入第 2 轮",
                  lambda s: s["progress"]["download"]["interrupted"] >= 1
                  and s["progress"]["download"]["attempt"] >= 2, timeout=90)
    d = st["progress"]["download"]
    check(ctx, "出现中断且进入第 2 轮", True, "interrupted=" + str(d["interrupted"]))
    check(ctx, "总长与服务器一致", d["total"] == size, str(d["total"]) + " vs " + str(size))
    st = ctx.wait("成功并确认",
                  lambda s: s["progress"]["result"] == "success"
                  and stage(s, "confirm") == "done", timeout=200)
    check(ctx, "result=success", st["progress"]["result"] == "success")
    check(ctx, "哈希/镜像/切换/重启/确认全 done",
          all(stage(st, k) == "done" for k in ("hash", "image", "switch", "reboot", "confirm")))
    check(ctx, "版本变为 1.1.0-B", st["device"]["version"] == "1.1.0-B",
          str(st["device"]["version"]))
    check(ctx, "服务端出现 206 续传", "206" in ctx.new_text())


def s2_tamper(ctx):
    ctx.log("")
    ctx.log("[S2] 防篡改（tamper@4096）→ 摘要拦住，不切槽")
    reset_to(ctx, "firmware.bin")
    before = ctx.state()["device"]["run"]
    ctx.tamper(True, 4096)
    start_ota(ctx)
    st = ctx.wait("失败", lambda s: s["progress"]["result"] == "failed", timeout=120)
    reason = st["progress"].get("failReason") or ""
    check(ctx, "result=failed", st["progress"]["result"] == "failed")
    check(ctx, "失败原因含摘要", "摘要" in reason, reason)
    check(ctx, "哈希阶段标红", stage(st, "hash") == "fail")
    check(ctx, "没有切槽", st["progress"].get("target") in (None, ""))
    ctx.wait_new("设备拒绝升级", ["拒绝升级"], timeout=20)
    check(ctx, "运行分区未变", ctx.state()["device"]["run"] == before)
    ctx.tamper(False)


def s3_unsigned(ctx):
    ctx.log("")
    ctx.log("[S3] 未签名镜像（1.0.0-A.bin）→ 拒绝")
    reset_to(ctx, "1.0.0-A.bin")
    start_ota(ctx)
    st = ctx.wait("失败", lambda s: s["progress"]["result"] == "failed", timeout=120)
    seg = ctx.wait_new("未签名拒绝", ["镜像没有签名"], timeout=30)
    check(ctx, "result=failed", st["progress"]["result"] == "failed")
    check(ctx, "日志说明镜像没有签名", "镜像没有签名" in seg)
    check(ctx, "没有切槽", st["progress"].get("target") in (None, ""))


def s4_crossboot(ctx):
    ctx.log("")
    ctx.log("[S4] 跨重启续传（x<N> 自重启 + 二次 u）")
    reset_to(ctx, "firmware.bin")
    size = fw_size(ctx, "firmware.bin")
    at = int(size * 0.4 / 4096) * 4096
    at = max(64 * 1024, min(at, size - 64 * 1024))
    ctx.mark()
    ctx.cmd("x" + str(at))
    ctx.cmd("u")
    ctx.wait_new("OTA 开始", ["OTA 开始"], timeout=30)
    ctx.wait_new("落盘账本", ["落盘账本"], timeout=120)
    ctx.wait_new("自重启", ["ESP-ROM", "rst:0x"], timeout=60)
    ctx.wait_new("重启完成", ["串口指令："], timeout=60)
    time.sleep(1.5)
    check(ctx, "设备按掉电点自行重启", "落盘账本" in ctx.new_text())
    ctx.mark()
    ctx.cmd("u")
    ctx.wait_new("再次 OTA 开始", ["OTA 开始"], timeout=30)
    st = ctx.wait("账本被采纳且成功",
                  lambda s: (s["progress"].get("resume", {}).get("adoptedAt") or 0) > 0
                  and s["progress"]["result"] == "success", timeout=200)
    adopted = st["progress"]["resume"]["adoptedAt"]
    seg = ctx.new_text()
    check(ctx, "采纳偏移接近掉电点", adopted and abs(adopted - at) <= 8192,
          "adopted=" + str(adopted) + " 掉电点=" + str(at))
    check(ctx, "续传轮出现 HTTP 206", "206" in seg)
    check(ctx, "最终成功并确认", stage(st, "confirm") == "done")
    check(ctx, "版本回到 1.0.0-A", st["device"]["version"] == "1.0.0-A",
          str(st["device"]["version"]))


def s5_rollback(ctx):
    ctx.log("")
    ctx.log("[S5] 坏固件回滚（9.9.9-noconfirm）")
    reset_to(ctx, "9.9.9-noconfirm.bin")
    start_ota(ctx)
    st = ctx.wait("进入 PENDING_VERIFY",
                  lambda s: ("PENDING_VERIFY" in (s["progress"].get("message") or ""))
                  and s["progress"].get("target") is not None, timeout=200)
    bad = st["progress"]["target"]
    check(ctx, "新固件停在确认阶段", True, (st["progress"].get("message") or "")[:40])
    ctx.mark()
    ctx.cmd("r")
    ctx.wait_new("重启", ["ESP-ROM", "rst:0x"], timeout=40)
    st2 = ctx.wait("坏槽变 ABORTED",
                   lambda s: any(v == "ABORTED" for v in s["device"]["slots"].values()),
                   timeout=120)
    slots = st2["device"]["slots"]
    check(ctx, "目标槽状态 ABORTED", slots.get(bad) == "ABORTED",
          json.dumps(slots, ensure_ascii=False))
    check(ctx, "已退回另一分区", st2["device"]["run"] != bad,
          "run=" + str(st2["device"]["run"]) + " bad=" + str(bad))
    check(ctx, "版本不再是 9.9.9", st2["device"]["version"] != "9.9.9-noconfirm",
          str(st2["device"]["version"]))
    ctx.wait_new("启动完成", ["串口指令："], timeout=40)


def s6_whitelist(ctx):
    ctx.log("")
    ctx.log("[S6] /api/cmd 白名单（服务器侧）")
    for c in ["rm -rf", ";reboot", "x70000a", "x-1"]:
        code, _ = ctx.cmd(c, expect=None)
        check(ctx, "拒绝 " + repr(c), code == 400, "HTTP " + str(code))
    code, _ = ctx.cmd("s", expect=None)
    check(ctx, "放行单字符 s", code == 200, "HTTP " + str(code))


SCENARIOS = [("S1", s1_resume), ("S2", s2_tamper), ("S3", s3_unsigned),
             ("S4", s4_crossboot), ("S5", s5_rollback), ("S6", s6_whitelist)]


def main():
    ap = argparse.ArgumentParser(description="esp32_ota_lab HIL 端到端测试")
    ap.add_argument("--base", default="http://127.0.0.1:8081")
    ap.add_argument("--only", default="", help="只跑指定场景，例如 S1,S4")
    ap.add_argument("--out", default="", help="详细日志输出文件")
    args = ap.parse_args()

    ctx = Ctx(args.base)
    code, _ = ctx.get("/health")
    if code != 200:
        print("服务器不可用：" + args.base + " -> HTTP " + str(code), file=sys.stderr)
        return 2
    st = ctx.state()
    serial_status = str(st["serial"]["status"])
    if not serial_status.startswith("已连接"):
        print("警告：串口状态为 " + repr(serial_status) + "，指令可能发不出去", flush=True)
    print("服务器 " + args.base + "；当前固件 " + str(st["active"]), flush=True)

    want = {x.strip().upper() for x in args.only.split(",") if x.strip()}
    for sid, fn in SCENARIOS:
        if want and sid not in want:
            continue
        try:
            fn(ctx)
        except Exception as e:
            ctx.log("  [FAIL] " + sid + " 场景异常：" + str(e))
            ctx.results.append((sid + " 场景异常", False, str(e)[:200]))
            try:
                ctx.hooks_reset()
                ctx.tamper(False)
            except Exception:
                pass

    passed = sum(1 for _, ok, _ in ctx.results if ok)
    failed = len(ctx.results) - passed
    print("")
    print("=== 汇总 ===")
    print(str(passed) + " 通过 / " + str(failed) + " 失败")
    for name, ok, detail in ctx.results:
        if not ok:
            print("  FAIL: " + name + " " + detail)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write("\n".join(ctx.lines) + "\n\n--- serial/dev text ---\n" + ctx.text)
        print("详细日志：" + args.out)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
