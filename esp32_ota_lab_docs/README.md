# ESP32 A/B OTA 实验台

> 把一次 OTA 升级拆到「每一步都能被看见、被注入故障、被证明」的最小实验台。
> ESP32-S3 · 16 MB Flash 双 app 槽 · HTTP Range 续传 · 跨重启续传 · SHA256 + MD5 + ECDSA 三道校验 · 自检不过就回滚

**一句话**：设备从 PC 的 HTTP 服务器拉固件，写进非活跃的那个 app 槽；中途断网能接着下、重启也能接着下、改过一个字节就拒绝、签名不对就拒收、跑不健康就自动退回上一版 —— 每一步都在串口和网页上留下可核对的日志。

---

## 30 秒看懂

| 你关心的问题 | 这个工程怎么回答 | 可查的证据 |
|---|---|---|
| 断网了要从头再下吗？ | 同一次上电内用 `Range: bytes=<已写>-` 续写；重启后从 NVS 指纹账本 + `esp_ota_resume()` 接着写 | `artifacts/serial-logs/2026-11-08_crossboot/` 里的 `从 400955 B 处继续` |
| 固件被改了一个字节能发现吗？ | SHA256 + MD5 逐字节比对，不匹配直接 `esp_ota_abort`，不切槽不重启 | `artifacts/serial-logs/2026-10-31_initial/log_t2_tamper.txt` 摘要双失败 |
| 攻击者把摘要一起改了呢？ | 应用层 ECDSA-P256 验签（IDF Secure Boot V2 签名扇区格式），**只信设备内置公钥** | `artifacts/serial-logs/2026-11-08_sign/R2_rogue.log` 错误密钥被拒 |
| 新固件一启动就崩 / 连不上 WiFi？ | 健康自检四项（堆 / PSRAM / 主循环 / WiFi）全过才 `mark_app_valid`，任一项失败立即 `mark_app_invalid_rollback_and_reboot` | `artifacts/serial-logs/2026-11-08_rollback/H2_unhealthy.log`、`H3_nowifi.log` |
| 这些结论怎么复现？ | 故障做成 HTTP 接口 + 3 套离线回归 + 一条命令的 E2E（6 场景 28 断言，真机全过） | `docs/TESTING.md` |

## 亮点

1. **真·跨重启续传**。不是"重启后从 0 再来"，而是 NVS 指纹账本 + `esp_ota_resume(OTA_WITH_SEQUENTIAL_WRITES)`：重启后第一轮请求就带 `offset=400955`，服务器回 `206 bytes=400955-934415`。
2. **签名只认设备内置公钥**。签名块里也带公钥，但只用来比对 —— 曾经拿它验签，等于让攻击者自带公钥自证，真机一行日志就把这个错揭出来了（DECISIONS Q11）。
3. **回滚不是摆设**。先证伪"回滚保护只在槽首次使用才有效"这个旧结论，再补真正的缺口：把"上电 3 秒无条件自报健康"换成四项可判定的自检。
4. **故障可注入、可重复**。断连位置、超时秒数、篡改偏移、掉电字节数全是接口参数，不用手拔网线。
5. **双向证据**。设备日志（它怎么想的）+ 服务器事件（它发了什么）在同一个网页里并排看，不用在串口窗口和 curl 之间来回切。
6. **回归有网**。13 个进度解析用例 + 6 个验签用例 + 45 个指令/掉电点用例；改一行打印格式就会红。2026-11-27 又补了硬件在环 E2E（`tools/ota_e2e_test.py`，6 场景 28 断言，真机 28/0）。

## 怎么跑（最短路径）

```powershell
# 0) 环境：arduino-cli 1.5.1 + esp32 core 3.3.12（ESP-IDF v5.5.5）+ Python 3.15 + pyserial
#    凭据：把 secrets.h.example 复制成 secrets.h，填自己的 WiFi
cd "D:/Arduino IDE/sketchbook/esp32_ota_lab"   # 以下命令都在工程目录里执行

# 1) 编译并烧录基线固件（A 版）
./build.ps1
./upload.ps1 -Port COM4

# 2) 起服务器（它同时就是网页控制台）
python ./tools/ota_http_server.py --dir ./firmware --port 8081 --serial COM4

# 3) 浏览器打开 http://127.0.0.1:8081/
#    网页点「开始升级 (u)」，或直接往串口发 u
```

两条前提：

- **固件池里的 .bin 必须已签名**（设备默认拒收未签名镜像）。签名流程见 `docs/ARCHITECTURE.md` 的「签名」一节。
- 设备与 PC 在同一个热点下；设备侧地址取串口打印的 `[WiFi] 已连接 IP`。

## 目录导航

| 路径 | 读多久 | 内容 |
|---|---|---|
| `docs/ARCHITECTURE.md` | 5 分钟 | 系统怎么工作：三层架构图、一次升级的完整时序、三条恢复路径、常量表、注入点 |
| `docs/DECISIONS.md` | 15 分钟 | 每个关键取舍的一问一答：结论 / 理由 / 被否决的方案 / 证据 |
| `docs/TESTING.md` | 12 分钟 | 实测矩阵（注入方式 → 期望 → 实测 → 数据路径）、离线回归、E2E 自动化、已知边界 |
| `docs/DEVLOG.md` | 20 分钟 | 时间线：每一轮踩了什么坑、怎么查证、怎么修的 |
| `artifacts/serial-logs/` | 按需 | 原始串口日志，按日期 + 主题分目录 |
| `artifacts/test-results/` | 按需 | 离线测试、服务端实测、编译输出、E2E 运行日志与脚本存档 |
| `artifacts/screenshots/` | 按需 | 网页控制台截图 |

## 边界（这不是产品）

- **明文 HTTP、无鉴权**，只用于局域网实验。真实部署要上 HTTPS，且要能验证服务端身份 —— 否则"固件来源可信"只成立一半。
- **应用层验签挡不住能直接刷写固件的人**：那种量级要真 Secure Boot（efuse 锁公钥，不可逆），本工程刻意没做。
- 单板、单 PC 服务器；没有多设备并发、灰度分桶、灰度回退策略。
- 健康自检阈值是经验值（堆 20 KB / PSRAM 512 KB / WiFi 20 s / 主循环 5 次），换板换网络要按实测调。生产化路线见 `docs/DECISIONS.md` Q19。

## 与工程内文档的关系

工程目录（`D:/Arduino IDE/sketchbook/esp32_ota_lab/`）里的 `说明.md`、`过程记录.md` 是开发期现行文档；本文件夹是面向展示与复盘的整理版。两边同源：**改动以工程内为准，再同步到这里**。

包装信息：所有路径用正斜杠（PowerShell 与 arduino-cli 均接受）；代码路径以工程目录为根。
