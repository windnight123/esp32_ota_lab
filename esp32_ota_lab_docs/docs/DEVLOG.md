# 开发时间线

> 工程目录里的 `过程记录.md` 是逐条追加的原始记录（更细的日志引用、原始命令都在那里）；
> 本文件按时间线重整，保留每次变动的「起因 → 查证 → 改法 → 踩坑 → 证据」。
> 结论性的东西不在这里，在 `ARCHITECTURE.md` 与 `DECISIONS.md`。

---

## 2026-10-31 · 初版与四场景

**目标**：把 A/B OTA 拆成"每一步都能观察、能注入故障"的最小实验台。三条主线：断点续传、完整性校验、掉电/回滚安全。

当天完成：

1. 固件 `esp32_ota_lab.ino`：`esp_ota_*` 直接调用、Range 续传、SHA256+MD5、`PENDING_VERIFY` 回滚；
2. 夹具 `tools/ota_http_server.py` + 网页 `tools/demo_page.html`：固件分发、故障注入、串口桥接、七节点流水线；
3. 四个场景全部实测通过：断点续传 / 防篡改 / 切换前掉电 / 坏固件回滚（日志见 `artifacts/serial-logs/2026-10-31_initial/`）。

### 早期踩的六个坑（都在第一周内）

| # | 坑 | 根因 | 修法 |
|---|---|---|---|
| 8.1 | `http.header("X-Firmware-SIZE")` 永远返回空 → 打印 `总长 0 B，SHA256 (缺)` | `HTTPClient::header()` 只遍历 `_currentHeaders`，而这个数组**只有 `collectHeaders()` 会填** | GET 之前 `http.collectHeaders(kWantHeaders, 3)` |
| 8.2 | 🔴 坏固件启动后状态直接是 `VALID`，回滚永远不发生 | core 里 `bool verifyOta() { return true; }` 是 weak 默认实现，`initArduino()` 在 `setup()` 前就自动确认了 | 覆盖 `verifyRollbackLater()` 返回 true，把确认权收回 |
| 8.3 | `http.header(F("…"))` 编译失败 | `F()` 返回 `const __FlashStringHelper*`，匹配不上 `header(const char*)`，编译器改试 `header(size_t)` | 用普通字符串字面量，别用 `F()` |
| 8.4 | `for (esp_partition_subtype_t sub = …; ++sub)` 编译失败 | subtype 是枚举，不能自增 | 用 `int` 循环再 `static_cast` |
| 8.5 | 服务器起不来：`can not find __main__ module in D:/Arduino` | `Start-Process -ArgumentList` 用空格拼接，**不自动加引号**，含空格的路径被拆开 | 自己拼引号：`-ArgumentList '"<script>" --dir "<dir>" …'` |
| 8.6 | arduino-cli 在中文 build 路径下链接失败；`upload` 找不到编译产物 | xtensa 工具链不接受非 ASCII；upload 不带 `--build-path` 会回落到 `%LOCALAPPDATA%`（含中文用户名） | 数据目录 + build 路径全部写死为纯 ASCII（`D:/Arduino IDE/...`），upload 显式 `--build-path` |

---

## 2026-11-02 · 文档拆分

按工作区的文档纪律把"过程"从 `说明.md` 里拆出来，形成 `说明.md`（只写当前是什么）+ `过程记录.md`（只追加历史）。

> 后来这两份在 2026-11-26 又被整理成你正在读的这套展示版（本文件就是那次整理的产物之一）。

---

## 2026-11-08 · 跨重启续传

**起因**：原「已知限制 1」写着续传只覆盖同一次上电内的中断；重启后 `esp_ota_handle_t` 丢失、`esp_ota_begin()` 会擦整个分区，只能从 0 重来。

**三条候选路径都查了源码，不是凭印象选**：

| 方案 | 查证结果 | 结论 |
|---|---|---|
| `esp_ota_begin(partition, offset, &h)` 传大小当偏移 | `image_size != OTA_WITH_SEQUENTIAL_WRITES` 就无条件从 0 擦整个分区 | ❌ 否决 |
| 绕开 `esp_ota_*`，自己 `esp_partition_write()` | 可行，但镜像结构校验（magic/段/尾部 SHA256）要自己重写 = 重造 `esp_ota_end()` | ❌ 否决 |
| `esp_ota_resume(partition, erase_size, image_offset, &h)` | core 3.3.12 自带：不擦分区，只设 `wrote_size`；`erase_size == OTA_WITH_SEQUENTIAL_WRITES` 时按扇区边写边擦 | ✅ 采用 |

**实现要点**
- 账本存 NVS（`otaresume`），**分字段**而不是整 struct blob；
- 开 OTA 前先 `probeServer()`（`GET` + `Range: 0-0`，只回 1 字节）拿总长与摘要——**在擦除任何东西之前**判断"能不能续写"，顺序很重要；
- 四元组（分区 + 总长 + SHA256 + MD5）全对上才采纳；
- 进度每 16 KB 落一次，且写在实际 flash 写入成功**之后**（掉电只会少记、不会多记）；
- 续写路径的摘要靠**回读分区重算**（4 KB 分块）；
- 失败/拒绝路径一律 `resumeClear()`；切槽成功后也清（否则下次下同一份固件会误判"已写完"）。

**新增串口指令**：`c` 清账本；`x` / `x<N>` 装载"写到 N 字节自重启"的掉电注入。

**踩坑**

1. 当时 `/api/cmd` 一次只发一个字符，`x700000` 没法从网页发（11-08 晚些时候才放开，见下）；
2. `Out-File` 收到子表达式里的变量可能失效，报 `Could not find a part of the path`（缺 `.artifacts` 目录）→ 先 `New-Item -ItemType Directory -Force`；
3. 一次烧录后误判"固件没生效"：串口报 `未知指令「c」`，实际板上跑的还是上一轮 OTA 换上的 1.1.0-B —— **烧录后必须读版本行确认**，不能只看 `upload.ps1` 报 OK；
4. 服务器开着独占 COM4，烧录报 `PermissionError(13)`；
5. 掉电点必须**大于**篡改点、**小于**总长：A 版 940704 B 时 `x400000` 太早（还没跨过篡改点就重启了），要用 `x700000`。

**证据**：`artifacts/serial-logs/2026-11-08_crossboot/`（T1 核心场景：400955 / 934416 B，42.9%，下一分片 #403）。

---

## 2026-11-08 · 应用层签名验签

**起因**：原「已知限制」写着摘要谁都能算——攻击者若能同时改固件和摘要就绕过去了。

**为什么不用真 Secure Boot（三条路都查证）**

1. `esp_secure_boot_verify_signature()`：`libbootloader_support.a` 里**没有这个符号**（`nm` 计数 0），本 core 的 sdkconfig 没开 `CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT`；
2. ROM 的 `ets_secure_boot_verify_signature()`：头文件里被 `#if CONFIG_ESP32_REV_MIN_FULL >= 300` 包着，本工程为 0，编译期排除；
3. 真 Secure Boot：要重建整个 core 的 sdkconfig + 烧 efuse（**不可逆**，烧错报废板子）。

→ 用 mbedtls 在应用层自己验 ECDSA。`libmbedcrypto.a` 里有完整的 `mbedtls_ecdsa_verify` / `mbedtls_pk_parse_public_key`（探针：`parse_public_key rc=0 type=2 bitlen=256`）。

**为什么用 IDF 官方签名扇区格式**：与生态一致（将来升真 Secure Boot 可直接复用已签镜像）；`image_digest` 由官方 `espsecure` 算，少一个自研算错的地方。

**两个反直觉点（实测确认，别"顺手改成 0x00 / 大端"）**

1. 补齐字节是 **0xFF** 不是 0x00 —— 按 0x00 算 digest 对不上，换 0xFF 后完全吻合；
2. 公钥坐标与签名在 flash 里是**小端**，验签前逐字节反转。

### 🔴 最值钱的 bug：拿签名块里的公钥验签

第一版实现把公钥取自签名块本身，只把内置公钥解析出来却没用它。真机立刻暴露：

```
[签名] ECDSA 验签通过          <- 用攻击者自己密钥签的固件，居然通过了
[OTA] 启动标志位已切到 app0    <- 设备被刷上了"攻击者签的"固件
```

修法：验签**只信** `kOtaPublicKeyDer`；块内公钥仅用于比对（这样日志能区分"换了密钥"与"签名被改"）。复测：`⚠ 签名块里的公钥与设备内置公钥不是同一把` → 拒绝。

**教训**："验签通过"只有在"用谁的公钥验"被钉死时才有意义。凡是公钥能随数据一起传进来的验签，都等于没验。

**证据**：`artifacts/serial-logs/2026-11-08_sign/`；回归防线是 `tests/test_sign_verify.py` 里"另一把密钥签的用正确公钥验必须拒绝"。

---

## 2026-11-08 · 回滚保护：先证伪旧结论，再补真正的缺口

**起因**：用户要求解决"回滚保护只在槽首次使用时最强"，这是当时 `说明.md` 的已知限制第 5 条。

**第一步不是照着这条去"修"，而是先读源码**：

1. `esp_ota_set_boot_partition()` → `esp_rewrite_ota_data()` → `set_new_state_otadata()`；`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y` 时**固定返回 `NEW`**，与槽历史无关；
2. bootloader 收到 `NEW` → **无条件**转 `PENDING_VERIFY`；
3. `esp_ota_begin()` 还会擦掉非活跃槽的 otadata 项（该槽回 `UNDEFINED`）。

真机验证（起点让两个槽都是 `VALID`）：写入并切到 app1 后仍 `PENDING_VERIFY`，RST 后 app1 `ABORTED`、退回 app0。

**结论：旧文档那条是误判**（大概是早期踩过 `verifyOta()` 自动确认的坑，修好后文档没跟上）。

**真正的缺口在别处**：`loop()` 原来是"上电 3 秒无条件 `esp_ota_mark_app_valid_cancel_rollback()`"。3 秒只能证明"没在 3 秒内崩掉"—— 连不上 WiFi、堆被写坏、主循环卡死的固件照样被确认 `VALID` 永久留下，回滚机制再完善也用不上。

**修法**：四项自检（可用堆 ≥20 KB / 可用 PSRAM ≥512 KB / 主循环采样 ≥5 次 / WiFi 20 s 内连上），全过才确认，任一失败立即 `esp_ota_mark_app_invalid_rollback_and_reboot()`。

**为了能测这条路径**（正常固件永远通过），加编译期开关 `-DOTA_TEST_HEALTH_FAIL=1..4`。

**同轮顺手修的**：build.ps1 的 `-Version` 引号转义 —— 早期写法拼出的反斜杠-引号序列会被 arduino-cli 原样交给编译器，报 `stray backslash in program` 与 `missing terminating quote`。改用单引号拼串后，实测 `flags : -DFW_VERSION="1.1.0-B"` 编译通过。

**证据**：`artifacts/serial-logs/2026-11-08_rollback/`（H3 注入 WiFi 失败是最有价值的一条）。

---

## 2026-11-08 · `/api/cmd` 从单字符放开到指令串

**起因**：网页「⑤ 跨重启续传」写死 400000 掉电点，而签名后固件接近 960 KB —— 点下去经常还没到 400 KB 就下完了，用例失效；而 `x700000` 又因为 `/api/cmd` 只发一个字符，只能开串口工具发。

**根因两处**：服务器 `ALLOWED_CMDS = set("usprxcUSPRXC+-")` 是逐字符集合；网页 `preset5()` 写死 400000。

**改法**：白名单正则 + 长度上限（`CMD_MAX_LEN = 16`）；网页 `suggestPowerAt(size)` 按固件 40% 取点、夹在 64 KB ~ 总长-64 KB、对齐 4096，并用设备侧 `x<N>` 而不是服务器断连。

**踩了一个隐蔽的坑**：第一版用行首行尾锚点符号，结果带换行的 `x700000` 也能通过 —— Python 的 `$` 匹配"末尾或末尾换行之前"，会在串口上多送一个换行。改用 `\A … \Z` 才是真正的整串锚定。

**证据**：`artifacts/serial-logs/2026-11-08_cmd-param/`（700387 而不是 400000，证明参数真的传到了设备）；`tests/test_cmd_api.py` 45 用例。

---

## 2026-11-18 · 一次性注入被"探测请求"消费（跨工程反馈）

**来源**：ESP-IDF 移植版（`esp32_ota_lab_idf`）做断点续传实测时发现 —— 设 `drop?after=400000` 后发 `u`，设备**一轮就下完全部 991232 B**，服务器日志里也没有"注入断连"。

**最小复现**（与固件无关）：设注入 → 只发一次 `Range: bytes=0-0` 探测 → `/_test/state` 里 `drop_after` 立刻变 `null`。

**根因**：服务器对**每个**固件请求都 `take_drop()`；而 11-08 给固件加跨重启续传时新增了探测请求，探测把一次性注入消费掉了。历史日志对得上：10-31 有 `注入断连 @ 400000`，11-08 之后所有日志里再没出现。

**改法（一行）**：`drop_at = State.take_drop() if total > 1 else None`，旁边留注释写清原因与复现方式。

**教训**：一次性语义的消费点必须钉在真正使用它的路径上；加任何预检/探测请求，都要回头检查会不会偷走资源。

---

## 2026-11-26 · 文档一致性核查 + 整理成展示版

**起因**：11-18 只改了服务器一行，但 `说明.md` 停在 11-08；加上前几轮都是"代码先变、文档后补"，于是做了一次全量核对。

**核对方式**：把两份文档的每条断言，与固件、服务器、网页、脚本、测试、`firmware/` 实物、本机工具链逐一对上。

**结果**：22 条偏差，其中 3 条会直接导致"照文档操作失败"——

1. `firmware.bin` 被描述成"B 版新固件"，实际是**已签名的 1.0.0-A**（①③⑤ 演示因此版本不变）；
2. 签名流程漏了一步：`sign --dir` 只产出 `*.signed.bin`，**不覆盖** `firmware.bin`，而服务器默认下发后者 → 按文档做第一次升级就被拒；
3. 板子 IP 写死 `.66`，实测已是 `.38`（DHCP）。

其余是陈旧数字（934 KB / 37%）、内部自相矛盾（布局表缺 ⑤）、交叉引用失效、以及两处代码注释仍描述已被替换的旧逻辑。全部已修正并复验（详见工程内 `.artifacts/2026-11-26_doc-consistency/一致性核查.md`）。

**同日**：把文档整理成这套展示版 —— `README.md` + `docs/`（架构 / 取舍 / 实测 / 时间线）+ `artifacts/`（原始日志 / 测试输出 / 截图）。工程目录里的 `说明.md`、`过程记录.md` 保持原位不动，作为开发期现行文档。

---

## 2026-11-27 · 补齐硬件在环（E2E）自动化测试

**背景**：只有三套离线回归（13/6/45），上板验证全靠手动"串口发 u + 网页看进度"，结果散落在人工日志里。

**做法**：新增 `tools/ota_e2e_test.py`，只走 `ota_http_server.py` 的 HTTP API（服务器独占 COM4 并桥接），6 个场景：

| 场景 | 做法 |
|---|---|
| S1 断点续传 | `drop@400000` + `u`，断言中断/第 2 轮/五阶段/版本变 B/服务端 206 |
| S2 防篡改 | `tamper@4096` + `u`，断言摘要失败、无切槽、运行分区不变 |
| S3 未签名 | 选未签名 `1.0.0-A.bin`，断言"镜像没有签名" |
| S4 跨重启续传 | `c` → `x<N>` → `u` → 自重启 → 再 `u`，断言 `adoptedAt`/206/成功 |
| S5 坏固件回滚 | `9.9.9-noconfirm` + `u` → `r`，断言 `PENDING_VERIFY` → `ABORTED` → 退回 |
| S6 指令白名单 | 4 条拒绝 + 1 条放行 |

**第一次跑 20/7，三个根因**：

1. `secrets.h` 那次变更实际没写入（同一条程序里的 Python 脚本引号错误导致整条未执行），设备仍在连旧热点 `<YOUR_SSID>`，OTA 卡在探测；
2. 用 `device.state` 判"空闲"—— 那是分区状态（VALID/UNDEFINED），不是播放器状态；
3. 等 `result=failed` 命中了上一轮残留结果；S4 用累积文本判 `ESP-ROM` 被上一轮命中；S5 在新分区打印前读 `device.run`。

**修复后 28/0**（热点 `<YOUR_SSID>`，板子 `<LOCAL_IP>`）：S1 6/6、S2 5/5、S3 3/3、S4 5/5（`adoptedAt=385155`，掉电点 385024）、S5 4/4、S6 5/5。

**环境变化**：热点换 `<YOUR_SSID>` 后，A/B 重编并重新签名，固件池整体替换（旧池备份在工程 `.artifacts`）；测完把板子恢复成音乐播放器固件并回写 NVS 备份（音量 1、续播位置保留）。

证据：`artifacts/test-results/2026-11-27_e2e.txt`、`artifacts/test-results/ota_e2e_test.py`、`artifacts/serial-logs/2026-11-27_e2e/`。

---

## 附：时间线速查

| 日期 | 关键变化 | 留下的证据 |
|---|---|---|
| 2026-10-31 | 初版 + 网页 + 四场景实测通过 | `artifacts/serial-logs/2026-10-31_initial/`、`artifacts/serial-logs/2026-10-31_web/` |
| 2026-11-02 | 文档拆成 说明 / 过程记录 | — |
| 2026-11-08 | 跨重启续传（NVS 账本 + `esp_ota_resume`） | `artifacts/serial-logs/2026-11-08_crossboot/` |
| 2026-11-08 | 应用层 ECDSA 验签（含公钥来源 bug） | `artifacts/serial-logs/2026-11-08_sign/` |
| 2026-11-08 | 回滚保护澄清 + 健康自检取代 3 秒确认 | `artifacts/serial-logs/2026-11-08_rollback/` |
| 2026-11-08 | `/api/cmd` 指令串 + 40% 掉电点 | `artifacts/serial-logs/2026-11-08_cmd-param/` |
| 2026-11-18 | 一次性注入被探测消费（一行修复） | `artifacts/test-results/2026-11-26-server-smoke.txt`（等价回归） |
| 2026-11-26 | 文档核查 22 条修正 + 整理成展示版 | `artifacts/test-results/` 全套 |
| 2026-11-27 | E2E 自动化：6 场景 28 断言全过（热点 <YOUR_SSID>） | `artifacts/test-results/2026-11-27_e2e.txt`、`artifacts/serial-logs/2026-11-27_e2e/` |
