# 架构：它怎么工作

> 读这份大约 5 分钟。代码路径以工程目录 `D:/Arduino IDE/sketchbook/esp32_ota_lab/` 为根。

## 1. 一页图

```
  浏览器（演示控制台，静态页 + fetch 轮询）
     │ 每 600 ms GET /api/state（固件表/注入/串口/设备解析/进度）
     │ 每 500 ms GET /api/logs?ss=&es=（串口增量 + 服务器事件增量）
     │ 点击 → /api/cmd?c=…  /api/select?name=…  /_test/drop|tamper|reset
     ▼
  PC 侧夹具：tools/ota_http_server.py（ThreadingHTTPServer）
     ├─ GET /firmware.bin        200 全量 / 206 Range，带 X-Firmware-SIZE / SHA256 / MD5
     ├─ /_test/drop?after&mode   断连(close) / 卡住(stall) 注入，一次性
     ├─ /_test/tamper?on&offset  下发副本异或 0xFF，持续生效
     ├─ SerialBridge             COM4 @115200 后台读线程 + 环形缓冲 + 绝对偏移
     └─ parse_progress()         串口文本 → 8 节点流水线 / 百分比 / 徽标
     │  HTTP（局域网，明文）
     ▼
  ESP32-S3：esp32_ota_lab.ino + ota_verify.h
     ├─ WiFi STA → probeServer()：Range 0-0 拿总长与摘要（在擦除之前）
     ├─ NVS 账本 otaresume ⇄ esp_ota_begin / esp_ota_resume / write / end / abort
     ├─ SHA256+MD5（流式或回读重算）→ ECDSA-P256 验签（只信内置公钥）
     ├─ esp_ota_set_boot_partition(target) → esp_restart()
     └─ 下次启动：confirmIfPending → healthBegin 四项自检 → VALID 或 rollback
```

## 2. 三层职责

| 层 | 负责 | 刻意不负责 |
|---|---|---|
| ESP32 固件 | 分片写入、两道校验 + 验签、改 otadata、切换后自检确认或回滚 | 业务逻辑、重连策略细化、看门狗调参 |
| Python 夹具 | 固件分发（Range）、故障注入、串口桥接、进度解析、网页托管 | 鉴权、HTTPS、并发设备管理 |
| 浏览器 | 一屏看全：注入状态、进度流水线、设备串口、服务器事件、一键演示 | 状态机保护（升级中仍可点别的按钮） |

## 3. 硬件与分区

| 项 | 值 |
|---|---|
| 板卡 | YD-ESP32-S3-N16R8（ESP32-S3-WROOM-1-N16R8，16 MB Flash + 8 MB Octal PSRAM） |
| 串口 | CH343P → COM4 @115200 8N1 |
| 网络 | PC 移动热点；PC 侧 <LOCAL_IP>，板子 DHCP（以串口 `[WiFi] 已连接 IP` 为准） |
| Flash 模式 | QIO / 240 MHz / 16 MB / OPI PSRAM |

分区表用 Arduino core 内置的 `app3M_fat9M_16MB.csv`（core 3.3.12 实读）：

| 名称 | 类型 | 偏移 | 大小 |
|---|---|---|---|
| nvs | data/nvs | 0x9000 | 0x5000 |
| otadata | data/ota | 0xe000 | 0x2000 |
| app0 (ota_0) | app | 0x10000 | 0x300000 |
| app1 (ota_1) | app | 0x310000 | 0x300000 |
| ffat | data/fat | 0x610000 | 0x9E0000 |
| coredump | data/coredump | 0xFF0000 | 0x10000 |

**为什么不用自定义分区表**：这张表本身就是双 app 槽，改表只会多一份维护成本。写哪个槽由 `esp_ota_get_next_update_partition(NULL)` 决定 —— 它天然返回"非当前运行"的那个槽，所以 A/B 轮流不需要在代码里记状态。

## 4. 一次成功升级的时序

| # | 设备动作 | 串口日志特征 | 网页阶段 |
|---|---|---|---|
| 1 | 收到 `u`（或网页按钮） | `==================== OTA 开始` | 开始 |
| 2 | `probeServer()`：GET + `Range: bytes=0-0`，只要 1 字节，但响应头带**整份文件**的总长与摘要 | `[OTA] 服务器声明：总长 N B，SHA256 …，MD5 …` | 开始 |
| 3 | 读 NVS 账本，与"分区 label + 总长 + SHA256 + MD5"四元组比对 | `[续传] NVS 里没有可用的下载记录` / `[续传] ✓ 指纹一致，从 N B 处继续` | 下载（未开始则仍灰） |
| 4 | 采纳则 `esp_ota_resume(target, OTA_WITH_SEQUENTIAL_WRITES, written, &h)`；否则 `esp_ota_begin(target, OTA_SIZE_UNKNOWN, &h)` | —（`esp_ota_resume` 失败会打印并退回 0） | 下载 |
| 5 | 循环：带 `Range: bytes=<written>-` 请求 → 读流 → `esp_ota_write()` → 累加摘要 → 节流打印与记账 | `[OTA] 第 k 轮：已写入 N B，请求 offset=N` → `[OTA] 进度 N/M` → `[OTA] 本轮 HTTP 206 续传` | 下载（百分比） |
| 6 | 中断则按 `kRetryDelayMs` 重试，最多 `kMaxAttempts` 轮，每轮接着写 | `[OTA] 第 k 轮中断：连接已关闭；已写 N / M B` | 下载（`中断 ×N` 徽标） |
| 7 | 摘要比对（跨重启路径改为回读分区重算） | `[校验] SHA256 匹配` / `[校验] MD5 匹配` | 哈希校验 |
| 8 | 验签：读扇区 → 回读算 digest → 比对块内公钥与内置公钥 → ECDSA 验签 | `[签名] digest 一致` → `[签名] ECDSA 验签通过` | （归入镜像校验） |
| 9 | `esp_ota_end()`：镜像结构（magic / 段 / 尾部哈希） | `[校验] esp_ota_end 通过（镜像结构合法）` | 镜像校验 |
| 10 | 可选：开了关键点暂停则倒数 15 s（留给掉电/复位测试） | `[测试] 倒计时 15 …` → `[测试] 窗口结束` | 关键点等待 |
| 11 | `esp_ota_set_boot_partition(target)` 写 otadata，并清账本 | `[OTA] 启动标志位已切到 appN，即将重启` | 切换启动（`→ appN`） |
| 12 | `esp_restart()` | `ESP-ROM:esp32s3-…` / `rst:0x…` | 重启 |
| 13 | 新固件首次启动为 `PENDING_VERIFY` → 四项自检 → 确认 | `[自检] ✓ 全部通过` → `[确认] 本镜像标记为 VALID` | 新固件确认 |

## 5. 三条失败恢复路径

| 路径 | 触发方式 | 关键机制 | 代价 |
|---|---|---|---|
| 同一次上电内断流 | 服务器 `mode=close` 掐断 / `mode=stall` 停发 / 网络抖动 | `written` 留在内存，下一轮带 `Range: bytes=<written>-`，继续用同一个 OTA 句柄顺序追加；摘要上下文也保留（喂的正是后续字节） | 无（重试间隔 2 s） |
| 跨重启 | 掉电 / RST / 设备自重启（`x<N>` 注入） | NVS 指纹账本（每 16 KB 落一次）+ `esp_ota_resume()` 不擦分区、按扇区边写边擦；下载完回读分区重算摘要 | 最多丢一个记账周期（<16 KB） |
| 新固件不健康 | 未确认的 `PENDING_VERIFY` 掉电/复位；或自检任一项失败 | bootloader 把未确认镜像判 `ABORTED` 并回退；或固件主动 `esp_ota_mark_app_invalid_rollback_and_reboot()` | 退回上一版，功能降级但不砖 |

**为什么掉电不会变砖**：全流程只有一处会改变"下次启动哪个槽"——`esp_ota_set_boot_partition()`。在它之前掉电，otadata 仍指原槽；在它之后掉电，otadata 指新槽，而新槽此时已完整校验过。

## 6. 校验顺序（这个顺序是有理由的）

```
下载完成 → ① SHA256/MD5 → ② ECDSA 验签 → ③ esp_ota_end → ④ 改 otadata → ⑤ 重启
```

| 顺序 | 检查 | 挡什么 | 为什么排在这里 |
|---|---|---|---|
| ① | SHA256 + MD5 | 传输损坏、单点篡改 | 最便宜、最常触发，先做能快速定位"是传输问题" |
| ② | ECDSA-P256（内置公钥） | 攻击者同时改固件 + 摘要 | 摘要谁都能算；放在结构校验前，签名不对就不必再花时间校验镜像 |
| ③ | `esp_ota_end()` | 镜像结构非法（magic/段/尾部哈希） | 只有前面都过才值得做；失败也说明这份镜像根本不可启动 |
| ④ | 写 otadata | 不可逆的分区切换 | 前三道全过才允许改动启动标志 |
| ⑤ | 重启 | — | 新槽已是完整镜像，掉电也不砖 |

## 7. 签名（应用层验签，不烧 efuse）

签名格式用 **IDF 官方 Secure Boot V2 签名扇区**，但**不启用 Secure Boot**（本 core 的 sdkconfig 没开，且 efuse 不可逆）。

```
[ 原始镜像 ~940 KB ]
[ 补齐到 4096 边界，补 0xFF ]     -> 例如 959744 → 962560 B
[ 4096 B 签名扇区 ]              -> 例如 962560 → 966656 B
```

签名扇区前 1216 B 是 `ets_secure_boot_sig_block_t`：

| 偏移 | 字段 | 说明 |
|---|---|---|
| 0 | magic = 0xE7 | 判定"是否有签名扇区"的唯一依据 |
| 1 | version = 0x03 | ECDSA |
| 4 | image_digest[32] | 对 `[0, 扇区起点)`（含 0xFF 补齐）的 SHA256 |
| 36 | curve_id = 2 | P-256 |
| 37 | point[64] | X ‖ Y，各 32 B，**小端** |
| 101 | signature[64] | r ‖ s，各 32 B，**小端** |

验签五步（`ota_verify.h: verifyImageSignature()`）：

1. 末尾 4096 B 的首字节必须是 `0xE7`，否则 `SIG_NO_BLOCK`（未签名）；
2. curve 必须是 2；
3. 回读分区 `[0, total-4096)` 算 SHA256，与块内 `image_digest` 比对；
4. 解析**内置**公钥（`ota_pubkey.h`，DER），把块内公钥反字节序后与之比对，不一致直接 `SIG_WRONG_KEY`；
5. 用**内置公钥**做 `mbedtls_ecdsa_verify()`。

第 4 步是整套机制的关键：块内公钥只用来"比对"，绝不参与验签。否则攻击者自带私钥签名 + 自带公钥，设备就是拿攻击者的公钥验证攻击者签的内容 —— 机制形同虚设。

> 未签名镜像默认**拒绝**。编译加 `-DOTA_ALLOW_UNSIGNED` 才放行，仅供测试。

## 8. 跨重启续传账本

命名空间 `otaresume`（`Preferences`），**分字段存**而不是整 struct blob —— 以后加字段、改结构不会把旧记录读崩。

| 键 | 类型 | 含义 |
|---|---|---|
| magic | uint32 | `0x4F544131`（`OTA1`），区分"没记录"与"记录损坏" |
| total | uint32 | 服务器声明的总长 |
| written | uint32 | 已成功写入目标分区的字节数 |
| next | uint32 | 下一分片序号（每写一笔 +1），防重放/记账核对 |
| part | string | 目标分区 label，如 `app1` |
| sha / md5 | string | 服务器声明的摘要（小写 hex） |

**采纳条件**：`part` + `total` + `sha` + `md5` 四元组全对上，才允许 `esp_ota_resume` 接着写。任一不符（服务器换了固件、分区变了、记录陈旧）→ 作废账本、从 0 开始。

**落盘时机**：每写满 `kProgressPersistBytes`（16 KB）落一次，且写在实际 flash 写入成功**之后** —— 这样掉电只会"少记"，不会"多记"（多记会导致下次从错误偏移写坏数据）。

**何时主动作废**：摘要不符、`esp_ota_end` 失败、验签失败、服务器忽略 Range（回 200 全量）、`esp_ota_resume` 失败、切槽成功后（使命已尽）。

## 9. 故障注入作用点

| 注入 | 接口 / 方式 | 作用层 | 想验证 | 一次性？ |
|---|---|---|---|---|
| 中途断连 | `/_test/drop?after=N&mode=close` | 服务器（发送循环） | 同一次上电内的 Range 续传 | ✅ 触发后自动清空 |
| 卡住不发 | `/_test/drop?after=N&mode=stall&seconds=S` | 服务器 | 设备侧 5 s 停滞超时判定 | ✅ |
| 内容篡改 | `/_test/tamper?on=1&offset=N` | 服务器（内存副本，磁盘不动） | 摘要 / 验签拦截 | ❌ 持续，直到 `on=0` |
| 掉电点 | 串口 `x<N>` 或网页「掉电 at」 | 设备（写到 N 字节自重启） | NVS 记账 + 跨重启续传 | ✅ |
| 切换前暂停 | 串口 `+` / `-`、网页开关 | 设备（15 s 窗口） | 改 otadata 前后掉电都不砖 | ✅（`+`/`-` 确定开关） |
| 换固件 | 网页下拉 / `--dir` 里换文件 | 服务器 | 指纹不符拒绝续传 | — |
| 未签名 / 错钥 | 分别签名 / 用别的私钥签 | 离线（`sign_firmware.py`） | 签名是独立一道网 | — |
| 坏固件 | `-DOTA_TEST_NEVER_CONFIRM` | 编译期 | 未确认 → ABORTED 回退 | — |
| 自检失败 | `-DOTA_TEST_HEALTH_FAIL=1..4` | 编译期 | 主动回滚 | — |

> 断连注入是**一次性**的，而且只被"真实下载请求"消费：`Range: 0-0` 探测不消费（2026-11-18 修复的正是它被探测吃掉的问题）。

## 10. 关键常量

| 常量 | 值 | 作用 |
|---|---|---|
| `kStallTimeoutMs` | 5000 | 读循环 5 s 无数据判本轮中断；同时作为 HTTP 超时 |
| `kRetryDelayMs` | 2000 | 断流后的重试间隔 |
| `kMaxAttempts` | 10 | 最多重试轮数（每轮都可续写，不是"从头再来几次"） |
| `kPauseBeforeSwitchMs` | 15000 | `p` / `+` 触发的关键点暂停窗口 |
| `kProgressPersistBytes` | 16 KB | NVS 记账周期 |
| `kTestRestartDefaultBytes` | 400000 | `x` 不带参数的默认掉电点 |
| `kHealthMinFreeHeap` | 20 KB | 自检：可用堆下限 |
| `kHealthMinFreePsram` | 512 KB | 自检：可用 PSRAM 下限 |
| `kHealthWifiTimeoutMs` | 20 s | 自检：等 WiFi 上限 |
| `kHealthLoopSamples` | 5 | 自检：主循环采样次数 |
| `CMD_MAX_LEN` / `CMD_PATTERN` | 16 / 白名单正则 | 网页能发什么指令：`usprc+-` 单字符，或 `x` + 数字（如 `x700000`）；整串锚定 |

## 11. 网页的数据通路

| 端点 | 内容 | 谁在用 |
|---|---|---|
| `GET /` | 演示页（按 mtime 缓存，改完刷新即生效） | 浏览器 |
| `GET /api/state` | 固件表 + 选中项 + 注入状态 + 串口状态 + 设备解析 + 进度结构 | 600 ms 轮询 |
| `GET /api/logs?ss=&es=` | 串口文本增量（绝对偏移）+ 服务器事件增量（自增 id） | 500 ms 轮询 |
| `GET /api/cmd?c=` | 发指令串（白名单校验） | 按钮 / 一键演示 |
| `GET /api/select?name=` | 切换当前下发的固件 | 下拉框 |
| `GET /_test/{drop,tamper,reset,state}` | 注入控制与状态 | 开关 / curl |

增量用**绝对偏移**而不是"取完清空"：网页轮询和串口读取是两条独立时间线，偏移能保证不丢不重。

`parse_progress()` 只解析**最后一次** `OTA 开始` 之后的文本，所以多轮实验不会互相污染；阶段由固定日志行驱动（改打印格式必须同步正则，见 TESTING 的回归项）。

## 12. 代码地图

| 文件 | 职责 | 关键入口 |
|---|---|---|
| `esp32_ota_lab.ino` | 固件主体：下载、续传、校验、切槽、自检 | `otaRun()`、`probeServer()`、`canAdoptRecord()`、`hashPartition()`、`confirmIfPending()`、`healthBegin()` |
| `ota_verify.h` | 签名扇区解析 + ECDSA 验签 | `verifyImageSignature()`、`sigResultText()` |
| `ota_pubkey.h` | 设备内置公钥（DER，自动生成，勿手改） | `kOtaPublicKeyDer` |
| `tools/ota_http_server.py` | 夹具：分发 / 注入 / 串口桥接 / 进度解析 / 网页托管 | `Handler._firmware()`、`SerialBridge`、`parse_progress()` |
| `tools/demo_page.html` | 演示控制台（单文件，无构建） | `pollState()`、`renderProgress()`、`preset1..5()` |
| `tools/sign_firmware.py` | 签名工具：keygen / sign / pubkey / verify | `cmd_sign()`、`cmd_verify()`、`parse_signed()` |
| `tests/*.py` | 离线回归：进度解析 13 / 验签 6 / 指令与掉电点 45 | — |
| `build.ps1` / `upload.ps1` / `monitor.ps1` | 编译 / 烧录 / 串口监视（路径写死为纯 ASCII） | — |
