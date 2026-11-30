/*
 * esp32_ota_lab.ino — A/B 双分区 OTA 实验台
 *   HTTP 下载 + Range 断点续传 + SHA256/MD5 校验 + 掉电保护
 *
 * ============================ 设计目标 ============================
 * 这是一个**实验台**，不是产品程序：刻意做得最小、可控、**失败可注入**。
 * 不跑业务逻辑、不做炫酷网页；所有故障都由 PC 侧的 HTTP 服务器注入，
 * 便于反复验证以下三件事：
 *
 *   1) 断点续传  —— 下载中断后能否用 HTTP Range 接着下，而不是从头再来；
 *   2) 完整性校验 —— 固件被篡改一个字节，能否发现并**拒绝升级**；
 *   3) 掉电保护   —— 在"改写启动标志位"的前后掉电，重新上电是否仍然可用。
 *
 * ============================ 硬件与分区 ============================
 * 板：YD-ESP32-S3-N16R8（ESP32-S3-WROOM-1-N16R8，16 MB Flash + 8 MB Octal PSRAM）
 * 分区表：app3M_fat9M_16MB（**本身就是双 app 槽**，无需自定义）
 *
 *   nvs     0x9000   0x5000
 *   otadata 0xe000   0x2000     ← 启动标志位（选哪个 app 槽）
 *   app0    0x10000  0x300000    ← A 区（ota_0）
 *   app1    0x310000 0x300000    ← B 区（ota_1）
 *   ffat    0x610000 0x9E0000
 *   coredump 0xFF0000 0x10000
 *
 * 用法很直白：
 *   正在跑 A（app0） -> 下载写 B（app1） -> 校验 -> 改 otadata -> 重启进 B
 *   正在跑 B（app1） -> 下载写 A（app0） -> ……（两边轮流，天然 A/B）
 * 具体写到哪个槽由 esp_ota_get_next_update_partition() 决定，代码不写死。
 *
 * ============================ 串口指令（115200 8N1）============================
 *   u   立即开始一次 OTA
 *   s   打印状态（运行分区 / 启动分区 / 下一目标 / 版本 / 容量）
 *   p   切换「改写启动标志位前暂停 15 秒」——专门给掉电测试留窗口
 *   +   把暂停**确定性地**打开（网页演示"一键"用，避免 p 的切换歧义）
 *   -   把暂停**确定性地**关闭
 *   c   清空跨重启续传账本（下次从 0 开始）
 *   x / x<N>  装载"写到 N 字节就自重启"的掉电注入（一次性；默认 400000）
 *   r   软重启
 *
 * ============================ 测试提示 ============================
 * 🔌 掉电测试的"那一瞬间"其实是一个**区间**，不是一个点：
 *    · 在 esp_ota_set_boot_partition() 之前掉电 -> otadata 仍指向 A -> 重新上电跑 A（安全）
 *    · 在它之后、ESP.restart() 之前掉电     -> otadata 已指向 B -> 重新上电跑 B（安全）
 *    两种都不会变砖，因为 B 区此时已是**完整且校验通过**的镜像。
 *    按 'p' 后会在关键处倒数 15 秒，方便你在窗口内拔电/按 RST。
 *
 * ✅ 启动确认走"健康自检"：新固件首次启动处于 PENDING_VERIFY 时，逐项检查
 *   可用堆 / 可用 PSRAM / 主循环存活 / WiFi 连通，**全部通过才**调用
 *   esp_ota_mark_app_valid_cancel_rollback() 确认成 VALID；任一项失败立即
 *   esp_ota_mark_app_invalid_rollback_and_reboot() 主动退回另一分区。
 *   若要测"坏固件回滚"，编译时加 -DOTA_TEST_NEVER_CONFIRM：那样它永远不确认，
 *   下次复位时 bootloader 会把 PENDING_VERIFY 判为 ABORTED 并退回 A。
 *   ⚠ 前提是先覆盖 verifyRollbackLater()，否则 core 会在 setup() 之前自动确认。
 */

#include <Arduino.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <Preferences.h>  /* NVS：跨重启续传的进度账本 */
#include <esp_ota_ops.h>
#include <esp_partition.h>
#include <esp_system.h>   /* esp_reset_reason() */
#include <esp_task_wdt.h> /* enableLoopWDT / esp_task_wdt_reconfigure */
#include <mbedtls/sha256.h>
#include <mbedtls/md5.h>

#include "secrets.h" /* WIFI_SSID / WIFI_PASS */
#include "ota_verify.h" /* OTA 镜像签名验证（内置公钥 + mbedtls ECDSA） */

/* ==================== 版本 ==================== */

#ifndef FW_VERSION
#define FW_VERSION "1.0.0-A" /* 测试 B 版时用 -DFW_VERSION="1.1.0-B" 覆盖 */
#endif

/* ==================== PC 侧 OTA 服务器 ==================== */

#ifndef OTA_HOST
#define OTA_HOST "192.168.137.1" /* PC 热点的网关地址 */
#endif
#ifndef OTA_PORT
#define OTA_PORT 8081
#endif
#ifndef OTA_PATH
#define OTA_PATH "/firmware.bin"
#endif

/* ==================== 下载行为参数 ==================== */

/* 连续多久收不到数据就判定"这一轮断了"。
 * 必须小于 HTTPClient 的读超时（下面设成同值），否则会先被库判死。 */
static const uint32_t kStallTimeoutMs = 5000;

/* 连接建立失败 / 中途断掉时，隔多久再试 */
static const uint32_t kRetryDelayMs = 2000;

/* 最多重试几轮（每轮都可能用 Range 续传，所以不是"从头再来几次"） */
static const uint8_t kMaxAttempts = 10;

/* 串口指令 'p' 触发的掉电测试暂停时长 */
static const uint32_t kPauseBeforeSwitchMs = 15000;

/* ==================== 跨重启续传（NVS 账本） ==================== */

/*
 * 一次上电内的续传靠内存里的 `written` 就够了，但**重启后内存全没了**，
 * 而 esp_ota_begin() 一定会把整个目标分区擦掉 —— 所以重启后再走 begin
 * 就只能从 0 重来。
 *
 * 跨重启续传要解决两件事：
 *   1) 重启后知道"已经写进去多少字节、写的是哪一份固件" -> 存 NVS；
 *   2) 能在不擦分区的前提下从那个偏移接着写 -> esp_ota_resume()。
 *
 * NVS 里记的是一份"指纹"，不是随便一个数字：只有**目标分区 + 总长 +
 * SHA256 + MD5 全都对得上**才允许续写。否则（服务器换了固件 / 分区变了 /
 * 记录是上一次实验留下的）就把记录作废、从 0 开始。这样即使 NVS 里躺着
 * 一条陈旧记录，也不会把两份不同固件拼进同一个分区。
 *
 * 分片序号 next 是防重放的加固：它是"下一笔该写在哪个偏移"，
 * 每写一笔就 +1。续写时若目标分区里那块数据的序号与记录不符，说明
 * 记账错位（例如同一份固件被写入两次、中途被外部改过），此时不敢续写，
 * 保守地从 0 重来。
 */
static const char *kNvsNamespace = "otaresume";
static const uint32_t kResumeMagic = 0x4F544131u; /* 'OTA1'：区分"没记录"与"记录损坏" */

struct ResumeRecord {
  uint32_t magic;      /* 固定魔数，识别记录是否有效 */
  uint32_t total;      /* 固件总长（服务器 X-Firmware-SIZE） */
  uint32_t written;    /* 已写入目标分区的字节数 */
  uint32_t nextChunk;  /* 下一笔写入的分片序号（防重放记账） */
  char partLabel[17];  /* 目标分区 label，如 "app1" */
  char sha[65];        /* 服务器声明的 SHA256（小写 hex） */
  char md5[33];        /* 服务器声明的 MD5（小写 hex） */
};

/* 每写满这么多字节就把进度落到 NVS 一次。
 * 太小会疯狂写 flash（寿命与耗时都吃不消），太大则掉电丢失的进度多。
 * 16 KB 是折中：一次 966656 B（约 944 KiB）的下载约写 59 次账本。 */
static const uint32_t kProgressPersistBytes = 16 * 1024;

/* 掉电测试的"中途"：写到这么多字节后主动重启，用来复现"下载中断电"。
 * 由串口指令 'x' 在运行期**一次性**装载（见 handleSerial），
 * 触发后自动清零，不会影响下一次正常升级。
 * 保留编译期默认值，便于批量回归时固定参数。 */
#ifndef OTA_TEST_RESUME_AFTER
#define OTA_TEST_RESUME_AFTER 0u /* 0 = 关闭该测试 */
#endif

/* 运行期的"下一笔写到这么多字节就自重启"，0 表示不启用 */
static size_t gTestRestartAt = 0;

/* 'x' 指令装载的默认掉电点：400 KB，与网页一键演示的断连点一致，
 * 便于对照"同一次上电内续传"与"跨重启续传" */
static const size_t kTestRestartDefaultBytes = 400000;

static ResumeRecord gResume {};      /* 本次运行用的账本（可能是恢复来的） */
static bool gResumeLoaded = false;   /* NVS 里是否确实读过记录 */
static bool gResumeAdopted = false;  /* 本次运行是否真的接着上次写（而非从 0 开） */

/* ==================== 板级 ==================== */

static const uint8_t kRgbPin = 48; /* 板载 WS2812 */

/* ==================== 运行状态 ==================== */

static bool gPauseBeforeSwitch = false; /* 'p' 切换 */
static bool gNeedConfirm = false;        /* 本镜像处于 PENDING_VERIFY，待确认 */
static uint32_t gBootMs = 0;

/* ==================== 小工具 ==================== */

static void led(uint8_t r, uint8_t g, uint8_t b) {
  rgbLedWrite(kRgbPin, r, g, b);
}

static String hexOf(const uint8_t *d, size_t n) {
  static const char *kHex = "0123456789abcdef";
  String s;
  s.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) {
    s += kHex[(d[i] >> 4) & 0x0F];
    s += kHex[d[i] & 0x0F];
  }
  return s;
}

/* ==================== 续传账本：NVS 读写 ==================== */

/*
 * 用 Preferences（NVS 的 Arduino 封装）分字段存，而不是把整个 struct 当
 * 一个 blob 存：这样即使以后加字段、改结构，旧记录也不会把新代码读崩 ——
 * 缺的字段取默认值，magic/摘要对不上自然就走"从 0 开始"。
 */
static void resumeClear(void) {
  Preferences p;
  if (!p.begin(kNvsNamespace, false)) {
    return;
  }
  p.remove("magic"); /* 只清魔数即可让整份记录失效 */
  p.remove("total");
  p.remove("written");
  p.remove("next");
  p.remove("part");
  p.remove("sha");
  p.remove("md5");
  p.end();
  gResume = ResumeRecord {};
  gResumeAdopted = false;
}

static bool resumeLoad(ResumeRecord *out) {
  Preferences p;
  if (!p.begin(kNvsNamespace, true)) {
    return false;
  }
  ResumeRecord r {};
  r.magic = p.getUInt("magic", 0);
  r.total = p.getUInt("total", 0);
  r.written = p.getUInt("written", 0);
  r.nextChunk = p.getUInt("next", 0);
  String part = p.getString("part", "");
  String sha = p.getString("sha", "");
  String md5 = p.getString("md5", "");
  p.end();

  snprintf(r.partLabel, sizeof(r.partLabel), "%s", part.c_str());
  snprintf(r.sha, sizeof(r.sha), "%s", sha.c_str());
  snprintf(r.md5, sizeof(r.md5), "%s", md5.c_str());

  if (r.magic != kResumeMagic) {
    return false;
  }
  /* 基本自洽性：写过的字节数不可能超过总长，也不可能为 0 */
  if (r.total == 0 || r.written == 0 || r.written > r.total) {
    return false;
  }
  *out = r;
  return true;
}

static void resumePersist(const ResumeRecord &r) {
  Preferences p;
  if (!p.begin(kNvsNamespace, false)) {
    return;
  }
  p.putUInt("magic", kResumeMagic);
  p.putUInt("total", r.total);
  p.putUInt("written", r.written);
  p.putUInt("next", r.nextChunk);
  p.putString("part", r.partLabel);
  p.putString("sha", r.sha);
  p.putString("md5", r.md5);
  p.end();
}

/* 打印账本当前内容（'s' 状态命令与测试都用得上） */
static void resumePrint(const char *tag) {
  Serial.printf("[续传] %s：分区 %s，已写 %u / %u B（%.1f%%），下一分片 #%u\n", tag,
                gResume.partLabel[0] ? gResume.partLabel : "（无）",
                static_cast<unsigned>(gResume.written),
                static_cast<unsigned>(gResume.total),
                gResume.total ? (100.0f * static_cast<float>(gResume.written) /
                                 static_cast<float>(gResume.total))
                              : 0.0f,
                static_cast<unsigned>(gResume.nextChunk));
}

/* ==================== 分区信息 ==================== */

static const char *otaStateText(esp_ota_img_states_t st) {
  switch (st) {
    case ESP_OTA_IMG_NEW:            return "NEW";
    case ESP_OTA_IMG_PENDING_VERIFY: return "PENDING_VERIFY";
    case ESP_OTA_IMG_VALID:          return "VALID";
    case ESP_OTA_IMG_INVALID:        return "INVALID";
    case ESP_OTA_IMG_ABORTED:        return "ABORTED";
    case ESP_OTA_IMG_UNDEFINED:      return "UNDEFINED";
    default:                         return "?";
  }
}

static const char *partitionStateText(const esp_partition_t *p) {
  if (p == nullptr) {
    return "?";
  }
  esp_ota_img_states_t st {};
  if (esp_ota_get_state_partition(p, &st) != ESP_OK) {
    return "?";
  }
  return otaStateText(st);
}

static void printPartitions(void) {
  const esp_partition_t *run = esp_ota_get_running_partition();
  const esp_partition_t *boot = esp_ota_get_boot_partition();
  const esp_partition_t *next = esp_ota_get_next_update_partition(NULL);

  Serial.printf("[分区] 运行 %s @0x%06X  状态 %s\n",
                run ? run->label : "?",
                run ? static_cast<unsigned>(run->address) : 0u,
                partitionStateText(run));
  Serial.printf("[分区] 启动 %s   下一目标 %s\n", boot ? boot->label : "?",
                next ? next->label : "（无）");
  if (next) {
    Serial.printf("[分区] 目标尺寸 %u B，当前固件 %u B\n",
                  static_cast<unsigned>(next->size),
                  static_cast<unsigned>(ESP.getSketchSize()));
  }

  /* 两个 app 槽的状态都列出来：回滚测试要看坏槽是否被 bootloader 标成 ABORTED。
   * 注意 subtype 是枚举，C++ 里不能直接 ++，用 int 循环再强转。 */
  for (int sub = static_cast<int>(ESP_PARTITION_SUBTYPE_APP_OTA_MIN);
       sub <= static_cast<int>(ESP_PARTITION_SUBTYPE_APP_OTA_MAX); ++sub) {
    const esp_partition_t *p = esp_partition_find_first(
        ESP_PARTITION_TYPE_APP, static_cast<esp_partition_subtype_t>(sub), NULL);
    if (p == nullptr) {
      continue;
    }
    Serial.printf("[分区]   槽 %-5s @0x%06X %u B  状态 %s\n", p->label,
                  static_cast<unsigned>(p->address),
                  static_cast<unsigned>(p->size), partitionStateText(p));
  }
}

static void printStatus(void) {
  Serial.println(F("--------------------------------------------------"));
  Serial.printf("[状态] 版本 %s\n", FW_VERSION);
  Serial.printf("[状态] 运行 %u s，空闲堆 %u B，空闲 PSRAM %u B\n",
                static_cast<unsigned>(millis() / 1000u),
                static_cast<unsigned>(ESP.getFreeHeap()),
                static_cast<unsigned>(ESP.getFreePsram()));
  Serial.printf("[状态] WiFi %s  IP %s\n",
                (WiFi.status() == WL_CONNECTED) ? "已连接" : "未连接",
                WiFi.localIP().toString().c_str());
  Serial.printf("[状态] 卫星 %s:%d%s\n", OTA_HOST, OTA_PORT, OTA_PATH);
  Serial.printf("[状态] 关键点暂停：%s\n",
                gPauseBeforeSwitch ? "已开启（切换前停 15 秒）" : "已关闭");
  /* 续传账本：重启后为什么能接着下、或者为什么这次没接着下，全看这里 */
  if (gResumeLoaded) {
    resumePrint(gResumeAdopted ? "账本（本次已采纳续写）" : "账本（存在但未采纳）");
  } else {
    Serial.println(F("[续传] 账本：无（下次将从 0 开始）"));
  }
  printPartitions();
  Serial.println(F("--------------------------------------------------"));
}

/* ==================== WiFi ==================== */

static bool waitForWifi(uint32_t timeoutMs) {
  if (WiFi.status() == WL_CONNECTED) {
    return true;
  }
  Serial.printf("[WiFi] 等待连接 %s ...\n", WIFI_SSID);
  const uint32_t t0 = millis();
  while (millis() - t0 < timeoutMs) {
    if (WiFi.status() == WL_CONNECTED) {
      Serial.printf("[WiFi] 已连接 IP %s RSSI %d\n",
                    WiFi.localIP().toString().c_str(),
                    static_cast<int>(WiFi.RSSI()));
      return true;
    }
    delay(200);
    feedLoopWDT(); /* 等待期间也要喂狗 */
  }
  Serial.println(F("[WiFi] 等待超时"));
  return false;
}

/* ==================== OTA 主体 ==================== */

/*
 * 回读分区、重算整份镜像的 SHA256 + MD5。
 *
 * 只在"跨重启续写"路径用得到：那种情况下内存里的摘要上下文已经随重启丢失，
 * 只能以 flash 上的实际内容为准。这里不假设镜像长度，按调用方给的 len 读，
 * 用 4 KB 小缓冲分块喂摘要，避免额外占用大块 RAM。
 */
static bool hashPartition(const esp_partition_t *part, size_t len, uint8_t *shaDig,
                          uint8_t *md5Dig) {
  mbedtls_sha256_context sha;
  mbedtls_md5_context md5;
  mbedtls_sha256_init(&sha);
  mbedtls_md5_init(&md5);
  mbedtls_sha256_starts(&sha, 0);
  mbedtls_md5_starts(&md5);

  static uint8_t rbuf[4096];
  size_t off = 0;
  while (off < len) {
    size_t take = len - off;
    if (take > sizeof(rbuf)) {
      take = sizeof(rbuf);
    }
    const esp_err_t e = esp_partition_read(part, off, rbuf, take);
    if (e != ESP_OK) {
      Serial.printf("[校验] 回读失败 off=%u err=%d\n", static_cast<unsigned>(off),
                    static_cast<int>(e));
      mbedtls_sha256_free(&sha);
      mbedtls_md5_free(&md5);
      return false;
    }
    mbedtls_sha256_update(&sha, rbuf, take);
    mbedtls_md5_update(&md5, rbuf, take);
    off += take;
    feedLoopWDT();
  }

  mbedtls_sha256_finish(&sha, shaDig);
  mbedtls_md5_finish(&md5, md5Dig);
  mbedtls_sha256_free(&sha);
  mbedtls_md5_free(&md5);
  return true;
}


/*
 * 探测服务器：只要 1 个字节，目的是拿到三样东西 ——
 * 固件总长、SHA256、MD5。这三样既是"何时下完"的依据，也是"这次能不能
 * 接着上次续写"的判据。
 *
 * 用 `Range: bytes=0-0` 而不是 HEAD：服务器是本工程自己的夹具，
 * 它按 Range 回 206 并**在响应头里带上完整文件**的摘要（不是分片的），
 * 而在实现上只发送 1 字节正文。这样代价比 HEAD 还小，语义却和正常下载一致。
 *
 * 返回 false 表示拿不到可用的元信息 —— 此时绝不能贸然擦除分区。
 */
static bool probeServer(size_t *expected, String *wantSha, String *wantMd5) {
  if (!waitForWifi(20000)) {
    Serial.println(F("[OTA] 探测服务器失败：WiFi 不可用"));
    return false;
  }

  WiFiClient client;
  HTTPClient http;
  http.setTimeout(kStallTimeoutMs);
  http.setReuse(false);

  const String url = String("http://") + OTA_HOST + ":" + OTA_PORT + OTA_PATH;
  if (!http.begin(client, url)) {
    Serial.println(F("[OTA] 探测失败：http.begin 失败（URL/连接池问题）"));
    return false;
  }

  static const char *kWantHeaders[] = {"X-Firmware-SIZE", "X-Firmware-SHA256",
                                       "X-Firmware-MD5"};
  http.collectHeaders(kWantHeaders, 3);
  http.addHeader(F("Range"), "bytes=0-0");

  const int code = http.GET();
  if (code != 200 && code != 206) {
    Serial.printf("[OTA] 探测失败：HTTP %d（服务器没起 / 端口不对？）\n", code);
    http.end();
    return false;
  }

  const String sz = http.header("X-Firmware-SIZE");
  *expected = static_cast<size_t>(sz.toInt());
  *wantSha = http.header("X-Firmware-SHA256");
  *wantMd5 = http.header("X-Firmware-MD5");
  http.end();

  Serial.printf("[OTA] 服务器声明：总长 %u B，SHA256 %s，MD5 %s\n",
                static_cast<unsigned>(*expected),
                wantSha->length() ? wantSha->c_str() : "(缺)",
                wantMd5->length() ? wantMd5->c_str() : "(缺)");

  if (*expected == 0) {
    Serial.println(F("[OTA] 服务器没给 X-Firmware-SIZE，无法判断何时结束"));
    return false;
  }
  if (wantSha->length() != 64 && wantMd5->length() != 32) {
    Serial.println(F("[OTA] 服务器没给可用的摘要，拒绝在无法校验的情况下升级"));
    return false;
  }
  return true;
}

/* 账本能否采纳：分区 label + 总长 + 摘要 全对上才允许续写。
 * 任一项不符 -> 这份记录对不上"这次要下的固件"，宁可重下。 */
static bool canAdoptRecord(const ResumeRecord &r, const esp_partition_t *target,
                           size_t expected, const String &wantSha,
                           const String &wantMd5) {
  if (strcmp(r.partLabel, target->label) != 0) {
    Serial.printf("[续传]   分区不符：记录 %s ≠ 目标 %s\n", r.partLabel,
                  target->label);
    return false;
  }
  if (r.total != expected) {
    Serial.printf("[续传]   总长不符：记录 %u ≠ 服务器 %u\n",
                  static_cast<unsigned>(r.total),
                  static_cast<unsigned>(expected));
    return false;
  }
  if (!wantSha.equalsIgnoreCase(r.sha)) {
    Serial.println(F("[续传]   SHA256 不符（服务器换了固件）"));
    return false;
  }
  if (!wantMd5.equalsIgnoreCase(r.md5)) {
    Serial.println(F("[续传]   MD5 不符（服务器换了固件）"));
    return false;
  }
  return true;
}


/*
 * 下载并写入备用分区。
 *
 * 续传分两层：
 *
 *   ① **同一次上电内**：`written` 是已写入目标分区的字节数。本轮中断后，
 *      下一轮带 `Range: bytes=<written>-` 去要剩下的部分，继续用同一个
 *      esp_ota_handle_t 追加写 —— esp_ota_write() 是顺序写，"写到哪就是哪"。
 *
 *   ② **跨重启**：重启后内存全丢，而 esp_ota_begin() 会擦掉整个分区，
 *      所以重启后必须走另一条路 —— 用 esp_ota_resume(分区, 擦除模式,
 *      已写偏移, &handle) 拿句柄：它**不擦分区**，只从给定偏移继续写，
 *      写之前按扇区擦除即将覆盖的范围（erase_size 传
 *      OTA_WITH_SEQUENTIAL_WRITES 即"边写边擦"）。
 *      续写位置来自 NVS 账本，且必须与服务器声明的固件指纹一致才采纳。
 *
 * 两种情况的摘要问题：SHA256/MD5 是**顺序**吃字节的，跨重启后上下文没了。
 * 因此续写路径不靠"接着算摘要"，而是写完整个镜像后**回读分区重新算**
 * （见 verifyResumed）—— 这样摘要覆盖的仍然是完整镜像，结论同样可靠。
 */
static bool otaRun(void) {
  Serial.println(F("==================== OTA 开始 ===================="));
  led(0, 0, 32); /* 蓝：进行中 */

  const esp_partition_t *target = esp_ota_get_next_update_partition(NULL);
  if (target == nullptr) {
    Serial.println(F("[OTA] 找不到可写入的备用 app 分区（分区表没 A/B 两个槽？）"));
    led(32, 0, 0);
    return false;
  }

  Serial.printf("[OTA] 目标分区 %s @0x%06X，容量 %u B\n", target->label,
                static_cast<unsigned>(target->address),
                static_cast<unsigned>(target->size));

  /* ---------- 探测服务器：拿到总长与摘要，用于判断能否续写 ---------- */

  /*
   * 为什么先探一次再决定 begin 还是 resume：
   * 续写的前提是"服务器这次发的是同一份固件"。只有先拿到 X-Firmware-SIZE /
   * SHA256 / MD5，才能和 NVS 账本比对。这里用 GET + Range: bytes=0-0
   * 只要 1 个字节（服务器回 206），代价极小，却能在**擦除分区之前**
   * 就做出"续写还是重来"的决定 —— 顺序很重要，擦错了就回不去了。
   */
  size_t expected = 0;
  String wantSha;
  String wantMd5;
  if (!probeServer(&expected, &wantSha, &wantMd5)) {
    led(32, 0, 0);
    return false;
  }

  /* ---------- 决定：接着上次写，还是从 0 开始 ---------- */

  size_t written = 0;
  bool resumedFromNvs = false;

  ResumeRecord rec {};
  if (resumeLoad(&rec)) {
    gResume = rec;
    gResumeLoaded = true;
    Serial.println(F("[续传] NVS 里有上次的下载记录："));
    resumePrint("记录");
    if (canAdoptRecord(rec, target, expected, wantSha, wantMd5)) {
      written = rec.written;
      resumedFromNvs = true;
      gResumeAdopted = true;
      Serial.printf("[续传] ✓ 指纹一致，从 %u B 处继续（不擦分区，esp_ota_resume）\n",
                    static_cast<unsigned>(written));
    } else {
      Serial.println(F("[续传] ✗ 记录与本次固件/分区不匹配，作废，从 0 开始"));
      resumeClear();
      gResumeLoaded = false;
    }
  } else {
    Serial.println(F("[续传] NVS 里没有可用的下载记录，从 0 开始"));
  }

  /* ---------- 建立 OTA 句柄 ---------- */

  esp_ota_handle_t handle = 0;
  esp_err_t err;
  if (resumedFromNvs) {
    /*
     * erase_size 传 OTA_WITH_SEQUENTIAL_WRITES = "边写边擦"：
     * esp_ota_write() 每写一笔，只擦除即将覆盖的那几个扇区。
     * 这样既保留了 offset 之前已写好的数据，又不会一次性擦掉 3 MB。
     */
    err = esp_ota_resume(target, OTA_WITH_SEQUENTIAL_WRITES, written, &handle);
    if (err != ESP_OK) {
      Serial.printf("[续传] esp_ota_resume 失败: %d -> 退回从 0 重来\n",
                    static_cast<int>(err));
      resumeClear();
      gResumeLoaded = false;
      gResumeAdopted = false;
      written = 0;
      resumedFromNvs = false;
    }
  }
  if (!resumedFromNvs) {
    err = esp_ota_begin(target, OTA_SIZE_UNKNOWN, &handle);
    if (err != ESP_OK) {
      /* 常见原因：当前分区是 PENDING_VERIFY（还没确认）。
       * IDF 规定下载新固件前必须先确认当前 app。 */
      Serial.printf("[OTA] esp_ota_begin 失败: %d（当前分区是否仍待确认？）\n",
                    static_cast<int>(err));
      led(32, 0, 0);
      return false;
    }
  }

  /* 账本初始化：无论续写还是重来，都写成"这一份固件"的指纹。
   * nextChunk 从恢复值继续，保证分片序号单调递增。 */
  const ResumeRecord prev = gResume;
  gResume = ResumeRecord {};
  gResume.magic = kResumeMagic;
  gResume.total = static_cast<uint32_t>(expected);
  gResume.written = static_cast<uint32_t>(written);
  gResume.nextChunk = resumedFromNvs ? prev.nextChunk : 0;
  snprintf(gResume.partLabel, sizeof(gResume.partLabel), "%s", target->label);
  snprintf(gResume.sha, sizeof(gResume.sha), "%s", wantSha.c_str());
  snprintf(gResume.md5, sizeof(gResume.md5), "%s", wantMd5.c_str());
  resumePersist(gResume);

  mbedtls_sha256_context sha;
  mbedtls_md5_context md5;
  mbedtls_sha256_init(&sha);
  mbedtls_md5_init(&md5);
  mbedtls_sha256_starts(&sha, 0); /* 0 = SHA-256（非 SHA-224） */
  mbedtls_md5_starts(&md5);

  bool success = false;
  uint8_t attempt = 0;

  /* 续写路径的摘要上下文是空的（跨重启丢了），这里先标记出来：
   * 等下载写完后靠回读分区重算，而不是用这个半截 ctx 的结果。 */
  const bool needRehash = resumedFromNvs;

  /* 下载进度打印的节流：每 400 ms 或每 64 KB 打一次。
   * 网页的进度条靠这些行实时推进；不打印的话只能在 0% 与 100% 之间跳。 */
  uint32_t lastProgMs = 0;
  size_t lastProgBytes = written;
  uint32_t lastPersistWritten = static_cast<uint32_t>(written);

  static uint8_t buf[1024];

  while (attempt < kMaxAttempts) {
    ++attempt;

    if (!waitForWifi(20000)) {
      Serial.printf("[OTA] 第 %u 轮：WiFi 不可用，%u ms 后重试\n",
                    static_cast<unsigned>(attempt),
                    static_cast<unsigned>(kRetryDelayMs));
      delay(kRetryDelayMs);
      feedLoopWDT();
      continue;
    }

    Serial.printf("[OTA] 第 %u 轮：已写入 %u B，请求 offset=%u\n",
                  static_cast<unsigned>(attempt), static_cast<unsigned>(written),
                  static_cast<unsigned>(written));

    WiFiClient client;
    HTTPClient http;
    http.setTimeout(kStallTimeoutMs);
    http.setReuse(false); /* 每轮独立连接，断开后状态干净 */

    const String url = String("http://") + OTA_HOST + ":" + OTA_PORT + OTA_PATH;
    if (!http.begin(client, url)) {
      Serial.println(F("[OTA] http.begin 失败（URL/连接池问题）"));
      delay(kRetryDelayMs);
      continue;
    }

    if (written > 0) {
      char rng[48];
      snprintf(rng, sizeof(rng), "bytes=%u-", static_cast<unsigned>(written));
      http.addHeader(F("Range"), rng);
    }

    /* ⚠ 必须先声明要收集哪些响应头，否则 HTTPClient::header() 永远返回空！
     * 它内部只是遍历 _currentHeaders，而这个数组只有 collectHeaders() 会填。 */
    static const char *kWantHeaders[] = {"X-Firmware-SIZE", "X-Firmware-SHA256",
                                         "X-Firmware-MD5"};
    http.collectHeaders(kWantHeaders, 3);

    const int code = http.GET();
    if (code <= 0) {
      Serial.printf("[OTA] 第 %u 轮：GET 失败 code=%d（断网/服务器没起？）\n",
                    static_cast<unsigned>(attempt), code);
      http.end();
      delay(kRetryDelayMs);
      feedLoopWDT();
      continue;
    }

    /* 服务器若不支持 Range，对带 Range 的请求仍回 200 + 全量，
     * 这时继续写会把文件重复追加 -> 必须从头重来。
     * 注意：重来意味着**整区擦除**，所以 NVS 账本也要一并作废。 */
    if (written > 0 && code == 200) {
      Serial.println(F("[OTA] 服务器忽略了 Range（回了 200 全量）。"
                       "为免数据重复，本轮放弃并从 0 重来。"));
      esp_ota_abort(handle);
      http.end();
      resumeClear();
      /* 重新开一个干净的 OTA 句柄 */
      err = esp_ota_begin(target, OTA_SIZE_UNKNOWN, &handle);
      if (err != ESP_OK) {
        Serial.printf("[OTA] 重新 esp_ota_begin 失败: %d\n", static_cast<int>(err));
        break;
      }
      written = 0;
      gResumeAdopted = false;
      lastProgBytes = 0;
      lastPersistWritten = 0;
      gResume.written = 0;
      gResume.nextChunk = 0;
      resumePersist(gResume);
      mbedtls_sha256_starts(&sha, 0);
      mbedtls_md5_starts(&md5);
      delay(kRetryDelayMs);
      continue;
    }

    if (code != 200 && code != 206) {
      Serial.printf("[OTA] 第 %u 轮：HTTP 状态 %d，不是 200/206\n",
                    static_cast<unsigned>(attempt), code);
      http.end();
      delay(kRetryDelayMs);
      continue;
    }

    /* 明确标出本轮是"全量"还是"续传"，网页据此显示"Range 续传"徽标。
     * 跨重启续写时，第 1 轮本身就是 206 —— 这是"进程重启后接着下"的直接证据。 */
    Serial.printf("[OTA] 本轮 HTTP %d %s\n", code,
                  (code == 206) ? "续传" : "全量");

    if (written >= expected) {
      success = true;
      http.end();
      break;
    }

    NetworkClient *stream = http.getStreamPtr();
    if (stream == nullptr) {
      Serial.println(F("[OTA] 拿不到数据流"));
      http.end();
      delay(kRetryDelayMs);
      continue;
    }

    uint32_t lastDataMs = millis();
    bool roundEnded = false;
    const char *roundWhy = "";

    while (true) {
      const int avail = stream->available();
      if (avail > 0) {
        const int n = stream->readBytes(buf, (avail > (int)sizeof(buf))
                                                 ? sizeof(buf)
                                                 : static_cast<size_t>(avail));
        if (n <= 0) {
          roundEnded = true;
          roundWhy = "读返回 0";
          break;
        }

        /* 超出声明长度就截断（防止服务器多给） */
        size_t take = static_cast<size_t>(n);
        if (written + take > expected) {
          take = expected - written;
        }

        if (take > 0) {
          err = esp_ota_write(handle, buf, take);
          if (err != ESP_OK) {
            Serial.printf("[OTA] esp_ota_write 失败: %d\n", static_cast<int>(err));
            esp_ota_abort(handle);
            http.end();
            led(32, 0, 0);
            return false;
          }
          mbedtls_sha256_update(&sha, buf, take);
          mbedtls_md5_update(&md5, buf, take);
          written += take;
          ++gResume.nextChunk; /* 分片序号：每落一笔 +1，写进 NVS 便于核对 */
          lastDataMs = millis();

          /* 进度行（节流）。格式固定，便于网页端解析。 */
          if (millis() - lastProgMs >= 400u ||
              written - lastProgBytes >= 65536u) {
            lastProgMs = millis();
            lastProgBytes = written;
            Serial.printf("[OTA] 进度 %u/%u\n", static_cast<unsigned>(written),
                          static_cast<unsigned>(expected));
          }

          /* 进度账本（节流）：每 kProgressPersistBytes 落一次 NVS。
           * 这是"掉电后还能知道写到哪"的唯一依据，所以必须写在实际
           * 写入 flash 成功之后 —— 先记账再写，掉电就会记多。 */
          if (written - lastPersistWritten >= kProgressPersistBytes) {
            lastPersistWritten = static_cast<uint32_t>(written);
            gResume.written = static_cast<uint32_t>(written);
            resumePersist(gResume);
          }

          /* 掉电注入点：模拟"下载到一半断电"。
           * 运行期由串口指令 'x' 装载（见 handleSerial），编译期默认值兜底。
           * 必须**先**把账本落盘，再重启 —— 真实掉电未必来得及写 NVS，
           * 这一点在文档里作为已知限制写明。 */
          const size_t restartAt =
              gTestRestartAt ? gTestRestartAt : static_cast<size_t>(OTA_TEST_RESUME_AFTER);
          if (restartAt > 0 && written >= restartAt) {
            gResume.written = static_cast<uint32_t>(written);
            resumePersist(gResume);
            gTestRestartAt = 0; /* 一次性：触发后自动解除 */
            Serial.printf("[测试] 已在 %u B 处落盘账本，现在主动重启（模拟掉电）\n",
                          static_cast<unsigned>(written));
            Serial.flush();
            http.end();
            esp_ota_abort(handle); /* 释放句柄，模拟进程消失 */
            delay(300);
            esp_restart();
          }
        }

        if (written >= expected) {
          success = true;
          break;
        }
        feedLoopWDT(); /* 边下边喂狗，别被自己的看门狗打断 */
        continue;
      }

      /* 没数据可读：区分"对端关闭"与"卡住不动" */
      if (!http.connected()) {
        roundEnded = true;
        roundWhy = "连接已关闭";
        break;
      }
      if (millis() - lastDataMs > kStallTimeoutMs) {
        roundEnded = true;
        roundWhy = "超时（对端不再发数据）";
        break;
      }
      delay(10);
      feedLoopWDT();
    }

    http.end();

    if (success) {
      break;
    }

    Serial.printf("[OTA] 第 %u 轮中断：%s；已写 %u / %u B（差 %u）\n",
                  static_cast<unsigned>(attempt), roundWhy,
                  static_cast<unsigned>(written), static_cast<unsigned>(expected),
                  static_cast<unsigned>(expected - written));

    if (!roundEnded && written < expected) {
      Serial.println(F("[OTA] 非预期中断"));
      break;
    }
    delay(kRetryDelayMs);
  }

  /* ---------- 收尾 ---------- */

  if (!success || written != expected) {
    Serial.printf("[OTA] 失败：%u / %u B，重试 %u 轮已用尽。放弃，不切换分区。\n",
                  static_cast<unsigned>(written), static_cast<unsigned>(expected),
                  static_cast<unsigned>(attempt));
    esp_ota_abort(handle);
    mbedtls_sha256_free(&sha);
    mbedtls_md5_free(&md5);
    /* 账本保留：这次没下完不代表数据没用 —— 下次上电仍可从 written 续写。
     * 只有"内容被判定为坏"（摘要不符 / 镜像非法 / 明确重下）时才作废。 */
    gResume.written = static_cast<uint32_t>(written);
    resumePersist(gResume);
    led(32, 0, 0);
    return false;
  }

  Serial.printf("[OTA] 下载完成：%u B，共 %u 轮\n", static_cast<unsigned>(written),
                static_cast<unsigned>(attempt));

  /* ---------- ① 校验摘要（在 esp_ota_end 之前，便于区分是哪一道拦住的）----------
   *
   * 两条路径：
   *   • 纯内存路径（本次上电内下完）：摘要上下文一路喂下来，直接 finish 即可；
   *   • 跨重启续写路径：上下文在重启时丢了，改由**回读目标分区**重算整份镜像
   *     的摘要。回读慢一些（约 940 KB 级，几十毫秒级），但结论与流式计算等价 ——
   *     而且它校验的正是"真正躺在 flash 里的字节"，比内存副本更有说服力。
   */
  String gotSha;
  String gotMd5;

  if (needRehash) {
    uint8_t shaDig[32] = {};
    uint8_t md5Dig[16] = {};
    if (!hashPartition(target, written, shaDig, md5Dig)) {
      Serial.println(F("[校验] 回读目标分区失败，无法校验"));
      esp_ota_abort(handle);
      mbedtls_sha256_free(&sha);
      mbedtls_md5_free(&md5);
      led(32, 0, 0);
      return false;
    }
    gotSha = hexOf(shaDig, sizeof(shaDig));
    gotMd5 = hexOf(md5Dig, sizeof(md5Dig));
    mbedtls_sha256_free(&sha);
    mbedtls_md5_free(&md5);
  } else {
    uint8_t shaDig[32] = {};
    uint8_t md5Dig[16] = {};
    mbedtls_sha256_finish(&sha, shaDig);
    mbedtls_md5_finish(&md5, md5Dig);
    mbedtls_sha256_free(&sha);
    mbedtls_md5_free(&md5);
    gotSha = hexOf(shaDig, sizeof(shaDig));
    gotMd5 = hexOf(md5Dig, sizeof(md5Dig));
  }

  bool hashOk = true;
  if (wantSha.length() == 64) {
    if (!gotSha.equalsIgnoreCase(wantSha)) {
      Serial.println(F("[校验] SHA256 不匹配！"));
      Serial.printf("[校验]   期望 %s\n", wantSha.c_str());
      Serial.printf("[校验]   实际 %s\n", gotSha.c_str());
      hashOk = false;
    } else {
      Serial.println(F("[校验] SHA256 匹配"));
    }
  }
  if (wantMd5.length() == 32) {
    if (!gotMd5.equalsIgnoreCase(wantMd5)) {
      Serial.println(F("[校验] MD5 不匹配！"));
      Serial.printf("[校验]   期望 %s\n", wantMd5.c_str());
      Serial.printf("[校验]   实际 %s\n", gotMd5.c_str());
      hashOk = false;
    } else {
      Serial.println(F("[校验] MD5 匹配"));
    }
  }

  if (!hashOk) {
    Serial.println(F("[校验] 固件内容与服务器声明不一致 -> 拒绝升级（不切换分区）"));
    esp_ota_abort(handle); /* 丢弃已写入的坏镜像 */
    resumeClear();         /* 内容已判定为坏，账本必须作废，免得下次接着写坏数据 */
    Serial.println(F("[续传] 账本已作废（内容不可信）"));
    led(32, 0, 0);
    return false;
  }

  /* ---------- ② 签名验证（应用层，内置公钥）----------
   *
   * 摘要校验能证明"收到的字节 = 服务器声明的字节"，但**摘要谁都能算** ——
   * 能同时改固件和摘要的人就绕过去了。签名不然：只有持私钥的人签得出
   * 设备会接受的固件。这一步是防"服务器侧/传输链路被完全控制"的。
   *
   * 验签发生在 esp_ota_end() 之前：万一镜像签名不对，就没必要再做
   * 结构校验与后续切换，直接拒绝，日志也更容易定位是哪一道拦的。
   */
  SigResult sigRes = verifyImageSignature(target, written);
  if (sigRes != SIG_OK) {
    Serial.printf("[签名] 结果：%s\n", sigResultText(sigRes));
    if (sigRes == SIG_NO_BLOCK) {
      /* 未签名镜像：本实验台默认**拒绝**。
       * 想测"不带签名的旧固件"，编译时加 -DOTA_ALLOW_UNSIGNED。
       * 默认拒绝是有意的 —— 允许未签名就等于签名形同虚设。 */
#ifdef OTA_ALLOW_UNSIGNED
      Serial.println(F("[签名] ⚠ 已编译 OTA_ALLOW_UNSIGNED，放行未签名镜像（仅供测试）"));
#else
      Serial.println(F("[签名] 拒绝升级：镜像没有签名"));
      Serial.println(F("[签名]   （要放行未签名镜像，编译时加 -DOTA_ALLOW_UNSIGNED）"));
      esp_ota_abort(handle);
      resumeClear();
      led(32, 0, 0);
      return false;
#endif
    } else {
      Serial.printf("[签名] 拒绝升级：%s\n", sigResultText(sigRes));
      esp_ota_abort(handle);
      resumeClear();
      led(32, 0, 0);
      return false;
    }
  } else {
    Serial.println(F("[签名] 镜像签名验证通过"));
  }

  /* ---------- ③ 镜像结构校验（magic/段/长度等）---------- */

  err = esp_ota_end(handle);
  if (err != ESP_OK) {
    Serial.printf("[校验] esp_ota_end 失败: %d -> 镜像结构不合法，拒绝升级\n",
                  static_cast<int>(err));
    resumeClear();
    Serial.println(F("[续传] 账本已作废（镜像结构非法）"));
    led(32, 0, 0);
    return false;
  }
  Serial.println(F("[校验] esp_ota_end 通过（镜像结构合法）"));

  /* ---------- ③ 掉电测试窗口：改启动标志前暂停 ---------- */

  if (gPauseBeforeSwitch) {
    Serial.println(F("--------------------------------------------------"));
    Serial.printf("[测试] %u 秒后改写启动标志位（otadata）。\n",
                  static_cast<unsigned>(kPauseBeforeSwitchMs / 1000u));
    Serial.println(F("[测试] 现在拔电 / 按 RST，可验证「切换前掉电 -> 仍从原分区启动」"));
    for (int s = static_cast<int>(kPauseBeforeSwitchMs / 1000u); s > 0; --s) {
      Serial.printf("[测试] 倒计时 %d ...\n", s);
      delay(1000);
      feedLoopWDT();
    }
    Serial.println(F("[测试] 窗口结束，继续切换"));
    Serial.println(F("--------------------------------------------------"));
  }

  /* ---------- ④ 改启动标志位 ---------- */

  err = esp_ota_set_boot_partition(target);
  if (err != ESP_OK) {
    Serial.printf("[OTA] esp_ota_set_boot_partition 失败: %d -> 不重启，保持原分区\n",
                  static_cast<int>(err));
    led(32, 0, 0);
    return false;
  }

  /* 切换成功：账本使命已尽。留着它反而危险 —— 下次若又下同一份固件，
   * 会误以为"已经写完了"而跳过下载。 */
  resumeClear();
  Serial.println(F("[续传] 账本已清除（本次升级完成）"));

  Serial.printf("[OTA] 启动标志位已切到 %s，即将重启\n", target->label);
  Serial.println(F("[OTA] （若此刻掉电，下次上电会直接进这个新分区——它已完整校验过）"));
  led(32, 0, 32); /* 紫：切换完成 */
  Serial.flush();
  delay(800);

  esp_restart(); /* 不返回 */
  return true;
}

/* ==================== 启动确认（给"坏固件回滚"测试留口子）==================== */

/*
 * ⚠ 这一行是**必须的**，否则"回滚"这套根本不会发生。
 *
 * 本 core 的 cores/esp32/esp32-hal-misc.c 里：
 *     bool verifyOta() __attribute__((weak));
 *     bool verifyOta() { return true; }        // 默认：永远"验证通过"
 *
 * initArduino() 在 setup() **之前**就跑这套：只要发现当前分区是
 * PENDING_VERIFY，就立刻调 esp_ota_mark_app_valid_cancel_rollback() 标成 VALID。
 * 结果就是：**新固件一上电就被确认了，PENDING_VERIFY 根本留不住，
 * 也就永远不会有"坏固件回滚"**。
 *
 * 实测确认过这个坑：不覆盖本函数时，推入一个"永不确认"的坏固件，
 * 它启动后打印的分区状态直接是 VALID（而不是 PENDING_VERIFY）。
 *
 * 覆盖 verifyRollbackLater() 返回 true = 让 core **跳过**自动确认，
 * 把"确认"这一步交给我们自己（见 confirmIfPending → healthBegin：四项自检通过才确认）。
 */
extern "C" bool verifyRollbackLater(void) {
  return true;
}

static void confirmIfPending(void) {
  const esp_partition_t *run = esp_ota_get_running_partition();
  esp_ota_img_states_t st {};
  if (run == nullptr || esp_ota_get_state_partition(run, &st) != ESP_OK) {
    return;
  }
  if (st != ESP_OTA_IMG_PENDING_VERIFY) {
    return;
  }

  gNeedConfirm = true;
  Serial.printf("[确认] 本分区 %s 处于 PENDING_VERIFY（OTA 后首次启动）\n",
                run->label);
#ifdef OTA_TEST_NEVER_CONFIRM
  Serial.println(F("[确认] OTA_TEST_NEVER_CONFIRM=1：故意不确认。"
                   "下次复位时 bootloader 会把它判为 ABORTED 并退回另一分区。"));
#else
  Serial.println(F("[确认] 将通过健康自检后再确认本镜像（详见 [自检] 行）"));
#endif
}

/* ==================== 健康自检 ==================== */

/*
 * 为什么需要自检：回滚机制本身是好的（bootloader 会把未确认的镜像判 ABORTED
 * 并退回另一分区），但**如果固件一启动就无条件自报"我很健康"**，那这道保险
 * 就等于没有 —— 一个一开机就崩、或者连不上网、或者堆被写坏的固件，照样会被
 * 确认成 VALID，然后永久留在设备上。
 *
 * 原来的实现是"上电 3 秒后无条件确认"。3 秒能证明什么？只能证明它没在 3 秒内
 * 崩掉。现在改成**逐项自检，全部通过才确认**；任一项失败就主动回滚。
 *
 * 自检项刻意选"可判定、不误报"的：
 *   1. 堆内存：可用堆不得低于阈值（能发现大面积内存泄漏/堆被踩坏）
 *   2. PSRAM：本板有 8MB OPI PSRAM，应当能申请到（能发现 PSRAM 初始化失败）
 *   3. 主循环存活：loop 真的在转（能发现任务卡死）
 *   4. WiFi：能连上（本工程的 OTA 依赖它；连不上等于功能不可用）
 *
 * ⚠ 自检项不能太苛刻，否则**好固件也会被回滚**，那比不检查更糟。
 *    所以阈值都放得很松，只拦"明显不健康"。
 */

/* 自检参数 */
static const uint32_t kHealthMinFreeHeap = 20 * 1024;   /* 可用堆下限 */
static const uint32_t kHealthMinFreePsram = 512 * 1024; /* 可用 PSRAM 下限 */
static const uint32_t kHealthWifiTimeoutMs = 20000;     /* WiFi 等待上限 */
static const uint32_t kHealthLoopSamples = 5;           /* 主循环采样次数 */

/* 测试用：故意把某项自检判成失败，用来验证"自检失败 -> 回滚"这条路径。
 * 正常固件永远会通过自检，所以不注入就无法验证回滚路径确实生效。 */
#ifndef OTA_TEST_HEALTH_FAIL
#define OTA_TEST_HEALTH_FAIL 0 /* 0=不注入 1=堆 2=PSRAM 3=主循环 4=WiFi */
#endif

/* 自检状态机：避免在 loop 里阻塞太久（WiFi 等待会喂狗，但也要能打印进度） */
enum HealthPhase {
  H_IDLE = 0,      /* 未启用（当前不是 PENDING_VERIFY，或测试模式） */
  H_WAIT_WIFI,     /* 等 WiFi */
  H_CHECK,         /* 做各项检查 */
  H_DONE_PASS,     /* 通过，已确认 */
  H_DONE_FAIL,     /* 失败，已回滚 */
};

static HealthPhase gHealthPhase = H_IDLE;
static uint32_t gHealthStartMs = 0;
static uint32_t gHealthLoopCount = 0;
static uint32_t gHealthLastLoopMs = 0;

/* 记录每个自检项的结果，最后统一打印，便于排查 */
struct HealthReport {
  bool heapOk;
  bool psramOk;
  bool loopOk;
  bool wifiOk;
  uint32_t freeHeap;
  uint32_t freePsram;
};
static HealthReport gHealth {};

/* 启动健康自检（若当前不是待确认状态，直接跳过） */
static void healthBegin(void) {
  if (!gNeedConfirm) {
    return;
  }
#ifdef OTA_TEST_NEVER_CONFIRM
  return; /* 测试模式：永不确认，不走自检 */
#endif
  gHealthPhase = H_WAIT_WIFI;
  gHealthStartMs = millis();
  gHealthLoopCount = 0;
  gHealthLastLoopMs = millis();
  Serial.println(F("[自检] 开始健康自检（通过后才确认本镜像）"));
  Serial.printf("[自检] 等待 WiFi 连接，最多 %u 秒\n",
                static_cast<unsigned>(kHealthWifiTimeoutMs / 1000u));
}

/* 主动回滚：把当前镜像标为不可用并重启，bootloader 会退回另一分区 */
static void healthRollback(const char *why) {
  Serial.println(F("--------------------------------------------------"));
  Serial.printf("[自检] ✗ 自检失败：%s\n", why);
  Serial.println(F("[自检] 主动回滚：把本镜像标记为不可用，重启后退回另一分区"));
  Serial.println(F("--------------------------------------------------"));
  Serial.flush();
  delay(200);

  const esp_err_t e = esp_ota_mark_app_invalid_rollback_and_reboot();
  /* 正常情况不会返回；返回说明回滚失败（例如当前不是 PENDING_VERIFY） */
  Serial.printf("[自检] esp_ota_mark_app_invalid_rollback_and_reboot -> %d"
                "（未能回滚，保持运行）\n",
                static_cast<int>(e));
  gHealthPhase = H_DONE_FAIL;
}

/* 各项检查并给出结论 */
static void healthEvaluate(void) {
  gHealth.freeHeap = ESP.getFreeHeap();
  gHealth.freePsram = ESP.getFreePsram();

  gHealth.heapOk = gHealth.freeHeap >= kHealthMinFreeHeap;
  gHealth.psramOk = gHealth.freePsram >= kHealthMinFreePsram;
  gHealth.loopOk = gHealthLoopCount >= kHealthLoopSamples;
  gHealth.wifiOk = (WiFi.status() == WL_CONNECTED);

  /* 测试注入：把指定项强制判失败（编译期开关，正常构建不生效） */
#if OTA_TEST_HEALTH_FAIL == 1
  gHealth.heapOk = false;
  Serial.println(F("[自检] ⚠ 已注入失败：堆（OTA_TEST_HEALTH_FAIL=1）"));
#elif OTA_TEST_HEALTH_FAIL == 2
  gHealth.psramOk = false;
  Serial.println(F("[自检] ⚠ 已注入失败：PSRAM（OTA_TEST_HEALTH_FAIL=2）"));
#elif OTA_TEST_HEALTH_FAIL == 3
  gHealth.loopOk = false;
  Serial.println(F("[自检] ⚠ 已注入失败：主循环（OTA_TEST_HEALTH_FAIL=3）"));
#elif OTA_TEST_HEALTH_FAIL == 4
  gHealth.wifiOk = false;
  Serial.println(F("[自检] ⚠ 已注入失败：WiFi（OTA_TEST_HEALTH_FAIL=4）"));
#endif

  Serial.printf("[自检] 可用堆 %u B（下限 %u）-> %s\n",
                static_cast<unsigned>(gHealth.freeHeap),
                static_cast<unsigned>(kHealthMinFreeHeap),
                gHealth.heapOk ? "OK" : "FAIL");
  Serial.printf("[自检] 可用 PSRAM %u B（下限 %u）-> %s\n",
                static_cast<unsigned>(gHealth.freePsram),
                static_cast<unsigned>(kHealthMinFreePsram),
                gHealth.psramOk ? "OK" : "FAIL");
  Serial.printf("[自检] 主循环采样 %u 次（要求 %u）-> %s\n",
                static_cast<unsigned>(gHealthLoopCount),
                static_cast<unsigned>(kHealthLoopSamples),
                gHealth.loopOk ? "OK" : "FAIL");
  Serial.printf("[自检] WiFi %s -> %s\n",
                gHealth.wifiOk ? "已连接" : "未连接",
                gHealth.wifiOk ? "OK" : "FAIL");

  if (!gHealth.heapOk) {
    return healthRollback("可用堆不足");
  }
  if (!gHealth.psramOk) {
    return healthRollback("可用 PSRAM 不足（PSRAM 可能未初始化）");
  }
  if (!gHealth.loopOk) {
    return healthRollback("主循环没有正常运转");
  }
  if (!gHealth.wifiOk) {
    return healthRollback("WiFi 连不上（OTA 功能不可用）");
  }

  /* 全部通过 -> 确认本镜像 */
  const esp_err_t e = esp_ota_mark_app_valid_cancel_rollback();
  gNeedConfirm = false;
  gHealthPhase = H_DONE_PASS;
  Serial.printf("[自检] ✓ 全部通过，确认本镜像："
                "esp_ota_mark_app_valid_cancel_rollback -> %d\n",
                static_cast<int>(e));
  if (e == ESP_OK) {
    Serial.println(F("[确认] 本镜像标记为 VALID，不再处于待验证状态"));
  }
  printPartitions();
}

/* 由 loop 每轮调用，推动自检状态机（不阻塞主循环太久） */
static void healthPoll(void) {
  switch (gHealthPhase) {
    case H_WAIT_WIFI:
      if (WiFi.status() == WL_CONNECTED) {
        Serial.printf("[自检] WiFi 已连接 IP %s\n",
                      WiFi.localIP().toString().c_str());
        gHealthPhase = H_CHECK;
        break;
      }
      if (millis() - gHealthStartMs > kHealthWifiTimeoutMs) {
        Serial.println(F("[自检] WiFi 等待超时"));
        gHealthPhase = H_CHECK; /* 让它进评估，由 wifiOk 判定失败 */
      }
      break;

    case H_CHECK:
      /* 需要主循环采样够次数，证明 loop 真的在转（而不是卡在别处） */
      if (gHealthLoopCount < kHealthLoopSamples) {
        break;
      }
      healthEvaluate();
      break;

    default:
      break;
  }
}

/* ==================== 串口指令 ==================== */

static void handleSerial(void) {
  while (Serial.available() > 0) {
    const int c = Serial.read();
    switch (c) {
      case 'u':
      case 'U':
        otaRun();
        break;
      case 's':
      case 'S':
        printStatus();
        break;
      case 'p':
      case 'P':
        gPauseBeforeSwitch = !gPauseBeforeSwitch;
        Serial.printf("[测试] 关键点暂停：%s\n",
                      gPauseBeforeSwitch ? "已开启（切换前停 15 秒）" : "已关闭");
        break;
      /* '+' / '-' 是**确定性**开关：网页端"一键演示"需要它，
       * 用 'p' 切换的话服务器无法预知当前是开还是关。 */
      case '+':
        gPauseBeforeSwitch = true;
        Serial.println(F("[测试] 关键点暂停：已开启（切换前停 15 秒）"));
        break;
      case '-':
        gPauseBeforeSwitch = false;
        Serial.println(F("[测试] 关键点暂停：已关闭"));
        break;
      /* 'c' 手动清掉续传账本：方便反复做"从 0 开始"的对照实验，
       * 也用于在账本可疑时强制丢弃进度。 */
      case 'c':
      case 'C':
        resumeClear();
        gResumeLoaded = false;
        gResumeAdopted = false;
        Serial.println(F("[续传] 账本已清空（下次 OTA 从 0 开始）"));
        break;
      /* 'x' 装载一次"下载到 N 字节就自重启"的掉电注入，专门用来复现
       * 跨重启续传。触发一次后自动解除，不影响后续正常升级。
       * 支持带数字参数：'x700000' = 写到 700000 B 时掉电；
       * 不带参数则用默认值（见 kTestRestartDefaultBytes）。 */
      case 'x':
      case 'X': {
        size_t n = 0;
        bool hasDigits = false;
        while (Serial.available() > 0) {
          const int d2 = Serial.peek();
          if (d2 < '0' || d2 > '9') {
            break;
          }
          Serial.read();
          n = n * 10 + static_cast<size_t>(d2 - '0');
          hasDigits = true;
          if (n > 16u * 1024u * 1024u) { /* 防御性上限，避免溢出 */
            n = 16u * 1024u * 1024u;
          }
        }
        gTestRestartAt = hasDigits ? n : kTestRestartDefaultBytes;
        if (gTestRestartAt == 0) {
          Serial.println(F("[测试] 掉电注入已关闭"));
        } else {
          Serial.printf("[测试] 掉电注入已装载：写到 %u B 时主动重启（一次性）\n",
                        static_cast<unsigned>(gTestRestartAt));
        }
        break;
      }
      case 'r':
      case 'R':
        Serial.println(F("[测试] 软重启"));
        Serial.flush();
        delay(300);
        esp_restart();
        break;
      case '\r':
      case '\n':
        break;
      default:
        Serial.printf("[测试] 未知指令 '%c'（u=OTA s=状态 p=暂停 +/-=确定开关 c=清账本 x=掉电注入 r=重启）\n",
                      static_cast<char>(c));
        break;
    }
  }
}

/* ==================== setup / loop ==================== */

void setup(void) {
  Serial.begin(115200);
  delay(1200);

  gBootMs = millis();

  pinMode(0, INPUT_PULLUP); /* BOOT 键，仅作参考 */
  led(0, 0, 0);

  Serial.println();
  Serial.println(F("=================================================="));
  Serial.println(F(" ESP32 A/B OTA 实验台"));
  Serial.printf(" 固件版本 : %s\n", FW_VERSION);
  Serial.printf(" 目标服务器: http://%s:%d%s\n", OTA_HOST, OTA_PORT, OTA_PATH);
  Serial.println(F("=================================================="));

  printPartitions();

  /* 看门狗：把 loop 纳入监控。卡死能被复位，而不是永久挂着。 */
  enableLoopWDT();
  esp_task_wdt_config_t cfg = {};
  cfg.timeout_ms = 15000; /* 比正常迭代宽松，避免误杀 */
  cfg.idle_core_mask = (1u << 0);
  cfg.trigger_panic = true;
  esp_task_wdt_reconfigure(&cfg);
  Serial.println(F("[WDT] loop 任务已纳入看门狗，超时 15 s"));

  WiFi.persistent(false);
  WiFi.setAutoReconnect(true);
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.begin(WIFI_SSID, WIFI_PASS);

  confirmIfPending();
  healthBegin(); /* 若当前是 PENDING_VERIFY，启动健康自检（通过才确认） */

  Serial.println(F("--------------------------------------------------"));
  Serial.println(F("串口指令：u=开始OTA  s=状态  p=关键点暂停  +/-=确定开关  c=清账本  x=掉电注入  r=重启"));
  Serial.println(F("--------------------------------------------------"));
  led(0, 8, 0);
}

void loop(void) {
  /* 主循环存活计数：自检要靠它证明 loop 真的在转 */
  ++gHealthLoopCount;
  gHealthLastLoopMs = millis();

  /* 待确认的镜像：跑健康自检，通过才确认，失败主动回滚。
   * 注意这里不再"上电 3 秒就无条件确认" —— 那样等于没有回滚保护。 */
  healthPoll();

  /* WiFi 掉线就重连（OTA 中途会用到） */
  if (WiFi.status() != WL_CONNECTED) {
    static uint32_t lastTry = 0;
    if (millis() - lastTry > 10000u) {
      lastTry = millis();
      Serial.printf("[WiFi] 重连 %s ...\n", WIFI_SSID);
      WiFi.reconnect();
    }
  }

  handleSerial();

  delay(20);
  feedLoopWDT();
}