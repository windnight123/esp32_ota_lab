/*
 * ota_verify.h — OTA 镜像签名验证（应用层，不烧 efuse）
 *
 * ============================ 为什么需要它 ============================
 * SHA256/MD5 摘要只能证明"收到的字节和服务器声明的一致"，它防不住
 * **能同时改固件和摘要的人**：摘要谁都能算。签名不一样 ——
 * 只有持有私钥的人才能签出设备会接受的固件。
 *
 * ============================ 采用什么格式 ============================
 * 用 ESP-IDF 官方 Secure Boot V2 的**签名扇区**格式，但不烧 efuse、
 * 不启用 Secure Boot（那不可逆，且本 core 的 sdkconfig 没开）。
 * 验签发生在应用层：设备内置公钥，镜像下载完后自己验。
 *
 * 镜像布局（由 tools/sign_firmware.py 生成）：
 *     [ 原始镜像 ]
 *     [ 补齐到 4096 边界，补 0xFF ]      ← 必须是 0xFF（flash 擦除态）
 *     [ 4096 B 签名扇区 ]
 *          1216 B 签名块：magic(0xE7) ver(0x03) rsv(2)
 *                         image_digest[32]  对"镜像起始~签名扇区起始"的 SHA256
 *                         curve_id(1)=2(P-256)
 *                         point[64]  X||Y 各 32 B，**小端**
 *                         signature[64]  r||s 各 32 B，**小端**
 *
 * ⚠ 两个反直觉点（实测确认，别"顺手改成 0x00 / 大端"）：
 *   1. 补齐字节是 0xFF，不是 0x00；
 *   2. 公钥坐标与签名在 flash 里是小端，验签前要逐字节反转。
 *
 * ============================ 为什么自己写 ============================
 * 本 core 没开 CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT，
 * libbootloader_support.a 里没有 esp_secure_boot_verify_signature()；
 * ROM 的 ets_secure_boot_verify_signature() 又要求 ESP32_REV>=300，
 * 本工程 CONFIG_ESP32_REV_MIN_FULL=0，同样不可用。
 * 所以直接用 mbedtls（libmbedcrypto.a 里有完整 ECDSA 实现）自己验。
 */

#pragma once

#include <Arduino.h>
#include <esp_partition.h>
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>
#include <mbedtls/error.h>

#include "ota_pubkey.h"

/* 签名扇区固定 4096 字节（IDF 约定） */
static const size_t kSigSectorSize = 4096;
/* 单个签名块大小（ets_secure_boot_sig_block_t on ESP32-S3） */
static const size_t kSigBlockSize = 1216;
static const uint8_t kSigMagic = 0xE7;
static const uint8_t kSigCurveP256 = 2;

/* 判读结果，便于打印与上层决策 */
enum SigResult {
  SIG_OK = 0,          /* 验签通过 */
  SIG_NO_BLOCK,        /* 镜像尾部没有签名扇区（未签名镜像） */
  SIG_BAD_MAGIC,       /* 有扇区但 magic 不对 */
  SIG_BAD_CURVE,       /* 不是 P-256 */
  SIG_DIGEST_MISMATCH, /* 镜像内容与签名块里的 digest 不符 */
  SIG_BAD_SIGNATURE,   /* ECDSA 验签失败 */
  SIG_WRONG_KEY,       /* 签名用了别把密钥，不是设备内置公钥对应的私钥 */
  SIG_READ_FAIL,       /* 从 flash 读失败 */
  SIG_KEY_FAIL,        /* 公钥解析失败 */
};

static const char *sigResultText(SigResult r) {
  switch (r) {
    case SIG_OK:              return "验签通过";
    case SIG_NO_BLOCK:        return "未签名（尾部没有签名扇区）";
    case SIG_BAD_MAGIC:       return "签名块 magic 不对";
    case SIG_BAD_CURVE:       return "签名曲线不是 P-256";
    case SIG_DIGEST_MISMATCH: return "镜像 digest 与签名块不符（内容被改过）";
    case SIG_BAD_SIGNATURE:   return "ECDSA 签名无效（签名被改）";
    case SIG_WRONG_KEY:       return "签名所用密钥不是设备内置公钥对应的私钥";
    case SIG_READ_FAIL:       return "读 flash 失败";
    case SIG_KEY_FAIL:        return "内置公钥解析失败";
    default:                  return "未知";
  }
}

/* 本头文件自带的 hex 转字符串，避免依赖 .ino 里的定义顺序 */
static String sigHexOf(const uint8_t *d, size_t n) {
  static const char *kHex = "0123456789abcdef";
  String s;
  s.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) {
    s += kHex[(d[i] >> 4) & 0x0F];
    s += kHex[d[i] & 0x0F];
  }
  return s;
}

/* 从 flash 读一段到内存。失败返回 false。 */
static bool sigReadPart(const esp_partition_t *part, size_t off, uint8_t *dst,
                        size_t len) {
  return esp_partition_read(part, off, dst, len) == ESP_OK;
}

/* 计算 [0, len) 的 SHA256，分块读，避免大块 RAM。 */
static bool sigSha256Part(const esp_partition_t *part, size_t len,
                          uint8_t *out32) {
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);

  static uint8_t rbuf[4096];
  size_t off = 0;
  while (off < len) {
    size_t take = len - off;
    if (take > sizeof(rbuf)) {
      take = sizeof(rbuf);
    }
    if (!sigReadPart(part, off, rbuf, take)) {
      mbedtls_sha256_free(&ctx);
      return false;
    }
    mbedtls_sha256_update(&ctx, rbuf, take);
    off += take;
    feedLoopWDT();
  }
  mbedtls_sha256_finish(&ctx, out32);
  mbedtls_sha256_free(&ctx);
  return true;
}

/*
 * 验证目标分区里"已下载 totalLen 字节"的镜像签名。
 *
 * totalLen 是**整个下载长度**（含补齐与签名扇区）。签名扇区固定是最后
 * 4096 字节：签名工具先把镜像补齐到 4096 边界，再追加一个扇区，
 * 所以 totalLen 必然是 4096 的整数倍，扇区起点 = totalLen - 4096。
 *
 * digest 覆盖 [0, 扇区起点) —— 即"真实镜像 + 补齐字节"，与 espsecure
 * 签名时算的范围完全一致（补齐字节是 0xFF）。
 *
 * 本函数**只验签名**，不改变分区内容。
 */
static SigResult verifyImageSignature(const esp_partition_t *part,
                                      size_t totalLen) {
  if (totalLen < kSigSectorSize * 2) {
    Serial.printf("[签名] 镜像太小（%u B），不可能含签名扇区\n",
                  static_cast<unsigned>(totalLen));
    return SIG_NO_BLOCK;
  }
  const size_t sigOff = totalLen - kSigSectorSize;
  /* 边界检查：签名扇区必须整个落在目标分区内，否则读越界 */
  if (sigOff + kSigSectorSize > part->size) {
    Serial.printf("[签名] 签名扇区越过分区末尾（off=%u + %u > %u）\n",
                  static_cast<unsigned>(sigOff),
                  static_cast<unsigned>(kSigSectorSize),
                  static_cast<unsigned>(part->size));
    return SIG_READ_FAIL;
  }

  /* 1) 读签名块，看 magic */
  uint8_t blkHead[8] = {};
  if (!sigReadPart(part, sigOff, blkHead, sizeof(blkHead))) {
    return SIG_READ_FAIL;
  }
  if (blkHead[0] != kSigMagic) {
    Serial.printf("[签名] 位置 %u 处没有签名块（magic=0x%02x，期望 0x%02x）\n",
                  static_cast<unsigned>(sigOff), blkHead[0], kSigMagic);
    return SIG_NO_BLOCK;
  }

  /* 2) 读完整签名块 */
  static uint8_t blk[kSigBlockSize];
  if (!sigReadPart(part, sigOff, blk, sizeof(blk))) {
    return SIG_READ_FAIL;
  }

  const uint8_t curveId = blk[4 + 32];
  if (curveId != kSigCurveP256) {
    Serial.printf("[签名] 曲线 id=%u，本工程只支持 P-256(2)\n", curveId);
    return SIG_BAD_CURVE;
  }

  /* 3) 算镜像 digest（覆盖 [0, sigOff)） */
  uint8_t digest[32] = {};
  if (!sigSha256Part(part, sigOff, digest)) {
    return SIG_READ_FAIL;
  }
  const uint8_t *wantDigest = &blk[4];
  if (memcmp(digest, wantDigest, 32) != 0) {
    Serial.println(F("[签名] digest 不符："));
    Serial.printf("[签名]   块内 %s\n", sigHexOf(wantDigest, 32).c_str());
    Serial.printf("[签名]   实算 %s\n", sigHexOf(digest, 32).c_str());
    return SIG_DIGEST_MISMATCH;
  }
  Serial.println(F("[签名] digest 一致"));

  /* 4) 取出签名（小端 -> 大端）。
   *
   * ⚠ 签名块里也带了一份公钥（point），但**绝不能拿它来验签** ——
   * 那等于让攻击者自带公钥来验证他自签的固件，签名机制就形同虚设。
   * 必须用固件里内置的 kOtaPublicKeyDer（只有持对应私钥的人才签得出）。
   * 签名块里的公钥仅用于与内置公钥比对，比对不上直接拒绝，
   * 这样日志也能明确区分"用了别的密钥"与"签名本身坏了"。
   */
  const uint8_t *point = &blk[4 + 32 + 1];    /* X||Y，各 32 字节，小端 */
  const uint8_t *sig = &blk[4 + 32 + 1 + 64]; /* r||s，各 32 字节，小端 */
  uint8_t rBe[32], sBe[32];
  for (int i = 0; i < 32; ++i) {
    rBe[i] = sig[32 - 1 - i];
    sBe[i] = sig[64 - 1 - i];
  }

  /* 5) 解析内置公钥（DER），并取出其中的 P-256 点用于验签 */
  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);
  int rc = mbedtls_pk_parse_public_key(&pk, kOtaPublicKeyDer,
                                       kOtaPublicKeyDerLen);
  if (rc != 0) {
    char err[96] = {};
    mbedtls_strerror(rc, err, sizeof(err));
    Serial.printf("[签名] 内置公钥解析失败 rc=-0x%04x (%s)\n", -rc, err);
    mbedtls_pk_free(&pk);
    return SIG_KEY_FAIL;
  }

  /* 取内置公钥中的 P-256 点。用 mbedtls_ecp_keypair 的公开访问宏，
   * 避免依赖 MBEDTLS_PRIVATE 的字段名（不同 mbedtls 版本会变）。 */
  mbedtls_ecp_keypair *trusted = nullptr;
  {
    if (mbedtls_pk_get_type(&pk) != MBEDTLS_PK_ECKEY &&
        mbedtls_pk_get_type(&pk) != MBEDTLS_PK_ECKEY_DH &&
        mbedtls_pk_get_type(&pk) != MBEDTLS_PK_ECDSA) {
      Serial.printf("[签名] 内置公钥类型 %d 不是 EC，无法验签\n",
                    mbedtls_pk_get_type(&pk));
      mbedtls_pk_free(&pk);
      return SIG_KEY_FAIL;
    }
    trusted = mbedtls_pk_ec(pk);
    if (trusted == nullptr) {
      Serial.println(F("[签名] 取内置公钥的 EC 上下文失败"));
      mbedtls_pk_free(&pk);
      return SIG_KEY_FAIL;
    }
  }

  /* 6) 先把"签名块里的公钥"与"内置公钥"比一比。
   *    比不上的话，下面验签必然失败；提前判定能给出更准确的日志
   *    （是"换了密钥"还是"签名被改"）。 */
  {
    uint8_t xBe[32], yBe[32];
    for (int i = 0; i < 32; ++i) {
      xBe[i] = point[32 - 1 - i];
      yBe[i] = point[64 - 1 - i];
    }
    /* 把内置公钥的 X/Y 导成大端定长字节来比较 */
    uint8_t txBe[32] = {}, tyBe[32] = {};
    mbedtls_mpi_write_binary(&trusted->MBEDTLS_PRIVATE(Q).MBEDTLS_PRIVATE(X),
                             txBe, sizeof(txBe));
    mbedtls_mpi_write_binary(&trusted->MBEDTLS_PRIVATE(Q).MBEDTLS_PRIVATE(Y),
                             tyBe, sizeof(tyBe));
    if (memcmp(xBe, txBe, sizeof(xBe)) != 0 ||
        memcmp(yBe, tyBe, sizeof(yBe)) != 0) {
      Serial.println(F("[签名] ⚠ 签名块里的公钥与设备内置公钥不是同一把"));
      Serial.printf("[签名]   块内 X %s\n", sigHexOf(xBe, 32).c_str());
      Serial.printf("[签名]   内置 X %s\n", sigHexOf(txBe, 32).c_str());
      mbedtls_pk_free(&pk);
      return SIG_WRONG_KEY;
    }
    Serial.println(F("[签名] 签名块公钥与内置公钥一致"));
  }

  /* 7) 用**内置公钥**验签（r||s 是裸格式，故用低层 ecdsa API） */
  int ok = 0;
  {
    mbedtls_ecp_group grp;
    mbedtls_mpi r, s;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    rc = mbedtls_ecp_group_copy(&grp,
                                &trusted->MBEDTLS_PRIVATE(grp));
    if (rc == 0) {
      rc = mbedtls_mpi_read_binary(&r, rBe, 32);
    }
    if (rc == 0) {
      rc = mbedtls_mpi_read_binary(&s, sBe, 32);
    }
    if (rc == 0) {
      rc = mbedtls_ecdsa_verify(&grp, digest, sizeof(digest),
                                &trusted->MBEDTLS_PRIVATE(Q), &r, &s);
      ok = (rc == 0);
    } else {
      char err[96] = {};
      mbedtls_strerror(rc, err, sizeof(err));
      Serial.printf("[签名] 准备验签参数失败 rc=-0x%04x (%s)\n", -rc, err);
    }

    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_ecp_group_free(&grp);
  }

  mbedtls_pk_free(&pk);

  if (!ok) {
    Serial.println(F("[签名] ECDSA 验签失败"));
    return SIG_BAD_SIGNATURE;
  }
  Serial.println(F("[签名] ECDSA 验签通过"));
  return SIG_OK;
}
