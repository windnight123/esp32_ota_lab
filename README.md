# ESP32-S3 A/B OTA 实验台（esp32_ota_lab）

在 ESP32-S3 上演示一套**应用层签名 OTA**：A/B 双分区、断点续传（Range）、防篡改（SHA256/MD5 双哈希）、掉电保护、坏固件自动回滚、白名单校验，并配本地 OTA HTTP 服务器 + 网页控制台。

## 特点
- A/B 双分区 OTA，启动切换与回滚
- 断点续传（HTTP Range）与掉电保护
- 应用层 ECDSA-P256 验签（IDF Secure Boot V2 签名扇区格式，不烧 efuse）
- 防篡改：双哈希 + 签名只信设备内置公钥
- 白名单 / 版本约束 / 永不确认等测试开关
- 本地 OTA 服务器（`tools/ota_http_server.py`）与网页控制台（`tools/demo_page.html`）
- 自动化测试：`tests/` 与 `tools/ota_e2e_test.py`

## 目录
- `esp32_ota_lab.ino`：固件主程序
- `ota_verify.h` / `ota_pubkey.h`：验签与设备内置公钥
- `tools/`：签名工具、OTA 服务器、E2E 测试、网页控制台
- `tests/`：签名/解析/命令 API 单元测试
- `firmware/`：E2E 用的固件样本池（构建产物）
- `docs/`、`esp32_ota_lab_docs/`：文档与架构说明
- `说明.md`：当前状态与用法；`过程记录.md`：开发过程

## 首次使用
1. **配置 Wi-Fi**：复制模板并填入自己的热点：

   ```bat
   copy secrets.h.example secrets.h
   ```

   `secrets.h` 含明文密码，已被 `.gitignore` 忽略，不会入库。

2. **生成签名密钥**（仅首次；私钥在 `keys/`，已被 `.gitignore` 忽略）：

   ```bash
   python tools/sign_firmware.py keygen
   python tools/sign_firmware.py pubkey
   ```

3. **编译烧录**（Arduino CLI）：

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\build.ps1
   ```

4. **启动 OTA 服务器与网页控制台**：详见 `说明.md`。

## 安全提示
- `keys/ota_signing_key.pem` 是签名私钥，**绝不能提交或外传**；否则任何人都能签出设备接受的固件。
- `secrets.h` 含 Wi-Fi 明文密码，不要提交；对外请用 `secrets.h.example`。
