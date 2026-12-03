# WFP (Weave Flow Protocol) 深度协议包结构与跨语言库调用指南

本文档面向需要在外部项目中集成 WFP 核心库（`dist/dynamic/` 动态链接库版与 `dist/static/` 全静态库版）的开发者，详细解析协议的密码学模型、全部网络单包字节级结构、流控与多路复用帧格式、`wfp_c.h` C ABI 规范，以及 **C、C++20、C#、Rust、Go、Java** 的完整调用模板。

---

## 目录
1. [架构与安全边界：零密钥客户端与服务端全量加解密](#1-架构与安全边界零密钥客户端与服务端全量加解密)
2. [密码学原语与密钥派生体系](#2-密码学原语与密钥派生体系)
3. [全部网络包字节级结构解析](#3-全部网络包字节级结构解析)
   - [3.1 `H1` 握手请求单包](#31-h1-握手请求单包client--server)
   - [3.2 `H2` 握手响应单包](#32-h2-握手响应单包server--client)
   - [3.3 `AddrBlock` 地址块（24 字节）](#33-addrblock-地址块24-字节)
   - [3.4 `C-Cell` 上行载荷单包](#34-c-cell-上行载荷单包client--server)
   - [3.5 `S-Cell` 下行载荷单包](#35-s-cell-下行载荷单包server--client)
   - [3.6 标志位、控制帧 `op` 与流量控制窗口](#36-标志位控制帧-op-与流量控制窗口)
   - [3.7 连续抖动填充与强制 QoS 门槛](#37-连续抖动填充与强制-qos-门槛)
4. [标准 C ABI 规范（`wfp_c.h`）](#4-标准-c-abi-规范wfp_ch)
5. [多语言深度调用模板](#5-多语言深度调用模板)
   - [5.1 原生 C（动态链接库版：服务端 + 客户端 + 流转发 + QoS 压测）](#51-原生-c动态链接库版)
   - [5.2 原生 C++20（全静态库版：3-Hop 匿名电路 + 持续压测控制）](#52-原生-c20全静态库版)
   - [5.3 C# (.NET P/Invoke：完整服务端/客户端与压测)](#53-c-net-pinvoke)
   - [5.4 Rust（支持动态库与全静态库链接的 `build.rs` 与调用示例）](#54-rust-ffi)
   - [5.5 Go（`cgo` 接入模板）](#55-go-cgo)
   - [5.6 Java（JDK 22+ FFM `java.lang.foreign` 无 JNI 调用模板）](#56-java-jdk-22-ffm)
   - [5.7 CMake 与 `pkg-config` 集成配置](#57-cmake-与-pkg-config-集成)
6. [典型场景：HTTPS 网站后端端对端加解密（Web 服务器 ↔ 数据库/存储）](#6-典型场景https-网站后端端对端加解密web-服务器--数据库存储)
   - [6.1 架构拓扑与接入模式](#61-架构拓扑与接入模式)
   - [6.2 Web 侧与数据库侧集成示例（C ABI / C++20）](#62-web-侧与数据库侧集成示例c-abi--c20)
   - [6.3 生产部署安全与运维清单](#63-生产部署安全与运维清单)

---

## 1. 架构与安全边界：零密钥客户端与端到端线缆 AEAD

```text
+-----------------------------------+                 +-----------------------------------+
|         Zero-Key Client           |                 |       Crypto-Full Server          |
|  持有: client_id + DerivArray(32B) |                 |  持有: ServiceKey (32B 私有根密钥)   |
|  不持有 ServiceKey                 |                 |  负责签发 DerivArray 与 RESUME 票据|
+-----------------------------------+                 +-----------------------------------+
                 |                                                      |
                 |  1. H1 (单包, 内嵌 Masked client_id + DerivArray)     |
                 | ---------------------------------------------------> |  verify_deriv_array()
                 |                                                      |  issue_lc_ticket() + H2.km
                 |  2. H2 (单包, 返回 salt2 / lc票据 / km / 策略参数)    |  -> derive_directional_keys()
                 | <--------------------------------------------------- |
                 |                                                      |
                 |  3. C-Cell (单包, 端到端 AES-256-GCM + 内嵌 DerivArray)|  Open(AES-256-GCM) +
                 | ---------------------------------------------------> |  verify_deriv_array(ServiceKey)
                 |                                                      |
                 |  4. S-Cell (单包, 端到端 AES-256-GCM + 真实 HMAC AF)   |  Compute(AF) + Seal(AES-256-GCM)
                 | <--------------------------------------------------- |
```

- **客户端零长期密钥原则**：客户端发出的 `H1` 与每个 `C-Cell` 均**不存储也不依赖服务端的 32 字节长期私钥 `ServiceKey`**，仅持有由服务端离线签发的 32 字节 `DerivArray`（`uint64_t[4]`）。
- **端到端单遍 `AES-256-GCM` 与独立方向棘轮**：握手交换 `salt1`、`salt2`、自认证会话票据 `lc` 与 32 字节 `km` 后，客户端与服务端分别调用 `derive_directional_keys()` 对齐派生双向独立 `DirectionalCellKeys`（`AES-256-GCM`、`AES-256-ECB` 头混淆密钥、`HMAC-SHA256` `AF` 密钥与 `REKEY` 棘轮根秘密）。`C-Cell` 与 `S-Cell` 在网络线缆上直接传输单遍 `AES-256-GCM` 密文与 16 字节认证标签（x86_64 下自动启用 `AES-NI` 4-Block CTR + 4-Block 聚合 `PCLMULQDQ` GHASH——预计算 $H^1..H^4$，每 64 字节仅执行 1 次约简；非 x86_64 自动使用无查表恒定时间软件回退），且客户端对 `S-Cell` 执行完整 8 字节 `HMAC-SHA256` `AF` 恒定时间校验。
- **架构级安全边界**：在保留当前 `Suite 0x05` 零非对称密钥交换单包线缆结构的前提下，有关无静态公钥时的主动 MITM 边界与三跳凭证隔离限制已在 [SECURITY.md](../SECURITY.md) 中透明披露。

---

## 2. 密码学原语与密钥派生体系

### 2.1 `DerivArray`（32 字节派生数组）签发与验证
`DerivArray` 定义为 4 个小端 64 位无符号整数（`std::array<uint64_t, 4>`，线缆序列化为 32 字节 Little-Endian）：
- **签发（`issue_deriv_array`）**：
  - `lanes[0]`、`lanes[1]`：64 位密码学随机数（CSPRNG）。
  - 计算 HMAC-SHA256 验证标签：
    `auth = HMAC-SHA256(ServiceKey, "WFP2/deriv-auth" || LE64(lanes[0]) || LE64(lanes[1]) || LE64(client_id))[0..16]`
  - `lanes[2]` = `LE64(auth[0..8])`，`lanes[3]` = `LE64(auth[8..16])`。
- **服务端恒定时间比对（`verify_deriv_array`）**：
  - 服务端重新计算 `expected = compute_deriv_auth_tag(ServiceKey, deriv[0], deriv[1], client_id)`；
  - 使用恒定时间比较 `ct_equal(actual_lanes_2_3, expected, 16)`，任意 1 bit 篡改或非本服务端签发均立即拒绝。

### 2.2 端到端方向密钥与服务端密钥派生体系

#### A. 会话双向独立密钥状态（`DirectionalCellKeys` + `derive_directional_keys` / `ratchet_directional_keys`）
握手完成后，双端基于 `DerivBytes(32) || H2.km(32)` 与盐 `salt1(16) || salt2(16)` 通过 `HKDF-Extract` 提取初始 `PRK`，再对上行（`is_c2s = true`）与下行（`is_c2s = false`）各自通过 `HKDF-Expand` 独立派生：
- `gcm`（32B `Aes256GcmKey`）：线缆 `C-Cell` / `S-Cell` 单遍端到端 `AES-256-GCM` 密钥（构造期预计算反转域 `h_pow_rev[4]` 即 $H^1..H^4$，驱动 4-Block 聚合 `PCLMULQDQ` GHASH）；
- `ctag_ecb`（32B `Aes256Schedule`）：由 `DirectionalCellKeys::fast_ctag_and_mask()` 执行单次 `AES-256-ECB` 加密，在会话热路径一次输出外头 `CTAG(4) | LMASK(2)` 及可选的 `DERIV_CHK(4)`；
- `af_key`（32B `SecretArray<32>`）：`DirectionalCellKeys::compute_af()` 使用固定 62 字节 $O(1)$ 输入（`"WFP2/af" || FLAGS(1) || CODE(4) || SID(2) || BE64(ctr) || LE64(body_len) || body_head(<=16B) || body_tail(<=16B)`）计算 `HMAC-SHA256` 认证流因子（服务端签发、客户端真实验证）；
- `ratchet_secret`（32B `SecretArray<32>`）：供 `op::REKEY` 单向独立演进下个纪元的棘轮根秘密（`HKDF-Extract("WFP2/rekey-v1!" || BE32(next_epoch) || code, ratchet_secret || new_km)`）。

#### B. 服务端主密钥组合验证状态（`combine_session_keys`）与 `RESUME` 票据
服务端在持有 `ServiceKey` 侧额外提供：
- **`issue_lc_ticket` / `verify_lc_ticket`**：签发与验证 16 字节自认证恢复票据 `lc = CSPRNG(8) || HMAC-SHA256(ServiceKey, "WFP2/lc-ticket" || lc[0..8] || LE64(client_id))[0..8]`；
- **`combine_session_keys`**：以 `IKM = ServiceKey || (DerivBytes[i] ^ ServiceKey[(i*7+3)&31])` 与 `SALT = salt1 || salt2 [|| BE32(epoch)]` 派生服务端侧 `ServerSessionKeys`。

### 2.3 标准握手与帧混淆原语（`client_deriv_*`）
所有握手掩码与非会话帧辅助函数均已采用标准化密码原语实现：
- `client_deriv_tag_and_mask(deriv, ctr)` → 通过 `Keyed-BLAKE2s-256(deriv, "WFP2/c-hdr-key")` 派生 **AES-256-ECB** 密钥加密 `BE64(0) || BE64(ctr)`，生成 4 字节 `CTAG` 与 2 字节 `lmask`
- `client_deriv_keystream(deriv, salt, ctr, buf, len)` → 通过 `Keyed-BLAKE2s-256(deriv, "WFP2/c-ctr-key")` 派生密钥，执行硬件/恒定时间 **AES-256-CTR** 加密 `H1` / `H2` 载荷
- `client_deriv_chk(deriv, ctr, code)` → 通过 RFC 7693 **Keyed BLAKE2s-256** 计算 4 字节 `DERIV_CHK` 绑定 `ctr` 与 `code`
- `client_deriv_mac(deriv, aad, payload)` → 使用 RFC 7693 **Keyed BLAKE2s-256**（以 `DerivBytes(32)` 为密钥，对 `"WFP2/c-mac" || LE64(aad_len) || AAD || LE64(payload_len) || Payload` 带显式长度定界）生成 16 字节外层校验标签

---

## 3. 全部网络包字节级结构解析

协议中多字节整数除显式标注为大端（Big-Endian，主要为 GCM Nonce 与 `AddrBlock` 内网络地址）外，线缆长度与字段均采用**小端序（Little-Endian, LE）**。

### 3.1 `H1` 握手请求单包（Client -> Server）

```text
+--------+----------+----------+--------+--------+-----------------+-----------------+-------------------+--------+
| TLENM  |  TITLE   |   SALT1  |  MARK1 | SLENM  | MASKED_CLIENTID |  MASKED_DERIV   |  SEALED_TLV_BODY  |  TAG   |
|  1 B   |  0..23 B |   16 B   |  8 B   |  2 B   |       8 B       |      32 B       |    sealed_len B   |  16 B  |
+--------+----------+----------+--------+--------+-----------------+-----------------+-------------------+--------+
|<------------------------------- hdr_len = 67 + tlen bytes ------------------------>|
```

- **外层固定头与混淆字段（`hdr_len = 67 + tlen` 字节）**：
  - `TLENM`（1 B）：`tlen ^ BLAKE2s("WFP2/tlen" || SALT1)[0]`，`tlen` 范围 `0..23`；解析端枚举 `tlen ∈ [0..23]` 定位 `SALT1` 并反解出精确头长度。
  - `TITLE`（`tlen` B）：可选 UTF-8 伪装标识字符串。
  - `SALT1`（16 B）：CSPRNG 随机盐，同时存入服务端 `ReplayCache`（默认 **660 秒**有界 SipHash-2-4 防重放窗口）。
  - `MARK1`（8 B）：`Keyed-BLAKE2s-256(DerivBytes, "WFP2/mark!" || TITLE || SALT1 || 0x01)[0..8]`，用于快速过滤主动探测器。
  - `SLENM`（2 B, LE）：`sealed_len ^ LE16(BLAKE2s("WFP2/slen" || SALT1)[0..2])`，合法范围 `[16, 4096]`。
  - `MASKED_CLIENTID`（8 B, LE）+ `MASKED_DERIV`（32 B）：与 `BLAKE2s("WFP2/h1-id" || SALT1 || {0,1})[0..40]` 异或屏蔽后传输，服务端还原 `client_id` 与 `DerivArray` 后立即调用 `verify_deriv_array` 验真。
- **内层 TLV 明文格式**（经 **AES-256-CTR** `client_deriv_keystream(deriv, SALT1, ctr=0)` 加密）：每条 TLV 为 `TYPE(1 B) | LEN(2 B, LE) | VALUE(LEN B)`：

| TLV `TYPE` | 名称 | 长度 | 内容说明 |
|---|---|---|---|
| `0x01` | `VERSION` | 2 B | 协议版本小端 `0x0001`（`kVersion`） |
| `0x02` | `METHOD` | 1 B | `0=CONNECT`, `1=UDP_ASSOCIATE`, `2=PING`, `3=RESUME` |
| `0x03` | `CLIENT_CODE` | 8 B | 客户端随机代码，用于派生 `code_c2s` / `code_s2c` |
| `0x04` | `ADDR_BLOCK` | 24 B | 目标出口或中继地址块（见 3.3 节） |
| `0x05` | `TARGET` | 可变 | 可选字符串目标 |
| `0x06` | `TIMESTAMP` | 8 B | Unix 秒级时间戳（允许偏差 `±300s`） |
| `0x07` | `NONCE` | 16 B | 16 字节唯一防重放 Nonce |
| `0x08` | `CAPS` | 2 B | 能力位掩码（默认 `0x0F`） |
| `0x09` | `PADDING` | 16..128 B | CSPRNG 随机长度填充，平化包长指纹 |
| `0x0B` | `RESUME_LC` | 16 B | 可选：Direct 模式续传时的自认证会话票据 `lc`（服务端经 `verify_lc_ticket` 校验） |

- **`TAG`（16 B）**：`Keyed-BLAKE2s-256`（`client_deriv_mac(deriv, H1[0..hdr_len], SEALED_TLV_BODY)`）。

---

### 3.2 `H2` 握手响应单包（Server -> Client）

```text
+--------+----------+----------+--------+--------+-------------------+--------+
| TLENM  |  TITLE   |   SALT2  |  MARK2 | SLENM  |  SEALED_TLV_BODY  |  TAG   |
|  1 B   |  0..23 B |   16 B   |  8 B   |  2 B   |    sealed_len B   |  16 B  |
+--------+----------+----------+--------+--------+-------------------+--------+
|<-------------- hdr_len = 27 + tlen bytes ----->|
```

- `TITLE`：`<client_title>/<server_tag>`（截断至最多 23 字节）。
- `MARK2`（8 B）：`Keyed-BLAKE2s-256(DerivBytes, "WFP2/mark!" || TITLE || SALT2 || 0x02)[0..8]`。
- 内层 TLV 字段（使用 **AES-256-CTR** `client_deriv_keystream(deriv, SALT2, ctr=1)` 加密）：

| TLV `TYPE` | 名称 | 长度 | 内容说明 |
|---|---|---|---|
| `0x81` | `STATUS` | 1 B | `0=OK`, `1=AUTH_FAIL`, `2=QUOTA`, `3=UNREACHABLE`, `4=UNSUPPORTED_VERSION` |
| `0x82` | `SERVER_CODE` | 8 B | 服务端随机代码 |
| `0x83` | `ADDR_BLOCK` | 24 B | Direct 模式跳转 Exit 节点地址块 |
| `0x84` | `LC` | 16 B | 服务端 `issue_lc_ticket` 签发的自认证会话票据 |
| `0x85` | `KM` | 32 B | 参与 `HKDF-Extract` 派生端到端方向密钥的初始材料 |
| `0x86` | `PARAMS` | 4 B | `[0]=suite(0x05)`, `[1]=padding_profile`, `[2..3]=keepalive_sec(LE)` |
| `0x87` | `EPOCH_TAG` | 4 B | 初始 Epoch 标签（LE32） |
| `0x88` | `PADDING` | 16..96 B | 随机长度填充字节 |

---

### 3.3 `AddrBlock` 地址块（24 字节）

```text
Offset:  0       1..16 (16 B)          17..18 (2 B, LE)    19..23 (5 B)
       +-------+---------------------+-------------------+--------------+
       |  VER  |   IP_ADDR_BYTES     |       PORT        | CSPRNG_NOISE |
       +-------+---------------------+-------------------+--------------+
```
- 首先使用 `csprng_bytes` 填满全部 24 字节随机底噪，避免未用字节暴露固定全零特征：
  - `VER = 0x00`：`none()`（无地址 / 仅电路中继），`PORT = 0`。
  - `VER = 0x04`：`[1..4]` 存放 4 字节 IPv4 网络字节序地址（`[5..16]` 保留随机噪声），`[17..18]` 为小端端口。
  - `VER = 0x06`：`[1..16]` 存放 16 字节 IPv6 网络字节序地址，`[17..18]` 为小端端口。

---

### 3.4 `C-Cell` 上行载荷单包（Client -> Server）

单包总长 `L` 满足 `64 (kMinCell) <= L <= 16384 (kMaxCell)`，结构如下：

```text
+--------+--------+-------------------------------------------------------------------------+--------+
|  CTAG  | LMASK  |                               INNER (L - 22 B)                          |  TAG   |
|  4 B   |  2 B   |                                                                         |  16 B  |
+--------+--------+-------------------------------------------------------------------------+--------+
                  |
                  +-> 解掩码后 Inner 明文结构 (fixed_inner = 45 B + BLEN + PAD):
                      +-------+------+----------+-----+------+---------------+------+-----+
                      | FLAGS | CODE | DERIV_CHK| SID | BLEN |  DERIV_ARRAY  | BODY | PAD |
                      |  1 B  | 4 B  |   4 B    | 2 B | 2 B  |     32 B      |BLEN B|PAD B|
                      +-------+------+----------+-----+------+---------------+------+-----+
```

- **外层包头（6 B AAD）**：
  - `CTAG`（4 B）与 `LMASK`（2 B, LE）：由 `tx_keys.fast_ctag_and_mask(ctr, ctag, len_mask, &dchk)`（**单次 AES-256-ECB**）同步生成 `CTAG(4) | LMASK(2)` 与 `DERIV_CHK(4)`；`LMASK = (L - 16) ^ len_mask`；
- **内层载荷（`45 + body_len + pad_len` B，经单遍 `AES-256-GCM` 端到端加密，Nonce = `BE32(tx_epoch) || BE64(ctr)`）**：
  - `FLAGS`（1 B）：标志位（见 3.6 节）；
  - `CODE`（4 B）：`tx_keys.code`（`code_c2s`）；
  - `DERIV_CHK`（4 B）：会话热路径下取自 `tx_keys.fast_ctag_and_mask()` 输出字节 `[6..10]`（与 `CTAG`/`LMASK` 共享同一次 AES-256-ECB 运算）；独立/旧版兼容编码接口使用 `client_deriv_chk(deriv, ctr, code_c2s)`（Keyed BLAKE2s-256）；
  - `SID`（2 B, LE）：多路复用逻辑流 ID（控制/全局帧为 `0`）；
  - `BLEN`（2 B, LE）：有效载荷 `BODY` 字节长度；
  - **`DERIV_ARRAY`（32 B）**：4 个小端 `uint64_t` 序列化后的客户端派生数组；
  - `BODY`（`BLEN` B）：流数据或控制帧负载；
  - `PAD`（`pad_len` B）：CSPRNG 随机填充字节。
- **包尾（`TAG`，16 B）**：线缆真实 `AES-256-GCM` 认证标签（覆盖 6 B 外层 AAD 与完整 `INNER` 密文）。
- **服务端解码与验真流（`decode_c_cell_server`）**：
  1. 用 `rx_keys.fast_ctag_and_mask(ctr, ...)` 校验 `CTAG`、解出包长 `L` 并生成期望 `DERIV_CHK`；
  2. 执行 `rx_keys.gcm.open_detached(nonce(rx_epoch, ctr), aad(6), inner, inner_len, tag(16))` 恒定时间验证并解密；
  3. 核对 `CODE`，提取内嵌 `DERIV_ARRAY`（偏移 `+13..+45`）；由于 `H1` 握手阶段已通过 `ServiceKey` 验签，会话层每帧热路径显式传入 `reverify_service_key = false`（该参数在头文件中的默认值为 `true`），以恒定时间 `ct_equal(rx_deriv, expected_deriv, 32)` 完成 $O(1)$ 比对，需要时可开启 `verify_deriv_array` 二次验签；随后校验 `DERIV_CHK`。

---

### 3.5 `S-Cell` 下行载荷单包（Server -> Client）

```text
+--------+--------+-----------------------------------------------------------+--------+
|  CTAG  | LMASK  |                       INNER (L - 22 B)                    |  TAG   |
|  4 B   |  2 B   |             [单遍端到端 AES-256-GCM 密文]                 |  16 B  |
+--------+--------+-----------------------------------------------------------+--------+
                  |
                  +-> 解密后 Inner 明文结构 (fixed = 21 B + BLEN + PAD):
                      +-------+------+-----+-----+------+------+------+-----+
                      | FLAGS | CODE | AF4 | SID | BLEN | BODY |  AF  | PAD |
                      |  1 B  | 4 B  | 4 B | 2 B | 2 B  |BLEN B|  8 B |PAD B|
                      +-------+------+-----+-----+------+------+------+-----+
```

- 域分离计数：`wire_ctr = ctr | 0x8000000000000000ULL`（高位域名置 1 区分下行与上行计数器）。
- `AF`（8 B）与 `AF4`（4 B, `AF[0..4]`）：服务端使用 `tx_keys.af_key` 对固定 62 字节 $O(1)$ 输入计算 `HMAC-SHA256("WFP2/af" || FLAGS(1) || CODE(4) || SID(2) || BE64(ctr) || LE64(body_len) || body_head(<=16B) || body_tail(<=16B))[0..8]`（全载荷完整性已由单遍 `AES-256-GCM` 提供，此处 $O(1)$ 采样避免重复全包哈希拖慢千兆路径）；
- **线缆端到端 AEAD 与真实验证**：服务端使用 `tx_keys.gcm.seal_detached(nonce(tx_epoch, wire_ctr), ...)` 直接输出单遍 `AES-256-GCM` 密文及 16 B `TAG`；客户端解包先通过 `rx_keys.gcm.open_detached(...)` 认证解密，再以共享 `rx_keys.af_key` 重新计算完整 8 字节 `AF` 并用 `ct_equal` 校验。

---

### 3.6 标志位、控制帧 `op` 与流量控制窗口

#### `FLAGS` 位掩码（1 B）
| 位 | 常量名 | 值 | 含义 |
|---|---|---|---|
| bit 0 | `PROXY` | `0x01` | 代理模式（在 Exit 节点解析远程目标/域名） |
| bit 1 | `KEEPALIVE` | `0x02` | 心跳保活标记 |
| bit 2 | `PAD` | `0x04` | 纯填充诱饵包（接收端丢弃载荷） |
| bit 3 | `END` | `0x08` | 逻辑流本地写入结束（半关闭） |
| bit 4 | `CONTROL` | `0x10` | 控制指令帧（`BODY[0]` 为 `op`） |
| bit 5 | `REKEY` | `0x20` | 会话密钥纪元轮换事件 |

#### 控制指令帧 `BODY = OP(1 B) | PAYLOAD`
| `op` | 常量 | `SID` | `PAYLOAD` 格式 | 说明 |
|---|---|---|---|---|
| `0x01` | `OPEN` | 新流 ID | UTF-8 `"host:port"` | 请求开启新代理/直连流 |
| `0x02` | `OPEN_OK` | 流 ID | 空 | 流创建成功 |
| `0x03` | `OPEN_ERR` | 流 ID | 错误码（1 B） | 流创建拒绝 |
| `0x04` | `DATA` | 流 ID | 原始字节 | 流数据传输 |
| `0x05` | `FIN` | 流 ID | 空 | 流写端关闭 |
| `0x06` | `RST` | 流 ID | 空 | 流异常重置 |
| `0x07` | `WINDOW` | 流 ID | `inc`（4 B, LE） | 信用窗口增量（初始窗口 `kInitWindow = 4 MiB`，消费满 `1 MiB` 自动回送） |
| `0x08` | `PING` | `0` | 8 B 随机 Nonce | 往返时延探测 |
| `0x09` | `PONG` | `0` | 原 8 B Nonce | 心跳回显并更新 `rtt_us` |
| `0x0A` | `REKEY` | `0` | 32 B 新密钥材料 `new_km` | 发送端发送后递增 `tx_epoch_`、调用 `ratchet_directional_keys` 更新发送端密钥并清零 `send_ctr_`；接收端验签读取 `new_km` 后同步递增 `rx_epoch_`、棘轮更新接收端密钥并清零 `recv_ctr_` |
| `0x0B` | `CLOSE` | `0` | 1 B 状态码 | 关闭整条物理会话 |
| `0x0C` | `EXTEND` | 流 ID | 下一跳 `"host:port"` | 3-Hop 电路向外延伸一跳并套嵌新 `WfpSession` |
| `0x0D` | `EXTENDED` | 流 ID | 空 | 中继延伸成功确认 |

---

### 3.7 连续抖动填充与强制 QoS 门槛

- **连续抖动填充档位（`PaddingProfile`）**：随机填充长度从 `[min_pad, min_pad + clamp(round(k * effective_inner_len), 16, 512)]` 均匀采样：
  - `Off` (`0`)：`k = 0.00`（最小包长仅补足 `kMinCell = 64`）
  - `Bulk` (`1`)：`k = 0.08`
  - `Balanced` (`2`, 默认)：`k = 0.25`
  - `Interactive` (`3`)：`k = 0.80`
- **Keepalive 间隔**：`[20,000 ms, 45,000 ms]` 连续随机重采样。
- **强制 QoS 门槛（`QosGate`）**：
  - `uplink_ok`: `uplink_gbps >= 2.0`
  - `downlink_ok`: `downlink_gbps >= 2.0`
  - `loss_ok`: `packet_loss_pct <= 5.0`
  - 三项同时为真则 `passed = 1`。

---

## 4. 标准 C ABI 规范（`wfp_c.h`）

### 4.1 状态码、常量与 POD 结构体（严格 C 对齐）
- 状态码：`WFP_OK (0)`、`WFP_ERR_INVALID (-1)`、`WFP_ERR_IO (-2)`、`WFP_ERR_CRYPTO (-3)`、`WFP_ERR_HANDSHAKE (-4)`、`WFP_ERR_INTERNAL (-5)`。
- 关键结构体（所有字段均为 64 位或 32 位定宽基础类型，各语言可直接按顺序布局映射）：
  - `wfp_service_key_t`：32 B (`uint8_t bytes[32]`)
  - `wfp_deriv_array_t`：40 B (`uint64_t client_id` + `uint64_t lanes[4]`)
  - `wfp_qos_snapshot_t`：96 B（12 个 `uint64_t` 统计计数）
  - `wfp_qos_gate_report_t`：40 B（3 个 `double` + 4 个 `int32_t` 布尔标志）
  - `wfp_bench_result_t`：104 B（`gate` + `elapsed_sec` + 7 个 `uint64_t`）
  - `wfp_sustained_stats_t`：160 B（3 个 `double` + `snapshot` + `cumulative_gate`）

### 4.2 导出函数与句柄生命周期速查
| 类别 | 函数列表 | 释放函数（必须调用以防泄漏） |
|---|---|---|
| 基础信息 | `wfp_version`, `wfp_abi_version`, `wfp_last_error` | — |
| 密钥与数组 | `wfp_keygen_server`, `wfp_issue_deriv_array`, `wfp_verify_deriv_array`, `wfp_save_server_key_file`, `wfp_load_server_key_file`, `wfp_save_client_deriv_file`, `wfp_load_client_deriv_file` | POD 值类型，无堆分配 |
| 服务端 | `wfp_server_start`, `wfp_server_addr`, `wfp_server_port`, `wfp_server_active_sessions` | `wfp_server_stop` |
| 客户端会话 | `wfp_client_connect`, `wfp_session_get_metrics`, `wfp_session_rekey` | `wfp_session_close` |
| 多路复用流 | `wfp_stream_open`, `wfp_stream_write`, `wfp_stream_read`, `wfp_stream_shutdown_write` | `wfp_stream_close` |
| 三跳电路 | `wfp_circuit_connect`, `wfp_circuit_exit_session`（返回独立包装的 `wfp_session_t*`） | `wfp_circuit_close`（及分别释放提取出的 `wfp_session_t*`） |
| SOCKS5 代理 | `wfp_socks5_start`, `wfp_socks5_addr` | `wfp_socks5_stop` |
| QoS 压测 | `wfp_run_qos_benchmark`, `wfp_stress_start`, `wfp_stress_poll` | `wfp_stress_stop` |

---

## 5. 多语言深度调用模板

### 5.1 原生 C（动态链接库版）

演示在同一进程中：签发密钥与 `DerivArray` → 启动加密服务端 → 零密钥客户端接入 → 建立本地 SOCKS5 并验证强制 2 Gbps / 5% 丢包门槛。

```c
#include <stdio.h>
#include <string.h>
#include "wfp/wfp_c.h"

int main(void) {
    wfp_service_key_t srv_key;
    wfp_deriv_array_t cli_deriv;

    if (wfp_keygen_server(&srv_key) != WFP_OK ||
        wfp_issue_deriv_array(&srv_key, 1001, &cli_deriv) != WFP_OK) {
        fprintf(stderr, "key setup error: %s\n", wfp_last_error());
        return 1;
    }

    wfp_server_t* srv = wfp_server_start(
        "127.0.0.1:0", &srv_key, WFP_PADDING_BALANCED, WFP_PROBE_SILENT, NULL, NULL, 0);
    if (!srv) {
        fprintf(stderr, "server start error: %s\n", wfp_last_error());
        return 1;
    }

    char srv_addr[64];
    wfp_server_addr(srv, srv_addr, sizeof(srv_addr));
    printf("Server listening on %s\n", srv_addr);

    wfp_session_t* sess = wfp_client_connect(
        srv_addr, &cli_deriv, WFP_PADDING_BALANCED, "c-sdk-demo", 5000);
    if (!sess) {
        fprintf(stderr, "client connect error: %s\n", wfp_last_error());
        wfp_server_stop(srv);
        return 1;
    }

    wfp_socks5_t* socks = wfp_socks5_start("127.0.0.1:0", sess, 1);
    char socks_addr[64];
    wfp_socks5_addr(socks, socks_addr, sizeof(socks_addr));
    printf("SOCKS5 ready at %s\n", socks_addr);

    wfp_bench_result_t bench;
    if (wfp_run_qos_benchmark(128ULL * 1024ULL * 1024ULL, 4, WFP_PADDING_BALANCED, &bench) == WFP_OK) {
        printf("QoS Gate: up=%.2f Gbps, down=%.2f Gbps, loss=%.3f%% -> %s\n",
               bench.gate.uplink_gbps, bench.gate.downlink_gbps,
               bench.gate.packet_loss_pct, bench.gate.passed ? "PASS" : "FAIL");
    }

    wfp_socks5_stop(socks);
    wfp_session_close(sess);
    wfp_server_stop(srv);
    return 0;
}
```

编译命令：
- **Windows (MSVC)**：`cl /I dist\dynamic\include example.c dist\dynamic\lib\windows-x64\wfp.lib`（运行时将 `wfp.dll` 放到同目录）
- **Linux (GCC/Clang)**：`gcc -I dist/dynamic/include example.c -L dist/dynamic/lib/linux-x64 -lwfp -Wl,-rpath,'$ORIGIN' -o example`

---

### 5.2 原生 C++20（全静态库版）

直接链接 `dist/static/` 中的全静态库（无需任何外部 DLL / `.so`），演示 **3-Hop 匿名电路** 与 **持续全双工压测控制**：

```cpp
#include <chrono>
#include <iostream>
#include <thread>
#include "wfp/config.hpp"
#include "wfp/transport.hpp"

int main() {
    auto srv_key = wfp::ServerKeyConfig::generate();
    auto cli_deriv = wfp::ClientDerivConfig::issue_for(srv_key, 2026);

    wfp::ServerConfig scfg;
    scfg.listen_addr = "127.0.0.1:0";
    scfg.keys = srv_key;
    scfg.profile = wfp::PaddingProfile::Balanced;
    scfg.block_private_targets = false; // 公网边缘节点建议设为 true 以拦截 RFC1918/回环 SSRF（169.254.169.254 默认无条件拦截）

    auto guard = wfp::start_server(scfg);
    auto middle = wfp::start_server(scfg);
    auto exit_node = wfp::start_server(scfg);

    wfp::ClientConfig ccfg;
    ccfg.deriv = cli_deriv;
    ccfg.profile = wfp::PaddingProfile::Balanced;
    auto circuit = wfp::connect_circuit({guard->addr(), middle->addr(), exit_node->addr()}, ccfg);

    auto socks = wfp::start_socks5_proxy("127.0.0.1:0", circuit->exit_session(), true);
    std::cout << "3-Hop SOCKS5 endpoint: " << socks->addr() << "\n";

    // 启动可持续启停的全双工压测并每秒采样一次
    auto stress = wfp::start_sustained_qos_stress(4, wfp::PaddingProfile::Balanced);
    for (int i = 0; i < 3; ++i) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
        auto st = stress->poll_stats();
        std::cout << "[" << st.elapsed_sec << "s] inst_up=" << st.inst_uplink_gbps
                  << " Gbps inst_dn=" << st.inst_downlink_gbps << " Gbps\n";
    }
    stress->stop();

    socks->shutdown();
    circuit->close();
    exit_node->shutdown();
    middle->shutdown();
    guard->shutdown();
    return 0;
}
```

编译命令：
- **Windows (MSVC)**：`cl /std:c++20 /EHsc /MT /DNOMINMAX /DWIN32_LEAN_AND_MEAN /I dist\static\include app.cpp dist\static\lib\windows-x64\wfp_static.lib ws2_32.lib bcrypt.lib`
- **Linux (GCC/Clang)**：`g++ -std=c++20 -O3 -I dist/static/include app.cpp dist/static/lib/linux-x64/libwfp_static.a -lpthread -o app`

---

### 5.3 C# (.NET P/Invoke)

引用 [`bindings/csharp/WfpNative.cs`](../bindings/csharp/WfpNative.cs)，将 `wfp.dll`（Windows）或 `libwfp.so`（Linux）放在应用运行目录：

```csharp
using System;
using System.Text;
using Wfp.Native;

class Program
{
    static void Main()
    {
        Console.WriteLine($"WFP Version: {WfpNative.GetVersion()}");

        var key = WfpServiceKey.Create();
        var deriv = WfpDerivArray.Create();
        if (WfpNative.wfp_keygen_server(ref key) != 0 ||
            WfpNative.wfp_issue_deriv_array(ref key, 7, ref deriv) != 0)
        {
            throw new Exception(WfpNative.GetLastError());
        }

        IntPtr srv = WfpNative.wfp_server_start(
            "127.0.0.1:0", ref key, WfpNative.PADDING_BALANCED, WfpNative.PROBE_SILENT, null, null, 0);
        var buf = new byte[128];
        WfpNative.wfp_server_addr(srv, buf, (UIntPtr)buf.Length);
        string addr = Encoding.ASCII.GetString(buf).TrimEnd('\0');

        IntPtr sess = WfpNative.wfp_client_connect(addr, ref deriv, WfpNative.PADDING_BALANCED, "cs-app", 5000);
        if (WfpNative.wfp_run_qos_benchmark(64UL * 1024 * 1024, (UIntPtr)4, WfpNative.PADDING_BALANCED, out var res) == 0)
        {
            Console.WriteLine($"Up={res.Gate.UplinkGbps:F2}Gbps Down={res.Gate.DownlinkGbps:F2}Gbps Loss={res.Gate.PacketLossPct:F3}% Passed={res.Gate.Passed}");
        }

        WfpNative.wfp_session_close(sess);
        WfpNative.wfp_server_stop(srv);
    }
}
```

---

### 5.4 Rust FFI

**1. `build.rs`（切换动态库与全静态库）**：

```rust
fn main() {
    if cfg!(feature = "wfp_static") {
        #[cfg(target_os = "windows")]
        {
            println!("cargo:rustc-link-search=native=dist/static/lib/windows-x64");
            println!("cargo:rustc-link-lib=static=wfp_static");
            println!("cargo:rustc-link-lib=dylib=ws2_32");
            println!("cargo:rustc-link-lib=dylib=bcrypt");
        }
        #[cfg(target_os = "linux")]
        {
            println!("cargo:rustc-link-search=native=dist/static/lib/linux-x64");
            println!("cargo:rustc-link-lib=static=wfp_static");
            println!("cargo:rustc-link-lib=dylib=stdc++");
            println!("cargo:rustc-link-lib=dylib=pthread");
        }
    } else {
        #[cfg(target_os = "windows")]
        println!("cargo:rustc-link-search=native=dist/dynamic/lib/windows-x64");
        #[cfg(target_os = "linux")]
        println!("cargo:rustc-link-search=native=dist/dynamic/lib/linux-x64");
        println!("cargo:rustc-link-lib=dylib=wfp");
    }
}
```

**2. 调用示例（引入 [`bindings/rust/wfp_ffi.rs`](../bindings/rust/wfp_ffi.rs)）**：

```rust
mod wfp_ffi;
use wfp_ffi::*;

fn main() {
    unsafe {
        let mut key = wfp_service_key_t::default();
        let mut deriv = wfp_deriv_array_t::default();
        assert_eq!(wfp_keygen_server(&mut key), WFP_OK);
        assert_eq!(wfp_issue_deriv_array(&key, 1, &mut deriv), WFP_OK);
        assert_eq!(wfp_verify_deriv_array(&deriv, &key), 1);

        let mut bench = wfp_bench_result_t::default();
        assert_eq!(
            wfp_run_qos_benchmark(64 * 1024 * 1024, 4, WFP_PADDING_BALANCED, &mut bench),
            WFP_OK
        );
        println!(
            "Rust QoS: up={:.2} Gbps, down={:.2} Gbps, loss={:.3}%, passed={}",
            bench.gate.uplink_gbps,
            bench.gate.downlink_gbps,
            bench.gate.packet_loss_pct,
            bench.gate.passed
        );
    }
}
```

---

### 5.5 Go (`cgo`)

直接使用 [`bindings/go/wfp.go`](../bindings/go/wfp.go) 包：

```go
package main

import (
	"fmt"
	"log"
	"wfp"
)

func main() {
	key, err := wfp.KeygenServer()
	if err != nil {
		log.Fatal(err)
	}
	deriv, err := wfp.IssueDerivArray(key, 10)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Verify DerivArray:", wfp.VerifyDerivArray(deriv, key))

	srv, err := wfp.StartServer("127.0.0.1:0", key, wfp.PaddingBalanced)
	if err != nil {
		log.Fatal(err)
	}
	defer srv.Stop()

	sess, err := wfp.ConnectClient(srv.Addr(), deriv, wfp.PaddingBalanced, "go-demo", 5000)
	if err != nil {
		log.Fatal(err)
	}
	defer sess.Close()

	bench, err := wfp.RunQosBenchmark(64*1024*1024, 4, wfp.PaddingBalanced)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Go QoS: up=%.2f Gbps down=%.2f Gbps loss=%.3f%% passed=%d\n",
		bench.gate.uplink_gbps, bench.gate.downlink_gbps, bench.gate.packet_loss_pct, bench.gate.passed)
}
```

构建（以 Linux 动态库为例，Windows 下使用 MinGW/MSVC 链接 `wfp.lib` 亦可）：
```bash
CGO_CFLAGS="-Idist/dynamic/include" CGO_LDFLAGS="-Ldist/dynamic/lib/linux-x64 -lwfp" go run .
```

---

### 5.6 Java (JDK 22+ FFM)

直接运行或扩展 [`bindings/java/WfpNative.java`](../bindings/java/WfpNative.java)，无需编译 C/JNI 胶水代码：

```java
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.file.Path;
import wfp.ffi.WfpNative;

public class Demo {
    public static void main(String[] args) throws Throwable {
        Path dll = Path.of("dist/dynamic/lib/windows-x64/wfp.dll");
        try (Arena arena = Arena.ofConfined()) {
            WfpNative wfp = new WfpNative(dll, arena);

            MemorySegment key = arena.allocate(WfpNative.SERVICE_KEY_LAYOUT);
            MemorySegment deriv = arena.allocate(WfpNative.DERIV_ARRAY_LAYOUT);
            wfp.wfp_keygen_server.invoke(key);
            wfp.wfp_issue_deriv_array.invoke(key, 1L, deriv);

            MemorySegment bench = arena.allocate(WfpNative.BENCH_RESULT_LAYOUT);
            wfp.wfp_run_qos_benchmark.invoke(64L * 1024 * 1024, 4L, WfpNative.PADDING_BALANCED, bench);

            double up = bench.get(ValueLayout.JAVA_DOUBLE, 0);
            double down = bench.get(ValueLayout.JAVA_DOUBLE, 8);
            double loss = bench.get(ValueLayout.JAVA_DOUBLE, 16);
            int passed = bench.get(ValueLayout.JAVA_INT, 36);
            System.out.printf("Java FFM QoS: up=%.2f Gbps, down=%.2f Gbps, loss=%.3f%%, passed=%d%n",
                up, down, loss, passed);
        }
    }
}
```

---

### 5.7 CMake 与 `pkg-config` 集成

- **CMake 动态库接入**：
  ```cmake
  include("${CMAKE_SOURCE_DIR}/dist/dynamic/cmake/wfpDynamicConfig.cmake")
  target_link_libraries(your_app PRIVATE wfp::dynamic)
  ```
- **CMake 全静态库接入**：
  ```cmake
  include("${CMAKE_SOURCE_DIR}/dist/static/cmake/wfpStaticConfig.cmake")
  target_link_libraries(your_app PRIVATE wfp::static)
  ```
- **Linux `pkg-config`**：
  ```bash
  PKG_CONFIG_PATH=dist/dynamic/pkgconfig pkg-config --cflags --libs wfp
  PKG_CONFIG_PATH=dist/static/pkgconfig  pkg-config --cflags --libs wfp-static
  ```

---

## 6. 典型场景：HTTPS 网站后端端对端加解密（Web 服务器 ↔ 数据库/存储）

当网站面向浏览器仅提供**标准 HTTPS 网页浏览与文件下载**（要求浏览器零插件、零 JS 改造）时，WFP 可作为**后端传输安全与多路复用加密层**，部署于 **Web 服务器 ↔ 数据库 / 对象存储**之间，实现客户端无感知的后端链路加解密。

### 6.1 架构拓扑与接入模式

```text
[用户浏览器]
    │  标准 HTTPS (TLS 1.3)，常规 GET/Range 下载，无需任何改造
    ▼
[Web 服务器 / 下载边缘节点]  (仅持有 client_id + DerivArray，无 ServiceKey)
    │
    ├─ 接入模式 A（直连 SDK）：业务线程通过 wfp_stream_open(sess, "127.0.0.1:5432", 0) 复用连接池
    ├─ 接入模式 B（边车转发）：本地 WFP 边车映射 127.0.0.1:<local_port> → WfpStream 多路复用通道
    │
    ▼  WFP 单包加密隧道 (H1/H2 + C-Cell/S-Cell, AES-256-GCM, 单连接至多 1024 并发流, 4 MiB 滑动窗口)
[数据库侧 WFP Server]  (持有 ServiceKey，按 H1.client_id + DerivArray 验真并完成服务端加解密)
    │
    ▼  TCP 127.0.0.1:<db_port>（仅回环访问本机服务）
[数据库 (PostgreSQL/MySQL) 或对象存储/文件后端 (MinIO/NAS)]
```

- **职责清晰隔离**：公网边缘的浏览器 ↔ Web 服务器由标准 HTTPS/TLS 负责证书鉴权与下载断点续传；Web 服务器 ↔ 后端数据节点由 WFP 的单连接多路复用、`4 MiB` 信用滑动窗口与 4-Block 聚合 `PCLMULQDQ` AES-256-GCM 流水线承担高速加解密与吞吐背压（Release 实测 >10 Gbps）。
- **Web 节点失陷隔离（零长期私钥）**：每台 Web 前端仅分配独立的 `client_id` 与 `DerivArray`（通过 `wfp_issue_deriv_array` 签发），Web 机器上不保存服务端的 `ServiceKey`。

### 6.2 Web 侧与数据库侧集成示例（C ABI / C++20）

#### 1. 离线签发（在数据库侧管理机执行一次）
为每台 Web 服务器签发独立 `client_id`，将服务端密钥留在数据库侧，仅把 `web1.deriv.json` 分发到对应 Web 服务器：
```c
wfp_service_key_t db_key;
wfp_deriv_array_t web1_deriv;
wfp_keygen_server(&db_key);
wfp_issue_deriv_array(&db_key, 10001, &web1_deriv);
wfp_save_server_key_file("/etc/wfp/db-service-key.json", &db_key);
wfp_save_client_deriv_file("/tmp/web1.deriv.json", &web1_deriv); /* 仅分发此文件到 Web 节点 */
```

#### 2. 数据库侧 WFP Server 启动与本地端口绑定
数据库（例如 PostgreSQL `5432` 或文件服务 `9000`）仅监听 `127.0.0.1`，数据库宿主机上启动 WFP Server（注意 `block_private_targets` 保持 `false` 以允许 WFP Server 转发到本机 `127.0.0.1:<db_port>`）：
```c
wfp_service_key_t db_key;
wfp_load_server_key_file("/etc/wfp/db-service-key.json", &db_key);

/* 仅监听与 Web 集群互联的网卡/内网地址；生产公网环境需叠加 WireGuard/IPsec/mTLS（见 6.3 节） */
wfp_server_t* db_srv = wfp_server_start(
    "10.0.2.10:8443", &db_key, WFP_PADDING_BALANCED, WFP_PROBE_SILENT, NULL, NULL, 0);
```

> **提示**：`wfp_server_start` / `wfp::start_server` 默认按客户端 `wfp_stream_open` 请求的目标拨号（受 `block_private_targets` 与 `169.254.169.254` SSRF 规则约束）。若需在应用层把服务端转发目标**白名单硬锁死为唯一本机端口**（如只允许 `127.0.0.1:5432`），可直接使用 [`WfpSession::start()`](../include/wfp/session.hpp) 传入自定义 `OpenStreamFn`，或通过数据库宿主机防火墙/网络命名空间隔离限制仅访问本地数据库端口。

#### 3. Web 服务器侧并发读取数据流并向浏览器响应 HTTPS 下载
Web 节点启动时建立一条（或池化数条）`WfpSession`，每个浏览器下载/查询请求复用 `wfp_stream_open` 打开一个独立逻辑流（`sid`）：
```c
wfp_deriv_array_t web1_deriv;
wfp_load_client_deriv_file("/etc/wfp/web1.deriv.json", &web1_deriv);

wfp_session_t* db_sess = wfp_client_connect(
    "10.0.2.10:8443", &web1_deriv, WFP_PADDING_BALANCED, "web-edge-01", 5000);

/* 为当前 HTTP 请求开辟一条隔离逻辑流，经加密隧道连接数据库侧本机端口 */
wfp_stream_t* st = wfp_stream_open(db_sess, "127.0.0.1:5432", 0);
/* ... 向 st 发送查询/文件读取请求，循环 wfp_stream_read(st, buf, cap) 写入 HTTPS 响应体 ... */
wfp_stream_shutdown_write(st);
wfp_stream_close(st);
```

### 6.3 生产部署安全与运维清单

部署前请逐项核对以下密码学与工程边界（完整证明与测试向量见 [`docs/PACKET_CRYPTO_SPEC.md`](PACKET_CRYPTO_SPEC.md)）：

1. **不可信网络下的外层加密要求（关键）**：
   - 如 [`PACKET_CRYPTO_SPEC.md` §7.6](PACKET_CRYPTO_SPEC.md#76-命题-6负结果被动观察者可恢复全部会话密钥) 与 [`SECURITY.md`](../SECURITY.md) 所证，当前 `Suite 0x05` 的 `H1` 握手不包含非对称密钥交换（`DerivArray` 仅用 `SALT1` 推导的公开掩码遮盖）。若攻击者可在 Web 服务器与数据库之间**被动抓包 `H1 + H2`**，即可还原 `DerivArray` 与 `km` 并解密后续流量，且不具备前向保密（FS）。
   - **部署建议**：仅在**隔离内网 / VPC 私有安全子网**直接裸跑；若 Web 服务器与数据库跨公网或不可信链路口通信，**必须在下层叠加 WireGuard / IPsec / mTLS**，或等待引入 `X25519 + ML-KEM-768` 的 `Suite 0x06` 协议版本。
2. **下载主导（S2C）流量的 `REKEY` 密钥轮换策略**：
   - 当前自动 `REKEY`（`1800 s` / `64 GiB` / `2^30` 帧）仅在**客户端发送方向（C2S）**触发（见 [`PACKET_CRYPTO_SPEC.md` §9 #6](PACKET_CRYPTO_SPEC.md#9-已知限制与未满足的性质)）。
   - 网站下载场景下绝大部分字节从**数据库侧下发到 Web 节点（S2C）**。若服务端基于 `WfpSession::start()` 自建接入服务，应在下载大连接上定期（例如每 `32–64 GiB` 或每 `30 min`）调用 `session->trigger_rekey()`；若直接使用 `wfp_server_start` / `wfp_client_connect`，则建议 Web 连接池定期主动重连替换长会话，以保持单密钥处理的 GCM 分组数处于低优势安全区间（`<= 2^32` 分组对应 $\mathrm{Adv}^{\mathrm{priv}} \le 2^{-65}$）。
3. **目标端口最小权限（防内网横向移动）**：
   - 数据库侧需要设 `block_private_targets = false` 才能连接 `127.0.0.1:<db_port>`，因此应配合 `WfpSession::start` 的 `OpenStreamFn` 目标校验或本机出站规则，禁止转发至数据库/存储端口之外的任意内网主机。
4. **凭据轮换与主机安全**：
   - 为每台 Web 服务器分配唯一 `client_id`，发现某台 Web 边缘主机异常时立即替换服务端 `ServiceKey` 或拒绝对应 `client_id`；`db-service-key.json` 与 `*.deriv.json` 在 POSIX 下默认以 `0600` 权限落盘，切勿提交至代码仓库。
