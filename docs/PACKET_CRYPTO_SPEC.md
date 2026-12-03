# WFP 包体加解密密码学规范、验证与证明

**适用版本**：`wfp_minimal v0.7.0`（`kSuiteDerivServerCrypto = 0x05`）｜**范围**：握手包 `H1`/`H2` 与会话包 `C-Cell`/`S-Cell` 的逐字节加解密实现方法、密钥层级、安全论证、边界与可复现验证。

> 本文档只描述**当前实现**（`src/core/crypto.cpp`、`src/core/wire.cpp`、`src/core/session.cpp`），不描述计划中的改进。凡写作“证明”之处均给出前提假设；凡实现**不满足**的性质均在 §7 与 §9 明确列出，不做回避。

---

## 目录

1. [结论摘要](#1-结论摘要)
2. [符号与原语实现映射](#2-符号与原语实现映射)
3. [密钥层级与域分离](#3-密钥层级与域分离)
4. [握手包 H1 / H2 加解密](#4-握手包-h1--h2-加解密)
5. [会话包 C-Cell / S-Cell 加解密](#5-会话包-c-cell--s-cell-加解密)
6. [AES-256-GCM 实现细节与 REKEY 棘轮](#6-aes-256-gcm-实现细节与-rekey-棘轮)
7. [安全性论证与证明](#7-安全性论证与证明)
8. [验证：独立参考实现交叉校验](#8-验证独立参考实现交叉校验)
9. [已知限制与未满足的性质](#9-已知限制与未满足的性质)
10. [复现步骤](#10-复现步骤)

---

## 1. 结论摘要

| 性质 | 结论 | 依据 |
|---|---|---|
| 会话包（`C-Cell`/`S-Cell`）完整性与真实性 | **成立**，前提：对手不知道 `DerivArray`（假设 A0） | §7.1 / 7.3，AES-256-GCM，128 bit 标签 |
| 会话包机密性 | **成立**，前提同 A0 | §7.1 |
| 会话内重放 / 重排 / 方向混淆 / 跨纪元 | **被拒绝** | §7.4，实测 §8 |
| 密钥与 Nonce 唯一性 | **成立**（计数器单写线程 + 方向独立密钥 + 纪元独立密钥） | §7.2 |
| 握手包篡改检测 | **成立**（Keyed BLAKE2s-256 截断 128 bit） | §7.5 |
| 客户端凭据不可伪造 | **成立**（HMAC-SHA256 截断 128 bit，需 `ServiceKey`） | §7.5 |
| **对被动窃听者的机密性** | **不成立** | §7.6：`DerivArray` 在 `H1` 中仅被**公开可计算**的掩码遮盖 |
| 前向保密 / 入侵后恢复 | **不提供** | §7.6 |

**核心事实（已由 §8 脚本复现）**：`H1` 中的 `client_id` 与 `DerivArray` 仅与 `BLAKE2s("WFP2/h1-id" ‖ SALT1 ‖ idx)`（无密钥）异或。任何能看到 `H1` 的人可还原 `DerivArray`，进而解密 `H2` 获得 `km`，推导出全部会话密钥。因此**线缆层密码学只在“对手看不到 `H1` 或 `DerivArray` 经带外保密”时才提供机密性**。这与 [`SECURITY.md`](../SECURITY.md) 中 *Known Architectural Boundaries #1* 一致；彻底解决需要引入非对称密钥交换的新套件（`Suite 0x06`），不属于实现方法层修补。

---

## 2. 符号与原语实现映射

| 记号 | 含义 | 实现 |
|---|---|---|
| `‖` | 字节串连接 | — |
| `LE16/LE64/BE32/BE64` | 定长整数小端/大端编码 | `store_le64` / `store_be64` 等 |
| `D` | `DerivArray` 序列化 32 字节：4 个 `uint64` 小端 | `deriv_to_bytes` |
| `B2s(m)` | BLAKE2s-256（RFC 7693，无密钥） | `blake2s_256` |
| `B2s_k(m)` | Keyed BLAKE2s-256，`kk ≤ 32` | `blake2s_256_keyed` / `Blake2sCtx(key,32)`，参数块 `0x01010020 ‖ kk<<8` |
| `HMAC(k,m)` | HMAC-SHA256（RFC 2104） | `hmac_sha256` |
| `HKDF-Ext(salt,ikm)` / `HKDF-Exp(prk,info,L)` | RFC 5869 | `hkdf_extract` / `hkdf_expand` |
| `ECB_k(x)` | 单块 AES-256 加密 | `Aes256Schedule::encrypt_block`（AES-NI 或恒定时间便携路径） |
| `CTR_k(nonce12, ctr0)` | AES-256-CTR，32 位大端计数器 | `Aes256Schedule::ctr_xor` |
| `GCM_k` | AES-256-GCM，12 字节 Nonce，16 字节分离标签 | `Aes256GcmKey::seal_detached` / `open_detached` |
| `ct_eq` | 恒定时间比较 | `ct_equal`（`volatile` 累加 + 编译器屏障） |
| `CSPRNG` | 失败即清零并抛异常 | `csprng_bytes`（`BCryptGenRandom` / `getrandom` / `/dev/urandom`） |

所有原语均在 `crypto.cpp` 中自实现、不依赖第三方库。AES / GCM 的正确性由 NIST SP 800-38D Test Case 16 对 AES-NI 与便携路径分别验收（`tests/wfp_tests.cpp` 测试 1），并由 §8 与 Python `cryptography`（OpenSSL）逐字节交叉比对。

---

## 3. 密钥层级与域分离

```text
ServiceKey (32B, 仅服务端)
  ├─ HMAC("WFP2/deriv-auth"‖LE64(l0)‖LE64(l1)‖LE64(cid))[0..16]  → DerivArray.lanes[2..3]      (凭据证书)
  └─ HMAC("WFP2/lc-ticket"‖n8‖LE64(cid))[0..8]                    → lc[8..16]                  (RESUME 票据)

DerivArray D (客户端持有, 32B)  ← 假设 A0：对手不知道
  ├─ 握手层（每次握手复用同一组派生密钥）
  │    K_ctr = B2s_k(D, "WFP2/c-ctr-key")   → H1/H2 载荷 AES-256-CTR
  │    K_hdr = B2s_k(D, "WFP2/c-hdr-key")   → （独立/兼容接口）CTAG/LMASK PRF
  │    K_mac = D（直接作 BLAKE2s 密钥）      → H1/H2 TAG、MARK
  └─ 会话层
       PRK = HKDF-Ext(salt = SALT1‖SALT2, ikm = D ‖ km)
       dir_code(c2s|s2c) = B2s(client_code(8) ‖ lc(16) ‖ 0x01|0x02)[0..4]
       对每个方向 d ∈ {c2s, s2c}：
         K_gcm[d] = HKDF-Exp(PRK, "WFP2/e2e-"‖d‖lc‖dir_code,   32)
         K_hdr[d] = HKDF-Exp(PRK, "WFP2/hdr-"‖d‖"!!"‖dir_code, 32)
         K_af [d] = HKDF-Exp(PRK, "WFP2/af-" ‖d‖"!" ‖lc,       32)
         K_rat[d] = HKDF-Exp(PRK, "WFP2/rat-"‖d‖"!!"‖lc,       32)
```

`d` 字面量为 `c2s` / `s2c`。四个 `info` 前缀两两不同、且包含方向标签，保证：不同用途、不同方向的密钥在 HKDF-Expand 下相互独立（§7.2）。握手层用 `D` 直接作 BLAKE2s 密钥与用 `B2s_k(D,label)` 派生 AES 密钥，是不同标签/不同位置的两种 PRF 调用，满足密钥分离（假设 Keyed BLAKE2s 为 PRF，见 §7.5）。

---

## 4. 握手包 H1 / H2 加解密

### 4.1 H1 构造（`build_h1`）

```text
输入: client_id, D, title(≤23B), TLV 明文 P (VERSION|METHOD|CLIENT_CODE|ADDR_BLOCK|TARGET|TIMESTAMP|NONCE|CAPS|[RESUME_LC]|PADDING)
1. SALT1 ← CSPRNG(16)
2. tlenm = |title| ⊕ B2s("WFP2/tlen"‖SALT1)[0]
3. MARK  = B2s_k(D, "WFP2/mark!"‖title‖SALT1‖0x01)[0..8]
4. slenm = |P| ⊕ LE16(B2s("WFP2/slen"‖SALT1)[0..2])
5. mask40 = B2s("WFP2/h1-id"‖SALT1‖0x00) ‖ B2s("WFP2/h1-id"‖SALT1‖0x01)[0..8]      ← 无密钥
   masked = (LE64(client_id)‖D) ⊕ mask40
6. hdr = tlenm ‖ title ‖ SALT1 ‖ MARK ‖ LE16(slenm) ‖ masked                         (67+|title| 字节)
7. S = P ⊕ AES-256-CTR(K_ctr, nonce = fold(SALT1,0), ctr0 = 0)
8. TAG = B2s_k(D, "WFP2/c-mac"‖LE64(|hdr|)‖hdr‖LE64(|S|)‖S)[0..16]
9. 输出 hdr ‖ S ‖ TAG
```

`fold(salt, c)`（`client_deriv_keystream`）把 128 bit 盐与 64 bit 计数折叠为 12 字节 AES-CTR Nonce：

```text
nonce[0..4]  = salt[i] ⊕ salt[8+i]            (i = 0..3)
nonce[4..12] = LE64( LE64(salt[4..12]) ⊕ c )
CTR 初始计数器 = 0（32 位大端附加在 nonce 后）
```

### 4.2 H1 解析与验证顺序（`try_parse_h1`）

对 `tlen = 0..23` 枚举：

1. `salt = buf[1+tlen .. 17+tlen]`；若 `buf[0] ⊕ B2s("WFP2/tlen"‖salt)[0] ≠ tlen` 继续；
2. 用**公开掩码**还原 `client_id` 与 `D`；
3. `ct_eq(MARK, B2s_k(D, …))`，失败继续枚举（快速过滤探测流量）；
4. `verify_deriv_array(D, client_id, ServiceKey)`：重算 `HMAC(ServiceKey, …)[0..16]` 与 `lanes[2..3]` 做 `ct_eq`；失败 → `deriv_verify_fail`；
5. `ReplayCache.contains(SALT1)` → `replay`；
6. 解出 `sealed_len` 并限制 `[16, 4096]`，缓冲不足返回 `NeedMore`；
7. 计算并 `ct_eq` 比对 `TAG`（**先验 MAC，后解密**）；失败 → `mac_fail`；
8. 解密 TLV，校验必需字段与长度；`|now − TIMESTAMP| ≤ 300 s`，否则 `timeout`；
9. `ReplayCache.contains(NONCE)`；
10. **全部通过后**才 `insert(SALT1)`、`insert(NONCE)`（无效包不污染缓存）。

### 4.3 H2（`build_h2` / `try_parse_h2`）

结构相同：`hdr = tlenm‖title‖SALT2‖MARK2‖slenm`（`27+tlen` 字节），`MARK2` 使用方向字节 `0x02`，载荷以 `fold(SALT2, 1)` 的 AES-256-CTR 加密，`TAG` 与 H1 同构。载荷 TLV 携带 `STATUS`、`SERVER_CODE`、`ADDR_BLOCK`、`LC`、`KM`（32 字节）、`PARAMS`、`EPOCH_TAG`、`PADDING`。

> `km` 的机密性完全依赖 `K_ctr = B2s_k(D, …)`，即依赖 A0。见 §7.6。

---

## 5. 会话包 C-Cell / S-Cell 加解密

### 5.1 外层与内层布局

```text
Cell = CTAG(4) ‖ LMASK(2) ‖ INNER(L-22) ‖ TAG(16)        64 ≤ L ≤ 16384
AAD  = CTAG ‖ LMASK                                        (6 字节，被 GCM 认证)
Nonce = BE32(epoch) ‖ BE64(wire_ctr)                       (12 字节，不上线缆，两端各自计数)
wire_ctr: C2S = ctr；  S2C = ctr | 2^63
```

`INNER` 在 GCM 下整体加密：

```text
C-Cell: FLAGS(1) ‖ CODE(4) ‖ DCHK(4) ‖ SID(2) ‖ BLEN(2) ‖ D(32) ‖ BODY ‖ PAD
S-Cell: FLAGS(1) ‖ CODE(4) ‖ AF4(4)  ‖ SID(2) ‖ BLEN(2) ‖ BODY ‖ AF(8) ‖ PAD
```

### 5.2 编码（发送端，`encode_c_cell_into` / `encode_s_cell_into` 的会话重载）

```text
1. pad = compute_pad_len(...)；PAD ← CSPRNG（位于 GCM 保护之内）
2. blk = ECB_{K_hdr[d]}( 0^8 ‖ BE64(wire_ctr) )                  单次 AES 调用
   CTAG = blk[0..4]；len_mask = LE16(blk[4..6])；DCHK = blk[6..10]
3. LMASK = (L − 16) ⊕ len_mask
4. C-Cell: DCHK 写入 INNER；S-Cell: AF = HMAC(K_af[d], "WFP2/af"‖FLAGS‖CODE‖LE16(SID)‖BE64(ctr)
                                   ‖LE64(|BODY|)‖BODY[0..16]‖BODY[tail16])[0..8]   （固定 62 字节输入）
5. (INNER_ct, TAG) = GCM_{K_gcm[d]}(Nonce, AAD = CTAG‖LMASK, INNER)
6. 输出 CTAG ‖ LMASK ‖ INNER_ct ‖ TAG
```

> `BODY` 的 `head`/`tail` 取不足 16 字节时以 0 补齐；`tail` 起点为 `|BODY|>16 ? max(16,|BODY|−16) : |BODY|`。AF 只采样首尾 16 字节，**完整载荷完整性由 GCM 承担**，AF 是纵深冗余（见 §7.3、§9）。

### 5.3 解码顺序（`decode_c_cell_server` / `decode_s_cell_client`）

```text
1. len ≥ 6，否则 NeedMore
2. 用接收方向密钥与自身计数器 recv_ctr_ 计算 (CTAG', len_mask', DCHK')
3. ct_eq(CTAG, CTAG')                    失败 → ctag_fail   （O(1) 预过滤，不触碰 GCM）
4. L = (LE16(LMASK) ⊕ len_mask') + 16；要求 kMinCell ≤ L ≤ max_cell；len < L → NeedMore
5. GCM.open_detached(Nonce(rx_epoch, wire_ctr), AAD, INNER, TAG)：
      先算 GHASH 与期望 TAG → ct_eq → 失败 → gcm_fail；仅成功后才做 CTR 解密
6. ct_eq(CODE, rx_keys.code)             失败 → bad_code
7. C-Cell: ct_eq(D_rx, D_expected, 32)；DCHK ct_eq；（reverify_service_key=true 时再 verify_deriv_array）
   S-Cell: 重算 AF(8)，ct_eq(AF)，ct_eq(AF4)
8. 长度一致性：45+BLEN ≤ |INNER|（C）/ 21+BLEN ≤ |INNER|（S）
9. 成功后 recv_ctr_++；任何 Fail → 会话 shutdown_all()
```

会话热路径（`session.cpp`）对服务端调用 `decode_c_cell_server(..., reverify_service_key = false)`：`H1` 阶段已用 `ServiceKey` 验过 `D`，每帧只需 `ct_eq` 与握手所得 `D` 比对；头文件的**默认值是 `true`**，需要时可由调用方开启二次验签。

---

## 6. AES-256-GCM 实现细节与 REKEY 棘轮

### 6.1 `Aes256GcmKey`

- 构造：`H = ECB_K(0^128)`；x86-64 且 `AES-NI ∧ PCLMULQDQ` 时再预计算反转域 `H^1..H^4`（`h_pow_rev[4][16]`）。
- `seal_detached`：`J0 = Nonce‖0x00000001`，`EJ0 = ECB_K(J0)`；CTR 从计数器 **2** 起加密；`GHASH(H, AAD, CT, len-block)`；`TAG = GHASH ⊕ EJ0`。
- `open_detached`：先对**密文**算 GHASH → `expected = GHASH ⊕ EJ0` → `ct_equal(expected, tag, 16)`；**失败不解密、不改动缓冲区**；成功才 CTR 解密。
- 硬件路径：`aes256_ctr_aesni` 4 路并行；`ghash_pclmul` 每 64 字节 4 路 `PCLMULQDQ` 未约简乘累加，仅 1 次 `gf_reduce_256`。
- 便携路径：`sbox_ct` 以 $GF(2^8)$ 求逆 $x^{254}$ 代替查表；`ghash_mul_portable` 用 `0u − bit` 掩码、无秘密分支/下标。两条路径均过 NIST TC16。
- 清零：所有中间 `J0 / EJ0 / expected_tag / ks` 与析构、移动后的轮密钥、`h_be/h_rev/h_pow_rev` 均 `secure_zero`。

### 6.2 REKEY 棘轮（`ratchet_directional_keys`）

```text
发送方向 d：new_km ← CSPRNG(32)；在旧密钥下发送 op::REKEY(new_km)（33 字节 BODY，FLAGS=CONTROL|REKEY）
            epoch ← epoch+1；send_ctr ← 0
PRK' = HKDF-Ext( "WFP2/rekey-v1!" ‖ BE32(epoch') ‖ code ,  K_rat[d] ‖ new_km )
K_gcm' = HKDF-Exp(PRK', "WFP2/rekey/aead", 32)    K_hdr' = ...("WFP2/rekey/hdr!")
K_af'  = HKDF-Exp(PRK', "WFP2/rekey/af!!", 32)    K_rat' = ...("WFP2/rekey/next")
接收方向：解出 op::REKEY 后以同一函数更新 rx_keys，recv_ctr ← 0
```

TX/RX 状态各自单线程独占（`writer_loop` / `reader_loop`），无跨线程密钥锁。**自动触发仅在客户端发送方向**：`send_ctr ≥ rekey_max_cells`（默认 $2^{30}$）、`send_bytes ≥ rekey_max_bytes`（默认 64 GiB）或纪元时长 ≥ `rekey_interval_sec`（默认 1800 s）。服务端发送方向只在调用方显式 `trigger_rekey()` 时轮换（§9 #6）。

---

## 7. 安全性论证与证明

### 假设

- **A0**：对手不知道该会话所用 `DerivArray`（**线缆不保证，见 §7.6**）。
- **A1**：AES-256 是伪随机置换（PRP）。
- **A2**：HMAC-SHA256 与 Keyed BLAKE2s-256 是 PRF/MAC；HKDF-SHA256 为 PRF（Krawczyk 2010）。
- **A3**：`CSPRNG` 输出均匀且彼此独立。
- **A4**：发送线程唯一（`writer_loop` 单线程独占 `tx_keys_/send_ctr_`，源码结构保证）。

### 7.1 定理 1（AEAD：机密性与完整性）

*陈述*：设单个密钥 `K_gcm` 下共处理 $\sigma$ 个 128 bit 分组（含 AAD、密文、长度块），每个 Cell 至多 $\ell \le 1026$ 分组，对手发起 $q_v$ 次伪造尝试。在 A0、A1、A4 下：

$$\mathrm{Adv}^{\mathrm{priv}} \le \frac{\sigma^2}{2^{129}},\qquad \mathrm{Adv}^{\mathrm{auth}} \le q_v\cdot\frac{\ell+1}{2^{128}}\;\le\; q_v\cdot 2^{-117}$$

*证明（归约）*：`seal/open_detached` 是对标准 AES-256-GCM（NIST SP 800-38D）的逐字节实现——§8 以 OpenSSL（`cryptography`）作为独立实现，对 C++ 产出的 Cell 解密成功、对 Python 产出的 Cell 在 C++ 解码成功，且 NIST TC16 通过。因此对手面对的就是标准 GCM。标准 GCM 在 Nonce 不重复条件下的 PRP/PRF 切换界与伪造界由 McGrew–Viega、Iwata–Ohashi–Minematsu 给出，即上式（Nonce 唯一性见定理 2）。$\square$

*数值*：单纪元默认上限 64 GiB ⇒ $\sigma \le 2^{32}$ ⇒ $\mathrm{Adv}^{\mathrm{priv}} \le 2^{-65}$；$2^{30}$ 个 Cell 全满（16 KiB）时 $\sigma \le 2^{40}$ ⇒ $2^{-49}$。

### 7.2 定理 2（Nonce 与密钥唯一性、方向与纪元分离）

*引理 2.1*：同一 (方向, 纪元) 内，`encode_one` 每次使用 `send_ctr_` 后自增 1，单写线程（A4）⇒ `(epoch‖wire_ctr)` 互不相同。`send_ctr_ ≤ 2^{63}` 在物理上不可达，故 `wire_ctr` 的最高位在 C2S/S2C 之间始终互斥。

*引理 2.2*：C2S 与 S2C 密钥由 HKDF-Expand 在不同 `info`（含 `c2s`/`s2c` 与不同 `dir_code`）下派生；由 A2，两个密钥计算上独立。即使某种退化情形下两者相等，Nonce 最高位也不同，仍无 `(key, nonce)` 碰撞（纵深防御）。

*引理 2.3*：纪元 $e\to e+1$ 的新密钥来自 `HKDF-Ext(salt∋BE32(e+1), ikm∋K_rat‖new_km)`，`new_km` 为 256 bit 新随机量（A3）。因此不同纪元的 GCM 密钥碰撞概率 $\le 2^{-256}+\mathrm{Adv}^{\mathrm{prf}}_{\mathrm{HKDF}}$，`send_ctr_` 清零不会造成 `(key, nonce)` 重用。

*结论*：定理 1 的 Nonce 唯一前提成立。$\square$

### 7.3 定理 3（头部 PRF：`CTAG`/`LMASK`/`DCHK`）

`(CTAG‖len_mask‖DCHK) = ECB_{K_hdr}(0^8‖BE64(wire_ctr))[0..10]`。由 A1，不同 `wire_ctr` 的明文分组互异，输出为互异分组的前 10 字节，在 PRP/PRF 切换界 $q^2/2^{129}$ 内与随机不可区分。

- `CTAG`（32 bit）**仅作 O(1) 预过滤**：随机包通过概率 $2^{-32}$，通过后仍须过 GCM（$\le 2^{-117}$）。**它不是认证机制**。
- `LMASK` 位于 `AAD`，被 GCM 认证；篡改它最多导致 `NeedMore` 停滞或 `gcm_fail`，不会被接受（§8：640 + 512 次单比特翻转 0 次被接受，25 次为 `NeedMore`）。
- `DCHK`（C-Cell）与 `K_hdr` 同源输出，位于 GCM 保护的 `INNER` 内，是绑定 `(ctr, code)` 的冗余校验。$\square$

### 7.4 定理 4（会话内重放 / 重排 / 丢包 / 方向与纪元混淆）

接收方以**自己的**计数器 `recv_ctr_` 推导 `CTAG` 与 Nonce，计数器不在线缆上传输，且仅在 `Ok` 后自增。设攻击者对 Cell 做以下操作：

| 操作 | 结果 | 原因 |
|---|---|---|
| 重放旧 Cell | `ctag_fail` | 期望 `CTAG` 随计数器变化（§8 实测 `C_REPLAY_CTR4`） |
| 丢包/乱序 | 之后所有包 `ctag_fail`/`gcm_fail` | 计数器失步 |
| 反射（S 当 C、C 当 S） | `ctag_fail` | 方向密钥独立（§8 `S_AS_C`、`C_AS_S`） |
| 旧纪元包送入新纪元 | `ctag_fail`/`gcm_fail` | 新密钥、新 Nonce 前缀（§8 `C_OLD_KEY_UNDER_E1`、`C_WRONG_EPOCH`） |

任何失败触发 `shutdown_all()`，对外不区分失败类别。$\square$

*限制*：TCP 层 FIN/RST 截断不被 Cell 层认证（应用层以 `op::CLOSE` 作显式结束）。

### 7.5 定理 5（握手：完整性与凭据不可伪造）

- **完整性**：`TAG = B2s_k(D, framed(hdr, S))[0..16]`，两个长度均以 `LE64` 定界，消除边界歧义；在 A2 下伪造概率 $\le 2^{-128}$/次。对手**不知 `D`** 时无法伪造 `H1`/`H2`。
- **凭据**：`lanes[2..3] = HMAC(ServiceKey, "WFP2/deriv-auth"‖l0‖l1‖cid)[0..16]`。无 `ServiceKey` 者伪造有效 `D` 的成功概率 $\le 2^{-128}$/次（§8：错误 `ServiceKey` 一律 `deriv_verify_fail`；208 个字节翻转 0 次被接受）。
- **新鲜性**：`SALT1`/`NONCE` 进入 660 s `ReplayCache`（Keyed SipHash-2-4、上限 262144 条），时间戳容差 ±300 s，且**仅在全部验证通过后写入缓存**。
- **`lc` 票据**：`lc = r(8) ‖ HMAC(ServiceKey,"WFP2/lc-ticket"‖r‖cid)[0..8]`，在线伪造概率 $2^{-64}$/次（`RESUME` 路径；偏弱，见 §9 #4）。

*H1 CTR Nonce 碰撞*：`fold` 把 128 bit 随机盐映射到 96 bit Nonce（折叠仍均匀）；同一 `D` 下 $q$ 次握手出现相同 Nonce 的概率 $\le q^2/2^{97}$（$q=2^{30}$ 时 $2^{-37}$）。$\square$

### 7.6 命题 6（负结果：被动观察者可恢复全部会话密钥）

*陈述*：若对手观察到完整 `H1` 与 `H2`（无需主动），则可计算出任一方向的 `K_gcm/K_hdr/K_af/K_rat`，并解密之后的全部 Cell；还可用截获的 `D` 冒充该客户端发起新会话。

*证明（构造，与实现逐步对应，已被 §8 自动化复现）*：

1. `mask40` 仅由 `SALT1`（`H1` 明文字段）经**无密钥** BLAKE2s 得到 ⇒ 对手计算 `(client_id, D) = masked ⊕ mask40`。
2. 由 `D` 得 `K_ctr = B2s_k(D,"WFP2/c-ctr-key")`；`SALT2` 为 `H2` 明文字段 ⇒ 对手解密 `H2`，读出 `km`、`lc`。
3. `PRK = HKDF-Ext(SALT1‖SALT2, D‖km)`，`server_code`/`client_code` 分别从 `H2`/`H1` 解出，`dir_code` 可算 ⇒ 对手得到全部方向密钥。$\square$

*推论*：

- 定理 1、3、4 的**机密性**部分在线缆观察模型下失效；其**完整性**部分对“未观察到 `H1`/`H2` 的主动对手”仍成立。
- **无前向保密**：长期材料 `D` 泄露（或在线缆上被观察）即回溯解密。
- **无入侵后恢复**：`op::REKEY` 的 `new_km` 在旧密钥下传输，持有当前纪元状态者可跟随棘轮。REKEY 的作用是**限制单密钥使用量与密钥分离**，而非 PCS。
- **凭据可被被动窃取**：`D` 在每次 `H1` 中重现，可被用于冒充，直到服务端为该 `client_id` 重新签发。

*解决路径（超出本文范围，需协议升级）*：握手引入临时 DH/KEM 并让 `D` 仅作认证；或将 WFP 置于已认证的外层信道（TLS / Noise / WireGuard / SSH）内。

---

## 8. 验证：独立参考实现交叉校验

文件：

- [`tests/crypto_vectors/vec_dump.cpp`](../tests/crypto_vectors/vec_dump.cpp)：链接 `wfp_static`，输出固定输入向量、真实编码的 `H1/H2/C-Cell/S-Cell/REKEY` 包，并执行对抗性负面测试。
- [`tests/crypto_vectors/verify_packet_crypto.py`](../tests/crypto_vectors/verify_packet_crypto.py)：**仅依据本文规范**，用 `hashlib`/`hmac`/`cryptography`（OpenSSL）重新实现全部步骤，逐字节比对，并反向构造包交给 C++ 解码。

### 8.1 结果（Windows x64，MSVC Release，26/26 通过）

| # | 检查项 | 结果 |
|---|---|---|
| 1–2 | `client_deriv_keystream`（ctr=0 / ctr=7）= Python AES-256-CTR（BLAKE2s-keyed 密钥 + `fold`） | PASS |
| 3 | `client_deriv_tag_and_mask` = AES-256-ECB PRF | PASS |
| 4 | `client_deriv_chk` = Keyed BLAKE2s-256 | PASS |
| 5 | `client_deriv_mac` = 长度定界 Keyed BLAKE2s-256 | PASS |
| 6 | 方向码 `dir_code` | PASS |
| 7 | C++ `C-Cell` 在 Python 中完整解密并校验 `CTAG/DCHK/CODE/D` | PASS |
| 8 | C++ `S-Cell` 在 Python 中解密并校验完整 `AF(8)` | PASS |
| 9 | REKEY 纪元 1 密钥与 C++ 一致 | PASS |
| 10–11 | `H1`：公开掩码还原 `client_id/D`，MARK、MAC、TLV 全部通过 | PASS |
| 12–13 | `H2`：MARK2、MAC 通过，**仅凭 `D` 即还原 `KM` 与 `LC`**（命题 6） | PASS |
| 14–16 | Python 构造的 `C-Cell`/`S-Cell`/纪元 1 Cell 被 C++ 接受 | PASS |
| 17 | `C-Cell` 640 次单比特翻转：0 次接受（13 次 `NeedMore`） | PASS |
| 18 | `S-Cell` 512 次单比特翻转：0 次接受（12 次 `NeedMore`） | PASS |
| 19 | 重放/错误计数器 → `ctag_fail` | PASS |
| 20 | 错误纪元 → `gcm_fail` | PASS |
| 21 | 方向混淆 → `ctag_fail` | PASS |
| 22 | 旧纪元密钥解新纪元包 → `ctag_fail` | PASS |
| 23 | `H1` 首次通过、重放 → `replay` | PASS |
| 24 | `H1` 208 次逐字节翻转：0 次接受 | PASS |
| 25 | 错误 `ServiceKey` → `deriv_verify_fail` | PASS |
| 26 | 过期时间戳 → `timeout` | PASS |

另有仓库既有测试：`wfp_tests_static` 测试 1（NIST AES-256-GCM 两条路径 + RFC 哈希/MAC/KDF KAT）与测试 9（端到端 Wire AEAD + REKEY 棘轮 + ReplayCache + RESUME 票据 + SSRF）。

### 8.2 本验证**不**证明什么

- 不是实现的形式化验证；它证明“C++ 与独立实现在测试向量与抽样输入上一致”，并实测拒绝路径。
- 不包含时序/缓存侧信道的实测；“恒定时间”来自代码结构（无秘密分支/下标、`ct_equal`、便携 AES 无查表）与审查，未用 `dudect` 等工具测量。
- 未经过第三方密码学审计。

---

## 9. 已知限制与未满足的性质

| # | 项 | 说明 |
|---|---|---|
| 1 | **被动窃听可恢复密钥** | §7.6；与 `SECURITY.md` 边界 #1 同一问题 |
| 2 | 无前向保密 / 无 PCS | 见 §7.6 |
| 3 | `CTAG` 仅 32 bit | 仅预过滤；认证由 GCM 128 bit 承担 |
| 4 | `lc` 票据标签 64 bit | `RESUME` 在线伪造 $2^{-64}$/次，建议限速 |
| 5 | `AF` 采样首尾 16 字节且截断 8 字节 | 纯冗余；若 GCM 被攻破则 AF 不足以兜底 |
| 6 | **服务端→客户端方向不自动 REKEY** | 自动触发仅在 `is_client` 发送路径；S2C 密钥仅在显式 `trigger_rekey()` 时轮换，单密钥分组量上限由 64 位计数器而非策略约束。大流量长连接应由服务端调用方周期性触发 |
| 7 | 握手层密钥跨会话复用 | `K_ctr/K_mac` 由 `D` 固定派生，仅 `SALT` 变化；Nonce 碰撞界见 §7.5 |
| 8 | `ReplayCache` 仅内存 | 服务端重启后窗口内旧 `H1` 可重放（在命题 6 下本就可被主动冒充） |
| 9 | 长度字段停滞 | 篡改 `LMASK` 使长度变大会进入 `NeedMore` 等待（依赖会话空闲超时回收） |
| 10 | 三跳电路共用 `D` | 中继之间无密码学隔离，见 `SECURITY.md` 边界 #2 |
| 11 | `ServerSessionKeys` 旧接口 | `combine_session_keys` 与 `salt1` 兼容重载仅用于旧路径，会话热路径使用 `DirectionalCellKeys` |

---

## 10. 复现步骤

**Windows（MSVC）**

```powershell
cd "<repo>"
# 需先运行 scripts\build-windows.ps1 生成 dist\static
cmd /c "`"<VS>\VC\Auxiliary\Build\vcvars64.bat`" && cl /nologo /std:c++20 /EHsc /MT /O2 /DNOMINMAX /DWIN32_LEAN_AND_MEAN /I dist\static\include tests\crypto_vectors\vec_dump.cpp dist\static\lib\windows-x64\wfp_static.lib ws2_32.lib bcrypt.lib /Fe:vec_dump.exe"
pip install cryptography
python tests\crypto_vectors\verify_packet_crypto.py .\vec_dump.exe
```

**Linux（GCC/Clang）**

```bash
g++ -std=c++20 -O2 -I dist/static/include tests/crypto_vectors/vec_dump.cpp \
    dist/static/lib/linux-x64/libwfp_static.a -lpthread -o vec_dump
pip install cryptography
python3 tests/crypto_vectors/verify_packet_crypto.py ./vec_dump
```

预期末行：`ALL CHECKS PASSED`。
