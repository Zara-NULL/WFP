# WFP (Weave Flow Protocol) SDK 内核级技术手册

**适用版本**：`wfp_minimal v0.7.0` ｜ **C ABI 版本**：`WFP_ABI_VERSION = 0x00010000u` ｜ **语言标准**：C++20 / C11

> **范围声明**：本文档中的“内核层级”指 **WFP 协议核心引擎（Core Engine）的底层实现架构**——向下直达 CPU 硬件指令集（`AES-NI` / `PCLMULQDQ` / `SSSE3` / `CPUID`）、恒定时间密码学原语、内存防残留屏障、多线程状态机与锁层级、流控背压及操作系统内核系统调用边界（Winsock2 / POSIX Socket / CNG `BCryptGenRandom` / `/dev/urandom`）；向上直达零异常泄漏的 `extern "C"` 二进制应用接口（ABI）与跨语言 FFI 运行时边界。WFP SDK 运行于**用户态**（不安装 Windows Filtering Platform ring-0 callout 驱动或 eBPF 内核模块）。

---

## 目录

- [第 1 章 内核分层架构与端到端执行链路](#第-1-章-内核分层架构与端到端执行链路)
- [第 2 章 密码学内核与 CPU 硬件指令流水线](#第-2-章-密码学内核与-cpu-硬件指令流水线)
- [第 3 章 零密钥客户端派生数组与服务端密钥组合机制](#第-3-章-零密钥客户端派生数组与服务端密钥组合机制)
- [第 4 章 线缆帧协议、解析状态机与抗主动探测内核](#第-4-章-线缆帧协议解析状态机与抗主动探测内核)
- [第 5 章 会话状态机、多线程并发模型与锁层级](#第-5-章-会话状态机多线程并发模型与锁层级)
- [第 6 章 操作系统传输层、SOCKS5 引擎与 QoS 压测内核](#第-6-章-操作系统传输层socks5-引擎与-qos-压测内核)
  - [6.4 HTTPS 网站后端端对端加解密链路（Web 服务器 ↔ 数据库/存储）](#64-https-网站后端端对端加解密链路web-服务器--数据库存储)
- [第 7 章 C ABI 二进制契约、内存对齐与符号可见性](#第-7-章-c-abi-二进制契约内存对齐与符号可见性)
- [第 8 章 跨语言 FFI 运行时边界安全规范](#第-8-章-跨语言-ffi-运行时边界安全规范)
- [第 9 章 内核级故障排查与诊断矩阵](#第-9-章-内核级故障排查与诊断矩阵)

---

## 第 1 章 内核分层架构与端到端执行链路

WFP 核心库采用严格分层解耦设计：底层的密码学、线缆编码、会话调度与网络传输全部封装在静态编译单元 `wfp_core_objs` 中，由 `src/core/c_api.cpp` 在二进制边界构筑 C++ 异常防火墙与引用计数句柄包装层，最终统一产出动态链接库（`wfp.dll` / `libwfp.so`）与全静态归档库（`wfp_static.lib` / `libwfp_static.a`）。

### 1.1 全栈分层拓扑图

```text
+-----------------------------------------------------------------------------+
|  外部宿主语言运行时 (Host Language Runtimes)                                 |
|  C / C++20  |  C# (.NET P/Invoke)  |  Rust (FFI)  |  Go (cgo)  |  Java FFM  |
+--------------------------------------+--------------------------------------+
                                       |  __cdecl / System V AMD64 ABI (34 个导出符号)
                                       v
+-----------------------------------------------------------------------------+
|  ABI 边界与异常防火墙层: src/core/c_api.cpp + include/wfp/wfp_c.h + wfp.def   |
|  - try/catch(...) 异常捕获 + thread_local tl_last_error                     |
|  - 6 类堆分配不透明句柄 (持有 std::shared_ptr<T>) 与 6 个 0-padding POD 结构体  |
+--------------------------------------+--------------------------------------+
                                       |  C++20 内部接口 (namespace wfp)
                                       v
+-----------------------------------------------------------------------------+
|  传输与编排层: src/core/transport.cpp + include/wfp/{transport,config,qos}.hpp |
|  - ServerHandle (accept 线程 + 每连接握手线程 + RateLimiter/ReplayCache)     |
|  - connect_client / connect_circuit (3 跳嵌套) / Socks5Handle (RFC 1928)     |
|  - run_duplex_qos_benchmark / SustainedStressHandle (QoS 强制门槛引擎)      |
+--------------------------------------+--------------------------------------+
                                       |  ByteChannel (TcpChannel / PrefixedChannel / StreamByteChannel)
                                       v
+-----------------------------------------------------------------------------+
|  会话并发引擎层: src/core/session.cpp + include/wfp/session.hpp              |
|  - WfpSession: 3 条专属后台线程 (writer_loop / reader_loop / keepalive_loop)  |
|  - 64-Cell 批量合并发送 (1 MiB 缓冲) / 512 KiB 固定有界 rx_buf (残包<=64 KiB) + memmove |
|  - WfpStream: sid 多路复用 + 4 MiB 信用滑动窗 + op::WINDOW 背压控制            |
+--------------------------------------+--------------------------------------+
                                       |  零拷贝缓冲区编解码
                                       v
+-----------------------------------------------------------------------------+
|  线缆帧协议与防护层: src/core/wire.cpp + include/wfp/wire.hpp                 |
|  - 单包结构: H1 / H2 / AddrBlock(24B) / C-Cell / S-Cell                      |
|  - ParseStatus::{Ok, NeedMore, Fail} 状态机 / ReplayCache / RateLimiter      |
+--------------------------------------+--------------------------------------+
                                       |  对称密码 / AES-CTR-ECB / Keyed-BLAKE2s / 侧信道防护
                                       v
+-----------------------------------------------------------------------------+
|  密码学内核层: src/core/crypto.cpp + include/wfp/crypto.hpp                   |
|  - CPUID 静态缓存: x86_64 启用 AES-NI + PCLMULQDQ + SSSE3; 便携路径无查表恒定时间|
|  - SHA-256 / HMAC-SHA256 / HKDF / Keyed-BLAKE2s-256 / AES-CTR / SecretArray |
+--------------------------------------+--------------------------------------+
                                       |  系统调用边界 (Syscall Boundary, Fail-Closed)
                                       v
+-----------------------------------------------------------------------------+
|  操作系统内核 (OS Kernel Boundary)                                           |
|  Windows: ws2_32.dll (Winsock2) + bcrypt.dll (BCryptGenRandom 状态强校验)   |
|  Linux:   POSIX Socket (MSG_NOSIGNAL / SO_REUSEPORT) + getrandom(2)/urandom |
+-----------------------------------------------------------------------------+
```

### 1.2 核心模块与源码资产映射表

| 模块层级 | 头文件 | 实现文件 | 核心类 / 关键原语 |
| :--- | :--- | :--- | :--- |
| **密码学内核** | [`include/wfp/crypto.hpp`](../include/wfp/crypto.hpp) | [`src/core/crypto.cpp`](../src/core/crypto.cpp) | `Aes256Schedule`、`Aes256GcmKey`、`DirectionalCellKeys`、`SecretArray<N>`、`Sha256Ctx`、`Blake2sCtx`(无密钥/Keyed)、`ServerSessionKeys`、`secure_zero`、`ct_equal` |
| **线缆协议与抗探测** | [`include/wfp/wire.hpp`](../include/wfp/wire.hpp) | [`src/core/wire.cpp`](../src/core/wire.cpp) | `AddrBlock`、`ReplayCache`(660s/SipHash-2-4)、`RateLimiter`、`build_h1`/`try_parse_h1`、`build_h2`/`try_parse_h2`、`encode_c_cell_into`/`decode_c_cell_server`、`encode_s_cell_into`/`decode_s_cell_client` |
| **并发会话与流控** | [`include/wfp/session.hpp`](../include/wfp/session.hpp) | [`src/core/session.cpp`](../src/core/session.cpp) | `ByteChannel`、`DuplexEndpoint`、`WfpStream`、`StreamByteChannel`、`WfpSession`（独立 `tx_keys_`/`rx_keys_` 状态与 `op::REKEY` 棘轮） |
| **OS 传输与压测** | [`include/wfp/transport.hpp`](../include/wfp/transport.hpp) | [`src/core/transport.cpp`](../src/core/transport.cpp) | `TcpChannel`、`PrefixedChannel`、`is_disallowed_target_addr`、`ServerHandle`、`CircuitHandle`、`Socks5Handle`、`SustainedStressHandle` |
| **QoS 统计模型** | [`include/wfp/qos.hpp`](../include/wfp/qos.hpp) | 内联头文件实现 | `QosMetrics`、`QosSnapshot`、`QosGateReport`、`evaluate_qos_gate` |
| **密钥与派生配置** | [`include/wfp/config.hpp`](../include/wfp/config.hpp) | [`src/core/config.cpp`](../src/core/config.cpp) | `ServerKeyConfig`、`ClientDerivConfig` |
| **C ABI 二进制边界** | [`include/wfp/wfp_c.h`](../include/wfp/wfp_c.h) | [`src/core/c_api.cpp`](../src/core/c_api.cpp)、[`src/core/wfp.def`](../src/core/wfp.def) | 34 个 `WFP_API ... WFP_CALL` 导出函数、6 个不透明句柄、6 个 POD 结构体 |

---

## 第 2 章 密码学内核与 CPU 硬件指令流水线

WFP 不依赖 OpenSSL、BoringSSL、libsodium 或 mbedTLS 等任何第三方密码学库；所有原语均在 [`src/core/crypto.cpp`](../src/core/crypto.cpp) 内零外部依赖实现，确保动态库与静态库二进制自包含且跨平台行为一致。

### 2.1 编译期指令集授权与运行时 CPUID 静态缓存分发

在 [`CMakeLists.txt`](../CMakeLists.txt) 中，针对目标平台赋予编译期 SIMD 授权：
- **MSVC (Windows x64 Release)**：`/O2 /Oi /arch:AVX2`
- **GCC / Clang (Linux x86_64/AMD64)**：`-O3 -maes -mpclmul -mssse3 -msse4.1`

[`detect_cpu_features()`](../src/core/crypto.cpp#L417-L435) 通过进程级 `static const std::pair<bool, bool>` **一次性缓存** `CPUID` 叶 `EAX=1` 的探测结果（消除每次构造 `Aes256Schedule` / `Aes256GcmKey` 反复触发序列化 `CPUID` 指令的开销）：

```cpp
// src/core/crypto.cpp
__cpuid(info, 1);                      // Windows: <intrin.h> / Linux: <cpuid.h> __cpuid(1, ...)
pclmul = (info[2] & (1 << 1))  != 0;   // ECX bit 1:  PCLMULQDQ 无进位乘法指令
aesni  = (info[2] & (1 << 25)) != 0;   // ECX bit 25: AES-NI 硬件加密指令
```

| 硬件条件 | `Aes256Schedule` 路径 | `Aes256GcmKey` (CTR + GHASH) 路径 |
| :--- | :--- | :--- |
| x86_64 且 `AES-NI = 1, PCLMULQDQ = 1` | `_mm_aeskeygenassist_si128` 密钥扩展 + `_mm_aesenc_si128`/`_mm_aesenclast_si128` | `aes256_ctr_aesni` (SSSE3 全寄存器 4-Block 展开) + `ghash_pclmul` (4-Block 64B 聚合 `PCLMULQDQ`，$H^1..H^4$ 预计算，每 64 字节仅 1 次 `gf_reduce_256`) |
| 非 x86_64 (如 ARM64) 或任一标志为 `0`（或 `force_portable = true`） | `aes256_expand_portable` + `aes256_encrypt_portable` (**纯算术无查表** $\text{GF}(2^8)$ 求逆 $x^{254}$ 恒定时间 `sbox_ct`) | `aes256_ctr_portable` + `ghash_mul_portable` (**无分支位掩码运算** `0u - bit`，零秘密索引/分支) |

> **侧信道与双路径校验保障**：便携路径已彻底移除 256 字节 `SBOX` 查表与秘密比特条件分支，消除缓存时序侧信道；`Aes256Schedule` / `Aes256GcmKey` 构造函数支持 `bool force_portable` 开关，单元测试对两条路径均运行完整 NIST SP 800-38D Test Case 16 验收。`Aes256GcmKey` 严格执行 `has_pclmul = has_pclmul && aesni`，确保两条指令均就绪时才进入硬件 GCM 流水线。

### 2.2 AES-256 密钥扩展与 4-Block 并行 CTR 流水线

#### 2.2.1 15 轮子密钥矩阵布局

`Aes256Schedule`（[`crypto.hpp`](../include/wfp/crypto.hpp#L99-L114)）在内存中使用 `alignas(16) uint8_t round_keys[15][16]` 存储 AES-256 所需的全部 15 个 128-bit 轮密钥（总计 240 字节，16 字节对齐以配合 `_mm_loadu_si128` / SIMD 缓存行友好访问）。

密钥扩展流程（[`crypto.cpp`](../src/core/crypto.cpp#L744-L777)）：
1. 原始 32 字节密钥拆分为 `k0`（前 16B → `round_keys[0]`）与 `k1`（后 16B → `round_keys[1]`）。
2. 连续 7 轮调用 `_mm_aeskeygenassist_si128(k1, RCON)`，轮常量依次为 `0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40`：
   - `aes_expand_assist_256a`（`imm = 0xff` 提取最高 DWORD）：生成偶数轮密钥 `round_keys[2, 4, 6, 8, 10, 12, 14]`；
   - `aes_expand_assist_256b`（`imm = 0x00`，`shuffle 0xaa`）：生成奇数轮密钥 `round_keys[3, 5, 7, 9, 11, 13]`（第 14 轮仅需前半块即满 15 轮）。
3. 析构函数 `~Aes256Schedule()` 调用 `secure_zero(round_keys, sizeof(round_keys))` 擦除全部轮密钥材料。

#### 2.2.2 全寄存器 4-Block 展开 CTR 引擎（`aes256_ctr_aesni`）

现代 x86_64 处理器的 `_mm_aesenc_si128` 延迟通常为 3–4 个时钟周期，但吞吐可达到每周期 1 条指令。若单块串行加密，指令流水线会出现气泡停顿，且频繁读写栈数组构建计数器块会触发 Store-Forwarding 停顿。为此 [`aes256_ctr_aesni()`](../src/core/crypto.cpp) 采用全 SIMD 寄存器设计：
1. **将 15 轮密钥预载入寄存器阵列 `__m128i rk[15]`**，消除主循环内反复访问内存的开销。
2. **SSSE3 全寄存器 4 路计数器生成**：将 12B `nonce` 载入 `nonce_base`，`__m128i ctr_vec` 的高 32-bit 泳道存放主机序 `ctr`（GCM 下 `initial_ctr = 2`，`J0` 末字节 `1` 留作 $E_K(J_0)$）。每次迭代直接通过 `_mm_add_epi32(ctr_vec, inc_i)` 增量后配合 SSSE3 `_mm_shuffle_epi8(..., swap_top32)`（仅反转高 32-bit 计数器字节为大端序）在寄存器内零 `memcpy` 生成 `c0..c3`。
3. **主循环每次并行步进 64 字节（4 × 16B）**：
   - 并行执行轮 0 白化 XOR、第 1..13 轮 `_mm_aesenc_si128(s_i, rk[r])` 与第 14 轮 `_mm_aesenclast_si128(s_i, rk[14])`；
   - 通过 4 次 `_mm_loadu_si128` + `_mm_xor_si128` + `_mm_storeu_si128` 完成原地 XOR 加解密。
4. **尾部处理（`< 64B`）**：退回单块 `aes256_enc_aesni`，末块不足 16 字节按实际 `len - off` 逐字节异或并 `secure_zero(ks)`。

### 2.3 4-Block 聚合 PCLMULQDQ 与位反射 $\text{GF}(2^{128})$ 快速约简（`ghash_pclmul`）

GHASH 定义在二元扩域 $\text{GF}(2^{128})$ 上，不可约多项式为：
$$P(x) = x^{128} + x^7 + x^2 + x + 1$$
并且 NIST SP 800-38D 规定协议字节与比特采用大端-位反射序。[`Aes256GcmKey`](../src/core/crypto.cpp#L912-L936) 在密钥构建期计算 $H = E_K(0^{128})$，存入大端版 `h_be[16]` 与 SSSE3 `_mm_shuffle_epi8` 字节反转版 `h_rev[16]`，并在反转域连续预计算幂次表 **`alignas(16) uint8_t h_pow_rev[4][16]`**（依次存储 $H^1, H^2, H^3, H^4$）。

核心流水线由 [`gf_clmul_unreduced()`](../src/core/crypto.cpp#L460-L466)、[`gf_reduce_256()`](../src/core/crypto.cpp#L468-L489)、[`gf_mul_pclmul()`](../src/core/crypto.cpp#L491-L495) 与 [`ghash_pclmul()`](../src/core/crypto.cpp#L1006-L1058) 协同完成：
1. **4-Block（64 字节）聚合无进位乘累加**：
   - 主循环每次读取 4 个 16 字节块 `b0..b3`，分别与幂次表 `H^4, H^3, H^2, H^1` 并行调用 `gf_clmul_unreduced`（每路 4 条 `_mm_clmulepi64_si128`，共 16 条指令），仅线性异或合并各自未约简的高/中/低 256-bit 累加分量 `(sum_lo, sum_mid, sum_hi)`：
     $$(\text{acc} \oplus b_0)\cdot H^4 \oplus b_1\cdot H^3 \oplus b_2\cdot H^2 \oplus b_3\cdot H^1$$
   - 由于 $\text{GF}(2^{128})$ 上加法即按位异或且满足分配律，4 块仅在末尾调用 **1 次** `gf_reduce_256(sum_lo, sum_mid, sum_hi)`，相比逐块乘法+约简减少 75% 的约简序列化延迟。
2. **位反射对齐与两步 64-bit 多项式折叠约简（`gf_reduce_256`）**：
   - 合并 `acc_lo`/`acc_mid`/`acc_hi` 后整体左移 1 bit 补偿位反射乘法引入的 $x^{-1}$ 偏移；
   - 利用 $x^{64}$ 段与稀疏多项式 $x^{128} + x^7 + x^2 + x + 1$ 的同余关系，无分支连续消去 `lo0` 与 `lo1`（`<< 57, << 62, << 63` 与 `>> 1, >> 2, >> 7`），归约回 `[hi1 : hi0]`。
3. **尾部块与长度块装配**：不足 64 字节的剩余完整块及不足 16 字节尾块回退至单块 `gf_mul_pclmul(..., h1)`；末尾直接按反转域拼装 `_mm_set_epi64x(aad_bits, ct_bits)` 完成最终域乘并用 `ghash_bswap(acc)` 还原大端序标签，与 $E(K, J_0)$ 异或产出 16 字节 GCM Tag。

> **认证优先原则**：[`Aes256GcmKey::open_detached()`](../src/core/crypto.cpp#L1093-L1129) 严格先计算并采用恒定时间 `ct_equal(expected_tag, tag, 16)` 校验完整 Tag，**仅在认证通过后**才执行 CTR 解密，绝不向调用方暴露未验证的解密字节。

### 2.4 内置散列、MAC 与 KDF 实现

| 原语 | 算法标准 | 内部实现细节（[`src/core/crypto.cpp`](../src/core/crypto.cpp)） | 内存清理保证 |
| :--- | :--- | :--- | :--- |
| `sha256` | FIPS 180-4 | 64 轮压缩函数，`total_bits` 64-bit 大端长度填充，轮计算词表 `w[64]` 与 `Sha256Ctx` 析构均擦除 | 返回及析构 `secure_zero(state/buf/w)` |
| `hmac_sha256` | RFC 2104 | `k_pad[64]`（`key_len > 64` 时先 SHA-256 摘要），计算 `ipad(0x36)` / `opad(0x5c)` 双重 SHA-256 | 返回前强制 `secure_zero(ih/k_pad/ipad/opad)` |
| `hkdf_extract` | RFC 5869 §2.2 | 若 `salt == nullptr \|\| salt_len == 0` 自动补 32 字节全零盐，调用 `hmac_sha256` | 继承 `hmac_sha256` 清理 |
| `hkdf_expand` | RFC 5869 §2.3 | 迭代 $T(i) = \text{HMAC}(\text{PRK}, T(i-1) \parallel \text{info} \parallel \text{byte}(i))$，支持任意 `out_len` | 返回前对临时容器 `prev` 与 `buf` 执行 `secure_zero` |
| `blake2s_256` / `blake2s_256_keyed` | RFC 7693 | `IV[0] ^ (0x01010020 \| (kk << 8))`；无密钥（`kk=0`）或标准 Keyed 模式（`kk <= 32` 填充首 64B 密钥块），10 轮 `SIGMA` 置换 | 压缩每块后 `secure_zero(m/v)`，Keyed 密钥块与 `Blake2sCtx` 析构均 `secure_zero` |

### 2.5 内存防残留与抗侧信道基础设施

1. **防编译器优化清零 `secure_zero(void* ptr, size_t len)`**：
   - **Windows**：调用 Win32 内核级安全函数 `SecureZeroMemory(ptr, len)`，不会被 `/O2` 死存储消除（DSE）删掉。
   - **POSIX / Linux**：逐字节通过 `volatile uint8_t*` 写零，并紧接内联汇编内存屏障 `__asm__ __volatile__("" : : "r"(ptr) : "memory")` 阻止 GCC/Clang `-O3` 重排或优化。
2. **抗时序比较 `ct_equal(const uint8_t* a, const uint8_t* b, size_t len)`**：
   - 使用 `volatile uint8_t diff = 0;` 无早退累加器（`diff = diff | (a[i] ^ b[i])`），并在循环结束返回前附加编译器内存屏障（Windows 为 `_ReadWriteBarrier()`，POSIX 为 `__asm__ __volatile__("" : "+r"(d) : : "memory")`），防止编译器优化还原早退分支导致时序泄露。
3. **RAII 密钥容器与严格 Rule-of-Five**：
   - `SecretArray<N>`（`using ServiceKey = SecretArray<32>`）：析构、移动构造、移动赋值以及**拷贝赋值前预先清零旧目标缓冲**，全面调用 `secure_zero`；
   - `Aes256Schedule`、`Aes256GcmKey`、`ServerSessionKeys`、`DirectionalCellKeys`：**显式禁用隐式拷贝（`= delete`）**，提供移动构造与移动赋值并在移动后立即 `secure_zero` 源对象所有轮密钥、`h_be`/`h_rev`/`h_pow_rev`、HMAC `af_key` 与 `ratchet_secret`。

### 2.6 Fail-Closed 操作系统熵源边界（CSPRNG）

| 函数 | Windows 实现 | Linux / POSIX 实现 |
| :--- | :--- | :--- |
| `csprng_bytes(out, len)` | 循环调用 `BCryptGenRandom(..., BCRYPT_USE_SYSTEM_PREFERRED_RNG)` 并校验 `BCRYPT_SUCCESS(st)`；失败立即**清零 `out` 并抛出 `std::runtime_error`** | 优先调用 `getrandom(2)`（自动重试 `EINTR`）；`ENOSYS` 回退 `::open("/dev/urandom", O_RDONLY \| O_CLOEXEC)` + 循环 `::read()`；任何错误或短读立即**清零 `out` 并抛异常（Fail-Closed）** |
| `csprng_range(min, max)` | 基于 `csprng_u64()` + **拒绝采样**：`span = max - min + 1; limit = UINT64_MAX - (UINT64_MAX % span)`，丢弃 `r >= limit` 的样本 | 同左，彻底消除直接 `% span` 导致的模偏差（Modulo Bias） |

---

## 第 3 章 零密钥客户端派生数组与服务端密钥组合机制

WFP 架构的核心安全属性之一是**客户端零长效私钥驻留**：客户端进程内存与持久化配置中不保存服务端的 32 字节主密钥 `ServiceKey`，仅持有经服务端 HMAC 签发的 40 字节凭证 `ClientDerivConfig`（`client_id` 8B + `DerivArray` 32B）。

### 3.1 `DerivArray` 签发与抗伪造边界

`DerivArray` 定义为 `std::array<uint64_t, 4>`（按小端序序列化为 32 字节），其内部 4 条 64-bit 泳道（Lanes）分为两组：

```text
+-----------------------+-----------------------+-----------------------+-----------------------+
|   lanes[0] (64-bit)   |   lanes[1] (64-bit)   |   lanes[2] (64-bit)   |   lanes[3] (64-bit)   |
|    CSPRNG 随机种子     |    CSPRNG 随机种子     |     HMAC-SHA256 认证标签前 16 字节 (小端截断)    |
+-----------------------+-----------------------+-----------------------+-----------------------+
|<-------------- 128-bit 客户端随机性 ----------->|<---------- 128-bit 不可伪造服务端签名 --------->|
```

- **服务端签发（`issue_deriv_array`）**：
  1. 从 OS CSPRNG 抽取 `d[0]`、`d[1]`；
  2. 计算 `HMAC-SHA256(ServiceKey, "WFP2/deriv-auth" || LE64(d[0]) || LE64(d[1]) || LE64(client_id))`；
  3. 截取前 16 字节作为 `d[2]`、`d[3]`。
- **服务端恒定时间验真（`verify_deriv_array`）**：
  - 重新计算 `compute_deriv_auth_tag(ServiceKey, d[0], d[1], client_id)` 并调用 `ct_equal(actual, expected, 16)` 对比。客户端若尝试篡改任意 bit 或伪造 `client_id`，在 `H1` 第一道网关及每一个上行 `C-Cell` 解包阶段均会被恒定时间拒绝。

### 3.2 标准握手与帧混淆原语（`client_deriv_*`）

为彻底消除自定义密码原语风险，`client_deriv_*` 已全面切换为标准算法构件：
1. **`client_deriv_keystream(deriv, lc_or_salt, ctr, buf, len)`**：使用 `blake2s_256_keyed(deriv_bytes, 32, "WFP2/c-ctr-key")` 派生 256-bit 密钥，以 `(lc_or_salt ^ ctr)` 构造 12 字节 Nonce，调用硬件/恒定时间 **AES-256-CTR**（`Aes256Schedule::ctr_xor`）加解密。
2. **`client_deriv_tag_and_mask(deriv, ctr, out_ctag, out_lmask)`**：使用 `blake2s_256_keyed(deriv_bytes, 32, "WFP2/c-hdr-key")` 展开 **AES-256-ECB**，加密 `BE64(0) || BE64(ctr)` 输出 4B `CTAG` + 2B `len_mask`。
3. **`client_deriv_chk(deriv, ctr, code)`**：以 `deriv_bytes(32)` 为密钥，执行 **Keyed BLAKE2s-256**（`"WFP2/chk" || LE64(ctr) || code`）截取 4B `DERIV_CHK`。
4. **`client_deriv_mac(deriv, aad, aad_len, payload, payload_len)`**：以 `deriv_bytes(32)` 为 RFC 7693 密钥，对显式定界输入 `"WFP2/c-mac" || LE64(aad_len) || AAD || LE64(payload_len) || Payload` 计算 16B `TAG`。

### 3.3 端到端方向密钥状态（`DirectionalCellKeys`）、`op::REKEY` 棘轮与 `RESUME` 票据

#### A. 会话双向独立密钥状态（`derive_directional_keys` & `ratchet_directional_keys`）
握手完成时，双端基于 `DerivBytes(32) || H2.km(32)` 与 `salt1(16) || salt2(16)` 通过 `HKDF-Extract` 提取初始 `PRK`，并分别生成完全独立的 C2S（客户端→服务端）与 S2C（服务端→客户端）[`DirectionalCellKeys`](../include/wfp/crypto.hpp)：
- `gcm`（`Aes256GcmKey`）：线缆 `C-Cell` / `S-Cell` 单遍端到端 `AES-256-GCM`（内置 `h_pow_rev[4]` 预计算 $H^1..H^4$ 支撑 4-Block 聚合 GHASH）；
- `ctag_ecb`（`Aes256Schedule`）：`fast_ctag_and_mask()` 执行**单次 AES-256-ECB** 加密 `BE64(0) || BE64(domain_ctr)`，同步生成 `CTAG(4) | LMASK(2)` 及可选的 `DERIV_CHK(4)`；
- `af_key`（`SecretArray<32>`）：`compute_af()`（[`crypto.cpp#L1300-L1324`](../src/core/crypto.cpp#L1300-L1324)）对固定 **62 字节 $O(1)$ 输入** `"WFP2/af" || FLAGS(1) || CODE(4) || SID(2) || BE64(ctr) || LE64(body_len) || body_head(<=16B) || body_tail(<=16B)` 计算 `HMAC-SHA256` 前 8 字节；
- `ratchet_secret`（`SecretArray<32>`）：触发 `op::REKEY` 时与 32B 随机 `new_km` 执行 `HKDF-Extract("WFP2/rekey-v1!" || BE32(next_epoch) || code, ratchet_secret || new_km)`，派生出下一纪元全新 `gcm` / `ctag_ecb` / `af_key` / `ratchet_secret`。

#### B. 服务端组合验真密钥（`combine_session_keys`）与自认证 `RESUME` 票据
- **`issue_lc_ticket` / `verify_lc_ticket`**：`lc = CSPRNG(8) || HMAC-SHA256(ServiceKey, "WFP2/lc-ticket" || lc[0..8] || LE64(client_id))[0..8]`，用于无状态抗伪造 `method::RESUME` 会话恢复；
- **`combine_session_keys`**：服务端侧结合 `ServiceKey` 与 `DerivArray` 通过 `HKDF` 派生 `ServerSessionKeys`（包含 `vk_c2s`、`vk_s2c`、`af_key`、`ctag_ecb_*` 与流识别码 `code_c2s`/`code_s2c`），并实时擦除全部栈上中间敏感材料。

---

## 第 4 章 线缆帧协议、解析状态机与抗主动探测内核

### 4.1 全局协议不变量

定义于 [`include/wfp/wire.hpp`](../include/wfp/wire.hpp#L16-L63)：

| 常量符号 | 数值 | 内核语义 |
| :--- | :--- | :--- |
| `kVersion` | `0x0001` | 握手版本号（不匹配返回 `status::UNSUPPORTED_VERSION`） |
| `kSuiteDerivServerCrypto` | `0x05` | H2 参数套件标识：客户端零密钥派生 + 服务端全量加解密 |
| `kMinCell` | `64` bytes | 最小单包 Cell 线缆长度（不足由 `compute_pad_len` 补齐） |
| `kMaxCell` | `16384` bytes | 最大单包 Cell 线缆长度（包含外头 6B + 内层 + 16B MAC） |
| `kInitWindow` | `4194304` bytes (`4 MiB`) | 每条 `WfpStream` 初始信用流控窗口大小 |
| `kMaxStreams` | `1024` | 单会话并发流数量上限 |
| `kTimestampToleranceSec` | `300` s | `H1` 时间戳双向容差窗口（±5 分钟） |
| `kDefaultReplayWindowSec` | `660` s | `ReplayCache` 默认过期窗口（`2 * kTimestampToleranceSec + 60`） |

### 4.2 单包线缆格式精确内存布局

#### 4.2.1 `H1`（客户端首包，最小头长 $67 + T$ 字节，$0 \le T \le 23$）

```text
Offset   Field               Size   Mask / Crypto Protection
---------------------------------------------------------------------------------------------
0        TLENM                1 B   tlen ^ BLAKE2s("WFP2/tlen" || SALT)[0]
1        TITLE                T B   UTF-8 安全截断，最多 23 字节（明文伪装标题）
1+T      SALT                16 B   CSPRNG 随机会话盐1 (同时写入 ReplayCache)
17+T     MARK                 8 B   Keyed-BLAKE2s-256(Deriv, "WFP2/mark!" || TITLE || SALT || 0x01)[0..8]
25+T     SLENM                2 B   LE16(sealed_len) ^ LE16(BLAKE2s("WFP2/slen" || SALT)[0..2])
27+T     MASKED_CLIENT_ID     8 B   LE64(client_id) ^ h1_id_mask(SALT)[0..8]
35+T     MASKED_DERIV        32 B   DerivBytes ^ h1_id_mask(SALT)[8..40]
---------------------------------------------------------------------------------------------
hdr_len (=67+T)  SEALED_REQ   L B   TLV 编码经 AES-256-CTR (client_deriv_keystream, SALT, ctr=0) 加密
                 (必需 TLV: VERSION=0x01, METHOD=0x02, CLIENT_CODE=0x03, ADDR_BLOCK=0x04,
                            TIMESTAMP=0x06, NONCE=0x07; 可选: TARGET=0x05, CAPS=0x08,
                            PADDING=0x09[16..128B], RESUME_LC=0x0B)
67+T+L   TAG                 16 B   Keyed-BLAKE2s-256 (client_deriv_mac 含 LE64 显式长度定界)
```

#### 4.2.2 `H2`（服务端应答包，头长 $27 + T$ 字节）

- 结构为：`TLENM(1)` | `TITLE(T)` | `SALT2(16)` | `MARK2(8, dir=0x02)` | `SLENM(2)` | `SEALED_REP(L, keystream ctr=1)` | `TAG(16)`。
- 载荷 TLV 包含：`STATUS(0x81)`、`SERVER_CODE(0x82)`、`ADDR_BLOCK(0x83)`、`LC(0x84)`、`KM(0x85)`、`PARAMS(0x86)`（含 `kSuiteDerivServerCrypto | profile | keepalive_sec`）、`EPOCH_TAG(0x87)`、`PADDING(0x88, 16..96B)`。

#### 4.2.3 `AddrBlock`（定长 24 字节防体积侧信道地址块）

- `AddrBlock::encode()` 先用 CSPRNG 填满全部 24 字节随机噪声，随后覆写：`[0] = ver`（`0x00`=空、`0x04`=IPv4、`0x06`=IPv6）、`[1..16] = addr`（IPv4 仅占前 4 字节，余下 12 字节保持 CSPRNG 噪声）、`[17..18] = LE16(port)`、`[19..23] = 噪声`。

#### 4.2.4 `C-Cell`（客户端→服务端数据/控制帧）与 `S-Cell`（服务端→客户端数据/控制帧）

两者在线缆上保持完全一致的外部包络：`CTAG(4) | LMASK(2) | PAYLOAD(inner_len) | TAG(16)`（`total_len = 22 + inner_len`，满足 `64 <= total_len <= max_cell`）。

```text
C-Cell (ctr 直接传入; 固定内头 45 字节 + body + pad)
+--------+--------+-------------------------------------------------------------------+--------+
| CTAG   | LMASK  | FLAGS(1) | CODE(4) | DERIV_CHK(4) | SID(2) | BLEN(2) | DERIV(32) | TAG    |
|  4 B   |  2 B   | + BODY(blen) + CSPRNG_PAD(pad_len) [单遍端到端 AES-256-GCM 密文]  |  16 B  |
+--------+--------+-------------------------------------------------------------------+--------+
|<-- AAD (6 B) -->|<------------------------ GCM 密文区与认证标签 --------------------->|

S-Cell (wire_ctr = ctr | 0x8000000000000000ULL 区分方向域; 固定内头 13 字节 + 尾部 AF 8 字节)
+--------+--------+-------------------------------------------------------------------+--------+
| CTAG   | LMASK  | FLAGS(1) | CODE(4) | AF4(4) | SID(2) | BLEN(2) | BODY(blen)     | TAG    |
|  4 B   |  2 B   | + AF(8) + CSPRNG_PAD(pad_len)      [单遍端到端 AES-256-GCM 密文]  |  16 B  |
+--------+--------+-------------------------------------------------------------------+--------+
```

> **填充分布函数 `compute_pad_len`**（[`crypto.cpp`](../src/core/crypto.cpp)）：在满足 `[min_cell, max_cell]` 的余量范围 `[min_pad, max_pad]` 内，以系数 $k \in \{0.0,\ 0.08,\ 0.25,\ 0.80\}$（对应 `Off / Bulk / Balanced / Interactive`）计算目标上限 `pn = clamp(round(k * effective_inner_len), 16, 512)`，再经无偏 `csprng_range(0, jitter_cap)` 随机采样添加抖动填充。

### 4.3 流式解析状态机与端到端 AEAD / 真实 AF 校验路径

[`wire.cpp`](../src/core/wire.cpp) 的所有解析函数返回三态枚举 `ParseStatus::{NeedMore, Fail, Ok}`，完美适配 TCP 流式粘包与半包：
1. **长度与边界预判**：`try_parse_h1` 仅在接收满头（或试探完 $T \in [0, 23]$）且判断 $L \in [16, 4096]$、`len >= hdr_len + L + 16` 之前均返回 `NeedMore`；同样 `decode_c_cell_server` / `decode_s_cell_client` 先用前 6 字节校验 `rx_keys.fast_ctag_and_mask()` 期望的 4 字节 `CTAG`（单次 AES-256-ECB **O(1) 恒定时间预过滤无效探测流**，C-Cell 同时顺带产出 `expected_dchk`），反解 `total_len` 若超过 `len` 即返回 `NeedMore` 退回套接字继续收包。
2. **端到端单遍 `AES-256-GCM` 与真实 `AF` 校验链**：
   - `C-Cell` 解码：服务端直接调用 `rx_keys.gcm.open_detached(nonce(rx_epoch, ctr), aad(6), inner, inner_len, tag(16))` 验证完整 GCM 认证标签并原地解密 → 核对 4B `code` → 恒定时间比对内嵌 `rx_deriv` 与 `expected_deriv`（`H1` 阶段已完成 `ServiceKey` 验签，会话层显式传入 `reverify_service_key = false`（头文件默认值为 `true`）实现 $O(1)$ 校验；仅当调用方显式要求时执行 `verify_deriv_array` 二次验签）→ 核对 `DERIV_CHK`；
   - `S-Cell` 解码：客户端先调用 `rx_keys.gcm.open_detached(nonce(rx_epoch, wire_ctr), ...)` 验证真实线缆 GCM 标签并解密 → 核对 4B `code` → 使用共享 `rx_keys.af_key` 重新计算固定 62 字节 $O(1)$ 输入的 8B `HMAC-SHA256` `AF` 并用 `ct_equal` 验证 `AF(8)` 与 `AF4(4)`。

### 4.4 防重放缓存、速率限制与抗主动探测引擎

1. **`ReplayCache`**（[`wire.cpp#L277-L330`](../src/core/wire.cpp#L277-L330)）：
   - 默认窗口 `kDefaultReplayWindowSec = 660s`（`>= 2 * kTimestampToleranceSec + 60`），存储最近出现的所有 **`H1.salt`（16B）** 与 **`H1.nonce`（16B）**；
   - 内部采用每实例 CSPRNG 16 字节随机密钥化 **SipHash-2-4**（`SipKeyHash`）取代直接截断字节的易碰撞桶哈希；
   - 搭配时间序淘汰队列 `std::deque` 与 `max_entries = 262144` 上限，将过期淘汰降至均摊 $O(1)$ 并防止内存耗尽 DoS。
2. **`RateLimiter`**（[`wire.cpp#L333-L381`](../src/core/wire.cpp#L333-L381)）：
   - 单 IP 默认限制：最大并发连接 `max_conns_per_ip = 128`；60 秒滑窗内若出现 `max_invalid_per_min = 3` 次无效握手，即把该 IP 拉入静默名单 `silence_dur = 60s`。
3. **探测流降级处理与握手缓冲区有界上限（`handle_server_client` in [`transport.cpp#L435-L553`](../src/core/transport.cpp#L435-L553)）**：
   - 握手阶段首包接收缓冲区强制有界于 `kMaxHandshakeBuf = 8192` 字节，超限即按 `"oversized"` 记录非法握手并触发探测降级，杜绝无界内存增长 DoS；
   - **`ProbeMode::Decoy`**：当配置了 `decoy_addr` 时，服务端立即新建到诱饵服务器的 TCP 连接，**把已读取的首包缓冲 `rx_buf` 原封不动透传给诱饵主机**并建立双向转发，使主动探测者收到真实后端服务（如 Nginx/HTTPS）的完整响应；
   - **`ProbeMode::Silent`**：无论触发点是限流拒绝、解析 `Fail`、超限还是超时，统一调用 `silent_drop`——**随机休眠 `csprng_range(80, 220)` ms 后再关闭 Socket**，消除因校验分支耗时不同而产生的响应延迟侧信道指纹。

---

## 第 5 章 会话状态机、多线程并发模型与锁层级

### 5.1 三线程并发拓扑与生命周期所有权

每次调用 `WfpSession::start()`（[`session.cpp#L205-L280`](../src/core/session.cpp#L205-L280)）创建基于 `std::enable_shared_from_this<WfpSession>` 的会话实例，各后台线程的闭包均持有 `shared_ptr<WfpSession>`，确保线程执行期间宿主对象的内存绝对有效。

```text
用户调用 WfpStream::write_all() / enqueue_control() / trigger_rekey()
                       |
                       v  持 out_mu_ 入队 OutboundCmd + out_cv_.notify_one()
             +-------------------+
             |    out_queue_     |
             +---------+---------+
                       |
    [线程 1: writer_thread_ (writer_loop)]
      1. 单次最多批量摘取 64 个 OutboundCmd，清空并复用 1 MiB write_buf
      2. 独占访问本方向 tx_keys_ / tx_epoch_ / send_ctr_（零锁竞争）编码单遍 GCM 帧
      3. 若遇到 Rekey/阈值：发送完 op::REKEY 后调用 ratchet_directional_keys() 更新 tx_keys_ 并清零 send_ctr_
      4. 调用一次 channel_->send_all(write_buf) 合并下沉 OS 内核
                       |
         (网络全双工 ByteChannel)
                       |
    [线程 2: reader_thread_ (reader_loop)]
      1. 固定有界 512 KiB rx_buf（若 rx_len >= 512 KiB 或紧缩后残包 rx_len > 4*kMaxCell 即 64 KiB，直接丢弃计数并关停会话，杜绝无界扩容 DoS）
      2. recv_some() 返回后更新一次 last_recv_（避免每个 Cell 加锁争用）
      3. 独占访问本方向 rx_keys_ / rx_epoch_ / recv_ctr_（零锁竞争）循环解码 rx_buf：
         - FLAGS & CONTROL -> handle_control()（收到 op::REKEY 即棘轮演进 rx_keys_ 并清零 recv_ctr_）
         - 数据帧         -> handle_stream_data() -> 写流 rx_chunks 并 cv_rx.notify_one()
      4. 循环结束通过 std::memmove 将剩余半包前移至 rx_buf 起始位置
                       |
    [线程 3: keepalive_thread_ (keepalive_loop)]
      - 在 close_cv_ 上随机等待 next_keepalive_ms()（[20s, 45s]）
      - 检测 now - last_recv_ >= idle_timeout_sec（默认 120s）触发超时关闭
      - 发送 op::PING (8B nonce)，收到 op::PONG 时计算微秒级 RTT 存入 metrics_->rtt_us
```

**批量合并写入与千兆级密码热路径优化**：`writer_loop` 每次唤醒最多合并 **64 个 Cell** 到预分配 1 MiB 的连续缓冲区，将 OS `send()` 系统调用次数压缩至多 64 倍；结合无锁 TX/RX 隔离、单次 `AES-256-ECB` 头/校验同步生成、$O(1)$ 固定 62B `AF` 计算及 4-Block 聚合 `PCLMULQDQ` GHASH，Release 实测本机回环全双工吞吐可达 `10.6–12.0 Gbps`（`0.000%` 丢包）。

### 5.2 锁清单、无锁密码隔离与防死锁锁序规范

`WfpSession` 已完全移除跨线程读写密码锁，使发送端（`tx_keys_`、`tx_epoch_`、`send_ctr_`、`send_bytes_`）与接收端（`rx_keys_`、`rx_epoch_`、`recv_ctr_`）各自单线程封闭持有，彻底杜绝 TX/RX `REKEY` 竞态：

| 状态/锁成员变量 | 类型 | 保护状态 | 并发设计意图 |
| :--- | :--- | :--- | :--- |
| `tx_keys_` / `rx_keys_` | 线程私有状态 | 各方向独立 `DirectionalCellKeys`、`tx_epoch_`/`rx_epoch_`、计数器 | **零锁全双工加密与独立棘轮**：发送/接收与各自 `op::REKEY` 完全不争锁，飞行中反方向帧不受任何影响 |
| `out_mu_` | `std::mutex` | `out_queue_`、`out_cv_` | 所有业务线程无阻塞投递命令至发送队列 |
| `streams_mu_` | `std::mutex` | `streams_`、`next_sid_`、`pending_open_` | 控制流表增删与 `sid` 分配 |
| `InternalState::mu` | `std::mutex` | 单流 `rx_chunks`、`send_window`、`local_ended`/`remote_ended`/`reset`、`cv_rx`/`cv_tx` | 每流独立细粒度锁，多流并发收发完全隔离不互斥 |
| `ping_mu_` | `std::mutex` | `pending_pings_` | 隔离保活往返计时表 |
| `recv_time_mu_` | `std::mutex` | `last_recv_` | 保护空闲超时心跳时间戳 |
| `close_mu_` | `std::mutex` | `close_cv_` | 会话退出同步信号 `wait_closed()` 与保活睡眠唤醒 |

**严格加锁顺序规则（Lock Hierarchy）**：
1. 禁止在持有 `streams_mu_` 或 `InternalState::mu` 时执行阻塞网络读写（`WfpStream::write_all` 仅在持 `InternalState::mu` 扣减 `send_window` 后**先解锁**再调用 `enqueue_data_slices` 获取 `out_mu_`）；
2. 同时需要 `streams_mu_` 与 `InternalState::mu` 或 `PendingOpen::mu`（如 `cleanup_stream_if_ended`、`shutdown_all`）时，**必须遵循 `streams_mu_` → `InternalState::mu` / `PendingOpen::mu` 的单向拓扑序**；
3. **原子 `REKEY` 顺序保证**：`writer_loop` 将 `op::REKEY` 用旧密钥封装进入同一批 `write_buf` 后立即切换 `tx_keys_` 并把 `send_ctr_` 归零，同批次后续 Cell 使用新密钥从 `ctr=0` 写入同一缓冲区；对端 `reader_loop` 按严格字节流顺序解密 `op::REKEY` 后立即切换 `rx_keys_` 并把 `recv_ctr_` 归零，无缝衔接紧随其后的新 Epoch 帧。

### 5.3 安全自销毁与防线程自连接（`~WfpSession`）

在 [`session.cpp`](../src/core/session.cpp) 中，当某条后台线程（如 `reader_loop` 收到错误帧调用 `shutdown_all()` 并最终释放最后一个 `shared_ptr<WfpSession>`）恰好触发析构函数时，若直接无条件 `join()` 全部线程会导致 `std::terminate` / MSVC `0xC0000409`。内核采用如下安全收尾逻辑：
```cpp
auto finish_thread = [](std::thread& t) {
    if (!t.joinable()) return;
    if (t.get_id() == std::this_thread::get_id()) {
        t.detach(); // 当前正在退出中的自身线程不得自 join
    } else {
        t.join();   // 等待其余两线程彻底退出后再回收对象及清零密钥
    }
};
```
线程全部收口后，`~WfpSession()` 立即使用 `secure_zero` 清空 `params_.deriv_array`、`params_.service_key`（如存在）、`params_.km`、`params_.lc`、`params_.salt1` 与 `params_.salt2`。

### 5.4 AF 完整性异常升级状态机

在 `reader_loop`（[`session.cpp#L561-L580`](../src/core/session.cpp#L561-L580)）检测到单包内层 `AF` 校验失败（或激活测试开关 `corrupt_af_for_test`）时，连续计数 `af_failures_` 执行三级响应：

```text
正常包 (af_ok == true) ---> af_failures_ 归零
   |
   +--> 第 1 次失败 (af_failures_ == 1): 丢弃当前帧并静默记数
   +--> 第 2 次失败 (af_failures_ == 2): 向发送队列投递伪装 PAD 填充帧掩护信道异常
   +--> 第 3 次失败 (af_failures_ >= 3):
           |- 客户端 (is_client == true) : af_failures_ 归零并调用 trigger_rekey() 主动轮换密钥
           |- 服务端 (is_client == false): 判定链路持续受破坏，立即 shutdown_all() 断连
```

### 5.5 滑动信用流控（Backpressure）与自动轮换阈值

- **流控窗口**：每条流出生自带 `send_window = 4 MiB`（`kInitWindow`）。`WfpStream::write_all` 扣除与授权长度相等的信用额度后才切片推送至 `out_queue_`；额度降为 0 时在 `cv_tx` 条件变量挂起。
- **窗口返还（`kInitWindow / 4 = 1 MiB` 批量阈值）**：消费端 `WfpStream::read_some` 累计读取字节 `unacked_recv >= 1 MiB` 时，自动向对端注入一条 `op::WINDOW` 控制帧（携带 4B 小端增量）；对端 `handle_control` 累加 `st->send_window` 并唤醒 `cv_tx`。该 1/4 窗口批量触发策略将控制信令开销压缩至数据量的万分之几。
- **自动 `REKEY` 触发条件**（客户端写循环，[`session.cpp#L460-L475`](../src/core/session.cpp#L460-L475)）：满足以下任一条件立即发送 33B `op::REKEY` 控制帧并提升本端及对端 `epoch`：
  - 发送帧数 `send_ctr_ >= rekey_max_cells`（默认 `1ULL << 30`）；
  - 发送字节 `send_bytes_ >= rekey_max_bytes`（默认 `64 GiB`）；
  - 纪元时长 `elapsed_s >= rekey_interval_sec`（默认 `1800` 秒 / 30 分钟）。

### 5.6 三跳洋葱嵌套电路栈（`connect_circuit`）

[`StreamByteChannel`](../include/wfp/session.hpp#L67-L77) 将一条 `WfpStream` 适配为标准 `ByteChannel`，使得下一跳 `WfpSession` 直接复用同一套握手与帧引擎跑在上一跳的传输流内部（[`transport.cpp#L694-L711`](../src/core/transport.cpp#L694-L711)）：

```text
[Client App] ---> WfpSession #3 (Exit) [与 Exit 节点端到端 H1/H2 + Deriv 隔离]
                       | StreamByteChannel (封装 Hop2 的 op::EXTEND 流 st2)
                       v
                  WfpSession #2 (Middle) [经 Middle 转发 TCP 到 Exit]
                       | StreamByteChannel (封装 Hop1 的 op::EXTEND 流 st1)
                       v
                  WfpSession #1 (Guard) [原生 TcpChannel 到 Guard:port]
```

每条中继跳转仅在入站节点执行 `circuit_only = true` 策略检查（非 `EXTEND`/`PROXY` 直连会被 `op::OPEN_ERR` 拒绝），且退出阶段 `CircuitHandle::close()` 严格**从 Exit 到 Guard 逆序关闭**，防止外层隧道提前撕毁导致内层 `op::CLOSE` 无法发出。

---

## 第 6 章 操作系统传输层、SOCKS5 引擎与 QoS 压测内核

### 6.1 Windows Winsock2 vs Linux POSIX 系统调用差异矩阵

所有网络系统调用集中隔离于 [`src/core/transport.cpp`](../src/core/transport.cpp#L8-L238)：

| 操作维度 | Windows (Winsock2) | Linux / POSIX |
| :--- | :--- | :--- |
| **进程级初始化** (`ensure_sockets_init`) | `WSAStartup(MAKEWORD(2, 2), &wsa)`（静态 `bool` 单次初始化） | `std::signal(SIGPIPE, SIG_IGN)` 屏蔽对端断连触发的进程终止信号 |
| **句柄类型与空值** | `using NativeSock = SOCKET; INVALID_SOCKET` | `using NativeSock = int; -1` |
| **Socket 调优** (`tune_socket`) | `TCP_NODELAY = 1`，`SO_SNDBUF = 4 MiB`，`SO_RCVBUF = 4 MiB` | 同左（若受限于内核 `net.core.rmem_max` 会由内核自动钳制，见第 8.2 节） |
| **监听绑定** (`bind_and_listen`) | `AF_INET + AI_PASSIVE + SO_REUSEADDR = 1`，`listen(..., 256)` | 在此基础上额外启用 `#ifdef SO_REUSEPORT`（允许高速端口复用） |
| **握手接收超时** | `DWORD tv = handshake_timeout_ms` 写入 `SO_RCVTIMEO`；握手成功进入会话前显式写 `0` 清除超时恢复纯阻塞 | `struct timeval tv{ms/1000, (ms%1000)*1000}` 写入 `SO_RCVTIMEO`；会话就绪前写 `{0, 0}` 清零 |
| **收发信号与错误处理** | `::send(..., 0)` / `::recv(..., 0)` | 发送强制附加 `MSG_NOSIGNAL`；`::recv`/`::send` 遇到 `errno == EINTR` 立即自旋重试 |
| **写关闭与原子释放** | `::shutdown(s, SD_SEND)`；`closesocket(s)` 经由 `std::atomic<NativeSock>::exchange(kInvalidSock)` 防重复关闭 | `::shutdown(s, SHUT_WR)`；`::close(s)` 经由原子 `exchange` 防 FD 竞态复用意外误关 |

### 6.2 RFC 1928 SOCKS5、出口 SSRF 防护与文件落盘安全

- **`start_socks5_proxy`**（[`transport.cpp`](../src/core/transport.cpp)）：支持 `NO AUTHENTICATION REQUIRED (0x00)` 与 `CONNECT (0x01)` 命令。
  - 地址解析分支：`0x01`（IPv4 `inet_ntop`）、`0x03`（**域名直传远端节点打开流，客户端本地零 DNS 解析无泄露**）、`0x04`（IPv6 `inet_ntop` 拼装 `[host]:port`）。
  - 成功响应 `{0x05, 0x00, 0x00, 0x01, ...}`，出错返回 `0x07`、`0x08` 或 `0x05`。
- **出站连接 SSRF 防护与 `RESUME` 票据校验（[`transport.cpp`](../src/core/transport.cpp)）**：
  - `is_disallowed_target_addr` + `tcp_connect_channel_checked` 对拨号目标执行两级拦截：**无条件拦截云实例元数据地址 `169.254.169.254`（含 IPv4 映射 IPv6 `::ffff:169.254.169.254`）**；当 `ServerConfig::block_private_targets = true` 时进一步拦截所有 RFC1918 私网、回环（`127.0.0.0/8` / `::1`）、`0.0.0.0/8`、链路本地及 IPv6 ULA（`fc00::/7`）地址；
  - `method::RESUME` 请求必须携带合法 `verify_lc_ticket(*h1.req.resume_lc, h1.client_id, cfg.keys.service_key)` 票据方予恢复，否则强制重新签发 `issue_lc_ticket`。
- **密钥落盘安全与服务端活跃计数无竞态保证（[`config.cpp`](../src/core/config.cpp)、[`transport.cpp#L610-L625`](../src/core/transport.cpp#L610-L625)）**：
  - `config.cpp` 写入密钥与凭证 JSON 时：POSIX 平台以 `open(..., O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)` 权限创建；Windows 平台通过 `CreateFileA(..., GENERIC_WRITE, 0 /* 独占共享模式 */, ..., CREATE_ALWAYS, ...)` + `FlushFileBuffers` 防止并发写入撕裂，并在加载/保存结束前 `secure_zero` 所有临时十六进制及 JSON 文本缓冲区；
  - `ServerHandle::Impl::active_count`（`std::atomic<size_t>`）通过 `ActiveSessionGuard` **在发送 `H2` 握手响应包之前**执行 `fetch_add(1, std::memory_order_acq_rel)` 递增，并在连接/会话彻底退出时由 RAII 析构 `fetch_sub(1)`，确保客户端一收到 `H2` 后立即查询 `active_sessions()` / `wfp_server_active_sessions()` 时无竞态归零。
- **`bridge_stream_to_channel`**：为每次转发连接启动两条 **256 KiB 缓冲**独立转发线程，任一端读尽即执行对端半关闭 `shutdown_write()`。

### 6.3 无锁 QoS 观测器与强制性能门槛引擎

1. **无锁热点计数器（[`include/wfp/qos.hpp`](../include/wfp/qos.hpp#L14-L59)）**：
   `QosMetrics` 中全部 12 项指标均使用 `std::atomic<uint64_t>` 搭配 `std::memory_order_relaxed`，在 `writer_loop` / `reader_loop` 高频收发路径上零互斥锁竞争，不拖慢核间缓存一致性。
2. **强制 QoS 门槛公式（[`qos.hpp#L73-L91`](../include/wfp/qos.hpp#L73-L91)）**：
   $$\text{uplink\_gbps} = \frac{\text{tx\_bytes} \times 8}{10^9 \cdot \Delta t} \ge 2.0,\quad \text{downlink\_gbps} = \frac{\text{rx\_bytes} \times 8}{10^9 \cdot \Delta t} \ge 2.0$$
   $$\text{packet\_loss\_pct} = \frac{\text{dropped\_cells}}{\text{sent\_cells} + \text{dropped\_cells}} \times 100\% \le 5.0\%$$
3. **有限量与无限持续双模压测内核（[`transport.cpp#L833-L1162`](../src/core/transport.cpp#L833-L1162)）**：
   - 两者均在内部临时拉起回环 `127.0.0.1:0` Echo TCP 服务端、一台独立 `WfpServer` 及 `parallel_streams` 个独立的 `WfpClient` 会话（每会话 1 条并发写线程 + 1 条并发读线程，持续吞吐 256 KiB 数据块），迫使系统真正跑通全套 `H1/H2`、加密分帧、多核调度与全双工回环回声路径；
   - **`SustainedStressHandle`** 增设 `poll_mu` 保护的瞬时带宽滑窗采样（若距上次轮询 $\Delta t \ge 0.05\text{ s}$ 则计算瞬时 `inst_uplink_gbps` / `inst_downlink_gbps`），直至显式调用 `stop()` 才安全停止工作线程与关闭监听套接字。

### 6.4 HTTPS 网站后端端对端加解密链路（Web 服务器 ↔ 数据库/存储）

在面向浏览器的 HTTPS 网站场景中（浏览器仅通过标准 TLS 完成常规文件下载或页面请求、不做任何前端协议改造），WFP 可置于 **Web 服务器（Client 侧）↔ 数据库/对象存储（Server 侧）** 之间，作为高性能加密传输与流复用总线：

1. **高并发下载数据面与背压控制**：
   - Web 边缘节点通过单条（或小规模池化）`WfpSession` 承载并发数据库/存储读取，单会话上限 `kMaxStreams = 1024`，每条逻辑流独立享有 `kInitWindow = 4 MiB` 信用滑动窗与 `1 MiB` 批量返还的 `op::WINDOW` 流控；
   - 数据库/存储大文件经由 `S-Cell` 下发时，`writer_loop` 每次批量合并最多 64 个 Cell、执行单次 `AES-256-ECB` 头/校验编码 + 4-Block 聚合 `PCLMULQDQ` `AES-256-GCM` + 固定 62 字节 $O(1)$ `AF` 计算，实测可支撑 `10.6–12.0 Gbps` 全双工带宽向 Web 边缘输血。
2. **S2C 下载主导方向的 `REKEY` 棘轮边界**：
   - 在 [`session.cpp#L442-L459`](../src/core/session.cpp#L442-L459) 中，自动阈值轮换（`rekey_max_cells = 2^30`、`rekey_max_bytes = 64 GiB`、`rekey_interval_sec = 1800s`）仅由 `params_.is_client` 发送路径触发；服务端向 Web 边缘大流量推送下载数据时（S2C 方向），内核**不会自动发起 `op::REKEY`**；
   - 因此对于高下载吞吐长连接，建议服务端调用方（若直接编排 `WfpSession::start()`）定期执行 `trigger_rekey()`，或由 Web 连接池定期主动重连轮换会话，使单个 `Aes256GcmKey` 处理的分组总量 $\sigma$ 保持在 $\le 2^{32}$ 范围内（对应机密性优势界 $\mathrm{Adv}^{\mathrm{priv}} \le 2^{-65}$，详见 [`PACKET_CRYPTO_SPEC.md` §7.1 与 §9 #6](PACKET_CRYPTO_SPEC.md)）。
3. **本地出口配置、有界缓冲与抗探测边界**：
   - 若数据库/存储仅绑定 `127.0.0.1:<db_port>`，数据库侧 `ServerConfig::block_private_targets` 必须设为 `false`（该开关默认即 `false`）；注意 `start_server()` 内置的 [`on_open`](../src/core/transport.cpp#L651-L660) 仅按 `is_disallowed_target_addr` 拦截 `169.254.169.254`（`block_private_targets=false` 时放行其他内网端口），生产部署若需把目标严格收敛到唯一 `<db_port>`，应改用 `WfpSession::start()` 注入自定义 `OpenStreamFn` 白名单或以宿主机网络策略锁定本地环回访问面；
   - 面对公网或同网段扫描，`handle_server_client` 仍完整提供 `kMaxHandshakeBuf = 8192` 握手缓冲截断、固定 512 KiB 有界 `rx_buf`、`ReplayCache`（660s）与 `RateLimiter` 静默/诱饵保护。
4. **密码学假设边界（必读）**：
   - `Suite 0x05` 的端到端安全性建立在 [`PACKET_CRYPTO_SPEC.md` §7](PACKET_CRYPTO_SPEC.md#7-安全性论证与证明) 的假设 A0（攻击者无法在握手路径上截获 `H1` + `H2`）之上。若 Web 服务器与数据库处于可被被动窃听的不可信公网链路，**不得单独使用 `Suite 0x05` 替代 WireGuard / IPsec / mTLS**；该场景下 WFP 应运行于已有外层隧道或可信隔离 VPC 内（或待 `Suite 0x06` 引入非对称密钥交换后再跨公网直连，参见 [`SECURITY.md`](../SECURITY.md)）。

---

## 第 7 章 C ABI 二进制契约、内存对齐与符号可见性

### 7.1 运行时静态绑定与符号可见性控制

在 [`CMakeLists.txt`](../CMakeLists.txt) 与 [`include/wfp/wfp_c.h`](../include/wfp/wfp_c.h) 中采用以下构建与二进制契约设计：

| 机制 | Windows (MSVC x64) | Linux (GCC / Clang) |
| :--- | :--- | :--- |
| **C/C++ 运行时绑定** | `CMAKE_MSVC_RUNTIME_LIBRARY = MultiThreaded`（`/MT`）。`wfp.dll` **零外部 `VCRUNTIME140.dll` / `MSVCP140.dll` 依赖**，经 `dumpbin /dependents` 验证仅依赖系统核心 `KERNEL32.dll`、`WS2_32.dll`、`bcrypt.dll` | 标准 glibc + `libstdc++` + `Threads::Threads`（全静态集成时由链接端携带 `-lstdc++ -lpthread`） |
| **调用约定** | 显式宏 `#define WFP_CALL __cdecl` | 标准 System V AMD64 调用约定（`WFP_CALL` 为空） |
| **符号导出裁剪** | 通过模块定义文件 [`src/core/wfp.def`](../src/core/wfp.def) 与 `WFP_API (__declspec(dllexport))` 严格锁定导出表为 34 个无修饰（Unmangled）C 名称 | 编译选项 `-fvisibility=hidden` + 目标属性 `C_VISIBILITY_PRESET hidden`、`CXX_VISIBILITY_PRESET hidden`、`VISIBILITY_INLINES_HIDDEN ON`，仅 `WFP_API`（`__attribute__((visibility("default")))`）标记的函数对外可见 |

### 7.2 异常防火墙与线程局部错误隔离（`tl_last_error`）

C++ 异常绝对禁止跨过 `extern "C"` 或跨语言 FFI 栈帧展开（否则会立即导致未定义行为或运行时崩溃）。[`src/core/c_api.cpp`](../src/core/c_api.cpp) 对全部操作函数实施两项硬隔离：
1. **统一异常屏障**：每个 C API 函数体用 `try { clear_error(); ... } catch (const std::exception& ex) { set_error(ex.what()); ... } catch (...) { set_error("unknown error"); ... }` 包裹；
2. **`thread_local` 错误槽**：`thread_local std::string tl_last_error;` 存储当前操作系统线程最近一次失败的诊断信息，通过 `wfp_last_error()` 返回内部 C 字符串指针（有效至本线程下一次调用任意 `wfp_*` API 清除或覆盖为止）。

| 错误码宏 | 数值 | 语义边界 |
| :--- | :--- | :--- |
| `WFP_OK` | `0` | 操作成功（注：`wfp_verify_deriv_array` 返回 `1`=有效/`0`=无效；`wfp_stream_read`/`write` 返回 `>=0` 实际字节数） |
| `WFP_ERR_INVALID` | `-1` | 空指针、无效句柄、容量为 `0` 等前置参数非法 |
| `WFP_ERR_IO` | `-2` | 文件读写失败或网络流写入/读取错误/对端重置 |
| `WFP_ERR_CRYPTO` | `-3` | 密钥生成或派生数组签名计算阶段异常 |
| `WFP_ERR_HANDSHAKE` | `-4` | 预留握手级错误码 |
| `WFP_ERR_INTERNAL` | `-5` | 捕获到未预期标准异常或非标准未知异常（`catch (...)`） |

### 7.3 不透明句柄所有权与引用计数模型

`wfp_c.h` 声明的 6 个不透明指针类型在 [`c_api.cpp#L15-L37`](../src/core/c_api.cpp#L15-L37) 中均为包裹单个 `std::shared_ptr<T>` 的 C++ 堆分配句柄包装结构体：

- `wfp_server_handle` → `std::shared_ptr<wfp::ServerHandle>`（释放 API：`wfp_server_stop`）
- `wfp_session_handle` → `std::shared_ptr<wfp::WfpSession>`（释放 API：`wfp_session_close`）
- `wfp_stream_handle` → `std::shared_ptr<wfp::WfpStream>`（释放 API：`wfp_stream_close`）
- `wfp_circuit_handle` → `std::shared_ptr<wfp::CircuitHandle>`（释放 API：`wfp_circuit_close`）
- `wfp_socks5_handle` → `std::shared_ptr<wfp::Socks5Handle>`（释放 API：`wfp_socks5_stop`）
- `wfp_stress_handle` → `std::shared_ptr<wfp::SustainedStressHandle>`（释放 API：`wfp_stress_stop`）

> **所有权关键契约**：`wfp_circuit_exit_session(wfp_circuit_t* circuit)` 会在堆上分配一个新的 `wfp_session_handle` 并拷贝内部 `Exit` 会话的 `std::shared_ptr<WfpSession>`（引用计数 +1）。因此宿主语言必须对其返回的 `wfp_session_t*` 单独调用 `wfp_session_close()`，同时保留对原 `wfp_circuit_t*` 调用 `wfp_circuit_close()`——二者互不冲突、不会悬垂指针也不会发生双重释放（Double Free）。

### 7.4 C ABI POD 结构体逐字段字节偏移精确表

以下 6 个结构体均只含标准固定宽度整型与 IEEE 754 `double`，在 64 位 Windows（LLP64）与 64 位 Linux（LP64）下均实现 **0 字节隐式对齐填充（Zero Implicit Padding）**：

#### 1. `wfp_service_key_t`（总大小 `32` 字节，对齐 `1` 字节）
| 偏移 | 长度 | 字段名 | 类型 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `32` | `bytes` | `uint8_t[32]` | 服务端 256-bit 主密钥 |

#### 2. `wfp_deriv_array_t`（总大小 `40` 字节，对齐 `8` 字节）
| 偏移 | 长度 | 字段名 | 类型 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `8` | `client_id` | `uint64_t` | 客户端逻辑 ID（参与 HMAC 防伪绑定） |
| `8` | `32` | `lanes` | `uint64_t[4]` | 4 条 64-bit 派生泳道（`[0..1]` 种子，`[2..3]` 签名） |

#### 3. `wfp_qos_snapshot_t`（总大小 `96` 字节，对齐 `8` 字节）
| 偏移 | 长度 | 字段名 | 类型 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `8` | `tx_bytes` | `uint64_t` | 有效载荷上行总字节 |
| `8` | `8` | `rx_bytes` | `uint64_t` | 有效载荷下行总字节 |
| `16` | `8` | `tx_cells` | `uint64_t` | 已发送 Cell 帧总数 |
| `24` | `8` | `rx_cells` | `uint64_t` | 已接收 Cell 帧总数 |
| `32` | `8` | `dropped_cells` | `uint64_t` | 发送/校验丢弃 Cell 数 |
| `40` | `8` | `pad_bytes` | `uint64_t` | 累计混淆填充字节数 |
| `48` | `8` | `active_streams` | `uint64_t` | 当前活跃多路复用流数 |
| `56` | `8` | `rekey_count` | `uint64_t` | 密钥轮换完成次数 |
| `64` | `8` | `deriv_ok` | `uint64_t` | `DerivArray` 验证成功次数 |
| `72` | `8` | `deriv_fail` | `uint64_t` | `DerivArray` 验证失败次数 |
| `80` | `8` | `server_crypto_ops` | `uint64_t` | 服务端 AES-256-GCM 运算总次数 |
| `88` | `8` | `rtt_us` | `uint64_t` | 最近一次保活 `PING/PONG` 往返微秒延迟 |

#### 4. `wfp_qos_gate_report_t`（总大小 `40` 字节，对齐 `8` 字节）
| 偏移 | 长度 | 字段名 | 类型 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `8` | `uplink_gbps` | `double` | 上行吞吐率（Gbps） |
| `8` | `8` | `downlink_gbps` | `double` | 下行吞吐率（Gbps） |
| `16` | `8` | `packet_loss_pct` | `double` | 丢包率百分比 |
| `24` | `4` | `uplink_ok` | `int32_t` | 上行是否达标 (`>= 2.0 Gbps` → `1`/`0`) |
| `28` | `4` | `downlink_ok` | `int32_t` | 下行是否达标 (`>= 2.0 Gbps` → `1`/`0`) |
| `32` | `4` | `loss_ok` | `int32_t` | 丢包率是否达标 (`<= 5.0%` → `1`/`0`) |
| `36` | `4` | `passed` | `int32_t` | 三项门禁综合结果（`1`=PASS / `0`=FAIL） |

#### 5. `wfp_bench_result_t`（总大小 `104` 字节，对齐 `8` 字节）
| 偏移 | 长度 | 字段名 | 类型 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `40` | `gate` | `wfp_qos_gate_report_t` | 嵌入式 QoS 门槛报告结构体 |
| `40` | `8` | `elapsed_sec` | `double` | 压测实际耗时（秒） |
| `48` | `8` | `tx_bytes` | `uint64_t` | 上行载荷字节 |
| `56` | `8` | `rx_bytes` | `uint64_t` | 下行载荷字节 |
| `64` | `8` | `tx_cells` | `uint64_t` | 上行帧数 |
| `72` | `8` | `rx_cells` | `uint64_t` | 下行帧数 |
| `80` | `8` | `dropped_cells` | `uint64_t` | 丢弃帧数 |
| `88` | `8` | `deriv_verified` | `uint64_t` | 通过校验帧数 |
| `96` | `8` | `server_crypto_ops` | `uint64_t` | 服务端总 AES-256-GCM 次数 |

#### 6. `wfp_sustained_stats_t`（总大小 `160` 字节，对齐 `8` 字节）
| 偏移 | 长度 | 字段名 | 类型 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `8` | `elapsed_sec` | `double` | 累计持续运行秒数 |
| `8` | `8` | `inst_uplink_gbps` | `double` | 采样窗口瞬时上行速率（Gbps） |
| `16` | `8` | `inst_downlink_gbps` | `double` | 采样窗口瞬时下行速率（Gbps） |
| `24` | `96` | `snapshot` | `wfp_qos_snapshot_t` | 聚合全流 QoS 快照 |
| `120` | `40` | `cumulative_gate` | `wfp_qos_gate_report_t` | 累计综合 QoS 门禁评估 |

---

## 第 8 章 跨语言 FFI 运行时边界安全规范

### 8.1 多语言绑定实现对照与内存边界要求

| 目标语言 | 绑定源文件 | 调用机制 | 跨边界关键约束 |
| :--- | :--- | :--- | :--- |
| **C / C++20** | [`bindings/c/example.c`](../bindings/c/example.c) | 原生链接 `wfp.lib`/`wfp_static.lib` 或 `-lwfp`/`libwfp_static.a` | 全静态版本需追加系统依赖：Windows 链接 `ws2_32.lib bcrypt.lib`；Linux 链接 `-lstdc++ -lpthread` |
| **C# (.NET)** | [`bindings/csharp/WfpNative.cs`](../bindings/csharp/WfpNative.cs) | `[DllImport("wfp", CallingConvention = CallingConvention.Cdecl)]` | 1. 字符串必须明确 `CharSet = CharSet.Ansi` / UTF-8；<br>2. 结构体加 `[StructLayout(LayoutKind.Sequential)]` 且 `fixed byte` / 定长 `MarshalAs(UnmanagedType.ByValArray)` 匹配第 7.4 节偏移；<br>3. 不要把同一 `IntPtr` 同时在 `wfp_stream_close` 后再传给 `wfp_stream_read` |
| **Rust** | [`bindings/rust/wfp_ffi.rs`](../bindings/rust/wfp_ffi.rs) | `#[repr(C)]` + `extern "C"` | 1. 使用静态特征（`wfp_static`）时需 `cargo:rustc-link-lib=static=wfp_static`，并补充 `ws2_32`、`bcrypt`（Windows）或 `stdc++`、`pthread`（Linux）；<br>2. 对 `WfpServer` / `WfpSession` / `WfpStream` 实现 `Drop` 并按外→内或引用顺序安全释放 |
| **Go (cgo)** | [`bindings/go/wfp.go`](../bindings/go/wfp.go) | `#include "wfp/wfp_c.h"` + `cgo` | 1. **`wfp_last_error()` 强制线程亲和性**：由于 Go 调度器（G-M-P 模型）可能在 cgo 返回后迁移 goroutine 到另一 OS 线程，若需紧接读回同一错误串，应在调用失败路径包裹 `runtime.LockOSThread()` / `UnlockOSThread()`；<br>2. 传给 `wfp_stream_write` 的切片须注意 Go GC 边界，避免异步跨调用持久缓存 Go 堆指针 |
| **Java (JDK 22+)** | [`bindings/java/WfpNative.java`](../bindings/java/WfpNative.java) | `java.lang.foreign` (FFM `Linker.nativeLinker()`) | 1. 使用 `Arena.ofConfined()` 或 `Arena.ofShared()` 分配零拷贝堆外 `MemorySegment` 承载 `wfp_service_key_t`(32B)、`wfp_deriv_array_t`(40B) 与结果结构体，偏移严格按第 7.4 节定义；<br>2. 运行需附带 JVM 参数 `--enable-native-access=ALL-UNNAMED` |

### 8.2 系统级性能调优指南

1. **Linux 内核套接字缓冲上限**：`tune_socket` 会尝试请求 `SO_SNDBUF = 4 MiB` 与 `SO_RCVBUF = 4 MiB`。在万兆或高 BDP 环境下若发现吞吐受限，建议检查并放大内核限制：
   ```bash
   sysctl -w net.core.rmem_max=16777216
   sysctl -w net.core.wmem_max=16777216
   ulimit -n 65535
   ```
2. **Padding 档位对 CPU 与吞吐权衡**：
   - `WFP_PADDING_OFF (0)` / `WFP_PADDING_BULK (1, k=0.08)`：适合压测、大文件传输与低延迟服务，可充分发挥 64-Cell 合并与 4-Block AES-NI 流水线（实测全双工可达数 Gbps 级）；
   - `WFP_PADDING_INTERACTIVE (3, k=0.80)`：提供强尺寸随机化以掩盖交互式按键/小报文包长特征，但会增加 `pad_bytes` 占比与每次 `csprng_bytes` 填充熵耗时。

---

## 第 9 章 内核级故障排查与诊断矩阵

| 现象 | 常见根因 | 内核源码定位点与校验手法 |
| :--- | :--- | :--- |
| **服务端握手直接静默断连（耗时约 80–220ms）** | 1. 客户端时钟与服务端偏差超过 ±300s；<br>2. `DerivArray` 与当前 `ServiceKey` 或 `client_id` 不匹配；<br>3. 单 IP 1 分钟内失败 ≥ 3 次触发 `RateLimiter` 60s 静默；<br>4. 重复使用同一 `H1.salt` / `nonce` 命中 `ReplayCache`（660s 有界缓存） | 检查 `ServerConfig::on_log` 回调输出的 `handshake result=...`（如 `timeout` / `deriv_verify_fail` / `replay` / `mac_fail`），对应源码 [`wire.cpp`](../src/core/wire.cpp) 与 [`transport.cpp`](../src/core/transport.cpp) |
| **旧版本程序提示缺失 `VCRUNTIME140.dll`** | 误链接外部旧动态库或编译时未继承 `/MT` | 在 Windows 开发者命令行执行 `dumpbin /dependents dist/dynamic/lib/windows-x64/wfp.dll`，正常输出应**仅含** `WS2_32.dll`、`bcrypt.dll`、`KERNEL32.dll` |
| **跨语言调用返回值乱码或读结构体字段全 0 / NaN** | C#/Rust/Java 结构体对齐字节错位或字符串未按 UTF-8 / Null 结尾传入 | 对照第 7.4 节结构体精确大小：`wfp_service_key_t=32B`、`wfp_deriv_array_t=40B`、`wfp_qos_snapshot_t=96B`、`wfp_qos_gate_report_t=40B`、`wfp_bench_result_t=104B`、`wfp_sustained_stats_t=160B` |
| **`wfp_stream_open` 打开本地回环或内网地址失败** | 服务端开启了 `block_private_targets = true` 或命中无条件禁止的云元数据地址 `169.254.169.254` | 检查 `is_disallowed_target_addr` 规则（[`transport.cpp`](../src/core/transport.cpp)）；内网联调或本地回环测试请保持 `block_private_targets = false` |
| **持续压测启动后瞬时退出或 `wfp_stress_poll` 无进展** | 调用侧未在独立作用域保留 `wfp_stress_t*` 句柄即提前触发了 `wfp_stress_stop`，或将仅支持单次定量的 `wfp_run_qos_benchmark` 误当成了持续开关 | 确认持续压测生命周期遵循 `wfp_stress_start(...)` → 循环 `wfp_stress_poll(...)` → 用户停止时再 `wfp_stress_stop(...)`（[`transport.cpp`](../src/core/transport.cpp)） |
| **静态链接 `wfp_static.lib` / `libwfp_static.a` 报错未解析符号** | 未同时链接系统底层库或 C++ 运行时库 | Windows 确认追加 `ws2_32.lib` 与 `bcrypt.lib`；Linux 用 C 编译器链接时确认追加 `-lstdc++ -lpthread` |
| **压测吞吐未能达到 `2.0 Gbps` 门槛** | 编译未开启 Release 优化（如使用了 Debug 构建缺少 `/O2` / `-O3` / `-maes -mpclmul`）、`parallel_streams = 1` 单核瓶颈、或使用了过重的 `WFP_PADDING_INTERACTIVE` 挡位 | 确认以 `Release` 模式构建（自动激活全寄存器 `aes256_ctr_aesni` + 4-Block 聚合 `ghash_pclmul` + $O(1)$ `AF` 实测可达 `10.6–12.0 Gbps`），并发流数建议 `>= 4`、`PaddingProfile` 设为 `Balanced` 或 `Bulk` |
