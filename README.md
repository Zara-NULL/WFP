# WFP (Weave Flow Protocol) 跨语言核心通信库 SDK

WFP 是基于 C++20 构建的高性能低可观测传输协议库。本项目专注提供**纯库级分发包**，暴露稳定统一的 **`extern "C"` 标准 C ABI（`wfp_c.h`）** 与 **C++20 原生头文件**，分设**动态链接库版本（`dist/dynamic/`）**与**全静态库版本（`dist/static/`）**，可直接被 **C、C++、C#、Rust、Go、Java** 等主流语言调用。

> 📘 **深度调用模板与逐字节包结构解析**：请参阅 [docs/SDK_GUIDE.md](docs/SDK_GUIDE.md)。
>
> ⚙️ **内核级 SDK 技术手册**（CPU SIMD/AES-NI 密码流水线、锁层级与并发状态机、OS 系统调用边界与 C ABI 二进制契约）：请参阅 [docs/KERNEL_SDK_MANUAL.md](docs/KERNEL_SDK_MANUAL.md)。
>
> 🔐 **包体加解密密码学规范、形式化论证与交叉校验**：请参阅 [docs/PACKET_CRYPTO_SPEC.md](docs/PACKET_CRYPTO_SPEC.md)。

---

## 核心特性与实现

### 1. 单包结构与零密钥客户端架构（派生数组机制）
- **单包线缆格式**：握手阶段保持单包 `H1` / `H2`，数据传输阶段保持单包 `C-Cell` / `S-Cell`，支持单连接多路复用、SOCKS5 代理监听、3 跳匿名电路与密钥轮换（`REKEY`）。
- **客户端零密钥化**：客户端不内置任何 `ServiceKey`，仅持有并随包发送 32 字节派生数组 `DerivArray`（`client_id` + `4 × uint64_t`）。
- **服务端全量加解密**：服务端收到发包后先使用 `ServiceKey` 对 `DerivArray` 做恒定时间校验（`verify_deriv_array`），校验通过后结合会话盐与 `ServiceKey` 派生 `AES-256-GCM` 会话密钥，完成全部服务端加解密（x86_64 下自动启用 AES-NI + PCLMULQDQ 硬件加速）。

### 2. 强制收发速度与丢包率门槛（QoS Gate）
库内建强制性能与可靠性校验接口（`wfp_run_qos_benchmark` / `wfp_stress_start`）：
- **上行速率下限**：`>= 2.0 Gbps`
- **下行速率下限**：`>= 2.0 Gbps`
- **极大流量丢包率上限**：`<= 5.0%`

### 3. 零外部运行时依赖的二进制分发
- Windows 平台编译采用静态 C/C++ 运行时（`/MT`），生成的 `wfp.dll` 与 `wfp_static.lib` **不依赖外部 `VCRUNTIME140.dll` / `MSVCP140.dll`**，仅依赖系统基础 DLL（`KERNEL32.dll`、`WS2_32.dll`、`bcrypt.dll`），方便任何语言直接加载；
- 所有 C ABI 结构体使用标准固定宽度类型（`uint64_t`、`int32_t`、`double`）与明确 `__cdecl` / C 调用约定对齐。

### 4. 应用于 HTTPS 网站的后端端对端加解密（Web 服务器 ↔ 数据库/存储）
当 HTTPS 网站仅对浏览器提供常规文件下载或页面访问、希望将浏览器端保持零改造时，可将 WFP 部署于 **Web 应用服务器 ↔ 数据库/对象存储** 之间的后端数据通路：

```text
[浏览器] ──(标准 HTTPS / TLS 1.3 下载)──► [Web 服务器 (WFP Client / 本地边车)]
                                                      │
                                      WFP 单包多路复用加密隧道 (C-Cell / S-Cell)
                                                      │
                                                      ▼
                                           [数据库侧 WFP Server] ──(127.0.0.1)──► [数据库 / 对象存储]
```

- **浏览器无感知、Web 端零长效私钥**：浏览器只与 Web 边缘完成标准 HTTPS 下载交互；Web 服务器仅持有独立签发的 `client_id + DerivArray`，不存储 `ServiceKey`，单条 WFP 会话可承载多达 `1024` 路并发流与 `4 MiB` 滑动流控窗口，支持 >10 Gbps 级后端吞吐。
- **接入方式**：Web 侧可直接通过 `wfp_client_connect` + `wfp_stream_open("127.0.0.1:<db_port>", 0)`（或本地边车转发端口）复用连接池，数据库侧运行 `wfp_server_start` 接入本机数据库端口；详情与完整示例见 [docs/SDK_GUIDE.md 第 6 节](docs/SDK_GUIDE.md#6-典型场景https-网站后端端对端加解密web-服务器--数据库存储)。
- **生产部署边界（必读）**：
  1. **网络信任边界**：如 [SECURITY.md](SECURITY.md) 与 [docs/PACKET_CRYPTO_SPEC.md](docs/PACKET_CRYPTO_SPEC.md#76-命题-6负结果被动观察者可恢复全部会话密钥) 所证，当前 `Suite 0x05` 握手不含非对称密钥交换，**跨不可信公网传输敏感数据前必须叠加外层加密通道（如 WireGuard / IPsec / mTLS）**，切勿仅凭 `Suite 0x05` 在公网裸跑抗被动窃听；
  2. **下行大流量密钥轮换**：自动 `REKEY` 仅在客户端上行（C2S）触发；面对高并发文件下载（S2C 大流量），应结合服务端 `WfpSession::trigger_rekey()` 或客户端定期轮换会话控制单密钥分组总量；
  3. **最小目标访问面**：数据库侧节点建议将数据库监听绑定在 `127.0.0.1` 并配合主机防火墙 / `WfpSession::start` `OpenStreamFn` 白名单，防止 Web 节点失陷后借隧道横向访问其他内网端口。

---

## `dist/` 库分发目录结构

`dist/` 仅包含库产物、头文件、跨语言绑定与构建集成文件：

```text
dist/
├── SHA256SUMS.txt                         # 各库文件 SHA-256 校验清单
├── dynamic/                               # 【动态链接库版】供 C#/Java/Go/Rust/C/C++ FFI 动态加载
│   ├── lib/
│   │   ├── windows-x64/
│   │   │   ├── wfp.dll                    # Windows x64 动态库
│   │   │   ├── wfp.lib                    # 对应导入库（Import Library）
│   │   │   └── wfp.def                    # 符号导出定义文件
│   │   └── linux-x64/                     # Linux 下构建后生成 libwfp.so
│   ├── include/wfp/wfp_c.h                # 标准 C ABI 头文件
│   ├── bindings/
│   │   ├── c/example.c
│   │   ├── csharp/WfpNative.cs
│   │   ├── go/wfp.go
│   │   ├── java/WfpNative.java
│   │   └── rust/wfp_ffi.rs
│   ├── cmake/wfpDynamicConfig.cmake
│   └── pkgconfig/wfp.pc
└── static/                                # 【全静态库版】单文件集成，无需携带 DLL/.so
    ├── lib/
    │   ├── windows-x64/wfp_static.lib     # Windows x64 全静态归档库 (/MT)
    │   └── linux-x64/                     # Linux 下构建后生成 libwfp_static.a
    ├── include/wfp/                       # wfp_c.h + 全套 C++20 头文件 (*.hpp)
    ├── bindings/                          # C / C# / Go / Java / Rust 绑定
    ├── cmake/wfpStaticConfig.cmake
    └── pkgconfig/wfp-static.pc
```

---

## 构建库产物

### Windows（MSVC + CMake + Ninja）
```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-windows.ps1
```

### Linux（GCC/Clang + CMake）
```bash
bash scripts/build-linux.sh
```

---

## 多语言外部调用指南

### 1. 原生 C / C++
- **使用动态库版（C ABI）**：包含 `dist/dynamic/include/wfp/wfp_c.h`，Windows 链接 `wfp.lib` 并将 `wfp.dll` 置于可执行文件同目录，Linux 链接 `-lwfp`：
  ```c
  #include "wfp/wfp_c.h"
  wfp_service_key_t key;
  wfp_deriv_array_t deriv;
  wfp_keygen_server(&key);
  wfp_issue_deriv_array(&key, 1, &deriv);
  wfp_server_t* srv = wfp_server_start("0.0.0.0:8443", &key, WFP_PADDING_BALANCED, WFP_PROBE_SILENT, NULL, NULL, 0);
  wfp_session_t* cli = wfp_client_connect("127.0.0.1:8443", &deriv, WFP_PADDING_BALANCED, "c-app", 5000);
  ```
- **使用全静态库版（C 或 C++20）**：链接 `wfp_static.lib`（Windows 需同时链接 `ws2_32.lib bcrypt.lib`）或 `libwfp_static.a`（Linux 需 `-lstdc++ -lpthread`），参见 [bindings/c/example.c](bindings/c/example.c)。

### 2. C# (.NET P/Invoke)
将 [bindings/csharp/WfpNative.cs](bindings/csharp/WfpNative.cs) 加入项目，并把 `wfp.dll`（Windows）或 `libwfp.so`（Linux）放在运行目录下：
```csharp
using Wfp.Native;
var key = WfpServiceKey.Create();
var deriv = WfpDerivArray.Create();
WfpNative.wfp_keygen_server(ref key);
WfpNative.wfp_issue_deriv_array(ref key, 1, ref deriv);
int ok = WfpNative.wfp_verify_deriv_array(ref deriv, ref key);
```

### 3. Rust（支持动态库与全静态库链接）
在 Rust 工程中引入 [bindings/rust/wfp_ffi.rs](bindings/rust/wfp_ffi.rs)，并在 `build.rs` 中指定搜索路径：
- 动态库：`println!("cargo:rustc-link-search=native=dist/dynamic/lib/windows-x64");`
- 全静态库：开启 `feature = "wfp_static"` 并指定 `dist/static/lib/<platform>`（Windows 额外链接 `ws2_32`、`bcrypt`）。

### 4. Go（cgo）
使用 [bindings/go/wfp.go](bindings/go/wfp.go)：
```bash
# 动态库模式
CGO_CFLAGS="-I/path/to/dist/dynamic/include" \
CGO_LDFLAGS="-L/path/to/dist/dynamic/lib/linux-x64 -lwfp" \
go build ./...
```

### 5. Java（JDK 22+ Foreign Function & Memory API）
使用 [bindings/java/WfpNative.java](bindings/java/WfpNative.java) 直接通过 FFM 加载 `wfp.dll` 或 `libwfp.so`（无需手写 JNI C 代码）：
```bash
javac bindings/java/WfpNative.java
java --enable-native-access=ALL-UNNAMED wfp.ffi.WfpNative dist/dynamic/lib/windows-x64/wfp.dll
```
