# Security Policy

## Scope & Lawful Use

WFP Minimal (`v0.7.0`, C++20 / C11 Pure-Library SDK) is a reference implementation of the Weave Flow Protocol (`kSuiteDerivServerCrypto = 0x05`) designed for self-owned networks, authorized enterprise environments, and compliant privacy-preserving communications.

Users must ensure deployment complies with all applicable local laws and network authorization policies. Never commit generated server key files (`ServiceKey`) or client credential files (`DerivArray`) to source control.

## Cryptographic Primitives & Implementation Guarantees

Within the current `Suite 0x05` single-packet wire architecture (`H1`/`H2` + `C-Cell`/`S-Cell`):

1. **End-to-End Wire AEAD**: Active session frames (`C-Cell` / `S-Cell`) use single-pass **AES-256-GCM** (`Aes256GcmKey::seal_detached` / `open_detached`) over the wire with detached 16-byte authentication tags and 6-byte outer AAD, accelerated on x86_64 via `AES-NI` + `PCLMULQDQ` and backed by a **constant-time, table-free portable AES-256 / GHASH** fallback.
2. **Standard Framing Primitives**: Handshake framing uses **AES-256-CTR** (keyed from `DerivArray`), **AES-256-ECB** outer header PRF, **HMAC-SHA256** (`AF`, `DerivArray` verification, `RESUME` ticket authentication `lc_ticket`), **HKDF-SHA256**, and **RFC 7693 Keyed BLAKE2s-256** with length-delimited framing.
3. **Independent TX/RX Ratchet State (`op::REKEY`)**: Transmit and receive epochs (`tx_epoch_`/`send_ctr_` vs. `rx_epoch_`/`recv_ctr_`) are completely decoupled and ratcheted independently using HKDF-SHA256 with the 32-byte `op::REKEY` payload, eliminating cross-direction epoch races for in-flight cells.
4. **Fail-Closed Entropy & Hardening**: `csprng_bytes` fails closed (throws `std::runtime_error`) on any OS CSPRNG error (`BCryptGenRandom` on Windows, `getrandom(2)` / `/dev/urandom` on Linux). `ReplayCache` uses a 660s default window (>= 2x timestamp skew), keyed SipHash-2-4 bucket hashing, and bounded entry eviction. Key files on POSIX are created with mode `0600` and staging buffers are wiped via `secure_zero`.
5. **SSRF Protections**: Outbound relay connections unconditionally block cloud metadata (`169.254.169.254`), and `ServerConfig::block_private_targets = true` enforces RFC1918 / loopback / link-local egress blocking for edge deployments.

## Known Architectural Boundaries (Suite `0x05`)

Preserving the zero-key-exchange `Suite 0x05` single-packet wire compatibility imposes the following documented architectural limits, which require a future `Suite 0x06` (`X25519 + ML-KEM-768`) protocol revision to resolve:

1. **No Asymmetric Server Authentication / Passive H1 Extraction**: Because `Suite 0x05` embeds `H1.SALT` and `DerivArray` without an asymmetric server public key / ephemeral Diffie-Hellman exchange, a passive wire observer or active MITM on `H1` cannot be prevented at the handshake layer without out-of-band transport protection or upgrading to an asymmetric suite.
2. **3-Hop Circuit Credential Separation**: When callers pass identical `DerivArray` credentials across all 3 hops of `connect_circuit`, compromised intermediate relays are not cryptographically isolated from inner hops unless per-hop credentials and asymmetric encapsulation are used.
3. **Host Compromise & Traffic Analysis**: User-space key zeroization (`SecretArray` / `secure_zero`) limits post-teardown exposure but cannot defend against kernel rootkits, DMA, or global passive timing correlation.

## Reporting a Vulnerability

Please report suspected cryptographic or protocol vulnerabilities privately via GitHub Security Advisories (or direct maintainer contact) rather than opening a public issue with exploit details.