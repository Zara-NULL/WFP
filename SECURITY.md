# Security Policy

## Scope & Lawful Use

WFP Minimal is a reference implementation of the Weave Flow Protocol (`WFP-ENG-001` v0.4) designed for self-owned networks, authorized enterprise environments, and compliant privacy-preserving communications.

Users must ensure deployment complies with all applicable local laws and network authorization policies. Never commit generated `key.json` or production `psk` / `mlkem768_dk` values to source control.

## Known Security Boundaries & Residual Risks

Per Sections 1.4 and 16.2 of `WFP-ENG-001` v0.4:

1. **Endpoint Compromise**: User-space key zeroization (`zeroize`) limits post-session exposure, but cannot defend against kernel-level rootkits, DMA attacks, or physical memory acquisition while a session is active.
2. **Global Passive Adversary**: The 3-hop circuit (`--circuit`) hides the client IP from the Exit node and target, and continuous jitter padding masks static packet-length fingerprints, but end-to-end timing correlation by a global passive observer cannot be completely eliminated.
3. **Suite `0x03` vs Forward Secrecy**: Default Suite `0x03` uses `PSK + ML-KEM-768` (with static server encapsulation key distributed alongside the PSK) to preserve low structural overlap.
4. **JavaScript Runtime Constraints**: Node.js `Buffer` memory management relies on V8 garbage collection; `zeroize()` clears explicit key buffers on session teardown, though intermediate V8 copies are subject to GC timing.

## Reporting a Vulnerability

Please report suspected cryptographic or protocol vulnerabilities privately via GitHub Security Advisories (or direct maintainer contact) rather than opening a public issue with exploit details.
