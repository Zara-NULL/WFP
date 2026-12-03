#!/usr/bin/env python3
"""Independent Python reference verification of WFP packet-level cryptography.

Re-implements, from the spec in docs/PACKET_CRYPTO_SPEC.md only (hashlib/hmac +
`cryptography`), every packet cipher/MAC/KDF step and checks that the C++
library (tests/crypto_vectors/vec_dump.cpp) produces byte-identical results,
and that cells built by this reference decode in the C++ library.

Usage:  python verify_packet_crypto.py <vec_dump_executable>
"""
import hashlib, hmac, struct, subprocess, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DERIV = [0x0123456789abcdef, 0xfedcba9876543210, 0x1111222233334444, 0x5555666677778888]
DB = b"".join(struct.pack("<Q", x) for x in DERIV)
SALT1 = bytes(range(0, 16)); SALT2 = bytes(range(0x10, 0x20)); LC = bytes(range(0x20, 0x30))
KM = bytes(range(0x30, 0x50)); NEW_KM = bytes(range(0x90, 0xb0)); CCODE = bytes(range(0x50, 0x58))
fails = 0

def check(name, cond, extra=""):
    global fails
    print(("PASS  " if cond else "FAIL  ") + name + (" " + extra if extra else ""))
    if not cond: fails += 1

b2s = lambda data, key=b"": hashlib.blake2s(data, key=key).digest()
def hkdf_extract(salt, ikm): return hmac.new(salt if salt else b"\0" * 32, ikm, hashlib.sha256).digest()
def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]
def aes_ecb(key, blk): c = Cipher(algorithms.AES(key), modes.ECB()).encryptor(); return c.update(blk) + c.finalize()
def aes_ctr(key, nonce16, data): c = Cipher(algorithms.AES(key), modes.CTR(nonce16)).encryptor(); return c.update(data) + c.finalize()

def deriv_keystream(salt, ctr, n):
    key = b2s(b"WFP2/c-ctr-key", DB)
    nonce = bytes(salt[i] ^ salt[8 + i] for i in range(4))
    low = struct.unpack("<Q", salt[4:12])[0] ^ ctr
    nonce += struct.pack("<Q", low)
    return aes_ctr(key, nonce + b"\0\0\0\0", b"\0" * n)

def deriv_mac(aad, payload):
    return b2s(b"WFP2/c-mac" + struct.pack("<Q", len(aad)) + aad + struct.pack("<Q", len(payload)) + payload, DB)[:16]

def tag_mask(ctr):
    key = b2s(b"WFP2/c-hdr-key", DB)
    o = aes_ecb(key, b"\0" * 8 + struct.pack(">Q", ctr))
    return o[:4], o[4] | (o[5] << 8)

class Keys:
    def __init__(self, c2s, prk=None, lc=LC, ccode=CCODE, parent=None, new_km=None, epoch=0):
        self.epoch = epoch
        if parent is None:
            ikm = DB + KM
            prk = hkdf_extract(SALT1 + SALT2, ikm)
            self.code = b2s(ccode + lc + (b"\x01" if c2s else b"\x02"))[:4]
            d = b"c2s" if c2s else b"s2c"
            self.aead = hkdf_expand(prk, b"WFP2/e2e-" + d + lc + self.code, 32)
            self.hdr = hkdf_expand(prk, b"WFP2/hdr-" + d + b"!!" + self.code, 32)
            self.af = hkdf_expand(prk, b"WFP2/af-" + d + b"!" + lc, 32)
            self.rat = hkdf_expand(prk, b"WFP2/rat-" + d + b"!!" + lc, 32)
        else:
            self.code = parent.code
            salt = b"WFP2/rekey-v1!" + struct.pack(">I", epoch) + parent.code
            prk = hkdf_extract(salt, parent.rat + new_km)
            self.aead = hkdf_expand(prk, b"WFP2/rekey/aead", 32)
            self.hdr = hkdf_expand(prk, b"WFP2/rekey/hdr!", 32)
            self.af = hkdf_expand(prk, b"WFP2/rekey/af!!", 32)
            self.rat = hkdf_expand(prk, b"WFP2/rekey/next", 32)
    def ctag(self, dctr):
        o = aes_ecb(self.hdr, b"\0" * 8 + struct.pack(">Q", dctr))
        return o[:4], o[4] | (o[5] << 8), o[6:10]
    def af8(self, flags, sid, ctr, body):
        n = len(body)
        head = body[:16].ljust(16, b"\0")
        tail_off = max(16, n - 16) if n > 16 else n
        tail = body[tail_off:].ljust(16, b"\0")
        msg = b"WFP2/af" + bytes([flags]) + self.code + struct.pack("<H", sid) + struct.pack(">Q", ctr) + struct.pack("<Q", n) + head + tail
        assert len(msg) == 62
        return hmac.new(self.af, msg, hashlib.sha256).digest()[:8]

def nonce(epoch, ctr): return struct.pack(">IQ", epoch, ctr)

def build_c(k, epoch, ctr, flags, sid, body, pad=0):
    ctag, lm, dchk = k.ctag(ctr)
    inner = bytes([flags]) + k.code + dchk + struct.pack("<HH", sid, len(body)) + DB + body + b"\0" * pad
    total = 22 + len(inner)
    hdr = ctag + struct.pack("<H", (total - 16) ^ lm)
    ct = AESGCM(k.aead).encrypt(nonce(epoch, ctr), inner, hdr)
    return hdr + ct

def build_s(k, epoch, ctr, flags, sid, body, pad=0):
    wctr = ctr | (1 << 63)
    ctag, lm, _ = k.ctag(wctr)
    af = k.af8(flags, sid, ctr, body)
    inner = bytes([flags]) + k.code + af[:4] + struct.pack("<HH", sid, len(body)) + body + af + b"\0" * pad
    total = 22 + len(inner)
    hdr = ctag + struct.pack("<H", (total - 16) ^ lm)
    ct = AESGCM(k.aead).encrypt(nonce(epoch, wctr), inner, hdr)
    return hdr + ct

def parse_c(k, epoch, ctr, cell):
    ctag, lm, dchk = k.ctag(ctr)
    assert cell[:4] == ctag, "ctag"
    total = ((cell[4] | cell[5] << 8) ^ lm) + 16
    assert total == len(cell), "length"
    inner = AESGCM(k.aead).decrypt(nonce(epoch, ctr), cell[6:], cell[:6])
    assert inner[1:5] == k.code and inner[5:9] == dchk and inner[13:45] == DB
    sid, blen = struct.unpack("<HH", inner[9:13])
    return inner[0], sid, inner[45:45 + blen]

def parse_s(k, epoch, ctr, cell):
    wctr = ctr | (1 << 63)
    ctag, lm, _ = k.ctag(wctr)
    assert cell[:4] == ctag
    assert (((cell[4] | cell[5] << 8) ^ lm) + 16) == len(cell)
    inner = AESGCM(k.aead).decrypt(nonce(epoch, wctr), cell[6:], cell[:6])
    sid, blen = struct.unpack("<HH", inner[9:13])
    body = inner[13:13 + blen]; af = inner[13 + blen:21 + blen]
    assert af == k.af8(inner[0], sid, ctr, body) and inner[5:9] == af[:4] and inner[1:5] == k.code
    return inner[0], sid, body

def tlv(buf):
    m, o = {}, 0
    while o + 3 <= len(buf):
        t = buf[o]; l = struct.unpack("<H", buf[o + 1:o + 3])[0]; o += 3
        m[t] = buf[o:o + l]; o += l
    return m

def parse_h1(p, deriv_check=None):
    for t in range(24):
        hdr = 67 + t
        salt = p[1 + t:17 + t]
        if (p[0] ^ b2s(b"WFP2/tlen" + salt)[0]) != t: continue
        d0 = b2s(b"WFP2/h1-id" + salt + b"\0"); d1 = b2s(b"WFP2/h1-id" + salt + b"\1")
        mask = d0 + d1[:8]
        blk = bytes(a ^ b for a, b in zip(p[27 + t:67 + t], mask))
        client_id = struct.unpack("<Q", blk[:8])[0]; db = blk[8:]
        title = p[1:1 + t]
        mark = hashlib.blake2s(b"WFP2/mark!" + title + salt + b"\x01", key=db).digest()[:8]
        assert mark == p[17 + t:25 + t], "mark"
        slen = struct.unpack("<H", p[25 + t:27 + t])[0] ^ struct.unpack("<H", b2s(b"WFP2/slen" + salt)[:2])[0]
        sealed = p[hdr:hdr + slen]; tag = p[hdr + slen:hdr + slen + 16]
        mac = hashlib.blake2s(b"WFP2/c-mac" + struct.pack("<Q", hdr) + p[:hdr] + struct.pack("<Q", slen) + sealed, key=db).digest()[:16]
        assert mac == tag, "mac"
        return client_id, db, title, salt, sealed, hdr + slen + 16
    raise AssertionError("no tlen matched")

def main():
    exe = sys.argv[1]
    out = subprocess.run([exe, "gen"], capture_output=True, text=True, check=True).stdout
    v = dict(l.split("=", 1) for l in out.strip().splitlines() if "=" in l and not l.startswith("H1_FIRST"))
    check("client_deriv_keystream ctr=0 (AES-256-CTR, BLAKE2s-keyed key)", deriv_keystream(SALT1, 0, 48).hex() == v["KS0"])
    check("client_deriv_keystream ctr=7", deriv_keystream(SALT1, 7, 48).hex() == v["KS7"])
    ct, lm = tag_mask(5)
    check("client_deriv_tag_and_mask (AES-256-ECB PRF)", f"{ct.hex()},{lm:04x}" == v["TAGMASK5"])
    chk = b2s(b"WFP2/chk" + struct.pack("<Q", 5) + bytes([0xaa, 0xbb, 0xcc, 0xdd]), DB)[:4]
    check("client_deriv_chk (Keyed BLAKE2s-256)", chk.hex() == v["CHK5"])
    check("client_deriv_mac (length-framed Keyed BLAKE2s-256)", deriv_mac(bytes(range(10)), bytes(range(0xa0, 0xb4))).hex() == v["MAC"])

    c2s, s2c = Keys(True), Keys(False)
    check("direction code c2s/s2c = BLAKE2s(client_code||lc||dir)[0..4]", (c2s.code.hex(), s2c.code.hex()) == (v["C2S_CODE"], v["S2C_CODE"]))
    f, sid, body = parse_c(c2s, 0, 3, bytes.fromhex(v["CCELL"]))
    check("C++ C-Cell decrypts in Python (HKDF keys, GCM, CTAG, DERIV_CHK, DERIV)", (f, sid, body) == (0x10, 7, b"hello-wfp-c2s"))
    f, sid, body = parse_s(s2c, 0, 3, bytes.fromhex(v["SCELL"]))
    check("C++ S-Cell decrypts in Python (GCM, CTAG, full AF HMAC)", (f, sid, body) == (0, 9, b"hello-wfp-s2c"))
    c2s_e1 = Keys(True, parent=c2s, new_km=NEW_KM, epoch=1)
    f, sid, body = parse_c(c2s_e1, 1, 0, bytes.fromhex(v["CCELL_E1"]))
    check("REKEY ratchet epoch1 keys match C++ (HKDF ratchet)", body == b"hello-wfp-c2s")

    # H1 / H2 full parse
    cid, db, title, salt, sealed, used = parse_h1(bytes.fromhex(v["H1"]))
    check("H1: unmask client_id/DerivArray with PUBLIC mask, MARK + MAC verify", cid == 4242 and db == DB and title == b"wfp-demo")
    plain = bytes(a ^ b for a, b in zip(sealed, deriv_keystream(salt, 0, len(sealed))))
    m = tlv(plain)
    check("H1: TLV decrypt (VERSION/METHOD/TARGET/TIMESTAMP/NONCE)", m[1] == b"\x01\x00" and m[5] == b"example.com:443" and struct.unpack("<Q", m[6])[0] == 1700000000 and m[7] == bytes(range(0x70, 0x80)) and m[3] == CCODE)
    h2 = bytes.fromhex(v["H2"]); t = None
    for t in range(24):
        if (h2[0] ^ b2s(b"WFP2/tlen" + h2[1 + t:17 + t])[0]) == t: break
    hdr = 27 + t; s2 = h2[1 + t:17 + t]
    slen = struct.unpack("<H", h2[25 + t:27 + t])[0] ^ struct.unpack("<H", b2s(b"WFP2/slen" + s2)[:2])[0]
    sealed2 = h2[hdr:hdr + slen]
    mark2 = hashlib.blake2s(b"WFP2/mark!" + h2[1:1 + t] + s2 + b"\x02", key=DB).digest()[:8]
    mac2 = deriv_mac(h2[:hdr], sealed2)
    check("H2: MARK2 + MAC verify", mark2 == h2[17 + t:25 + t] and mac2 == h2[hdr + slen:hdr + slen + 16])
    m2 = tlv(bytes(a ^ b for a, b in zip(sealed2, deriv_keystream(s2, 1, slen))))
    check("H2: KM and LC recovered by anyone holding DerivArray", m2[0x85] == KM and m2[0x84] == LC and s2 == SALT2)

    # Python-built cells decode in C++
    pc = build_c(c2s, 0, 3, 0x10, 7, b"py-built-c2s", pad=5).hex()
    ps = build_s(s2c, 0, 3, 0, 9, b"py-built-s2c", pad=9).hex()
    pe = build_c(c2s_e1, 1, 0, 0, 1, b"py-epoch1").hex()
    o2 = subprocess.run([exe, "dec", pc, ps, pe], capture_output=True, text=True, check=True).stdout
    check("Python-built C-Cell accepted by C++", "PYCELL_C=Ok" in o2 and "py-built-c2s" in o2)
    check("Python-built S-Cell accepted by C++ incl. AF", "PYCELL_S=Ok af_valid=1" in o2 and "py-built-s2c" in o2)
    check("Python-built epoch-1 cell accepted by C++ after ratchet", "PYCELL_E1=Ok" in o2)

    # negative results emitted by C++
    def val(prefix): return next(l for l in out.splitlines() if l.startswith(prefix))
    check("single-bit flips of C-Cell never accepted", " OK=0 " in val("C_FLIPS") + " ", val("C_FLIPS"))
    check("single-bit flips of S-Cell never accepted", " OK=0 " in val("S_FLIPS") + " ", val("S_FLIPS"))
    check("replay / wrong counter rejected", "Fail" in val("C_REPLAY_CTR4"))
    check("wrong epoch rejected", "Fail" in val("C_WRONG_EPOCH"))
    check("direction confusion (S as C, C as S) rejected", "Fail" in val("S_AS_C") and "Fail" in val("C_AS_S"))
    check("pre-rekey key rejected under new epoch", "Fail" in val("C_OLD_KEY_UNDER_E1"))
    check("H1 replay rejected, first accepted", "H1_FIRST=Ok" in out and "H1_REPLAY=Fail(replay)" in out)
    check("H1 byte flips never accepted", " OK=0" in val("H1_BYTEFLIPS"), val("H1_BYTEFLIPS"))
    check("H1 under wrong ServiceKey rejected", "Fail(deriv_verify_fail)" in out)
    check("H1 stale timestamp rejected", "Fail(timeout)" in out)
    print(f"\n{'ALL CHECKS PASSED' if fails == 0 else str(fails) + ' CHECK(S) FAILED'}")
    sys.exit(1 if fails else 0)

main()
