#include "wfp/crypto.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#include <intrin.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif
#endif

#if defined(_M_X64) || defined(__x86_64__)
#include <emmintrin.h>
#include <smmintrin.h>
#include <tmmintrin.h>
#include <wmmintrin.h>
#endif

namespace wfp {

namespace {

inline uint32_t load_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline void store_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

inline uint32_t load_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

inline uint64_t rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

inline uint32_t rotr32(uint32_t x, int r) {
    return (x >> r) | (x << (32 - r));
}

// ---------- SHA-256 ----------
struct Sha256Ctx {
    uint32_t state[8]{
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    uint64_t total_bits = 0;
    uint8_t buf[64]{};
    size_t buf_len = 0;

    void compress(const uint8_t block[64]) {
        static constexpr uint32_t K[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = load_be32(block + i * 4);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + s1 + ch + K[i] + w[i];
            uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = s0 + maj;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    void update(const uint8_t* data, size_t len) {
        total_bits += static_cast<uint64_t>(len) * 8;
        size_t off = 0;
        if (buf_len > 0) {
            size_t take = std::min(64 - buf_len, len);
            std::memcpy(buf + buf_len, data, take);
            buf_len += take;
            off += take;
            if (buf_len == 64) {
                compress(buf);
                buf_len = 0;
            }
        }
        while (off + 64 <= len) {
            compress(data + off);
            off += 64;
        }
        if (off < len) {
            buf_len = len - off;
            std::memcpy(buf, data + off, buf_len);
        }
    }

    Bytes32 finalize() {
        buf[buf_len++] = 0x80;
        if (buf_len > 56) {
            std::memset(buf + buf_len, 0, 64 - buf_len);
            compress(buf);
            buf_len = 0;
        }
        std::memset(buf + buf_len, 0, 56 - buf_len);
        for (int i = 0; i < 8; ++i) {
            buf[56 + i] = static_cast<uint8_t>((total_bits >> ((7 - i) * 8)) & 0xFF);
        }
        compress(buf);
        Bytes32 out{};
        for (int i = 0; i < 8; ++i) {
            store_be32(out.data() + i * 4, state[i]);
        }
        return out;
    }
};

// ---------- BLAKE2s-256 ----------
struct Blake2sCtx {
    uint32_t h[8]{
        0x6a09e667u ^ 0x01010020u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    uint64_t t = 0;
    uint8_t buf[64]{};
    size_t buf_len = 0;

    void compress(const uint8_t block[64], bool last) {
        static constexpr uint32_t IV[8] = {
            0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
        };
        static constexpr uint8_t SIGMA[10][16] = {
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
            {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
            {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
            {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
            {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
            {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
            {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
            {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
            {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
            {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
        };
        uint32_t m[16];
        for (int i = 0; i < 16; ++i) m[i] = load_le32(block + i * 4);
        uint32_t v[16];
        for (int i = 0; i < 8; ++i) {
            v[i] = h[i];
            v[i + 8] = IV[i];
        }
        v[12] ^= static_cast<uint32_t>(t & 0xFFFFFFFFu);
        v[13] ^= static_cast<uint32_t>(t >> 32);
        if (last) v[14] = ~v[14];

        auto g = [&](int a, int b, int c, int d, uint32_t x, uint32_t y) {
            v[a] = v[a] + v[b] + x;
            v[d] = rotr32(v[d] ^ v[a], 16);
            v[c] = v[c] + v[d];
            v[b] = rotr32(v[b] ^ v[c], 12);
            v[a] = v[a] + v[b] + y;
            v[d] = rotr32(v[d] ^ v[a], 8);
            v[c] = v[c] + v[d];
            v[b] = rotr32(v[b] ^ v[c], 7);
        };

        for (int r = 0; r < 10; ++r) {
            const auto& s = SIGMA[r];
            g(0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for (int i = 0; i < 8; ++i) {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }

    void update(const uint8_t* data, size_t len) {
        size_t off = 0;
        while (off < len) {
            if (buf_len == 64) {
                t += 64;
                compress(buf, false);
                buf_len = 0;
            }
            size_t take = std::min(64 - buf_len, len - off);
            std::memcpy(buf + buf_len, data + off, take);
            buf_len += take;
            off += take;
        }
    }

    Bytes32 finalize() {
        t += buf_len;
        if (buf_len < 64) {
            std::memset(buf + buf_len, 0, 64 - buf_len);
        }
        compress(buf, true);
        Bytes32 out{};
        for (int i = 0; i < 8; ++i) {
            store_le32(out.data() + i * 4, h[i]);
        }
        return out;
    }
};

// ---------- Portable AES-256 fallback ----------
constexpr uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};

inline uint8_t xtime(uint8_t x) {
    return static_cast<uint8_t>((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
}

void aes256_expand_portable(const uint8_t key[32], uint8_t rk[15][16]) {
    static constexpr uint8_t RCON[7] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40};
    uint32_t w[60];
    for (int i = 0; i < 8; ++i) w[i] = load_be32(key + i * 4);
    for (int i = 8; i < 60; ++i) {
        uint32_t tmp = w[i - 1];
        if (i % 8 == 0) {
            tmp = ((static_cast<uint32_t>(SBOX[(tmp >> 16) & 0xFF]) << 24) |
                   (static_cast<uint32_t>(SBOX[(tmp >> 8) & 0xFF]) << 16) |
                   (static_cast<uint32_t>(SBOX[tmp & 0xFF]) << 8) |
                   static_cast<uint32_t>(SBOX[(tmp >> 24) & 0xFF])) ^
                  (static_cast<uint32_t>(RCON[(i / 8) - 1]) << 24);
        } else if (i % 8 == 4) {
            tmp = (static_cast<uint32_t>(SBOX[(tmp >> 24) & 0xFF]) << 24) |
                  (static_cast<uint32_t>(SBOX[(tmp >> 16) & 0xFF]) << 16) |
                  (static_cast<uint32_t>(SBOX[(tmp >> 8) & 0xFF]) << 8) |
                  static_cast<uint32_t>(SBOX[tmp & 0xFF]);
        }
        w[i] = w[i - 8] ^ tmp;
    }
    for (int r = 0; r < 15; ++r) {
        for (int c = 0; c < 4; ++c) store_be32(rk[r] + c * 4, w[r * 4 + c]);
    }
}

void aes256_encrypt_portable(const uint8_t rk[15][16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; ++i) s[i] = in[i] ^ rk[0][i];
    for (int r = 1; r <= 14; ++r) {
        for (int i = 0; i < 16; ++i) s[i] = SBOX[s[i]];
        uint8_t t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        if (r < 14) {
            for (int c = 0; c < 4; ++c) {
                uint8_t a = s[c * 4], b = s[c * 4 + 1], c0 = s[c * 4 + 2], d = s[c * 4 + 3];
                uint8_t xr = a ^ b ^ c0 ^ d;
                s[c * 4] ^= xr ^ xtime(a ^ b);
                s[c * 4 + 1] ^= xr ^ xtime(b ^ c0);
                s[c * 4 + 2] ^= xr ^ xtime(c0 ^ d);
                s[c * 4 + 3] ^= xr ^ xtime(d ^ a);
            }
        }
        for (int i = 0; i < 16; ++i) s[i] ^= rk[r][i];
    }
    std::memcpy(out, s, 16);
}

void ghash_mul_portable(uint8_t x[16], const uint8_t h[16]) {
    uint8_t z[16]{};
    uint8_t v[16];
    std::memcpy(v, h, 16);
    for (int i = 0; i < 128; ++i) {
        if ((x[i >> 3] >> (7 - (i & 7))) & 1) {
            for (int j = 0; j < 16; ++j) z[j] ^= v[j];
        }
        uint8_t lsb = v[15] & 1;
        for (int j = 15; j > 0; --j) {
            v[j] = static_cast<uint8_t>((v[j] >> 1) | ((v[j - 1] & 1) << 7));
        }
        v[0] >>= 1;
        if (lsb) v[0] ^= 0xE1;
    }
    std::memcpy(x, z, 16);
}

void detect_cpu_features(bool& aesni, bool& pclmul) {
#if defined(_M_X64) || defined(__x86_64__)
    int info[4]{};
#if defined(_WIN32)
    __cpuid(info, 1);
#else
    __cpuid(1, info[0], info[1], info[2], info[3]);
#endif
    pclmul = (info[2] & (1 << 1)) != 0;
    aesni = (info[2] & (1 << 25)) != 0;
#else
    aesni = false;
    pclmul = false;
#endif
}

#if defined(_M_X64) || defined(__x86_64__)
inline __m128i aes_expand_assist_256a(__m128i k1, __m128i k2_gen) {
    k2_gen = _mm_shuffle_epi32(k2_gen, 0xff);
    k1 = _mm_xor_si128(k1, _mm_slli_si128(k1, 4));
    k1 = _mm_xor_si128(k1, _mm_slli_si128(k1, 4));
    k1 = _mm_xor_si128(k1, _mm_slli_si128(k1, 4));
    return _mm_xor_si128(k1, k2_gen);
}

inline __m128i aes_expand_assist_256b(__m128i k1, __m128i k2) {
    __m128i gen = _mm_aeskeygenassist_si128(k1, 0x00);
    gen = _mm_shuffle_epi32(gen, 0xaa);
    k2 = _mm_xor_si128(k2, _mm_slli_si128(k2, 4));
    k2 = _mm_xor_si128(k2, _mm_slli_si128(k2, 4));
    k2 = _mm_xor_si128(k2, _mm_slli_si128(k2, 4));
    return _mm_xor_si128(k2, gen);
}

inline __m128i ghash_bswap(__m128i v) {
    const __m128i mask = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    return _mm_shuffle_epi8(v, mask);
}

inline __m128i gf_mul_pclmul(__m128i a, __m128i b) {
    __m128i tmp3 = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i tmp4 = _mm_clmulepi64_si128(a, b, 0x10);
    __m128i tmp5 = _mm_clmulepi64_si128(a, b, 0x01);
    __m128i tmp6 = _mm_clmulepi64_si128(a, b, 0x11);

    tmp4 = _mm_xor_si128(tmp4, tmp5);
    tmp3 = _mm_xor_si128(tmp3, _mm_slli_si128(tmp4, 8));
    tmp6 = _mm_xor_si128(tmp6, _mm_srli_si128(tmp4, 8));

    uint64_t lo0 = static_cast<uint64_t>(_mm_cvtsi128_si64(tmp3));
    uint64_t lo1 = static_cast<uint64_t>(_mm_extract_epi64(tmp3, 1));
    uint64_t hi0 = static_cast<uint64_t>(_mm_cvtsi128_si64(tmp6));
    uint64_t hi1 = static_cast<uint64_t>(_mm_extract_epi64(tmp6, 1));

    hi1 = (hi1 << 1) | (hi0 >> 63);
    hi0 = (hi0 << 1) | (lo1 >> 63);
    lo1 = (lo1 << 1) | (lo0 >> 63);
    lo0 = lo0 << 1;

    lo1 ^= (lo0 << 57) ^ (lo0 << 62) ^ (lo0 << 63);
    hi0 ^= lo0 ^ (lo0 >> 1) ^ (lo0 >> 2) ^ (lo0 >> 7);

    hi0 ^= (lo1 << 57) ^ (lo1 << 62) ^ (lo1 << 63);
    hi1 ^= lo1 ^ (lo1 >> 1) ^ (lo1 >> 2) ^ (lo1 >> 7);

    return _mm_set_epi64x(static_cast<long long>(hi1), static_cast<long long>(hi0));
}

inline __m128i aes256_enc_aesni(const uint8_t rk[15][16], __m128i s) {
    s = _mm_xor_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[0])));
    for (int r = 1; r < 14; ++r) {
        s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[r])));
    }
    return _mm_aesenclast_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[14])));
}
#endif

} // namespace

PaddingProfile parse_padding_profile(const std::string& s) {
    std::string lower = s;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    if (lower == "off") return PaddingProfile::Off;
    if (lower == "bulk") return PaddingProfile::Bulk;
    if (lower == "interactive") return PaddingProfile::Interactive;
    return PaddingProfile::Balanced;
}

void csprng_bytes(uint8_t* out, size_t len) {
    if (len == 0) return;
#if defined(_WIN32)
    BCryptGenRandom(nullptr, out, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
#else
    int fd = ::open("/dev/urandom", O_RDONLY);
    size_t off = 0;
    while (off < len && fd >= 0) {
        ssize_t n = ::read(fd, out + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += static_cast<size_t>(n);
    }
    if (fd >= 0) ::close(fd);
#endif
}

uint64_t csprng_u64() {
    uint64_t v = 0;
    csprng_bytes(reinterpret_cast<uint8_t*>(&v), sizeof(v));
    return v;
}

uint64_t csprng_range(uint64_t min_val, uint64_t max_val_inclusive) {
    if (max_val_inclusive <= min_val) return min_val;
    uint64_t span = max_val_inclusive - min_val + 1;
    uint64_t limit = UINT64_MAX - (UINT64_MAX % span);
    uint64_t r = 0;
    do {
        r = csprng_u64();
    } while (r >= limit);
    return min_val + (r % span);
}

uint64_t now_unix_secs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

void secure_zero(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
#if defined(_WIN32)
    SecureZeroMemory(ptr, len);
#else
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(ptr);
    while (len--) {
        *p++ = 0;
    }
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

bool ct_equal(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

Bytes32 sha256(const uint8_t* data, size_t len) {
    Sha256Ctx ctx;
    ctx.update(data, len);
    return ctx.finalize();
}

Bytes32 hmac_sha256(const uint8_t* key, size_t key_len, const uint8_t* data, size_t data_len) {
    uint8_t k_pad[64]{};
    if (key_len > 64) {
        Bytes32 kh = sha256(key, key_len);
        std::memcpy(k_pad, kh.data(), 32);
    } else {
        std::memcpy(k_pad, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = static_cast<uint8_t>(k_pad[i] ^ 0x36);
        opad[i] = static_cast<uint8_t>(k_pad[i] ^ 0x5c);
    }
    Sha256Ctx inner;
    inner.update(ipad, 64);
    inner.update(data, data_len);
    Bytes32 ih = inner.finalize();

    Sha256Ctx outer;
    outer.update(opad, 64);
    outer.update(ih.data(), 32);
    Bytes32 res = outer.finalize();
    secure_zero(k_pad, sizeof(k_pad));
    secure_zero(ipad, sizeof(ipad));
    secure_zero(opad, sizeof(opad));
    return res;
}

Bytes32 hkdf_extract(const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len) {
    uint8_t zero_salt[32]{};
    if (!salt || salt_len == 0) {
        return hmac_sha256(zero_salt, 32, ikm, ikm_len);
    }
    return hmac_sha256(salt, salt_len, ikm, ikm_len);
}

void hkdf_expand(const uint8_t* prk, size_t prk_len, const uint8_t* info, size_t info_len, uint8_t* out, size_t out_len) {
    size_t n = (out_len + 31) / 32;
    Bytes32 prev{};
    size_t prev_len = 0;
    std::vector<uint8_t> buf(32 + info_len + 1);
    size_t off = 0;
    for (size_t i = 1; i <= n; ++i) {
        std::memcpy(buf.data(), prev.data(), prev_len);
        if (info_len > 0) {
            std::memcpy(buf.data() + prev_len, info, info_len);
        }
        buf[prev_len + info_len] = static_cast<uint8_t>(i);
        prev = hmac_sha256(prk, prk_len, buf.data(), prev_len + info_len + 1);
        prev_len = 32;
        size_t take = std::min<size_t>(32, out_len - off);
        std::memcpy(out + off, prev.data(), take);
        off += take;
    }
    secure_zero(prev.data(), prev.size());
    secure_zero(buf.data(), buf.size());
}

Bytes32 blake2s_256(const uint8_t* data, size_t len) {
    Blake2sCtx ctx;
    ctx.update(data, len);
    return ctx.finalize();
}

std::string to_hex(const uint8_t* data, size_t len) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string s(len * 2, '0');
    for (size_t i = 0; i < len; ++i) {
        s[i * 2] = HEX[(data[i] >> 4) & 0xF];
        s[i * 2 + 1] = HEX[data[i] & 0xF];
    }
    return s;
}

bool from_hex(const std::string& hex_str, uint8_t* out, size_t expected_len) {
    if (hex_str.size() != expected_len * 2) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < expected_len; ++i) {
        int hi = nibble(hex_str[i * 2]);
        int lo = nibble(hex_str[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

std::string redact_lc(const Bytes16& lc) {
    Bytes32 d = blake2s_256(lc.data(), lc.size());
    return to_hex(d.data(), 8);
}

// ---------- Aes256Schedule ----------
Aes256Schedule::Aes256Schedule(const uint8_t key[32]) {
    bool pclmul = false;
    detect_cpu_features(has_aesni, pclmul);
#if defined(_M_X64) || defined(__x86_64__)
    if (has_aesni) {
        __m128i k0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(key));
        __m128i k1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(key + 16));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(round_keys[0]), k0);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(round_keys[1]), k1);

        auto step = [&](int idx, __m128i gen, bool gen_second) {
            k0 = aes_expand_assist_256a(k0, gen);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(round_keys[idx]), k0);
            if (gen_second) {
                k1 = aes_expand_assist_256b(k0, k1);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(round_keys[idx + 1]), k1);
            }
        };
        step(2, _mm_aeskeygenassist_si128(k1, 0x01), true);
        step(4, _mm_aeskeygenassist_si128(k1, 0x02), true);
        step(6, _mm_aeskeygenassist_si128(k1, 0x04), true);
        step(8, _mm_aeskeygenassist_si128(k1, 0x08), true);
        step(10, _mm_aeskeygenassist_si128(k1, 0x10), true);
        step(12, _mm_aeskeygenassist_si128(k1, 0x20), true);
        step(14, _mm_aeskeygenassist_si128(k1, 0x40), false);
        return;
    }
#endif
    aes256_expand_portable(key, round_keys);
}

Aes256Schedule::~Aes256Schedule() {
    secure_zero(round_keys, sizeof(round_keys));
}

void Aes256Schedule::encrypt_block(const uint8_t in[16], uint8_t out[16]) const {
#if defined(_M_X64) || defined(__x86_64__)
    if (has_aesni) {
        __m128i b = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in));
        __m128i c = aes256_enc_aesni(round_keys, b);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out), c);
        return;
    }
#endif
    aes256_encrypt_portable(round_keys, in, out);
}

// ---------- Aes256GcmKey ----------
Aes256GcmKey::Aes256GcmKey(const uint8_t key[32]) : aes(key) {
    bool aesni = false;
    detect_cpu_features(aesni, has_pclmul);
    has_pclmul = has_pclmul && aesni;
    uint8_t zero[16]{};
    aes.encrypt_block(zero, h_be);
#if defined(_M_X64) || defined(__x86_64__)
    if (has_pclmul) {
        __m128i hv = _mm_loadu_si128(reinterpret_cast<const __m128i*>(h_be));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(h_rev), ghash_bswap(hv));
    }
#endif
}

Aes256GcmKey::~Aes256GcmKey() {
    secure_zero(h_be, sizeof(h_be));
    secure_zero(h_rev, sizeof(h_rev));
}

namespace {

void ghash_portable(const uint8_t h_be[16], const uint8_t* aad, size_t aad_len, const uint8_t* ct, size_t ct_len, uint8_t out[16]) {
    uint8_t y[16]{};
    auto feed = [&](const uint8_t* data, size_t len) {
        size_t off = 0;
        while (off + 16 <= len) {
            for (int i = 0; i < 16; ++i) y[i] ^= data[off + i];
            ghash_mul_portable(y, h_be);
            off += 16;
        }
        if (off < len) {
            size_t rem = len - off;
            for (size_t i = 0; i < rem; ++i) y[i] ^= data[off + i];
            ghash_mul_portable(y, h_be);
        }
    };
    feed(aad, aad_len);
    feed(ct, ct_len);
    uint8_t len_blk[16]{};
    uint64_t aad_bits = static_cast<uint64_t>(aad_len) * 8;
    uint64_t ct_bits = static_cast<uint64_t>(ct_len) * 8;
    for (int i = 0; i < 8; ++i) {
        len_blk[i] = static_cast<uint8_t>((aad_bits >> ((7 - i) * 8)) & 0xFF);
        len_blk[8 + i] = static_cast<uint8_t>((ct_bits >> ((7 - i) * 8)) & 0xFF);
    }
    for (int i = 0; i < 16; ++i) y[i] ^= len_blk[i];
    ghash_mul_portable(y, h_be);
    std::memcpy(out, y, 16);
}

#if defined(_M_X64) || defined(__x86_64__)
__m128i ghash_pclmul(const __m128i h_rev, const uint8_t* aad, size_t aad_len, const uint8_t* ct, size_t ct_len) {
    __m128i acc = _mm_setzero_si128();
    auto feed = [&](const uint8_t* data, size_t len) {
        size_t off = 0;
        while (off + 16 <= len) {
            __m128i blk = ghash_bswap(_mm_loadu_si128(reinterpret_cast<const __m128i*>(data + off)));
            acc = gf_mul_pclmul(_mm_xor_si128(acc, blk), h_rev);
            off += 16;
        }
        if (off < len) {
            uint8_t last[16]{};
            std::memcpy(last, data + off, len - off);
            __m128i blk = ghash_bswap(_mm_loadu_si128(reinterpret_cast<const __m128i*>(last)));
            acc = gf_mul_pclmul(_mm_xor_si128(acc, blk), h_rev);
        }
    };
    feed(aad, aad_len);
    feed(ct, ct_len);
    uint64_t aad_bits = static_cast<uint64_t>(aad_len) * 8;
    uint64_t ct_bits = static_cast<uint64_t>(ct_len) * 8;
    // In reversed-byte GHASH domain, aad_bits goes into high 64 bits and ct_bits into low 64 bits (host LE)
    __m128i len_blk = _mm_set_epi64x(static_cast<long long>(aad_bits), static_cast<long long>(ct_bits));
    acc = gf_mul_pclmul(_mm_xor_si128(acc, len_blk), h_rev);
    return ghash_bswap(acc);
}

void gcm_ctr_aesni(const Aes256Schedule& aes, const uint8_t nonce[12], uint8_t* buf, size_t len) {
    uint8_t j0[16]{};
    std::memcpy(j0, nonce, 12);
    uint32_t ctr = 2;

    size_t off = 0;
    __m128i rk[15];
    for (int r = 0; r < 15; ++r) {
        rk[r] = _mm_loadu_si128(reinterpret_cast<const __m128i*>(aes.round_keys[r]));
    }

    while (off + 64 <= len) {
        uint8_t c0b[16], c1b[16], c2b[16], c3b[16];
        std::memcpy(c0b, j0, 12); store_be32(c0b + 12, ctr);
        std::memcpy(c1b, j0, 12); store_be32(c1b + 12, ctr + 1);
        std::memcpy(c2b, j0, 12); store_be32(c2b + 12, ctr + 2);
        std::memcpy(c3b, j0, 12); store_be32(c3b + 12, ctr + 3);
        ctr += 4;

        __m128i s0 = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(c0b)), rk[0]);
        __m128i s1 = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(c1b)), rk[0]);
        __m128i s2 = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(c2b)), rk[0]);
        __m128i s3 = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(c3b)), rk[0]);

        for (int r = 1; r < 14; ++r) {
            s0 = _mm_aesenc_si128(s0, rk[r]);
            s1 = _mm_aesenc_si128(s1, rk[r]);
            s2 = _mm_aesenc_si128(s2, rk[r]);
            s3 = _mm_aesenc_si128(s3, rk[r]);
        }
        s0 = _mm_aesenclast_si128(s0, rk[14]);
        s1 = _mm_aesenclast_si128(s1, rk[14]);
        s2 = _mm_aesenclast_si128(s2, rk[14]);
        s3 = _mm_aesenclast_si128(s3, rk[14]);

        _mm_storeu_si128(reinterpret_cast<__m128i*>(buf + off),
                         _mm_xor_si128(s0, _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + off))));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(buf + off + 16),
                         _mm_xor_si128(s1, _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + off + 16))));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(buf + off + 32),
                         _mm_xor_si128(s2, _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + off + 32))));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(buf + off + 48),
                         _mm_xor_si128(s3, _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + off + 48))));
        off += 64;
    }

    while (off < len) {
        store_be32(j0 + 12, ctr++);
        uint8_t ks[16];
        __m128i b = aes256_enc_aesni(aes.round_keys, _mm_loadu_si128(reinterpret_cast<const __m128i*>(j0)));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(ks), b);
        size_t take = std::min<size_t>(16, len - off);
        for (size_t i = 0; i < take; ++i) buf[off + i] ^= ks[i];
        off += take;
    }
}
#endif

void gcm_ctr_portable(const Aes256Schedule& aes, const uint8_t nonce[12], uint8_t* buf, size_t len) {
    uint8_t j0[16]{};
    std::memcpy(j0, nonce, 12);
    uint32_t ctr = 2;
    size_t off = 0;
    while (off < len) {
        store_be32(j0 + 12, ctr++);
        uint8_t ks[16];
        aes.encrypt_block(j0, ks);
        size_t take = std::min<size_t>(16, len - off);
        for (size_t i = 0; i < take; ++i) buf[off + i] ^= ks[i];
        off += take;
    }
}

} // namespace

void Aes256GcmKey::seal_detached(const uint8_t nonce[12],
                                 const uint8_t* aad, size_t aad_len,
                                 uint8_t* buf, size_t len,
                                 uint8_t out_tag[16]) const {
    uint8_t j0[16]{};
    std::memcpy(j0, nonce, 12);
    j0[15] = 1;
    uint8_t ej0[16]{};
    aes.encrypt_block(j0, ej0);

#if defined(_M_X64) || defined(__x86_64__)
    if (has_pclmul && aes.has_aesni) {
        gcm_ctr_aesni(aes, nonce, buf, len);
        __m128i hr = _mm_loadu_si128(reinterpret_cast<const __m128i*>(h_rev));
        __m128i s = ghash_pclmul(hr, aad, aad_len, buf, len);
        __m128i t = _mm_xor_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(ej0)));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_tag), t);
        return;
    }
#endif
    gcm_ctr_portable(aes, nonce, buf, len);
    uint8_t s[16]{};
    ghash_portable(h_be, aad, aad_len, buf, len, s);
    for (int i = 0; i < 16; ++i) out_tag[i] = s[i] ^ ej0[i];
}

bool Aes256GcmKey::open_detached(const uint8_t nonce[12],
                                 const uint8_t* aad, size_t aad_len,
                                 uint8_t* buf, size_t len,
                                 const uint8_t tag[16]) const {
    uint8_t j0[16]{};
    std::memcpy(j0, nonce, 12);
    j0[15] = 1;
    uint8_t ej0[16]{};
    aes.encrypt_block(j0, ej0);

    uint8_t expected_tag[16]{};
#if defined(_M_X64) || defined(__x86_64__)
    if (has_pclmul && aes.has_aesni) {
        __m128i hr = _mm_loadu_si128(reinterpret_cast<const __m128i*>(h_rev));
        __m128i s = ghash_pclmul(hr, aad, aad_len, buf, len);
        __m128i t = _mm_xor_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(ej0)));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(expected_tag), t);
        if (!ct_equal(expected_tag, tag, 16)) {
            return false;
        }
        gcm_ctr_aesni(aes, nonce, buf, len);
        return true;
    }
#endif
    uint8_t s[16]{};
    ghash_portable(h_be, aad, aad_len, buf, len, s);
    for (int i = 0; i < 16; ++i) expected_tag[i] = s[i] ^ ej0[i];
    if (!ct_equal(expected_tag, tag, 16)) {
        return false;
    }
    gcm_ctr_portable(aes, nonce, buf, len);
    return true;
}

// ---------- Derived Array & Key-Free Client Masking + Server Key Combination ----------

namespace {

std::array<uint8_t, 16> compute_deriv_auth_tag(const ServiceKey& service_key,
                                               uint64_t lane0,
                                               uint64_t lane1,
                                               uint64_t client_id) {
    uint8_t msg[15 + 24]{};
    std::memcpy(msg, "WFP2/deriv-auth", 15);
    for (int b = 0; b < 8; ++b) {
        msg[15 + b] = static_cast<uint8_t>((lane0 >> (b * 8)) & 0xFF);
        msg[23 + b] = static_cast<uint8_t>((lane1 >> (b * 8)) & 0xFF);
        msg[31 + b] = static_cast<uint8_t>((client_id >> (b * 8)) & 0xFF);
    }
    Bytes32 mac = hmac_sha256(service_key.bytes.data(), 32, msg, sizeof(msg));
    std::array<uint8_t, 16> out{};
    std::memcpy(out.data(), mac.data(), 16);
    return out;
}

} // namespace

DerivArray issue_deriv_array(const ServiceKey& service_key, uint64_t client_id) {
    DerivArray d{};
    d[0] = csprng_u64();
    d[1] = csprng_u64();
    auto auth = compute_deriv_auth_tag(service_key, d[0], d[1], client_id);
    uint64_t l2 = 0, l3 = 0;
    for (int b = 0; b < 8; ++b) {
        l2 |= static_cast<uint64_t>(auth[b]) << (b * 8);
        l3 |= static_cast<uint64_t>(auth[8 + b]) << (b * 8);
    }
    d[2] = l2;
    d[3] = l3;
    return d;
}

bool verify_deriv_array(const DerivArray& deriv, uint64_t client_id, const ServiceKey& service_key) {
    auto expected = compute_deriv_auth_tag(service_key, deriv[0], deriv[1], client_id);
    uint8_t actual[16]{};
    for (int b = 0; b < 8; ++b) {
        actual[b] = static_cast<uint8_t>((deriv[2] >> (b * 8)) & 0xFF);
        actual[8 + b] = static_cast<uint8_t>((deriv[3] >> (b * 8)) & 0xFF);
    }
    return ct_equal(actual, expected.data(), 16);
}

void client_deriv_keystream(const DerivArray& deriv, const Bytes16& lc_or_salt, uint64_t ctr, uint8_t* buf, size_t len) {
    uint64_t l0 = 0, l1 = 0;
    for (int b = 0; b < 8; ++b) {
        l0 |= static_cast<uint64_t>(lc_or_salt[b]) << (b * 8);
        l1 |= static_cast<uint64_t>(lc_or_salt[8 + b]) << (b * 8);
    }
    uint64_t s0 = deriv[0] ^ l0 ^ 0x9e3779b97f4a7c15ULL;
    uint64_t s1 = deriv[1] ^ l1 ^ 0xbf58476d1ce4e5b9ULL;
    uint64_t s2 = deriv[2] ^ (ctr * 0x9e3779b97f4a7c15ULL) ^ 0x94d049bb133111ebULL;
    uint64_t s3 = deriv[3] ^ rotl64(ctr + 1, 29) ^ 0xd6e8feb86659fd93ULL;

    auto step = [&]() {
        s0 += s1; s1 = rotl64(s1, 13) ^ s0;
        s2 += s3; s3 = rotl64(s3, 16) ^ s2;
        s0 = rotl64(s0, 32);
        s0 += s3; s3 = rotl64(s3, 21) ^ s0;
        s2 += s1; s1 = rotl64(s1, 17) ^ s2;
        s2 = rotl64(s2, 32);
    };
    // Full 64-bit avalanche before emitting keystream bytes
    for (int r = 0; r < 4; ++r) step();

    size_t off = 0;
    while (off + 16 <= len) {
        step();
        uint64_t w0 = s0 ^ s2;
        uint64_t w1 = s1 ^ s3;
        uint64_t d0 = 0, d1 = 0;
        std::memcpy(&d0, buf + off, 8);
        std::memcpy(&d1, buf + off + 8, 8);
        d0 ^= w0;
        d1 ^= w1;
        std::memcpy(buf + off, &d0, 8);
        std::memcpy(buf + off + 8, &d1, 8);
        off += 16;
    }
    while (off + 8 <= len) {
        step();
        uint64_t w = s0 ^ s2;
        uint64_t d = 0;
        std::memcpy(&d, buf + off, 8);
        d ^= w;
        std::memcpy(buf + off, &d, 8);
        off += 8;
    }
    if (off < len) {
        step();
        uint64_t w = s0 ^ s2;
        for (size_t b = 0; b < len - off; ++b) {
            buf[off + b] ^= static_cast<uint8_t>((w >> (b * 8)) & 0xFF);
        }
    }
}

void client_deriv_tag_and_mask(const DerivArray& deriv, uint64_t ctr, Bytes4& out_ctag, uint16_t& out_lmask) {
    uint64_t s0 = deriv[0] ^ (ctr * 0x9e3779b97f4a7c15ULL) ^ 0x517cc1b727220a95ULL;
    uint64_t s1 = deriv[1] ^ 0xbf58476d1ce4e5b9ULL;
    uint64_t s2 = deriv[2] ^ rotl64(ctr + 1, 19) ^ 0x2545f4914f6cdd1dULL;
    uint64_t s3 = deriv[3] ^ rotl64(ctr ^ 0x94d049bb133111ebULL, 37);
    for (int r = 0; r < 4; ++r) {
        s0 += s1; s1 = rotl64(s1, 13) ^ s0;
        s2 += s3; s3 = rotl64(s3, 16) ^ s2;
        s0 = rotl64(s0, 32);
        s0 += s3; s3 = rotl64(s3, 21) ^ s0;
        s2 += s1; s1 = rotl64(s1, 17) ^ s2;
        s2 = rotl64(s2, 32);
    }
    uint64_t mix = s0 ^ s2;
    for (int i = 0; i < 4; ++i) out_ctag[i] = static_cast<uint8_t>((mix >> (i * 8)) & 0xFF);
    out_lmask = static_cast<uint16_t>(((s1 ^ s3) >> 16) & 0xFFFF);
}

Bytes4 client_deriv_chk(const DerivArray& deriv, uint64_t ctr, const Bytes4& code) {
    uint64_t c = load_le32(code.data());
    uint64_t v = deriv[1] ^ deriv[3] ^ ctr ^ (c << 17) ^ 0x9e3779b97f4a7c15ULL;
    v = rotl64(v * 0xbf58476d1ce4e5b9ULL, 29) ^ deriv[0];
    Bytes4 out{};
    store_le32(out.data(), static_cast<uint32_t>(v & 0xFFFFFFFFu));
    return out;
}

Bytes16 client_deriv_mac(const DerivArray& deriv, const uint8_t* aad, size_t aad_len, const uint8_t* payload, size_t payload_len) {
    uint8_t dbytes[32];
    deriv_to_bytes(deriv, dbytes);
    Blake2sCtx ctx;
    ctx.update(reinterpret_cast<const uint8_t*>("WFP2/c-mac"), 10);
    ctx.update(dbytes, 32);
    ctx.update(aad, aad_len);
    ctx.update(payload, payload_len);
    Bytes32 dig = ctx.finalize();
    Bytes16 out{};
    std::memcpy(out.data(), dig.data(), 16);
    return out;
}

ServerSessionKeys::~ServerSessionKeys() {
    secure_zero(af_key.data(), af_key.size());
}

void ServerSessionKeys::fast_ctag_and_mask(uint8_t dir, uint64_t ctr, Bytes4& out_ctag, uint16_t& out_lmask) const {
    uint8_t blk[16]{};
    for (int i = 0; i < 8; ++i) {
        blk[8 + i] = static_cast<uint8_t>((ctr >> ((7 - i) * 8)) & 0xFF);
    }
    uint8_t out[16]{};
    if (dir == 1) {
        ctag_ecb_c2s.encrypt_block(blk, out);
    } else {
        ctag_ecb_s2c.encrypt_block(blk, out);
    }
    std::memcpy(out_ctag.data(), out, 4);
    out_lmask = static_cast<uint16_t>(out[4] | (static_cast<uint16_t>(out[5]) << 8));
}

Bytes8 ServerSessionKeys::compute_af(uint8_t flags_val, const Bytes4& code, uint16_t sid, uint64_t ctr, const uint8_t* body, size_t body_len) const {
    Bytes32 bhash = blake2s_256(body, body_len);
    uint8_t msg[7 + 1 + 4 + 2 + 8 + 32]{};
    std::memcpy(msg, "WFP1/af", 7);
    msg[7] = flags_val;
    std::memcpy(msg + 8, code.data(), 4);
    msg[12] = static_cast<uint8_t>(sid & 0xFF);
    msg[13] = static_cast<uint8_t>((sid >> 8) & 0xFF);
    for (int i = 0; i < 8; ++i) {
        msg[14 + i] = static_cast<uint8_t>((ctr >> ((7 - i) * 8)) & 0xFF);
    }
    std::memcpy(msg + 22, bhash.data(), 32);
    Bytes32 mac = hmac_sha256(af_key.data(), af_key.size(), msg, sizeof(msg));
    Bytes8 out{};
    std::memcpy(out.data(), mac.data(), 8);
    return out;
}

ServerSessionKeys combine_session_keys(const DerivArray& deriv,
                                       const ServiceKey& service_key,
                                       const Bytes16& salt1,
                                       const Bytes16& salt2,
                                       const Bytes16& lc,
                                       const Bytes8& client_code,
                                       uint32_t epoch) {
    // Combine DerivArray (4 x 64-bit lanes mixed with ServiceKey) via ARX + HKDF-SHA256
    uint8_t deriv_bytes[32];
    deriv_to_bytes(deriv, deriv_bytes);

    uint8_t ikm[64]{};
    std::memcpy(ikm, service_key.bytes.data(), 32);
    for (int i = 0; i < 32; ++i) {
        ikm[32 + i] = static_cast<uint8_t>(deriv_bytes[i] ^ service_key.bytes[(i * 7 + 3) & 31]);
    }

    uint8_t salt_buf[36]{};
    std::memcpy(salt_buf, salt1.data(), 16);
    std::memcpy(salt_buf + 16, salt2.data(), 16);
    size_t salt_len = 32;
    if (epoch != 0) {
        store_be32(salt_buf + 32, epoch);
        salt_len = 36;
    }

    Bytes32 prk = hkdf_extract(salt_buf, salt_len, ikm, sizeof(ikm));
    secure_zero(ikm, sizeof(ikm));

    // Derive code_c2s / code_s2c
    uint8_t cbuf[8 + 16 + 1]{};
    std::memcpy(cbuf, client_code.data(), 8);
    std::memcpy(cbuf + 8, lc.data(), 16);
    cbuf[24] = 0x01;
    Bytes32 cd1 = blake2s_256(cbuf, sizeof(cbuf));
    cbuf[24] = 0x02;
    Bytes32 cd2 = blake2s_256(cbuf, sizeof(cbuf));

    ServerSessionKeys keys;
    std::memcpy(keys.code_c2s.data(), cd1.data(), 4);
    std::memcpy(keys.code_s2c.data(), cd2.data(), 4);

    uint8_t info_dir[8 + 16 + 4]{};
    std::memcpy(info_dir, "WFP2/c2s", 8);
    std::memcpy(info_dir + 8, lc.data(), 16);
    std::memcpy(info_dir + 24, keys.code_c2s.data(), 4);
    Bytes32 vk_c2s{};
    hkdf_expand(prk.data(), 32, info_dir, sizeof(info_dir), vk_c2s.data(), 32);

    std::memcpy(info_dir, "WFP2/s2c", 8);
    std::memcpy(info_dir + 24, keys.code_s2c.data(), 4);
    Bytes32 vk_s2c{};
    hkdf_expand(prk.data(), 32, info_dir, sizeof(info_dir), vk_s2c.data(), 32);

    uint8_t info_af[7 + 16]{};
    std::memcpy(info_af, "WFP2/af", 7);
    std::memcpy(info_af + 7, lc.data(), 16);
    hkdf_expand(prk.data(), 32, info_af, sizeof(info_af), keys.af_key.data(), 32);

    Bytes32 k_ctag_c2s{}, k_ctag_s2c{};
    hkdf_expand(vk_c2s.data(), 32, reinterpret_cast<const uint8_t*>("WFP1/ctagkey"), 12, k_ctag_c2s.data(), 32);
    hkdf_expand(vk_s2c.data(), 32, reinterpret_cast<const uint8_t*>("WFP1/ctagkey"), 12, k_ctag_s2c.data(), 32);

    keys.vk_c2s = Aes256GcmKey(vk_c2s.data());
    keys.vk_s2c = Aes256GcmKey(vk_s2c.data());
    keys.ctag_ecb_c2s = Aes256Schedule(k_ctag_c2s.data());
    keys.ctag_ecb_s2c = Aes256Schedule(k_ctag_s2c.data());

    secure_zero(prk.data(), prk.size());
    secure_zero(vk_c2s.data(), vk_c2s.size());
    secure_zero(vk_s2c.data(), vk_s2c.size());
    secure_zero(k_ctag_c2s.data(), k_ctag_c2s.size());
    secure_zero(k_ctag_s2c.data(), k_ctag_s2c.size());
    return keys;
}

size_t compute_pad_len(size_t effective_inner_len, PaddingProfile profile, size_t max_cell, size_t min_cell) {
    constexpr size_t overhead = 22;
    size_t min_pad = (min_cell > overhead + effective_inner_len)
                         ? (min_cell - overhead - effective_inner_len)
                         : 0;
    size_t max_pad = (max_cell > overhead + effective_inner_len)
                         ? (max_cell - overhead - effective_inner_len)
                         : 0;
    if (max_pad < min_pad) max_pad = min_pad;
    if (profile == PaddingProfile::Off) return min_pad;

    double raw_pn = padding_k(profile) * static_cast<double>(effective_inner_len);
    size_t pn = static_cast<size_t>(raw_pn + 0.5);
    pn = std::clamp<size_t>(pn, 16, 512);
    size_t jitter_cap = std::min(pn, max_pad - min_pad);
    if (jitter_cap == 0) return min_pad;
    return min_pad + static_cast<size_t>(csprng_range(0, jitter_cap));
}

uint64_t next_keepalive_ms() {
    return csprng_range(20'000, 45'000);
}

} // namespace wfp
