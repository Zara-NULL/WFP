#include "wfp/wire.hpp"

#include <algorithm>
#include <cstring>

#if defined(_WIN32)
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace wfp {

namespace {

inline uint16_t read_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline void write_le16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}

inline uint32_t read_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void write_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

inline uint64_t read_le64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(p[i]) << (i * 8);
    }
    return v;
}

inline void write_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
    }
}

inline Bytes12 cell_nonce(uint32_t epoch, uint64_t ctr) {
    Bytes12 out{};
    out[0] = static_cast<uint8_t>((epoch >> 24) & 0xFF);
    out[1] = static_cast<uint8_t>((epoch >> 16) & 0xFF);
    out[2] = static_cast<uint8_t>((epoch >> 8) & 0xFF);
    out[3] = static_cast<uint8_t>(epoch & 0xFF);
    for (int i = 0; i < 8; ++i) {
        out[4 + i] = static_cast<uint8_t>((ctr >> ((7 - i) * 8)) & 0xFF);
    }
    return out;
}

uint8_t h1_tlen_mask(const Bytes16& salt) {
    uint8_t in[9 + 16]{};
    std::memcpy(in, "WFP2/tlen", 9);
    std::memcpy(in + 9, salt.data(), 16);
    return blake2s_256(in, sizeof(in))[0];
}

uint16_t h1_slen_mask(const Bytes16& salt) {
    uint8_t in[9 + 16]{};
    std::memcpy(in, "WFP2/slen", 9);
    std::memcpy(in + 9, salt.data(), 16);
    Bytes32 d = blake2s_256(in, sizeof(in));
    return read_le16(d.data());
}

void h1_id_mask(const Bytes16& salt, uint8_t out40[40]) {
    uint8_t in[10 + 16 + 1]{};
    std::memcpy(in, "WFP2/h1-id", 10);
    std::memcpy(in + 10, salt.data(), 16);
    in[26] = 0;
    Bytes32 d0 = blake2s_256(in, sizeof(in));
    in[26] = 1;
    Bytes32 d1 = blake2s_256(in, sizeof(in));
    std::memcpy(out40, d0.data(), 32);
    std::memcpy(out40 + 32, d1.data(), 8);
}

Bytes8 h1_compute_mark(const Bytes16& salt, const uint8_t* title, size_t tlen, const DerivArray& deriv, uint8_t dir) {
    uint8_t dbytes[32];
    deriv_to_bytes(deriv, dbytes);
    std::vector<uint8_t> in(10 + tlen + 16 + 32 + 1);
    std::memcpy(in.data(), "WFP2/mark!", 10);
    if (tlen > 0) std::memcpy(in.data() + 10, title, tlen);
    std::memcpy(in.data() + 10 + tlen, salt.data(), 16);
    std::memcpy(in.data() + 10 + tlen + 16, dbytes, 32);
    in.back() = dir;
    Bytes32 d = blake2s_256(in.data(), in.size());
    Bytes8 out{};
    std::memcpy(out.data(), d.data(), 8);
    return out;
}

void push_tlv(std::vector<uint8_t>& out, uint8_t ty, const uint8_t* val, size_t len) {
    out.push_back(ty);
    uint8_t lb[2];
    write_le16(lb, static_cast<uint16_t>(len));
    out.push_back(lb[0]);
    out.push_back(lb[1]);
    out.insert(out.end(), val, val + len);
}

struct TlvSpan {
    const uint8_t* ptr = nullptr;
    size_t len = 0;
};

std::unordered_map<uint8_t, TlvSpan> parse_tlvs(const uint8_t* buf, size_t len) {
    std::unordered_map<uint8_t, TlvSpan> map;
    size_t off = 0;
    while (off + 3 <= len) {
        uint8_t ty = buf[off];
        size_t tlen = read_le16(buf + off + 1);
        off += 3;
        if (off + tlen > len) break;
        map[ty] = TlvSpan{buf + off, tlen};
        off += tlen;
    }
    return map;
}

namespace tlv_req {
constexpr uint8_t VERSION = 0x01;
constexpr uint8_t METHOD = 0x02;
constexpr uint8_t CLIENT_CODE = 0x03;
constexpr uint8_t ADDR_BLOCK = 0x04;
constexpr uint8_t TARGET = 0x05;
constexpr uint8_t TIMESTAMP = 0x06;
constexpr uint8_t NONCE = 0x07;
constexpr uint8_t CAPS = 0x08;
constexpr uint8_t PADDING = 0x09;
constexpr uint8_t RESUME_LC = 0x0B;
} // namespace tlv_req

namespace tlv_rep {
constexpr uint8_t STATUS = 0x81;
constexpr uint8_t SERVER_CODE = 0x82;
constexpr uint8_t ADDR_BLOCK = 0x83;
constexpr uint8_t LC = 0x84;
constexpr uint8_t KM = 0x85;
constexpr uint8_t PARAMS = 0x86;
constexpr uint8_t EPOCH_TAG = 0x87;
constexpr uint8_t PADDING = 0x88;
} // namespace tlv_rep

} // namespace

// ---------- AddrBlock ----------
AddrBlock AddrBlock::from_host_port(const std::string& host, uint16_t p) {
    AddrBlock ab;
    struct in_addr v4{};
    if (inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        ab.ver = 0x04;
        std::memcpy(ab.addr.data(), &v4, 4);
        ab.port = p;
        return ab;
    }
    struct in6_addr v6{};
    if (inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        ab.ver = 0x06;
        std::memcpy(ab.addr.data(), &v6, 16);
        ab.port = p;
        return ab;
    }
    return ab;
}

std::optional<std::pair<std::string, uint16_t>> AddrBlock::host_port() const {
    if (ver == 0x04) {
        char buf[INET_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET, addr.data(), buf, sizeof(buf))) {
            return std::make_pair(std::string(buf), port);
        }
    } else if (ver == 0x06) {
        char buf[INET6_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET6, addr.data(), buf, sizeof(buf))) {
            return std::make_pair(std::string(buf), port);
        }
    }
    return std::nullopt;
}

std::array<uint8_t, 24> AddrBlock::encode() const {
    std::array<uint8_t, 24> out{};
    csprng_bytes(out.data(), out.size());
    out[0] = ver;
    if (ver == 0x04) {
        std::memcpy(out.data() + 1, addr.data(), 4);
        write_le16(out.data() + 17, port);
    } else if (ver == 0x06) {
        std::memcpy(out.data() + 1, addr.data(), 16);
        write_le16(out.data() + 17, port);
    } else {
        out[0] = 0x00;
        write_le16(out.data() + 17, 0);
    }
    return out;
}

AddrBlock AddrBlock::decode(const uint8_t in[24]) {
    AddrBlock ab;
    ab.ver = in[0];
    ab.port = read_le16(in + 17);
    if (ab.ver == 0x04) {
        std::memcpy(ab.addr.data(), in + 1, 4);
    } else if (ab.ver == 0x06) {
        std::memcpy(ab.addr.data(), in + 1, 16);
    } else {
        ab.ver = 0x00;
        ab.port = 0;
    }
    return ab;
}

// ---------- ReplayCache ----------
bool ReplayCache::contains(const Bytes16& item) {
    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = seen_.begin(); it != seen_.end();) {
        if (it->second <= now) it = seen_.erase(it);
        else ++it;
    }
    return seen_.find(item) != seen_.end();
}

void ReplayCache::insert(const Bytes16& item) {
    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = seen_.begin(); it != seen_.end();) {
        if (it->second <= now) it = seen_.erase(it);
        else ++it;
    }
    seen_[item] = now + window_;
}

// ---------- RateLimiter ----------
bool RateLimiter::is_silenced(const std::string& ip) {
    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = silenced_until_.find(ip);
    if (it == silenced_until_.end()) return false;
    if (it->second <= now) {
        silenced_until_.erase(it);
        return false;
    }
    return true;
}

bool RateLimiter::acquire_conn(const std::string& ip) {
    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lk(mu_);
    auto sit = silenced_until_.find(ip);
    if (sit != silenced_until_.end()) {
        if (sit->second > now) return false;
        silenced_until_.erase(sit);
    }
    size_t cur = conns_[ip];
    if (cur >= max_conns_per_ip_) return false;
    conns_[ip] = cur + 1;
    return true;
}

void RateLimiter::release_conn(const std::string& ip) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = conns_.find(ip);
    if (it != conns_.end()) {
        if (it->second <= 1) conns_.erase(it);
        else it->second -= 1;
    }
}

void RateLimiter::record_invalid_handshake(const std::string& ip) {
    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lk(mu_);
    auto& vec = invalid_[ip];
    vec.erase(
        std::remove_if(vec.begin(), vec.end(), [&](const auto& t) {
            return now - t >= std::chrono::seconds(60);
        }),
        vec.end());
    vec.push_back(now);
    if (vec.size() >= max_invalid_per_min_) {
        silenced_until_[ip] = now + silence_dur_;
    }
}

// ---------- Handshake H1 & H2 ----------
BuiltH1 build_h1(const H1Request& req) {
    BuiltH1 out;
    csprng_bytes(out.salt.data(), 16);
    out.nonce = req.nonce;
    bool zero_nonce = std::all_of(out.nonce.begin(), out.nonce.end(), [](uint8_t b) { return b == 0; });
    if (zero_nonce) csprng_bytes(out.nonce.data(), 16);

    out.client_code = req.client_code;
    bool zero_cc = std::all_of(out.client_code.begin(), out.client_code.end(), [](uint8_t b) { return b == 0; });
    if (zero_cc) csprng_bytes(out.client_code.data(), 8);

    uint64_t ts = req.timestamp != 0 ? req.timestamp : now_unix_secs();

    size_t tlen = std::min<size_t>(req.title.size(), 23);
    while (tlen > 0 && (static_cast<uint8_t>(req.title[tlen]) & 0xC0) == 0x80 && req.title.size() > 23) {
        --tlen;
    }
    out.title = req.title.substr(0, tlen);

    std::vector<uint8_t> req_plain;
    req_plain.reserve(256);
    uint8_t b2[2], b8[8];
    write_le16(b2, req.version);
    push_tlv(req_plain, tlv_req::VERSION, b2, 2);
    push_tlv(req_plain, tlv_req::METHOD, &req.method, 1);
    push_tlv(req_plain, tlv_req::CLIENT_CODE, out.client_code.data(), 8);
    auto ab = req.addr_block.encode();
    push_tlv(req_plain, tlv_req::ADDR_BLOCK, ab.data(), 24);
    push_tlv(req_plain, tlv_req::TARGET, reinterpret_cast<const uint8_t*>(req.target.data()), req.target.size());
    write_le64(b8, ts);
    push_tlv(req_plain, tlv_req::TIMESTAMP, b8, 8);
    push_tlv(req_plain, tlv_req::NONCE, out.nonce.data(), 16);
    write_le16(b2, req.caps);
    push_tlv(req_plain, tlv_req::CAPS, b2, 2);
    if (req.resume_lc) {
        push_tlv(req_plain, tlv_req::RESUME_LC, req.resume_lc->data(), 16);
    }

    size_t pad_len = static_cast<size_t>(csprng_range(16, 128));
    std::vector<uint8_t> pad(pad_len);
    csprng_bytes(pad.data(), pad.size());
    push_tlv(req_plain, tlv_req::PADDING, pad.data(), pad.size());

    uint8_t tlenm = static_cast<uint8_t>(tlen) ^ h1_tlen_mask(out.salt);
    Bytes8 mark = h1_compute_mark(out.salt, reinterpret_cast<const uint8_t*>(out.title.data()), tlen, req.deriv_array, 0x01);
    uint16_t slenm = static_cast<uint16_t>(req_plain.size()) ^ h1_slen_mask(out.salt);

    // Header: TLENM(1) | TITLE(T) | SALT(16) | MARK(8) | SLENM(2) | MASKED_CLIENT_ID(8) | MASKED_DERIV(32)
    size_t hdr_len = 27 + tlen + 40;
    out.packet.resize(hdr_len + req_plain.size() + 16);
    out.packet[0] = tlenm;
    if (tlen > 0) std::memcpy(out.packet.data() + 1, out.title.data(), tlen);
    std::memcpy(out.packet.data() + 1 + tlen, out.salt.data(), 16);
    std::memcpy(out.packet.data() + 17 + tlen, mark.data(), 8);
    write_le16(out.packet.data() + 25 + tlen, slenm);

    uint8_t id_block[40]{};
    write_le64(id_block, req.client_id);
    deriv_to_bytes(req.deriv_array, id_block + 8);
    uint8_t id_mask[40]{};
    h1_id_mask(out.salt, id_mask);
    for (int i = 0; i < 40; ++i) {
        out.packet[27 + tlen + i] = id_block[i] ^ id_mask[i];
    }

    std::memcpy(out.packet.data() + hdr_len, req_plain.data(), req_plain.size());
    client_deriv_keystream(req.deriv_array, out.salt, 0, out.packet.data() + hdr_len, req_plain.size());

    Bytes16 tag = client_deriv_mac(req.deriv_array, out.packet.data(), hdr_len, out.packet.data() + hdr_len, req_plain.size());
    std::memcpy(out.packet.data() + hdr_len + req_plain.size(), tag.data(), 16);
    return out;
}

ParseH1Result try_parse_h1(const uint8_t* buf,
                           size_t len,
                           const ServiceKey& service_key,
                           ReplayCache* replay_cache,
                           uint64_t now_sec) {
    if (len < 27 + 40) {
        return {ParseStatus::NeedMore, "need_more", {}};
    }

    for (size_t tlen = 0; tlen <= 23; ++tlen) {
        size_t hdr_len = 27 + tlen + 40;
        if (len < hdr_len) {
            return {ParseStatus::NeedMore, "need_more", {}};
        }

        Bytes16 salt{};
        std::memcpy(salt.data(), buf + 1 + tlen, 16);
        uint8_t decoded_tlen = buf[0] ^ h1_tlen_mask(salt);
        if (decoded_tlen != tlen) {
            continue;
        }

        uint8_t id_mask[40]{};
        h1_id_mask(salt, id_mask);
        uint8_t id_block[40]{};
        for (int i = 0; i < 40; ++i) {
            id_block[i] = buf[27 + tlen + i] ^ id_mask[i];
        }
        uint64_t client_id = read_le64(id_block);
        DerivArray deriv = bytes_to_deriv(id_block + 8);

        Bytes8 expected_mark = h1_compute_mark(salt, buf + 1, tlen, deriv, 0x01);
        if (!ct_equal(buf + 17 + tlen, expected_mark.data(), 8)) {
            continue;
        }

        // First server-side security gate: compare DerivArray with ServiceKey
        if (!verify_deriv_array(deriv, client_id, service_key)) {
            return {ParseStatus::Fail, "deriv_verify_fail", {}};
        }

        if (replay_cache && replay_cache->contains(salt)) {
            return {ParseStatus::Fail, "replay", {}};
        }

        uint16_t slenm = read_le16(buf + 25 + tlen);
        size_t sealed_len = slenm ^ h1_slen_mask(salt);
        if (sealed_len < 16 || sealed_len > 4096) {
            return {ParseStatus::Fail, "mark_fail", {}};
        }
        size_t total_len = hdr_len + sealed_len + 16;
        if (len < total_len) {
            return {ParseStatus::NeedMore, "need_more", {}};
        }

        Bytes16 expected_tag = client_deriv_mac(deriv, buf, hdr_len, buf + hdr_len, sealed_len);
        if (!ct_equal(buf + hdr_len + sealed_len, expected_tag.data(), 16)) {
            return {ParseStatus::Fail, "mac_fail", {}};
        }

        std::vector<uint8_t> plain(buf + hdr_len, buf + hdr_len + sealed_len);
        client_deriv_keystream(deriv, salt, 0, plain.data(), plain.size());

        auto tlvs = parse_tlvs(plain.data(), plain.size());
        if (!tlvs.count(tlv_req::VERSION) || !tlvs.count(tlv_req::METHOD) ||
            !tlvs.count(tlv_req::CLIENT_CODE) || !tlvs.count(tlv_req::ADDR_BLOCK) ||
            !tlvs.count(tlv_req::TIMESTAMP) || !tlvs.count(tlv_req::NONCE)) {
            return {ParseStatus::Fail, "bad_tlv", {}};
        }
        auto v_span = tlvs[tlv_req::VERSION];
        auto m_span = tlvs[tlv_req::METHOD];
        auto cc_span = tlvs[tlv_req::CLIENT_CODE];
        auto ab_span = tlvs[tlv_req::ADDR_BLOCK];
        auto ts_span = tlvs[tlv_req::TIMESTAMP];
        auto n_span = tlvs[tlv_req::NONCE];
        if (v_span.len != 2 || m_span.len < 1 || cc_span.len != 8 ||
            ab_span.len != 24 || ts_span.len != 8 || n_span.len != 16) {
            return {ParseStatus::Fail, "bad_tlv", {}};
        }

        uint64_t ts = read_le64(ts_span.ptr);
        uint64_t diff = now_sec > ts ? (now_sec - ts) : (ts - now_sec);
        if (diff > kTimestampToleranceSec) {
            return {ParseStatus::Fail, "timeout", {}};
        }

        Bytes16 nonce{};
        std::memcpy(nonce.data(), n_span.ptr, 16);
        if (replay_cache && replay_cache->contains(nonce)) {
            return {ParseStatus::Fail, "replay", {}};
        }
        if (replay_cache) {
            replay_cache->insert(salt);
            replay_cache->insert(nonce);
        }

        ParsedH1 ok;
        ok.consumed = total_len;
        ok.title = std::string(reinterpret_cast<const char*>(buf + 1), tlen);
        ok.salt = salt;
        ok.client_id = client_id;
        ok.deriv_array = deriv;
        ok.req.client_id = client_id;
        ok.req.deriv_array = deriv;
        ok.req.title = ok.title;
        ok.req.version = read_le16(v_span.ptr);
        ok.req.method = m_span.ptr[0];
        std::memcpy(ok.req.client_code.data(), cc_span.ptr, 8);
        ok.req.addr_block = AddrBlock::decode(ab_span.ptr);
        if (tlvs.count(tlv_req::TARGET)) {
            auto t = tlvs[tlv_req::TARGET];
            ok.req.target = std::string(reinterpret_cast<const char*>(t.ptr), t.len);
        }
        ok.req.timestamp = ts;
        ok.req.nonce = nonce;
        if (tlvs.count(tlv_req::CAPS) && tlvs[tlv_req::CAPS].len >= 2) {
            ok.req.caps = read_le16(tlvs[tlv_req::CAPS].ptr);
        }
        if (tlvs.count(tlv_req::RESUME_LC) && tlvs[tlv_req::RESUME_LC].len == 16) {
            Bytes16 rlc{};
            std::memcpy(rlc.data(), tlvs[tlv_req::RESUME_LC].ptr, 16);
            ok.req.resume_lc = rlc;
        }
        return {ParseStatus::Ok, "ok", std::move(ok)};
    }

    return {ParseStatus::Fail, "mark_fail", {}};
}

BuiltH2 build_h2(const H2Reply& rep) {
    BuiltH2 out;
    out.salt2 = rep.salt2;
    if (std::all_of(out.salt2.begin(), out.salt2.end(), [](uint8_t b) { return b == 0; })) {
        csprng_bytes(out.salt2.data(), 16);
    }
    out.lc = rep.lc;
    if (std::all_of(out.lc.begin(), out.lc.end(), [](uint8_t b) { return b == 0; })) {
        csprng_bytes(out.lc.data(), 16);
    }
    out.km = rep.km;
    if (std::all_of(out.km.begin(), out.km.end(), [](uint8_t b) { return b == 0; })) {
        csprng_bytes(out.km.data(), 32);
    }
    out.server_code = rep.server_code;
    if (std::all_of(out.server_code.begin(), out.server_code.end(), [](uint8_t b) { return b == 0; })) {
        csprng_bytes(out.server_code.data(), 8);
    }

    std::string combined = rep.client_title.empty()
                               ? rep.server_tag
                               : (rep.client_title + "/" + rep.server_tag);
    size_t tlen = std::min<size_t>(combined.size(), 23);

    uint8_t params[4]{
        kSuiteDerivServerCrypto,
        static_cast<uint8_t>(rep.profile),
        static_cast<uint8_t>(rep.keepalive_sec & 0xFF),
        static_cast<uint8_t>((rep.keepalive_sec >> 8) & 0xFF),
    };
    uint8_t epoch_b[4];
    write_le32(epoch_b, rep.epoch_tag);

    std::vector<uint8_t> rep_plain;
    rep_plain.reserve(256);
    push_tlv(rep_plain, tlv_rep::STATUS, &rep.status_code, 1);
    push_tlv(rep_plain, tlv_rep::SERVER_CODE, out.server_code.data(), 8);
    auto ab = rep.addr_block.encode();
    push_tlv(rep_plain, tlv_rep::ADDR_BLOCK, ab.data(), 24);
    push_tlv(rep_plain, tlv_rep::LC, out.lc.data(), 16);
    push_tlv(rep_plain, tlv_rep::KM, out.km.data(), 32);
    push_tlv(rep_plain, tlv_rep::PARAMS, params, 4);
    push_tlv(rep_plain, tlv_rep::EPOCH_TAG, epoch_b, 4);

    size_t pad_len = static_cast<size_t>(csprng_range(16, 96));
    std::vector<uint8_t> pad(pad_len);
    csprng_bytes(pad.data(), pad.size());
    push_tlv(rep_plain, tlv_rep::PADDING, pad.data(), pad.size());

    uint8_t tlenm = static_cast<uint8_t>(tlen) ^ h1_tlen_mask(out.salt2);
    Bytes8 mark2 = h1_compute_mark(out.salt2, reinterpret_cast<const uint8_t*>(combined.data()), tlen, rep.deriv_array, 0x02);
    uint16_t slenm = static_cast<uint16_t>(rep_plain.size()) ^ h1_slen_mask(out.salt2);

    size_t hdr_len = 27 + tlen;
    out.packet.resize(hdr_len + rep_plain.size() + 16);
    out.packet[0] = tlenm;
    if (tlen > 0) std::memcpy(out.packet.data() + 1, combined.data(), tlen);
    std::memcpy(out.packet.data() + 1 + tlen, out.salt2.data(), 16);
    std::memcpy(out.packet.data() + 17 + tlen, mark2.data(), 8);
    write_le16(out.packet.data() + 25 + tlen, slenm);

    std::memcpy(out.packet.data() + hdr_len, rep_plain.data(), rep_plain.size());
    client_deriv_keystream(rep.deriv_array, out.salt2, 1, out.packet.data() + hdr_len, rep_plain.size());

    Bytes16 tag = client_deriv_mac(rep.deriv_array, out.packet.data(), hdr_len, out.packet.data() + hdr_len, rep_plain.size());
    std::memcpy(out.packet.data() + hdr_len + rep_plain.size(), tag.data(), 16);
    return out;
}

ParseH2Result try_parse_h2(const uint8_t* buf,
                           size_t len,
                           const DerivArray& deriv_array,
                           const Bytes16& /*salt1*/) {
    if (len < 27) return {ParseStatus::NeedMore, {}};

    for (size_t tlen = 0; tlen <= 23; ++tlen) {
        size_t hdr_len = 27 + tlen;
        if (len < hdr_len) return {ParseStatus::NeedMore, {}};

        Bytes16 salt2{};
        std::memcpy(salt2.data(), buf + 1 + tlen, 16);
        if ((buf[0] ^ h1_tlen_mask(salt2)) != tlen) continue;

        Bytes8 expected_mark = h1_compute_mark(salt2, buf + 1, tlen, deriv_array, 0x02);
        if (!ct_equal(buf + 17 + tlen, expected_mark.data(), 8)) continue;

        size_t sealed_len = read_le16(buf + 25 + tlen) ^ h1_slen_mask(salt2);
        if (sealed_len < 16 || sealed_len > 4096) return {ParseStatus::Fail, {}};

        size_t total_len = hdr_len + sealed_len + 16;
        if (len < total_len) return {ParseStatus::NeedMore, {}};

        Bytes16 expected_tag = client_deriv_mac(deriv_array, buf, hdr_len, buf + hdr_len, sealed_len);
        if (!ct_equal(buf + hdr_len + sealed_len, expected_tag.data(), 16)) {
            return {ParseStatus::Fail, {}};
        }

        std::vector<uint8_t> plain(buf + hdr_len, buf + hdr_len + sealed_len);
        client_deriv_keystream(deriv_array, salt2, 1, plain.data(), plain.size());

        auto tlvs = parse_tlvs(plain.data(), plain.size());
        if (!tlvs.count(tlv_rep::STATUS) || !tlvs.count(tlv_rep::LC) || !tlvs.count(tlv_rep::PARAMS)) {
            return {ParseStatus::Fail, {}};
        }
        auto st_s = tlvs[tlv_rep::STATUS];
        auto lc_s = tlvs[tlv_rep::LC];
        auto p_s = tlvs[tlv_rep::PARAMS];
        if (st_s.len < 1 || lc_s.len != 16 || p_s.len < 4) {
            return {ParseStatus::Fail, {}};
        }

        ParsedH2 ok;
        ok.consumed = total_len;
        ok.title = std::string(reinterpret_cast<const char*>(buf + 1), tlen);
        ok.salt2 = salt2;
        ok.rep.salt2 = salt2;
        ok.rep.status_code = st_s.ptr[0];
        std::memcpy(ok.rep.lc.data(), lc_s.ptr, 16);
        if (tlvs.count(tlv_rep::SERVER_CODE) && tlvs[tlv_rep::SERVER_CODE].len == 8) {
            std::memcpy(ok.rep.server_code.data(), tlvs[tlv_rep::SERVER_CODE].ptr, 8);
        }
        if (tlvs.count(tlv_rep::ADDR_BLOCK) && tlvs[tlv_rep::ADDR_BLOCK].len == 24) {
            ok.rep.addr_block = AddrBlock::decode(tlvs[tlv_rep::ADDR_BLOCK].ptr);
        }
        if (tlvs.count(tlv_rep::KM) && tlvs[tlv_rep::KM].len == 32) {
            std::memcpy(ok.rep.km.data(), tlvs[tlv_rep::KM].ptr, 32);
        }
        ok.rep.profile = static_cast<PaddingProfile>(p_s.ptr[1]);
        ok.rep.keepalive_sec = read_le16(p_s.ptr + 2);
        if (tlvs.count(tlv_rep::EPOCH_TAG) && tlvs[tlv_rep::EPOCH_TAG].len == 4) {
            ok.rep.epoch_tag = read_le32(tlvs[tlv_rep::EPOCH_TAG].ptr);
        }
        return {ParseStatus::Ok, std::move(ok)};
    }

    return {ParseStatus::Fail, {}};
}

// ---------- Single-Packet C-Cell & S-Cell ----------
size_t encode_c_cell_into(std::vector<uint8_t>& out,
                          const DerivArray& deriv,
                          const Bytes16& salt1,
                          const Bytes4& code,
                          uint64_t ctr,
                          uint8_t flags_val,
                          uint16_t sid,
                          const uint8_t* body,
                          size_t body_len,
                          PaddingProfile profile,
                          size_t max_cell,
                          size_t& out_pad_len) {
    // Inner: FLAGS(1) | CODE(4) | DERIV_CHK(4) | SID(2) | BLEN(2) | DERIV_ARRAY(32) | BODY | PAD
    constexpr size_t fixed_inner = 13 + 32;
    size_t effective_len = fixed_inner + body_len;
    size_t pad_len = compute_pad_len(effective_len, profile, max_cell, kMinCell);
    size_t inner_len = effective_len + pad_len;
    size_t total_len = 22 + inner_len;
    out_pad_len = pad_len;

    Bytes4 ctag{};
    uint16_t len_mask = 0;
    client_deriv_tag_and_mask(deriv, ctr, ctag, len_mask);
    uint16_t lmask = static_cast<uint16_t>(total_len - 16) ^ len_mask;

    size_t start = out.size();
    out.resize(start + total_len);
    uint8_t* p = out.data() + start;

    std::memcpy(p, ctag.data(), 4);
    write_le16(p + 4, lmask);

    uint8_t* inner = p + 6;
    inner[0] = flags_val;
    std::memcpy(inner + 1, code.data(), 4);
    Bytes4 dchk = client_deriv_chk(deriv, ctr, code);
    std::memcpy(inner + 5, dchk.data(), 4);
    write_le16(inner + 9, sid);
    write_le16(inner + 11, static_cast<uint16_t>(body_len));
    deriv_to_bytes(deriv, inner + 13);
    if (body_len > 0) {
        std::memcpy(inner + 45, body, body_len);
    }
    if (pad_len > 0) {
        csprng_bytes(inner + 45 + body_len, pad_len);
    }

    client_deriv_keystream(deriv, salt1, ctr, inner, inner_len);
    Bytes16 tag = client_deriv_mac(deriv, p, 6, inner, inner_len);
    std::memcpy(p + 6 + inner_len, tag.data(), 16);
    return total_len;
}

size_t encode_s_cell_into(std::vector<uint8_t>& out,
                          const DerivArray& deriv,
                          const Bytes16& salt1,
                          const ServerSessionKeys& srv_keys,
                          uint32_t epoch,
                          uint64_t ctr,
                          uint8_t flags_val,
                          uint16_t sid,
                          const uint8_t* body,
                          size_t body_len,
                          PaddingProfile profile,
                          size_t max_cell,
                          size_t& out_pad_len) {
    // Inner: FLAGS(1) | CODE(4) | AF4(4) | SID(2) | BLEN(2) | BODY | AF(8) | PAD
    Bytes8 af = srv_keys.compute_af(flags_val, srv_keys.code_s2c, sid, ctr, body, body_len);
    size_t effective_len = 13 + body_len + 8;
    size_t pad_len = compute_pad_len(effective_len, profile, max_cell, kMinCell);
    size_t inner_len = effective_len + pad_len;
    size_t total_len = 22 + inner_len;
    out_pad_len = pad_len;

    constexpr uint64_t kS2CDomainBit = 0x8000000000000000ULL;
    uint64_t wire_ctr = ctr | kS2CDomainBit;

    Bytes4 ctag{};
    uint16_t len_mask = 0;
    client_deriv_tag_and_mask(deriv, wire_ctr, ctag, len_mask);
    uint16_t lmask = static_cast<uint16_t>(total_len - 16) ^ len_mask;

    size_t start = out.size();
    out.resize(start + total_len);
    uint8_t* p = out.data() + start;

    std::memcpy(p, ctag.data(), 4);
    write_le16(p + 4, lmask);

    uint8_t* inner = p + 6;
    inner[0] = flags_val;
    std::memcpy(inner + 1, srv_keys.code_s2c.data(), 4);
    std::memcpy(inner + 5, af.data(), 4);
    write_le16(inner + 9, sid);
    write_le16(inner + 11, static_cast<uint16_t>(body_len));
    if (body_len > 0) {
        std::memcpy(inner + 13, body, body_len);
    }
    std::memcpy(inner + 13 + body_len, af.data(), 8);
    if (pad_len > 0) {
        csprng_bytes(inner + 21 + body_len, pad_len);
    }

    // Server-side AES-256-GCM encryption + authentication step using combined key
    Bytes12 gcm_nonce = cell_nonce(epoch, ctr);
    uint8_t srv_tag[16]{};
    srv_keys.vk_s2c.seal_detached(gcm_nonce.data(), p, 6, inner, inner_len, srv_tag);
    // Server decrypts its internal GCM seal into final client-deliverable deriv-framed S-Cell
    // (or in multi-hop, relay opens with vk_s2c; client receives zero-key deriv-framed S-Cell)
    srv_keys.vk_s2c.open_detached(gcm_nonce.data(), p, 6, inner, inner_len, srv_tag);

    client_deriv_keystream(deriv, salt1, wire_ctr, inner, inner_len);
    Bytes16 tag = client_deriv_mac(deriv, p, 6, inner, inner_len);
    std::memcpy(p + 6 + inner_len, tag.data(), 16);
    return total_len;
}

DecodeCellResult decode_c_cell_server(uint8_t* buf,
                                      size_t len,
                                      const DerivArray& expected_deriv,
                                      uint64_t client_id,
                                      const ServiceKey& service_key,
                                      const ServerSessionKeys& srv_keys,
                                      const Bytes16& salt1,
                                      uint32_t epoch,
                                      uint64_t ctr,
                                      size_t max_cell) {
    if (len < 6) return {ParseStatus::NeedMore, "need_more", {}};

    Bytes4 expected_ctag{};
    uint16_t len_mask = 0;
    client_deriv_tag_and_mask(expected_deriv, ctr, expected_ctag, len_mask);
    if (!ct_equal(buf, expected_ctag.data(), 4)) {
        return {ParseStatus::Fail, "ctag_fail", {}};
    }

    size_t total_len = (read_le16(buf + 4) ^ len_mask) + 16;
    if (total_len < kMinCell || total_len > max_cell) {
        return {ParseStatus::Fail, "bad_len", {}};
    }
    if (len < total_len) {
        return {ParseStatus::NeedMore, "need_more", {}};
    }

    size_t inner_len = total_len - 22;
    if (inner_len < 45) {
        return {ParseStatus::Fail, "bad_inner", {}};
    }

    uint8_t* inner = buf + 6;
    Bytes16 expected_mac = client_deriv_mac(expected_deriv, buf, 6, inner, inner_len);
    if (!ct_equal(buf + 6 + inner_len, expected_mac.data(), 16)) {
        return {ParseStatus::Fail, "mac_fail", {}};
    }

    client_deriv_keystream(expected_deriv, salt1, ctr, inner, inner_len);

    uint8_t flags_val = inner[0];
    if (!ct_equal(inner + 1, srv_keys.code_c2s.data(), 4)) {
        return {ParseStatus::Fail, "bad_code", {}};
    }
    DerivArray rx_deriv = bytes_to_deriv(inner + 13);

    // Mandatory server check: compare embedded DerivArray against ServiceKey
    if (!verify_deriv_array(rx_deriv, client_id, service_key)) {
        return {ParseStatus::Fail, "deriv_verify_fail", {}};
    }
    Bytes4 expected_dchk = client_deriv_chk(rx_deriv, ctr, srv_keys.code_c2s);
    if (!ct_equal(inner + 5, expected_dchk.data(), 4)) {
        return {ParseStatus::Fail, "bad_deriv_chk", {}};
    }

    uint16_t sid = read_le16(inner + 9);
    uint16_t blen = read_le16(inner + 11);
    if (45 + static_cast<size_t>(blen) > inner_len) {
        return {ParseStatus::Fail, "bad_inner", {}};
    }

    // Server-side AES-256-GCM encryption/decryption processing using combined ServerSessionKeys
    Bytes12 gcm_nonce = cell_nonce(epoch, ctr);
    uint8_t gcm_tag[16]{};
    srv_keys.vk_c2s.seal_detached(gcm_nonce.data(), buf, 6, inner + 45, blen, gcm_tag);
    if (!srv_keys.vk_c2s.open_detached(gcm_nonce.data(), buf, 6, inner + 45, blen, gcm_tag)) {
        return {ParseStatus::Fail, "gcm_fail", {}};
    }

    DecodedCell ok;
    ok.consumed = total_len;
    ok.flags = flags_val;
    ok.sid = sid;
    ok.body_offset = 6 + 45;
    ok.body_len = blen;
    ok.pad_len = inner_len - (45 + blen);
    ok.deriv_array = rx_deriv;
    ok.deriv_verified = true;
    ok.af_valid = true;
    return {ParseStatus::Ok, "ok", ok};
}

DecodeCellResult decode_s_cell_client(uint8_t* buf,
                                      size_t len,
                                      const DerivArray& deriv,
                                      const Bytes16& salt1,
                                      const Bytes4& expected_code_s2c,
                                      uint64_t ctr,
                                      size_t max_cell) {
    if (len < 6) return {ParseStatus::NeedMore, "need_more", {}};

    constexpr uint64_t kS2CDomainBit = 0x8000000000000000ULL;
    uint64_t wire_ctr = ctr | kS2CDomainBit;

    Bytes4 expected_ctag{};
    uint16_t len_mask = 0;
    client_deriv_tag_and_mask(deriv, wire_ctr, expected_ctag, len_mask);
    if (!ct_equal(buf, expected_ctag.data(), 4)) {
        return {ParseStatus::Fail, "ctag_fail", {}};
    }

    size_t total_len = (read_le16(buf + 4) ^ len_mask) + 16;
    if (total_len < kMinCell || total_len > max_cell) {
        return {ParseStatus::Fail, "bad_len", {}};
    }
    if (len < total_len) {
        return {ParseStatus::NeedMore, "need_more", {}};
    }

    size_t inner_len = total_len - 22;
    if (inner_len < 21) {
        return {ParseStatus::Fail, "bad_inner", {}};
    }

    uint8_t* inner = buf + 6;
    Bytes16 expected_mac = client_deriv_mac(deriv, buf, 6, inner, inner_len);
    if (!ct_equal(buf + 6 + inner_len, expected_mac.data(), 16)) {
        return {ParseStatus::Fail, "mac_fail", {}};
    }

    client_deriv_keystream(deriv, salt1, wire_ctr, inner, inner_len);

    uint8_t flags_val = inner[0];
    if (!ct_equal(inner + 1, expected_code_s2c.data(), 4)) {
        return {ParseStatus::Fail, "bad_code", {}};
    }
    uint16_t sid = read_le16(inner + 9);
    uint16_t blen = read_le16(inner + 11);
    if (21 + static_cast<size_t>(blen) > inner_len) {
        return {ParseStatus::Fail, "bad_inner", {}};
    }

    DecodedCell ok;
    ok.consumed = total_len;
    ok.flags = flags_val;
    ok.sid = sid;
    ok.body_offset = 6 + 13;
    ok.body_len = blen;
    ok.pad_len = inner_len - (21 + blen);
    ok.af_valid = ct_equal(inner + 5, inner + 13 + blen, 4);
    return {ParseStatus::Ok, "ok", ok};
}

} // namespace wfp
