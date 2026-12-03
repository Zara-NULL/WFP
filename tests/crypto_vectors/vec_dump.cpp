#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include "wfp/wire.hpp"
using namespace wfp;

static std::string hx(const uint8_t* p, size_t n) { return to_hex(p, n); }
static std::vector<uint8_t> unhex(const std::string& s) {
    std::vector<uint8_t> v(s.size() / 2);
    from_hex(s, v.data(), v.size());
    return v;
}

struct Fix {
    DerivArray deriv{0x0123456789abcdefULL, 0xfedcba9876543210ULL, 0x1111222233334444ULL, 0x5555666677778888ULL};
    Bytes16 salt1{}, salt2{}, lc{};
    Bytes32 km{}, new_km{};
    Bytes8 ccode{};
    Fix() {
        for (int i = 0; i < 16; ++i) { salt1[i] = (uint8_t)i; salt2[i] = (uint8_t)(0x10 + i); lc[i] = (uint8_t)(0x20 + i); }
        for (int i = 0; i < 32; ++i) { km[i] = (uint8_t)(0x30 + i); new_km[i] = (uint8_t)(0x90 + i); }
        for (int i = 0; i < 8; ++i) ccode[i] = (uint8_t)(0x50 + i);
    }
};

int main(int argc, char** argv) {
    Fix f;
    ServiceKey dummy;
    DirectionalCellKeys c2s = derive_directional_keys(f.deriv, f.salt1, f.salt2, f.lc, f.km, f.ccode, true);
    DirectionalCellKeys s2c = derive_directional_keys(f.deriv, f.salt1, f.salt2, f.lc, f.km, f.ccode, false);
    std::string mode = argc > 1 ? argv[1] : "gen";

    if (mode == "gen") {
        uint8_t zeros[48]{};
        uint8_t ks0[48], ks7[48];
        std::memcpy(ks0, zeros, 48); std::memcpy(ks7, zeros, 48);
        client_deriv_keystream(f.deriv, f.salt1, 0, ks0, 48);
        client_deriv_keystream(f.deriv, f.salt1, 7, ks7, 48);
        std::printf("KS0=%s\nKS7=%s\n", hx(ks0, 48).c_str(), hx(ks7, 48).c_str());
        Bytes4 ct{}; uint16_t lm = 0;
        client_deriv_tag_and_mask(f.deriv, 5, ct, lm);
        std::printf("TAGMASK5=%s,%04x\n", hx(ct.data(), 4).c_str(), lm);
        Bytes4 code{{0xaa, 0xbb, 0xcc, 0xdd}};
        Bytes4 chk = client_deriv_chk(f.deriv, 5, code);
        std::printf("CHK5=%s\n", hx(chk.data(), 4).c_str());
        uint8_t aad[10], pl[20];
        for (int i = 0; i < 10; ++i) aad[i] = (uint8_t)i;
        for (int i = 0; i < 20; ++i) pl[i] = (uint8_t)(0xa0 + i);
        Bytes16 mac = client_deriv_mac(f.deriv, aad, 10, pl, 20);
        std::printf("MAC=%s\n", hx(mac.data(), 16).c_str());
        std::printf("C2S_CODE=%s\nS2C_CODE=%s\n", hx(c2s.code.data(), 4).c_str(), hx(s2c.code.data(), 4).c_str());

        const char* cb = "hello-wfp-c2s";
        const char* sb = "hello-wfp-s2c";
        std::vector<uint8_t> out; size_t pad = 0;
        encode_c_cell_into(out, f.deriv, c2s, 0, 3, flags::CONTROL, 7, (const uint8_t*)cb, std::strlen(cb), PaddingProfile::Off, kMaxCell, pad);
        std::printf("CCELL=%s\n", hx(out.data(), out.size()).c_str());
        std::vector<uint8_t> cell_c = out;
        out.clear();
        encode_s_cell_into(out, s2c, 0, 3, 0, 9, (const uint8_t*)sb, std::strlen(sb), PaddingProfile::Off, kMaxCell, pad);
        std::printf("SCELL=%s\n", hx(out.data(), out.size()).c_str());
        std::vector<uint8_t> cell_s = out;

        DirectionalCellKeys c2s_e1 = ratchet_directional_keys(c2s, f.new_km, 1);
        out.clear();
        encode_c_cell_into(out, f.deriv, c2s_e1, 1, 0, 0, 1, (const uint8_t*)cb, std::strlen(cb), PaddingProfile::Off, kMaxCell, pad);
        std::printf("CCELL_E1=%s\n", hx(out.data(), out.size()).c_str());

        // ---- negative / adversarial tests ----
        int flips = 0, ok_after_flip = 0, needmore = 0;
        for (size_t i = 0; i < cell_c.size(); ++i) {
            for (int b = 0; b < 8; ++b) {
                std::vector<uint8_t> t = cell_c;
                t[i] ^= (uint8_t)(1u << b);
                ++flips;
                auto r = decode_c_cell_server(t.data(), t.size(), f.deriv, 1, dummy, c2s, 0, 3, kMaxCell, false);
                if (r.status == ParseStatus::Ok) ++ok_after_flip;
                if (r.status == ParseStatus::NeedMore) ++needmore;
            }
        }
        std::printf("C_FLIPS=%d OK=%d NEEDMORE=%d\n", flips, ok_after_flip, needmore);
        flips = 0; ok_after_flip = 0; needmore = 0;
        for (size_t i = 0; i < cell_s.size(); ++i) {
            for (int b = 0; b < 8; ++b) {
                std::vector<uint8_t> t = cell_s;
                t[i] ^= (uint8_t)(1u << b);
                ++flips;
                auto r = decode_s_cell_client(t.data(), t.size(), s2c, 0, 3, kMaxCell);
                if (r.status == ParseStatus::Ok) ++ok_after_flip;
                if (r.status == ParseStatus::NeedMore) ++needmore;
            }
        }
        std::printf("S_FLIPS=%d OK=%d NEEDMORE=%d\n", flips, ok_after_flip, needmore);

        auto st = [](ParseStatus s) { return s == ParseStatus::Ok ? "Ok" : s == ParseStatus::NeedMore ? "NeedMore" : "Fail"; };
        { auto t = cell_c; auto r = decode_c_cell_server(t.data(), t.size(), f.deriv, 1, dummy, c2s, 0, 3, kMaxCell, false); std::printf("C_CORRECT=%s body_len=%u sid=%u flags=%u\n", st(r.status), r.ok.body_len, r.ok.sid, r.ok.flags); }
        { auto t = cell_c; auto r = decode_c_cell_server(t.data(), t.size(), f.deriv, 1, dummy, c2s, 0, 4, kMaxCell, false); std::printf("C_REPLAY_CTR4=%s(%s)\n", st(r.status), r.reason); }
        { auto t = cell_c; auto r = decode_c_cell_server(t.data(), t.size(), f.deriv, 1, dummy, c2s, 1, 3, kMaxCell, false); std::printf("C_WRONG_EPOCH=%s(%s)\n", st(r.status), r.reason); }
        { auto t = cell_s; auto r = decode_c_cell_server(t.data(), t.size(), f.deriv, 1, dummy, c2s, 0, 3, kMaxCell, false); std::printf("S_AS_C=%s(%s)\n", st(r.status), r.reason); }
        { auto t = cell_c; auto r = decode_s_cell_client(t.data(), t.size(), s2c, 0, 3, kMaxCell); std::printf("C_AS_S=%s(%s)\n", st(r.status), r.reason); }
        { auto t = cell_c; auto r = decode_c_cell_server(t.data(), t.size() - 1, f.deriv, 1, dummy, c2s, 0, 3, kMaxCell, false); std::printf("C_TRUNC1=%s(%s)\n", st(r.status), r.reason); }
        { auto t = cell_c; auto r = decode_c_cell_server(t.data(), t.size(), f.deriv, 1, dummy, c2s_e1, 1, 0, kMaxCell, false); std::printf("C_OLD_KEY_UNDER_E1=%s(%s)\n", st(r.status), r.reason); }

        BuiltH1 h1; {
            H1Request rq; rq.client_id = 4242; rq.deriv_array = f.deriv; rq.title = "wfp-demo";
            rq.method = method::CONNECT; rq.client_code = f.ccode; rq.target = "example.com:443";
            rq.timestamp = 1700000000ULL; for (int i = 0; i < 16; ++i) rq.nonce[i] = (uint8_t)(0x70 + i);
            h1 = build_h1(rq);
        }
        std::printf("H1=%s\n", hx(h1.packet.data(), h1.packet.size()).c_str());
        H2Reply rep; rep.client_title = "wfp-demo"; rep.server_tag = "srv"; rep.salt1 = f.salt1; rep.salt2 = f.salt2;
        rep.lc = f.lc; rep.km = f.km; for (int i = 0; i < 8; ++i) rep.server_code[i] = (uint8_t)(0x60 + i);
        rep.deriv_array = f.deriv; rep.epoch_tag = 1;
        BuiltH2 h2 = build_h2(rep);
        std::printf("H2=%s\n", hx(h2.packet.data(), h2.packet.size()).c_str());

        // H1 negative tests
        ServiceKey sk; for (int i = 0; i < 32; ++i) sk.bytes[i] = (uint8_t)(0xC0 + i);
        DerivArray good = issue_deriv_array(sk, 4242);
        H1Request rq2; rq2.client_id = 4242; rq2.deriv_array = good; rq2.title = "t";
        rq2.client_code = f.ccode;
        BuiltH1 hg = build_h1(rq2);
        ReplayCache rc;
        uint64_t now = now_unix_secs();
        auto r1 = try_parse_h1(hg.packet.data(), hg.packet.size(), sk, &rc, now);
        auto r2 = try_parse_h1(hg.packet.data(), hg.packet.size(), sk, &rc, now);
        std::printf("H1_FIRST=%s(%s) H1_REPLAY=%s(%s)\n", st(r1.status), r1.reason, st(r2.status), r2.reason);
        int hflips = 0, hok = 0;
        for (size_t i = 0; i < hg.packet.size(); i += 1) {
            auto t = hg.packet; t[i] ^= 0x01; ++hflips;
            ReplayCache rc2;
            auto r = try_parse_h1(t.data(), t.size(), sk, &rc2, now);
            if (r.status == ParseStatus::Ok) ++hok;
        }
        std::printf("H1_BYTEFLIPS=%d OK=%d\n", hflips, hok);
        ServiceKey other; for (int i = 0; i < 32; ++i) other.bytes[i] = (uint8_t)i;
        ReplayCache rc3;
        auto rw = try_parse_h1(hg.packet.data(), hg.packet.size(), other, &rc3, now);
        std::printf("H1_WRONG_SERVICEKEY=%s(%s)\n", st(rw.status), rw.reason);
        ReplayCache rc4;
        auto rt = try_parse_h1(hg.packet.data(), hg.packet.size(), sk, &rc4, now + 10000);
        std::printf("H1_STALE_TS=%s(%s)\n", st(rt.status), rt.reason);
        return 0;
    }

    if (mode == "dec" && argc >= 4) {
        auto cc = unhex(argv[2]);
        auto sc = unhex(argv[3]);
        auto r = decode_c_cell_server(cc.data(), cc.size(), f.deriv, 1, dummy, c2s, 0, 3, kMaxCell, false);
        std::printf("PYCELL_C=%s body_len=%u sid=%u flags=%u body=%.*s\n", r.status == ParseStatus::Ok ? "Ok" : "Fail",
                    r.ok.body_len, r.ok.sid, r.ok.flags, (int)r.ok.body_len, (const char*)cc.data() + r.ok.body_offset);
        auto r2 = decode_s_cell_client(sc.data(), sc.size(), s2c, 0, 3, kMaxCell);
        std::printf("PYCELL_S=%s af_valid=%d body_len=%u sid=%u body=%.*s\n", r2.status == ParseStatus::Ok ? "Ok" : "Fail",
                    (int)r2.ok.af_valid, r2.ok.body_len, r2.ok.sid, (int)r2.ok.body_len, (const char*)sc.data() + r2.ok.body_offset);
        if (argc >= 5) {
            auto e1 = unhex(argv[4]);
            DirectionalCellKeys k1 = ratchet_directional_keys(c2s, f.new_km, 1);
            auto r3 = decode_c_cell_server(e1.data(), e1.size(), f.deriv, 1, dummy, k1, 1, 0, kMaxCell, false);
            std::printf("PYCELL_E1=%s body_len=%u\n", r3.status == ParseStatus::Ok ? "Ok" : "Fail", r3.ok.body_len);
        }
        return 0;
    }
    return 1;
}
