#include <algorithm>
#include <cassert>
#include <chrono>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "wfp/config.hpp"
#include "wfp/crypto.hpp"
#include "wfp/qos.hpp"
#include "wfp/session.hpp"
#include "wfp/transport.hpp"
#include "wfp/wire.hpp"

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::cerr << "FAILED at " << __FILE__ << ":" << __LINE__ << " -> " << #cond << "\n";   \
            std::exit(1);                                                                          \
        }                                                                                          \
    } while (0)

namespace {

void test_nist_aes256_gcm() {
    // NIST SP 800-38D Test Case 16: Key(32), IV(12), PT(60), AAD(20), CT(60), Tag(16)
    uint8_t key[32], iv[12], pt[60], aad[20], expected_ct[60], expected_tag[16];
    CHECK(wfp::from_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", key, 32));
    CHECK(wfp::from_hex("cafebabefacedbaddecaf888", iv, 12));
    CHECK(wfp::from_hex(
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b39", pt, 60));
    CHECK(wfp::from_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad, 20));
    CHECK(wfp::from_hex(
        "522dc1f099567d07f47f37a32a84427d"
        "643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838"
        "c5f61e6393ba7a0abcc9f662", expected_ct, 60));
    CHECK(wfp::from_hex("76fc6ece0f4e1768cddf8853bb2d551b", expected_tag, 16));

    wfp::Aes256GcmKey gcm(key);
    uint8_t buf[60];
    std::memcpy(buf, pt, 60);
    uint8_t tag[16]{};
    gcm.seal_detached(iv, aad, 20, buf, 60, tag);
    CHECK(std::memcmp(buf, expected_ct, 60) == 0);
    CHECK(std::memcmp(tag, expected_tag, 16) == 0);
    CHECK(gcm.open_detached(iv, aad, 20, buf, 60, tag));
    CHECK(std::memcmp(buf, pt, 60) == 0);

    // Tamper tag or ciphertext must fail authentication
    tag[0] ^= 0x01;
    CHECK(!gcm.open_detached(iv, aad, 20, buf, 60, tag));
    tag[0] ^= 0x01;

    // Constant-time table-free portable AES-256-GCM fallback must also match NIST Test Case 16
    wfp::Aes256GcmKey gcm_port(key, true);
    std::memcpy(buf, pt, 60);
    std::memset(tag, 0, sizeof(tag));
    gcm_port.seal_detached(iv, aad, 20, buf, 60, tag);
    CHECK(std::memcmp(buf, expected_ct, 60) == 0);
    CHECK(std::memcmp(tag, expected_tag, 16) == 0);
    CHECK(gcm_port.open_detached(iv, aad, 20, buf, 60, tag));
    CHECK(std::memcmp(buf, pt, 60) == 0);
    buf[10] ^= 0x80;
    CHECK(!gcm_port.open_detached(iv, aad, 20, buf, 60, tag));

    // Cross-length parity check: 4-block aggregated AES-NI/PCLMULQDQ vs constant-time portable fallback
    static constexpr size_t kLens[] = {0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 1000, 16384};
    for (size_t L : kLens) {
        std::vector<uint8_t> pt_v(L), ct_hw(L), ct_sw(L), aad_v(67);
        if (L > 0) wfp::csprng_bytes(pt_v.data(), L);
        wfp::csprng_bytes(aad_v.data(), aad_v.size());
        ct_hw = pt_v;
        ct_sw = pt_v;
        uint8_t t_hw[16]{}, t_sw[16]{};
        gcm.seal_detached(iv, aad_v.data(), aad_v.size(), ct_hw.data(), L, t_hw);
        gcm_port.seal_detached(iv, aad_v.data(), aad_v.size(), ct_sw.data(), L, t_sw);
        CHECK(ct_hw == ct_sw);
        CHECK(std::memcmp(t_hw, t_sw, 16) == 0);
        CHECK(gcm.open_detached(iv, aad_v.data(), aad_v.size(), ct_hw.data(), L, t_hw));
        CHECK(ct_hw == pt_v);
    }

    // Verify constant-time AES S-box key spots & bijectivity
    CHECK(wfp::aes_sbox_ct_for_test(0x00) == 0x63);
    CHECK(wfp::aes_sbox_ct_for_test(0x01) == 0x7c);
    CHECK(wfp::aes_sbox_ct_for_test(0x53) == 0xed);
    CHECK(wfp::aes_sbox_ct_for_test(0xff) == 0x16);
    std::set<uint8_t> sbox_imgs;
    for (int i = 0; i < 256; ++i) sbox_imgs.insert(wfp::aes_sbox_ct_for_test(static_cast<uint8_t>(i)));
    CHECK(sbox_imgs.size() == 256);

    // Standard SHA-256 ("abc"), HMAC-SHA256 (RFC 4231 TC1), HKDF (RFC 5869 TC1), BLAKE2s-256 (RFC 7693)
    const uint8_t abc[] = {'a', 'b', 'c'};
    auto sha_abc = wfp::sha256(abc, 3);
    CHECK(wfp::to_hex(sha_abc.data(), 32) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    uint8_t hkey[20];
    std::memset(hkey, 0x0b, 20);
    const uint8_t hmsg[] = "Hi There";
    auto hmac_tc1 = wfp::hmac_sha256(hkey, 20, hmsg, 8);
    CHECK(wfp::to_hex(hmac_tc1.data(), 32) == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    uint8_t ikm[22], salt[13], info[10], okm[42];
    std::memset(ikm, 0x0b, 22);
    for (size_t i = 0; i < 13; ++i) salt[i] = static_cast<uint8_t>(i);
    for (size_t i = 0; i < 10; ++i) info[i] = static_cast<uint8_t>(0xf0 + i);
    auto prk = wfp::hkdf_extract(salt, 13, ikm, 22);
    CHECK(wfp::to_hex(prk.data(), 32) == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    wfp::hkdf_expand(prk.data(), 32, info, 10, okm, 42);
    CHECK(wfp::to_hex(okm, 42) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

    auto b2_empty = wfp::blake2s_256(nullptr, 0);
    CHECK(wfp::to_hex(b2_empty.data(), 32) == "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9");
    auto b2k1 = wfp::blake2s_256_keyed(key, 32, abc, 3);
    auto b2k2 = wfp::blake2s_256_keyed(key, 32, abc, 3);
    uint8_t key2[32];
    std::memcpy(key2, key, 32);
    key2[0] ^= 1;
    auto b2k3 = wfp::blake2s_256_keyed(key2, 32, abc, 3);
    CHECK(b2k1 == b2k2 && b2k1 != b2k3);
    std::cout << "PASS  1. NIST AES-256-GCM (AES-NI + CT-Portable) & RFC Hash/MAC/KDF KATs\n";
}

void test_deriv_array_verify_and_combine() {
    auto srv = wfp::ServerKeyConfig::generate();
    auto cli = wfp::ClientDerivConfig::issue_for(srv, 42);

    // Client config carries zero service key and verifies on server
    CHECK(wfp::verify_deriv_array(cli.deriv_array, 42, srv.service_key));
    CHECK(!wfp::verify_deriv_array(cli.deriv_array, 43, srv.service_key));

    auto tampered = cli.deriv_array;
    tampered[2] ^= 1;
    CHECK(!wfp::verify_deriv_array(tampered, 42, srv.service_key));

    // Combine DerivArray + ServiceKey on server to derive session AES-256-GCM keys
    wfp::Bytes16 s1{}, s2{}, lc{};
    wfp::Bytes8 cc{};
    wfp::csprng_bytes(s1.data(), 16);
    wfp::csprng_bytes(s2.data(), 16);
    wfp::csprng_bytes(lc.data(), 16);
    wfp::csprng_bytes(cc.data(), 8);

    auto k1 = wfp::combine_session_keys(cli.deriv_array, srv.service_key, s1, s2, lc, cc, 0);
    auto k2 = wfp::combine_session_keys(cli.deriv_array, srv.service_key, s1, s2, lc, cc, 0);
    CHECK(k1.code_c2s == k2.code_c2s);
    CHECK(k1.code_s2c == k2.code_s2c);
    CHECK(k1.af_key == k2.af_key);
    CHECK(k1.code_c2s != k1.code_s2c);

    // Roundtrip single-packet C-Cell (client embeds DerivArray -> server verifies vs ServiceKey + runs AES-256-GCM)
    std::vector<uint8_t> pkt;
    size_t pad_len = 0;
    const uint8_t msg[] = "zero-key-client-payload";
    wfp::encode_c_cell_into(pkt, cli.deriv_array, s1, k1.code_c2s, 0, wfp::flags::PROXY, 1,
                            msg, sizeof(msg) - 1, wfp::PaddingProfile::Balanced, wfp::kMaxCell, pad_len);
    auto dec = wfp::decode_c_cell_server(pkt.data(), pkt.size(), cli.deriv_array, 42,
                                         srv.service_key, k1, s1, 0, 0, wfp::kMaxCell);
    CHECK(dec.status == wfp::ParseStatus::Ok);
    CHECK(dec.ok.deriv_verified);
    CHECK(dec.ok.deriv_array == cli.deriv_array);
    CHECK(std::memcmp(pkt.data() + dec.ok.body_offset, msg, sizeof(msg) - 1) == 0);

    // Tampered DerivArray inside C-Cell with wrong ServiceKey must fail verification
    auto wrong_srv = wfp::ServerKeyConfig::generate();
    auto bad_dec = wfp::decode_c_cell_server(pkt.data(), pkt.size(), cli.deriv_array, 42,
                                             wrong_srv.service_key, k1, s1, 0, 0, wfp::kMaxCell);
    CHECK(bad_dec.status == wfp::ParseStatus::Fail);
    std::cout << "PASS  2. DerivArray Verification & Server Key Combination\n";
}

struct LocalTcpEcho {
#if defined(_WIN32)
    SOCKET ls = INVALID_SOCKET;
#else
    int ls = -1;
#endif
    std::string addr;
    uint16_t port = 0;
    std::atomic<bool> stop{false};
    std::thread th;

    LocalTcpEcho() {
#if defined(_WIN32)
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
        ls = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        CHECK(::bind(ls, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
        CHECK(::listen(ls, 64) == 0);
        socklen_t len = sizeof(sin);
        getsockname(ls, reinterpret_cast<sockaddr*>(&sin), &len);
        port = ntohs(sin.sin_port);
        addr = "127.0.0.1:" + std::to_string(port);
        th = std::thread([this]() {
            while (!stop.load()) {
                sockaddr_in cli{};
                socklen_t clen = sizeof(cli);
                auto cs = ::accept(ls, reinterpret_cast<sockaddr*>(&cli), &clen);
#if defined(_WIN32)
                if (cs == INVALID_SOCKET) break;
#else
                if (cs < 0) break;
#endif
                std::thread([cs]() {
                    std::vector<uint8_t> buf(65536);
                    while (true) {
                        int n = ::recv(cs, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
                        if (n <= 0) break;
                        size_t off = 0;
                        while (off < static_cast<size_t>(n)) {
                            int w = ::send(cs, reinterpret_cast<const char*>(buf.data() + off), n - static_cast<int>(off), 0);
                            if (w <= 0) break;
                            off += static_cast<size_t>(w);
                        }
                    }
#if defined(_WIN32)
                    closesocket(cs);
#else
                    close(cs);
#endif
                }).detach();
            }
        });
    }

    ~LocalTcpEcho() {
        stop.store(true);
#if defined(_WIN32)
        closesocket(ls);
#else
        close(ls);
#endif
        if (th.joinable()) th.join();
    }
};

void test_socks5_multistream_rekey_direct_version() {
    LocalTcpEcho echo;
    auto srv_key = wfp::ServerKeyConfig::generate();
    auto cli_deriv = wfp::ClientDerivConfig::issue_for(srv_key, 7);

    wfp::ServerConfig scfg;
    scfg.listen_addr = "127.0.0.1:0";
    scfg.keys = srv_key;
    scfg.keepalive_enabled = false;
    auto srv = wfp::start_server(scfg);

    wfp::ClientConfig ccfg;
    ccfg.server_addr = srv->addr();
    ccfg.deriv = cli_deriv;
    ccfg.keepalive_enabled = false;
    auto conn = wfp::connect_client(ccfg);
    auto socks = wfp::start_socks5_proxy("127.0.0.1:0", conn.session, true);

    // SOCKS5 domain passthrough ("localhost")
    std::string sh;
    uint16_t sp = 0;
    CHECK(wfp::parse_host_port(socks->addr(), sh, sp));
    auto s5 = wfp::tcp_connect_channel(sh, sp, 3000);
    CHECK(s5 != nullptr);
    uint8_t greet[3] = {0x05, 0x01, 0x00};
    CHECK(s5->send_all(greet, 3));
    uint8_t grep[2];
    CHECK(s5->recv_some(grep, 2) == 2 && grep[1] == 0x00);

    std::string dom = "localhost";
    std::vector<uint8_t> req{0x05, 0x01, 0x00, 0x03, static_cast<uint8_t>(dom.size())};
    req.insert(req.end(), dom.begin(), dom.end());
    req.push_back(static_cast<uint8_t>((echo.port >> 8) & 0xFF));
    req.push_back(static_cast<uint8_t>(echo.port & 0xFF));
    CHECK(s5->send_all(req.data(), req.size()));
    uint8_t rrep[10];
    CHECK(s5->recv_some(rrep, 10) == 10 && rrep[1] == 0x00);

    std::vector<uint8_t> pay(8192);
    wfp::csprng_bytes(pay.data(), pay.size());
    CHECK(s5->send_all(pay.data(), pay.size()));
    std::vector<uint8_t> got(8192);
    size_t off = 0;
    while (off < got.size()) {
        int n = s5->recv_some(got.data() + off, got.size() - off);
        CHECK(n > 0);
        off += static_cast<size_t>(n);
    }
    CHECK(got == pay);
    s5->close();
    socks->shutdown();

    // 16 concurrent streams
    std::vector<std::thread> ths;
    for (int i = 0; i < 16; ++i) {
        ths.emplace_back([&, i]() {
            auto st = conn.session->open_stream(echo.addr, true, false);
            std::vector<uint8_t> msg(3000, static_cast<uint8_t>('A' + i));
            CHECK(st->write_all(msg.data(), msg.size()));
            st->shutdown_write();
            std::vector<uint8_t> rx;
            uint8_t tmp[1024];
            while (true) {
                int n = st->read_some(tmp, sizeof(tmp));
                if (n <= 0) break;
                rx.insert(rx.end(), tmp, tmp + n);
            }
            CHECK(rx == msg);
        });
    }
    for (auto& t : ths) t.join();
    conn.session->close();

    // REKEY mid-transfer
    wfp::ClientConfig rcfg = ccfg;
    rcfg.rekey_max_cells = 4;
    auto rconn = wfp::connect_client(rcfg);
    auto rst = rconn.session->open_stream(echo.addr, true, false);
    std::vector<uint8_t> big(131072);
    wfp::csprng_bytes(big.data(), big.size());
    CHECK(rst->write_all(big.data(), big.size()));
    rst->shutdown_write();
    std::vector<uint8_t> rbig;
    uint8_t rtmp[4096];
    while (true) {
        int n = rst->read_some(rtmp, sizeof(rtmp));
        if (n <= 0) break;
        rbig.insert(rbig.end(), rtmp, rtmp + n);
    }
    CHECK(rbig == big);
    CHECK(rconn.session->metrics()->rekey_count.load() >= 2);
    rconn.session->close();

    // Direct mode + Unsupported version
    wfp::ServerConfig ecfg;
    ecfg.listen_addr = "127.0.0.1:0";
    ecfg.keys = srv_key;
    ecfg.exit_addr = srv->addr();
    ecfg.keepalive_enabled = false;
    auto edge = wfp::start_server(ecfg);

    wfp::ClientConfig eccfg = ccfg;
    eccfg.server_addr = edge->addr();
    auto econn = wfp::connect_client(eccfg);
    auto hp = econn.reply.addr_block.host_port();
    CHECK(hp.has_value());
    wfp::ClientConfig dcfg = ccfg;
    dcfg.server_addr = hp->first + ":" + std::to_string(hp->second);
    dcfg.method_code = wfp::method::RESUME;
    dcfg.resume_lc = econn.reply.lc;
    auto dconn = wfp::connect_client(dcfg);
    econn.session->close();
    auto dst = dconn.session->open_stream(echo.addr, false, false);
    CHECK(!dst->is_proxy());
    const uint8_t dmsg[] = "direct-ok";
    CHECK(dst->write_all(dmsg, sizeof(dmsg) - 1));
    dst->shutdown_write();
    uint8_t dgot[32]{};
    CHECK(dst->read_some(dgot, sizeof(dgot)) == sizeof(dmsg) - 1);
    CHECK(std::memcmp(dgot, dmsg, sizeof(dmsg) - 1) == 0);
    dconn.session->close();

    wfp::ClientConfig badv = ccfg;
    badv.version = 0x0099;
    bool rejected = false;
    try {
        wfp::connect_client(badv);
    } catch (const std::exception&) {
        rejected = true;
    }
    CHECK(rejected);

    edge->shutdown();
    srv->shutdown();
    std::cout << "PASS  3. SOCKS5 + 16 Concurrent Streams + REKEY + Direct + Version\n";
}

void test_three_hop_circuit() {
    LocalTcpEcho echo;
    auto srv_key = wfp::ServerKeyConfig::generate();
    auto cli_deriv = wfp::ClientDerivConfig::issue_for(srv_key, 99);

    auto start_hop = [&]() {
        wfp::ServerConfig sc;
        sc.listen_addr = "127.0.0.1:0";
        sc.keys = srv_key;
        sc.circuit_only = true;
        sc.keepalive_enabled = false;
        return wfp::start_server(sc);
    };
    auto g = start_hop();
    auto m = start_hop();
    auto e = start_hop();

    wfp::ClientConfig ccfg;
    ccfg.deriv = cli_deriv;
    ccfg.keepalive_enabled = false;
    std::array<std::string, 3> hops{g->addr(), m->addr(), e->addr()};
    auto ch = wfp::connect_circuit(hops, ccfg);

    // Direct mode rejected in circuit mode
    bool direct_failed = false;
    try {
        ch->exit_session()->open_stream(echo.addr, false, false);
    } catch (...) {
        direct_failed = true;
    }
    CHECK(direct_failed);

    auto st = ch->exit_session()->open_stream(echo.addr, true, false);
    std::vector<uint8_t> msg(4096, 0x42);
    CHECK(st->write_all(msg.data(), msg.size()));
    st->shutdown_write();
    std::vector<uint8_t> rx;
    uint8_t buf[2048];
    while (true) {
        int n = st->read_some(buf, sizeof(buf));
        if (n <= 0) break;
        rx.insert(rx.end(), buf, buf + n);
    }
    CHECK(rx == msg);

    ch->close();
    e->shutdown();
    m->shutdown();
    g->shutdown();
    std::cout << "PASS  4. Three-Hop Anonymous Circuit (Guard -> Middle -> Exit)\n";
}

void test_active_probing_and_statistical_dpi() {
    auto srv_key = wfp::ServerKeyConfig::generate();
    auto cli_deriv = wfp::ClientDerivConfig::issue_for(srv_key, 11);

    wfp::ServerConfig sc;
    sc.listen_addr = "127.0.0.1:0";
    sc.keys = srv_key;
    sc.probe_mode = wfp::ProbeMode::Silent;
    sc.handshake_timeout_ms = 120;
    sc.keepalive_enabled = false;
    sc.rate_limiter = std::make_shared<wfp::RateLimiter>(20, std::chrono::seconds(60), 64);
    auto srv = wfp::start_server(sc);

    std::string h;
    uint16_t p = 0;
    CHECK(wfp::parse_host_port(srv->addr(), h, p));

    auto probe = [&](const std::vector<uint8_t>& send, bool eof) {
        auto t0 = std::chrono::steady_clock::now();
        auto c = wfp::tcp_connect_channel(h, p, 3000);
        CHECK(c != nullptr);
        if (!send.empty()) c->send_all(send.data(), send.size());
        if (eof) c->shutdown_write();
        uint8_t tmp[64];
        int n = c->recv_some(tmp, sizeof(tmp));
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now() - t0)
                      .count();
        return std::make_pair(n <= 0 ? 0 : n, ms);
    };

    auto [b1, e1] = probe({}, true);
    CHECK(b1 == 0 && e1 >= 70 && e1 <= 450);

    std::vector<uint8_t> rnd(512);
    wfp::csprng_bytes(rnd.data(), rnd.size());
    auto [b2, e2] = probe(rnd, false);
    CHECK(b2 == 0 && e2 >= 70 && e2 <= 450);

    // Replay H1 rejected
    wfp::H1Request req;
    req.client_id = cli_deriv.client_id;
    req.deriv_array = cli_deriv.deriv_array;
    wfp::csprng_bytes(req.client_code.data(), 8);
    wfp::csprng_bytes(req.nonce.data(), 16);
    auto h1 = wfp::build_h1(req);
    auto ok_c = wfp::tcp_connect_channel(h, p, 3000);
    CHECK(ok_c->send_all(h1.packet.data(), h1.packet.size()));
    uint8_t h2tmp[64];
    CHECK(ok_c->recv_some(h2tmp, sizeof(h2tmp)) > 0);
    ok_c->close();

    auto [b3, e3] = probe(h1.packet, false);
    CHECK(b3 == 0 && e3 >= 70 && e3 <= 450);
    srv->shutdown();

    // 10,000-sample statistical DPI check
    constexpr size_t SAMPLES = 10000;
    std::array<int, 256> off0{}, off16{}, off32{};
    std::array<uint64_t, 256> hist64{};
    std::set<size_t> distinct_lens;
    wfp::Bytes16 salt1{};
    wfp::csprng_bytes(salt1.data(), 16);
    wfp::Bytes4 code{1, 2, 3, 4};
    std::vector<uint8_t> body(300, 0x61);
    std::vector<uint8_t> cbuf;

    for (size_t i = 0; i < SAMPLES; ++i) {
        cbuf.clear();
        size_t pad_len = 0;
        wfp::encode_c_cell_into(cbuf, cli_deriv.deriv_array, salt1, code, i, wfp::flags::PROXY, 1,
                                body.data(), body.size(), wfp::PaddingProfile::Balanced, wfp::kMaxCell, pad_len);
        distinct_lens.insert(cbuf.size());
        off0[cbuf[0]]++;
        off16[cbuf[16]]++;
        off32[cbuf[32]]++;
        for (size_t j = 0; j < 64; ++j) hist64[cbuf[j]]++;
    }
    int limit = static_cast<int>(SAMPLES / 128);
    CHECK(*std::max_element(off0.begin(), off0.end()) < limit);
    CHECK(*std::max_element(off16.begin(), off16.end()) < limit);
    CHECK(*std::max_element(off32.begin(), off32.end()) < limit);
    CHECK(distinct_lens.size() > 30);

    double total64 = static_cast<double>(SAMPLES * 64);
    double entropy = 0.0;
    for (uint64_t c : hist64) {
        if (c > 0) {
            double prob = static_cast<double>(c) / total64;
            entropy -= prob * std::log2(prob);
        }
    }
    CHECK(entropy >= 7.9);
    std::cout << "PASS  5. Active Probing + Replay + 10,000-Sample DPI Statistics (H=" << entropy << ")\n";
}

void test_mandatory_2gbps_qos_gate() {
    auto res = wfp::run_duplex_qos_benchmark(128ULL * 1024 * 1024, 4, wfp::PaddingProfile::Off);
    std::cout << "INFO  6. Full-Duplex QoS Stress: " << res.gate.summary() << "\n";
    CHECK(res.deriv_verified > 0);
    CHECK(res.server_crypto_ops > 0);
    CHECK(res.gate.uplink_ok);
    CHECK(res.gate.downlink_ok);
    CHECK(res.gate.loss_ok);
    CHECK(res.gate.passed);
    std::cout << "PASS  6. Mandatory >=2Gbps Uplink/Downlink & <=5% Loss Gate\n";
}

void test_cross_platform_wire_interop() {
    namespace fs = std::filesystem;
    fs::path tmp_dir = fs::current_path() / "wfp_interop_test_tmp";
    fs::create_directories(tmp_dir);

    auto srv = wfp::ServerKeyConfig::generate();
    auto cli = wfp::ClientDerivConfig::issue_for(srv, 777);

    // 1. Cross-platform CRLF (Windows) vs LF (Linux) JSON config parsing parity
    std::string key_hex = wfp::to_hex(srv.service_key.bytes.data(), 32);
    auto hex_u64 = [](uint64_t v) {
        char buf[17];
        std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(v));
        return std::string(buf);
    };
    std::string srv_crlf = "{\r\n  \"service_key\": \"" + key_hex + "\"\r\n}\r\n";
    std::string srv_lf = "{\n  \"service_key\": \"" + key_hex + "\"\n}\n";
    std::string cli_crlf = "{\r\n  \"client_id\": 777,\r\n  \"deriv_array\": [\r\n"
                           "    \"" + hex_u64(cli.deriv_array[0]) + "\",\r\n"
                           "    \"" + hex_u64(cli.deriv_array[1]) + "\",\r\n"
                           "    \"" + hex_u64(cli.deriv_array[2]) + "\",\r\n"
                           "    \"" + hex_u64(cli.deriv_array[3]) + "\"\r\n  ]\r\n}\r\n";
    std::string cli_lf = "{\n  \"client_id\": 777,\n  \"deriv_array\": [\n"
                         "    \"" + hex_u64(cli.deriv_array[0]) + "\",\n"
                         "    \"" + hex_u64(cli.deriv_array[1]) + "\",\n"
                         "    \"" + hex_u64(cli.deriv_array[2]) + "\",\n"
                         "    \"" + hex_u64(cli.deriv_array[3]) + "\"\n  ]\n}\n";

    auto write_raw = [](const fs::path& p, const std::string& content) {
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    };
    write_raw(tmp_dir / "srv_crlf.json", srv_crlf);
    write_raw(tmp_dir / "srv_lf.json", srv_lf);
    write_raw(tmp_dir / "cli_crlf.json", cli_crlf);
    write_raw(tmp_dir / "cli_lf.json", cli_lf);

    auto srv_win = wfp::ServerKeyConfig::load((tmp_dir / "srv_crlf.json").string());
    auto srv_lin = wfp::ServerKeyConfig::load((tmp_dir / "srv_lf.json").string());
    auto cli_win = wfp::ClientDerivConfig::load((tmp_dir / "cli_crlf.json").string());
    auto cli_lin = wfp::ClientDerivConfig::load((tmp_dir / "cli_lf.json").string());
    CHECK(srv_win.service_key.bytes == srv_lin.service_key.bytes);
    CHECK(cli_win.client_id == cli_lin.client_id && cli_win.client_id == 777);
    CHECK(cli_win.deriv_array == cli_lin.deriv_array);

    std::error_code ec;
    fs::remove_all(tmp_dir, ec);

    // 2. Canonical AddrBlock IPv4 & IPv6 cross-platform roundtrip
    auto ab4 = wfp::AddrBlock::from_host_port("192.0.2.10", 8443);
    auto dec4 = wfp::AddrBlock::decode(ab4.encode().data());
    auto hp4 = dec4.host_port();
    CHECK(hp4 && hp4->first == "192.0.2.10" && hp4->second == 8443);

    auto ab6 = wfp::AddrBlock::from_host_port("2001:db8::1", 8443);
    auto dec6 = wfp::AddrBlock::decode(ab6.encode().data());
    auto hp6 = dec6.host_port();
    CHECK(hp6 && hp6->first == "2001:db8::1" && hp6->second == 8443);

    // 3. Deterministic C-Cell & S-Cell wire roundtrip across fixed salts/codes
    const wfp::Bytes16 fixed_salt1{0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f};
    const wfp::Bytes16 fixed_salt2{0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f};
    const wfp::Bytes16 fixed_lc{0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f};
    const wfp::Bytes8 fixed_cc{0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47};

    auto k_srv = wfp::combine_session_keys(cli_lin.deriv_array, srv_win.service_key, fixed_salt1, fixed_salt2, fixed_lc, fixed_cc, 0);
    std::vector<uint8_t> c_pkt;
    size_t c_pad = 0;
    const uint8_t up_payload[] = "win-client-to-linux-server";
    wfp::encode_c_cell_into(c_pkt, cli_win.deriv_array, fixed_salt1, k_srv.code_c2s, 11,
                            wfp::flags::PROXY, 5, up_payload, sizeof(up_payload) - 1,
                            wfp::PaddingProfile::Off, wfp::kMaxCell, c_pad);
    auto dec_c = wfp::decode_c_cell_server(c_pkt.data(), c_pkt.size(), cli_win.deriv_array, 777,
                                           srv_lin.service_key, k_srv, fixed_salt1, 0, 11, wfp::kMaxCell);
    CHECK(dec_c.status == wfp::ParseStatus::Ok);
    CHECK(dec_c.ok.deriv_verified && dec_c.ok.sid == 5);
    CHECK(std::memcmp(c_pkt.data() + dec_c.ok.body_offset, up_payload, sizeof(up_payload) - 1) == 0);

    std::vector<uint8_t> s_pkt;
    size_t s_pad = 0;
    const uint8_t dn_payload[] = "linux-server-to-win-client";
    wfp::encode_s_cell_into(s_pkt, cli_lin.deriv_array, fixed_salt1, k_srv, 0, 19,
                            wfp::flags::PROXY, 5, dn_payload, sizeof(dn_payload) - 1,
                            wfp::PaddingProfile::Off, wfp::kMaxCell, s_pad);
    auto dec_s = wfp::decode_s_cell_client(s_pkt.data(), s_pkt.size(), cli_win.deriv_array,
                                           fixed_salt1, k_srv.code_s2c, 19, wfp::kMaxCell);
    CHECK(dec_s.status == wfp::ParseStatus::Ok);
    CHECK(dec_s.ok.af_valid && dec_s.ok.sid == 5);
    CHECK(std::memcmp(s_pkt.data() + dec_s.ok.body_offset, dn_payload, sizeof(dn_payload) - 1) == 0);

    std::cout << "PASS  7. Cross-Platform Win/Linux Config + AddrBlock + Wire Cell Interop\n";
}

void test_sustained_qos_stress() {
    auto handle = wfp::start_sustained_qos_stress(4, wfp::PaddingProfile::Balanced);
    uint64_t prev_tx = 0, prev_rx = 0;
    wfp::SustainedStressStats last{};
    for (int i = 0; i < 6; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        last = handle->poll_stats();
        CHECK(last.snapshot.tx_bytes > prev_tx);
        CHECK(last.snapshot.rx_bytes > prev_rx);
        prev_tx = last.snapshot.tx_bytes;
        prev_rx = last.snapshot.rx_bytes;
    }
    handle->stop();
    CHECK(!handle->is_running());
    CHECK(last.cumulative_gate.passed);
    std::cout << "PASS  8. Sustained Toggleable Stress (1.5s continuous): " << last.cumulative_gate.summary() << "\n";
}

void test_wire_aead_ratchet_replay_and_ssrf() {
    auto srv_key = wfp::ServerKeyConfig::generate();
    auto cli_deriv = wfp::ClientDerivConfig::issue_for(srv_key, 512);

    wfp::Bytes16 s1{}, s2{}, lc{};
    wfp::Bytes32 km{};
    wfp::Bytes8 cc{};
    wfp::csprng_bytes(s1.data(), 16);
    wfp::csprng_bytes(s2.data(), 16);
    wfp::csprng_bytes(lc.data(), 16);
    wfp::csprng_bytes(km.data(), 32);
    wfp::csprng_bytes(cc.data(), 8);

    auto tx_c2s = wfp::derive_directional_keys(cli_deriv.deriv_array, s1, s2, lc, km, cc, true);
    auto rx_c2s = wfp::derive_directional_keys(cli_deriv.deriv_array, s1, s2, lc, km, cc, true);
    auto tx_s2c = wfp::derive_directional_keys(cli_deriv.deriv_array, s1, s2, lc, km, cc, false);
    auto rx_s2c = wfp::derive_directional_keys(cli_deriv.deriv_array, s1, s2, lc, km, cc, false);

    // 1. Wire AEAD tamper rejection on C-Cell and S-Cell
    std::vector<uint8_t> pkt;
    size_t pad_len = 0;
    const uint8_t payload[] = "end-to-end-gcm-authenticated";
    wfp::encode_c_cell_into(pkt, cli_deriv.deriv_array, tx_c2s, 0, 7, wfp::flags::PROXY, 3,
                            payload, sizeof(payload) - 1, wfp::PaddingProfile::Off, wfp::kMaxCell, pad_len);
    std::vector<uint8_t> tampered_ct = pkt;
    tampered_ct[12] ^= 0x01;
    CHECK(wfp::decode_c_cell_server(tampered_ct.data(), tampered_ct.size(), cli_deriv.deriv_array, 512,
                                    srv_key.service_key, rx_c2s, 0, 7, wfp::kMaxCell).status == wfp::ParseStatus::Fail);
    std::vector<uint8_t> tampered_tag = pkt;
    tampered_tag.back() ^= 0x80;
    CHECK(wfp::decode_c_cell_server(tampered_tag.data(), tampered_tag.size(), cli_deriv.deriv_array, 512,
                                    srv_key.service_key, rx_c2s, 0, 7, wfp::kMaxCell).status == wfp::ParseStatus::Fail);
    auto ok_c = wfp::decode_c_cell_server(pkt.data(), pkt.size(), cli_deriv.deriv_array, 512,
                                          srv_key.service_key, rx_c2s, 0, 7, wfp::kMaxCell);
    CHECK(ok_c.status == wfp::ParseStatus::Ok);
    CHECK(std::memcmp(pkt.data() + ok_c.ok.body_offset, payload, sizeof(payload) - 1) == 0);

    std::vector<uint8_t> spkt;
    wfp::encode_s_cell_into(spkt, tx_s2c, 0, 9, wfp::flags::PROXY, 3,
                            payload, sizeof(payload) - 1, wfp::PaddingProfile::Off, wfp::kMaxCell, pad_len);
    std::vector<uint8_t> spkt_bad = spkt;
    spkt_bad.back() ^= 0x04;
    CHECK(wfp::decode_s_cell_client(spkt_bad.data(), spkt_bad.size(), rx_s2c, 0, 9, wfp::kMaxCell).status == wfp::ParseStatus::Fail);
    auto ok_s = wfp::decode_s_cell_client(spkt.data(), spkt.size(), rx_s2c, 0, 9, wfp::kMaxCell);
    CHECK(ok_s.status == wfp::ParseStatus::Ok && ok_s.ok.af_valid);

    // 2. Ratchet key separation: epoch 1 key rejects epoch 0 ciphertext and vice-versa
    wfp::Bytes32 new_km{};
    wfp::csprng_bytes(new_km.data(), 32);
    auto next_tx = wfp::ratchet_directional_keys(tx_c2s, new_km, 1);
    auto next_rx = wfp::ratchet_directional_keys(rx_c2s, new_km, 1);
    std::vector<uint8_t> ep1_pkt;
    wfp::encode_c_cell_into(ep1_pkt, cli_deriv.deriv_array, next_tx, 1, 0, wfp::flags::PROXY, 1,
                            payload, sizeof(payload) - 1, wfp::PaddingProfile::Off, wfp::kMaxCell, pad_len);
    std::vector<uint8_t> ep1_copy = ep1_pkt;
    CHECK(wfp::decode_c_cell_server(ep1_copy.data(), ep1_copy.size(), cli_deriv.deriv_array, 512,
                                    srv_key.service_key, rx_c2s, 1, 0, wfp::kMaxCell).status == wfp::ParseStatus::Fail);
    CHECK(wfp::decode_c_cell_server(ep1_pkt.data(), ep1_pkt.size(), cli_deriv.deriv_array, 512,
                                    srv_key.service_key, next_rx, 1, 0, wfp::kMaxCell).status == wfp::ParseStatus::Ok);

    // 3. Bounded SipHash ReplayCache & authenticated RESUME ticket
    wfp::ReplayCache rc(std::chrono::seconds(660), 4);
    for (int i = 0; i < 10; ++i) {
        wfp::Bytes16 item{};
        wfp::csprng_bytes(item.data(), 16);
        rc.insert(item);
        CHECK(rc.contains(item));
    }
    CHECK(rc.size() <= 4);

    auto ticket = wfp::issue_lc_ticket(srv_key.service_key, 512);
    CHECK(wfp::verify_lc_ticket(ticket, 512, srv_key.service_key));
    CHECK(!wfp::verify_lc_ticket(ticket, 513, srv_key.service_key));
    ticket[15] ^= 0x01;
    CHECK(!wfp::verify_lc_ticket(ticket, 512, srv_key.service_key));

    // 4. Server SSRF private-target blocking
    LocalTcpEcho echo;
    wfp::ServerConfig sc;
    sc.listen_addr = "127.0.0.1:0";
    sc.keys = srv_key;
    sc.keepalive_enabled = false;
    sc.block_private_targets = true;
    auto srv = wfp::start_server(sc);

    wfp::ClientConfig cc_cfg;
    cc_cfg.server_addr = srv->addr();
    cc_cfg.deriv = cli_deriv;
    cc_cfg.keepalive_enabled = false;
    auto conn = wfp::connect_client(cc_cfg);
    bool ssrf_blocked = false;
    try {
        conn.session->open_stream(echo.addr, true, false);
    } catch (...) {
        ssrf_blocked = true;
    }
    CHECK(ssrf_blocked);
    conn.session->close();
    srv->shutdown();
    std::cout << "PASS  9. End-to-End Wire AEAD + Rekey Ratchet + ReplayCache + RESUME Ticket + SSRF Guard\n";
}

} // namespace

int main() {
    std::cout << std::unitbuf;
    try {
        test_nist_aes256_gcm();
        test_deriv_array_verify_and_combine();
        test_socks5_multistream_rekey_direct_version();
        test_three_hop_circuit();
        test_active_probing_and_statistical_dpi();
        test_mandatory_2gbps_qos_gate();
        test_cross_platform_wire_interop();
        test_sustained_qos_stress();
        test_wire_aead_ratchet_replay_and_ssrf();
    } catch (const std::exception& ex) {
        std::cerr << "UNCAUGHT EXCEPTION: " << ex.what() << "\n";
        return 1;
    }
    std::cout << "\nALL C++ WFP TESTS AND MANDATORY QOS GATES PASSED\n";
    return 0;
}
