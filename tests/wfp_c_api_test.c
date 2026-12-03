#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "wfp/wfp_c.h"

#define C_CHECK(cond)                                                                              \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "C ABI CHECK FAILED at %s:%d -> %s (err=%s)\n",                        \
                    __FILE__, __LINE__, #cond, wfp_last_error());                                  \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

#if defined(_WIN32)
typedef SOCKET sock_t;
#define INVALID_SOCK_VAL INVALID_SOCKET
static void close_sock(sock_t s) { closesocket(s); }
static void sleep_ms(int ms) { Sleep((DWORD)ms); }
#else
typedef int sock_t;
#define INVALID_SOCK_VAL (-1)
static void close_sock(sock_t s) { close(s); }
static void sleep_ms(int ms) { usleep((useconds_t)ms * 1000u); }
#endif

int main(void) {
#if defined(_WIN32)
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    printf("Testing WFP C ABI %s (0x%08x)\n", wfp_version(), wfp_abi_version());
    C_CHECK(wfp_abi_version() == WFP_ABI_VERSION);
    C_CHECK(strcmp(wfp_version(), "0.7.0") == 0);

    /* 1. Keygen, DerivArray issue/verify, and JSON save/load */
    wfp_service_key_t srv_key;
    wfp_deriv_array_t cli_deriv;
    C_CHECK(wfp_keygen_server(&srv_key) == WFP_OK);
    C_CHECK(wfp_issue_deriv_array(&srv_key, 42, &cli_deriv) == WFP_OK);
    C_CHECK(wfp_verify_deriv_array(&cli_deriv, &srv_key) == 1);

    wfp_deriv_array_t bad_deriv = cli_deriv;
    bad_deriv.lanes[0] ^= 1ULL;
    C_CHECK(wfp_verify_deriv_array(&bad_deriv, &srv_key) == 0);

    C_CHECK(wfp_save_server_key_file("c_test_srv.json", &srv_key) == WFP_OK);
    C_CHECK(wfp_save_client_deriv_file("c_test_cli.json", &cli_deriv) == WFP_OK);
    wfp_service_key_t srv_key2;
    wfp_deriv_array_t cli_deriv2;
    C_CHECK(wfp_load_server_key_file("c_test_srv.json", &srv_key2) == WFP_OK);
    C_CHECK(wfp_load_client_deriv_file("c_test_cli.json", &cli_deriv2) == WFP_OK);
    C_CHECK(memcmp(srv_key.bytes, srv_key2.bytes, 32) == 0);
    C_CHECK(cli_deriv2.client_id == 42 && memcmp(cli_deriv2.lanes, cli_deriv.lanes, 32) == 0);
    remove("c_test_srv.json");
    remove("c_test_cli.json");
    printf("PASS C-1. Keygen / DerivArray / File IO\n");

    /* 2. Local echo target + Server + Zero-Key Client + SOCKS5 */
    sock_t echo_ls = socket(AF_INET, SOCK_STREAM, 0);
    C_CHECK(echo_ls != INVALID_SOCK_VAL);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    C_CHECK(bind(echo_ls, (struct sockaddr*)&sin, sizeof(sin)) == 0);
    C_CHECK(listen(echo_ls, 4) == 0);
    socklen_t slen = sizeof(sin);
    getsockname(echo_ls, (struct sockaddr*)&sin, &slen);
    uint16_t echo_port = ntohs(sin.sin_port);
    char echo_addr[64];
    snprintf(echo_addr, sizeof(echo_addr), "127.0.0.1:%u", (unsigned)echo_port);

    wfp_server_t* srv = wfp_server_start(
        "127.0.0.1:0", &srv_key, WFP_PADDING_BALANCED, WFP_PROBE_SILENT, NULL, NULL, 0);
    C_CHECK(srv != NULL);
    char srv_addr[128];
    C_CHECK(wfp_server_addr(srv, srv_addr, sizeof(srv_addr)) == WFP_OK);
    C_CHECK(wfp_server_port(srv) > 0);

    wfp_session_t* sess = wfp_client_connect(srv_addr, &cli_deriv, WFP_PADDING_BALANCED, "c-ffi", 5000);
    C_CHECK(sess != NULL);
    C_CHECK(wfp_server_active_sessions(srv) >= 1);

    wfp_socks5_t* s5 = wfp_socks5_start("127.0.0.1:0", sess, 1);
    C_CHECK(s5 != NULL);
    char s5_addr[128];
    C_CHECK(wfp_socks5_addr(s5, s5_addr, sizeof(s5_addr)) == WFP_OK);

    wfp_stream_t* st = wfp_stream_open(sess, echo_addr, 1);
    C_CHECK(st != NULL);
    sock_t acc = accept(echo_ls, NULL, NULL);
    C_CHECK(acc != INVALID_SOCK_VAL);

    const char msg[] = "hello-via-wfp-c-shared-dll";
    C_CHECK(wfp_stream_write(st, (const uint8_t*)msg, sizeof(msg) - 1) == (int32_t)(sizeof(msg) - 1));
    char tmp[64];
    int got = (int)recv(acc, tmp, (int)sizeof(tmp), 0);
    C_CHECK(got == (int)(sizeof(msg) - 1));
    send(acc, tmp, got, 0);

    uint8_t rbuf[64];
    int rn = wfp_stream_read(st, rbuf, sizeof(rbuf));
    C_CHECK(rn == (int)(sizeof(msg) - 1));
    C_CHECK(memcmp(rbuf, msg, sizeof(msg) - 1) == 0);
    close_sock(acc);
    close_sock(echo_ls);
    wfp_stream_shutdown_write(st);
    wfp_stream_close(st);

    wfp_qos_snapshot_t snap;
    C_CHECK(wfp_session_get_metrics(sess, &snap) == WFP_OK);
    C_CHECK(snap.tx_bytes >= sizeof(msg) - 1 && snap.rx_bytes >= sizeof(msg) - 1);
    C_CHECK(wfp_session_rekey(sess) == WFP_OK);

    wfp_socks5_stop(s5);
    wfp_session_close(sess);
    wfp_server_stop(srv);
    printf("PASS C-2. Dynamic DLL Server / Client / Stream / SOCKS5\n");

    /* 3. Mandatory >=2Gbps / <=5% Loss Benchmark via C ABI */
    wfp_bench_result_t bench;
    C_CHECK(wfp_run_qos_benchmark(64ULL * 1024ULL * 1024ULL, 4, WFP_PADDING_BALANCED, &bench) == WFP_OK);
    printf("INFO C-3. Bench Uplink=%.2f Gbps Downlink=%.2f Gbps Loss=%.3f%% Passed=%d\n",
           bench.gate.uplink_gbps, bench.gate.downlink_gbps, bench.gate.packet_loss_pct, bench.gate.passed);
    C_CHECK(bench.gate.passed == 1);

    /* 4. Sustained Stress Start / Poll / Stop via C ABI */
    wfp_stress_t* stress = wfp_stress_start(4, WFP_PADDING_BALANCED);
    C_CHECK(stress != NULL);
    sleep_ms(600);
    wfp_sustained_stats_t sstats;
    C_CHECK(wfp_stress_poll(stress, &sstats) == WFP_OK);
    C_CHECK(sstats.snapshot.tx_bytes > 0 && sstats.snapshot.rx_bytes > 0);
    wfp_stress_stop(stress);
    printf("PASS C-4. Sustained Stress C ABI\n");

    printf("ALL PURE-C DYNAMIC LIBRARY TESTS PASSED\n");
    return 0;
}
