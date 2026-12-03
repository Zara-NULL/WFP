#include <stdio.h>
#include <string.h>
#include "wfp/wfp_c.h"

int main(void) {
    wfp_service_key_t key;
    wfp_deriv_array_t deriv;
    wfp_bench_result_t bench;

    printf("WFP C ABI v0x%08x (lib %s)\n", wfp_abi_version(), wfp_version());
    if (wfp_keygen_server(&key) != WFP_OK) {
        fprintf(stderr, "keygen failed: %s\n", wfp_last_error());
        return 1;
    }
    if (wfp_issue_deriv_array(&key, 1, &deriv) != WFP_OK) {
        fprintf(stderr, "issue deriv failed: %s\n", wfp_last_error());
        return 1;
    }
    if (wfp_verify_deriv_array(&deriv, &key) != 1) {
        fprintf(stderr, "verify failed\n");
        return 1;
    }
    if (wfp_run_qos_benchmark(64ULL * 1024ULL * 1024ULL, 4, WFP_PADDING_BALANCED, &bench) != WFP_OK) {
        fprintf(stderr, "bench failed: %s\n", wfp_last_error());
        return 1;
    }
    printf("Uplink=%.2f Gbps | Downlink=%.2f Gbps | Loss=%.3f%% | Gate=%s\n",
           bench.gate.uplink_gbps, bench.gate.downlink_gbps, bench.gate.packet_loss_pct,
           bench.gate.passed ? "PASS" : "FAIL");
    return bench.gate.passed ? 0 : 2;
}
