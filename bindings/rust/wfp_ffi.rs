//! Rust FFI bindings for WFP (Weave Flow Protocol) C ABI (`wfp_c.h`).
//! For dynamic linking: pass `-l dylib=wfp` (Windows: `wfp.lib` + `wfp.dll`, Linux: `libwfp.so`).
//! For full static linking: enable feature/cfg `wfp_static` (`-l static=wfp_static` + OS system libs).

#![allow(non_camel_case_types, dead_code)]

use std::ffi::{c_char, c_void};

pub const WFP_ABI_VERSION: u32 = 0x0001_0000;

pub const WFP_PADDING_OFF: i32 = 0;
pub const WFP_PADDING_BULK: i32 = 1;
pub const WFP_PADDING_BALANCED: i32 = 2;
pub const WFP_PADDING_INTERACTIVE: i32 = 3;

pub const WFP_PROBE_SILENT: i32 = 0;
pub const WFP_PROBE_DECOY: i32 = 1;

pub const WFP_OK: i32 = 0;
pub const WFP_ERR_INVALID: i32 = -1;
pub const WFP_ERR_IO: i32 = -2;
pub const WFP_ERR_CRYPTO: i32 = -3;
pub const WFP_ERR_HANDSHAKE: i32 = -4;
pub const WFP_ERR_INTERNAL: i32 = -5;

pub type wfp_server_t = c_void;
pub type wfp_session_t = c_void;
pub type wfp_stream_t = c_void;
pub type wfp_circuit_t = c_void;
pub type wfp_socks5_t = c_void;
pub type wfp_stress_t = c_void;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct wfp_service_key_t {
    pub bytes: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct wfp_deriv_array_t {
    pub client_id: u64,
    pub lanes: [u64; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct wfp_qos_snapshot_t {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_cells: u64,
    pub rx_cells: u64,
    pub dropped_cells: u64,
    pub pad_bytes: u64,
    pub active_streams: u64,
    pub rekey_count: u64,
    pub deriv_ok: u64,
    pub deriv_fail: u64,
    pub server_crypto_ops: u64,
    pub rtt_us: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct wfp_qos_gate_report_t {
    pub uplink_gbps: f64,
    pub downlink_gbps: f64,
    pub packet_loss_pct: f64,
    pub uplink_ok: i32,
    pub downlink_ok: i32,
    pub loss_ok: i32,
    pub passed: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct wfp_bench_result_t {
    pub gate: wfp_qos_gate_report_t,
    pub elapsed_sec: f64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_cells: u64,
    pub rx_cells: u64,
    pub dropped_cells: u64,
    pub deriv_verified: u64,
    pub server_crypto_ops: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct wfp_sustained_stats_t {
    pub elapsed_sec: f64,
    pub inst_uplink_gbps: f64,
    pub inst_downlink_gbps: f64,
    pub snapshot: wfp_qos_snapshot_t,
    pub cumulative_gate: wfp_qos_gate_report_t,
}

#[cfg_attr(not(feature = "wfp_static"), link(name = "wfp"))]
#[cfg_attr(feature = "wfp_static", link(name = "wfp_static", kind = "static"))]
extern "C" {
    pub fn wfp_version() -> *const c_char;
    pub fn wfp_abi_version() -> u32;
    pub fn wfp_last_error() -> *const c_char;

    pub fn wfp_keygen_server(out_key: *mut wfp_service_key_t) -> i32;
    pub fn wfp_issue_deriv_array(
        key: *const wfp_service_key_t,
        client_id: u64,
        out_deriv: *mut wfp_deriv_array_t,
    ) -> i32;
    pub fn wfp_verify_deriv_array(
        deriv: *const wfp_deriv_array_t,
        key: *const wfp_service_key_t,
    ) -> i32;
    pub fn wfp_save_server_key_file(path: *const c_char, key: *const wfp_service_key_t) -> i32;
    pub fn wfp_load_server_key_file(path: *const c_char, out_key: *mut wfp_service_key_t) -> i32;
    pub fn wfp_save_client_deriv_file(path: *const c_char, deriv: *const wfp_deriv_array_t) -> i32;
    pub fn wfp_load_client_deriv_file(path: *const c_char, out_deriv: *mut wfp_deriv_array_t) -> i32;

    pub fn wfp_server_start(
        listen_addr: *const c_char,
        key: *const wfp_service_key_t,
        padding_profile: i32,
        probe_mode: i32,
        decoy_addr: *const c_char,
        exit_addr: *const c_char,
        circuit_only: i32,
    ) -> *mut wfp_server_t;
    pub fn wfp_server_addr(srv: *const wfp_server_t, buf: *mut c_char, buf_cap: usize) -> i32;
    pub fn wfp_server_port(srv: *const wfp_server_t) -> u16;
    pub fn wfp_server_active_sessions(srv: *const wfp_server_t) -> usize;
    pub fn wfp_server_stop(srv: *mut wfp_server_t);

    pub fn wfp_client_connect(
        server_addr: *const c_char,
        deriv: *const wfp_deriv_array_t,
        padding_profile: i32,
        title: *const c_char,
        timeout_ms: i32,
    ) -> *mut wfp_session_t;
    pub fn wfp_session_get_metrics(sess: *const wfp_session_t, out_snap: *mut wfp_qos_snapshot_t) -> i32;
    pub fn wfp_session_rekey(sess: *mut wfp_session_t) -> i32;
    pub fn wfp_session_close(sess: *mut wfp_session_t);

    pub fn wfp_stream_open(
        sess: *mut wfp_session_t,
        target_host_port: *const c_char,
        proxy_flag: i32,
    ) -> *mut wfp_stream_t;
    pub fn wfp_stream_write(stream: *mut wfp_stream_t, data: *const u8, len: usize) -> i32;
    pub fn wfp_stream_read(stream: *mut wfp_stream_t, dst: *mut u8, cap: usize) -> i32;
    pub fn wfp_stream_shutdown_write(stream: *mut wfp_stream_t);
    pub fn wfp_stream_close(stream: *mut wfp_stream_t);

    pub fn wfp_circuit_connect(
        guard_addr: *const c_char,
        middle_addr: *const c_char,
        exit_addr: *const c_char,
        deriv: *const wfp_deriv_array_t,
        padding_profile: i32,
        title: *const c_char,
        timeout_ms: i32,
    ) -> *mut wfp_circuit_t;
    pub fn wfp_circuit_exit_session(circuit: *mut wfp_circuit_t) -> *mut wfp_session_t;
    pub fn wfp_circuit_close(circuit: *mut wfp_circuit_t);

    pub fn wfp_socks5_start(
        listen_addr: *const c_char,
        sess: *mut wfp_session_t,
        proxy_flag: i32,
    ) -> *mut wfp_socks5_t;
    pub fn wfp_socks5_addr(s5: *const wfp_socks5_t, buf: *mut c_char, buf_cap: usize) -> i32;
    pub fn wfp_socks5_stop(s5: *mut wfp_socks5_t);

    pub fn wfp_run_qos_benchmark(
        bytes_per_dir: u64,
        parallel_streams: usize,
        padding_profile: i32,
        out_res: *mut wfp_bench_result_t,
    ) -> i32;
    pub fn wfp_stress_start(parallel_streams: usize, padding_profile: i32) -> *mut wfp_stress_t;
    pub fn wfp_stress_poll(stress: *mut wfp_stress_t, out_stats: *mut wfp_sustained_stats_t) -> i32;
    pub fn wfp_stress_stop(stress: *mut wfp_stress_t);
}
