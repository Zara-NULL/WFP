package wfp.ffi;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.GroupLayout;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;

/**
 * Java 22+ Foreign Function & Memory (FFM) API bindings for WFP shared library (`wfp.dll` / `libwfp.so`).
 * Compile & run with: javac WfpNative.java && java --enable-native-access=ALL-UNNAMED wfp.ffi.WfpNative
 */
public final class WfpNative {
    public static final int PADDING_OFF = 0;
    public static final int PADDING_BULK = 1;
    public static final int PADDING_BALANCED = 2;
    public static final int PADDING_INTERACTIVE = 3;

    public static final int PROBE_SILENT = 0;
    public static final int PROBE_DECOY = 1;

    public static final GroupLayout SERVICE_KEY_LAYOUT = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(32, ValueLayout.JAVA_BYTE).withName("bytes")
    );

    public static final GroupLayout DERIV_ARRAY_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_LONG.withName("client_id"),
        MemoryLayout.sequenceLayout(4, ValueLayout.JAVA_LONG).withName("lanes")
    );

    public static final GroupLayout QOS_GATE_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_DOUBLE.withName("uplink_gbps"),
        ValueLayout.JAVA_DOUBLE.withName("downlink_gbps"),
        ValueLayout.JAVA_DOUBLE.withName("packet_loss_pct"),
        ValueLayout.JAVA_INT.withName("uplink_ok"),
        ValueLayout.JAVA_INT.withName("downlink_ok"),
        ValueLayout.JAVA_INT.withName("loss_ok"),
        ValueLayout.JAVA_INT.withName("passed")
    );

    public static final GroupLayout BENCH_RESULT_LAYOUT = MemoryLayout.structLayout(
        QOS_GATE_LAYOUT.withName("gate"),
        ValueLayout.JAVA_DOUBLE.withName("elapsed_sec"),
        ValueLayout.JAVA_LONG.withName("tx_bytes"),
        ValueLayout.JAVA_LONG.withName("rx_bytes"),
        ValueLayout.JAVA_LONG.withName("tx_cells"),
        ValueLayout.JAVA_LONG.withName("rx_cells"),
        ValueLayout.JAVA_LONG.withName("dropped_cells"),
        ValueLayout.JAVA_LONG.withName("deriv_verified"),
        ValueLayout.JAVA_LONG.withName("server_crypto_ops")
    );

    private final SymbolLookup lookup;
    private final Linker linker = Linker.nativeLinker();

    public final MethodHandle wfp_version;
    public final MethodHandle wfp_abi_version;
    public final MethodHandle wfp_last_error;
    public final MethodHandle wfp_keygen_server;
    public final MethodHandle wfp_issue_deriv_array;
    public final MethodHandle wfp_verify_deriv_array;
    public final MethodHandle wfp_server_start;
    public final MethodHandle wfp_server_addr;
    public final MethodHandle wfp_server_stop;
    public final MethodHandle wfp_client_connect;
    public final MethodHandle wfp_session_close;
    public final MethodHandle wfp_run_qos_benchmark;

    public WfpNative(Path libraryPath, Arena arena) {
        this.lookup = SymbolLookup.libraryLookup(libraryPath, arena);
        this.wfp_version = downcall("wfp_version", FunctionDescriptor.of(ValueLayout.ADDRESS));
        this.wfp_abi_version = downcall("wfp_abi_version", FunctionDescriptor.of(ValueLayout.JAVA_INT));
        this.wfp_last_error = downcall("wfp_last_error", FunctionDescriptor.of(ValueLayout.ADDRESS));
        this.wfp_keygen_server = downcall("wfp_keygen_server", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        this.wfp_issue_deriv_array = downcall("wfp_issue_deriv_array",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
        this.wfp_verify_deriv_array = downcall("wfp_verify_deriv_array",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
        this.wfp_server_start = downcall("wfp_server_start",
            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
        this.wfp_server_addr = downcall("wfp_server_addr",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));
        this.wfp_server_stop = downcall("wfp_server_stop", FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
        this.wfp_client_connect = downcall("wfp_client_connect",
            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
        this.wfp_session_close = downcall("wfp_session_close", FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
        this.wfp_run_qos_benchmark = downcall("wfp_run_qos_benchmark",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
    }

    private MethodHandle downcall(String name, FunctionDescriptor desc) {
        MemorySegment sym = lookup.find(name).orElseThrow(() -> new UnsatisfiedLinkError("Missing symbol: " + name));
        return linker.downcallHandle(sym, desc);
    }

    public static void main(String[] args) throws Throwable {
        String libFile = System.getProperty("os.name").toLowerCase().contains("win") ? "wfp.dll" : "libwfp.so";
        Path path = args.length > 0 ? Path.of(args[0]) : Path.of(libFile);
        try (Arena arena = Arena.ofConfined()) {
            WfpNative wfp = new WfpNative(path, arena);
            MemorySegment key = arena.allocate(SERVICE_KEY_LAYOUT);
            MemorySegment deriv = arena.allocate(DERIV_ARRAY_LAYOUT);
            int rc1 = (int) wfp.wfp_keygen_server.invoke(key);
            int rc2 = (int) wfp.wfp_issue_deriv_array.invoke(key, 1L, deriv);
            int ok = (int) wfp.wfp_verify_deriv_array.invoke(deriv, key);
            System.out.printf("WFP Java FFM: keygen=%d issue=%d verify=%d%n", rc1, rc2, ok);
        }
    }
}
