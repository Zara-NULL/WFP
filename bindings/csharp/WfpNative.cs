using System;
using System.Runtime.InteropServices;

namespace Wfp.Native
{
    [StructLayout(LayoutKind.Sequential)]
    public struct WfpServiceKey
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] Bytes;

        public static WfpServiceKey Create()
        {
            return new WfpServiceKey { Bytes = new byte[32] };
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WfpDerivArray
    {
        public ulong ClientId;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4)]
        public ulong[] Lanes;

        public static WfpDerivArray Create()
        {
            return new WfpDerivArray { Lanes = new ulong[4] };
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WfpQosSnapshot
    {
        public ulong TxBytes;
        public ulong RxBytes;
        public ulong TxCells;
        public ulong RxCells;
        public ulong DroppedCells;
        public ulong PadBytes;
        public ulong ActiveStreams;
        public ulong RekeyCount;
        public ulong DerivOk;
        public ulong DerivFail;
        public ulong ServerCryptoOps;
        public ulong RttUs;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WfpQosGateReport
    {
        public double UplinkGbps;
        public double DownlinkGbps;
        public double PacketLossPct;
        public int UplinkOk;
        public int DownlinkOk;
        public int LossOk;
        public int Passed;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WfpBenchResult
    {
        public WfpQosGateReport Gate;
        public double ElapsedSec;
        public ulong TxBytes;
        public ulong RxBytes;
        public ulong TxCells;
        public ulong RxCells;
        public ulong DroppedCells;
        public ulong DerivVerified;
        public ulong ServerCryptoOps;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WfpSustainedStats
    {
        public double ElapsedSec;
        public double InstUplinkGbps;
        public double InstDownlinkGbps;
        public WfpQosSnapshot Snapshot;
        public WfpQosGateReport CumulativeGate;
    }

    public static class WfpNative
    {
        private const string LibName = "wfp";

        public const int PADDING_OFF = 0;
        public const int PADDING_BULK = 1;
        public const int PADDING_BALANCED = 2;
        public const int PADDING_INTERACTIVE = 3;

        public const int PROBE_SILENT = 0;
        public const int PROBE_DECOY = 1;

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr wfp_version();

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern uint wfp_abi_version();

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr wfp_last_error();

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int wfp_keygen_server(ref WfpServiceKey outKey);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int wfp_issue_deriv_array(ref WfpServiceKey key, ulong clientId, ref WfpDerivArray outDeriv);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int wfp_verify_deriv_array(ref WfpDerivArray deriv, ref WfpServiceKey key);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int wfp_save_server_key_file(string path, ref WfpServiceKey key);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int wfp_load_server_key_file(string path, ref WfpServiceKey outKey);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int wfp_save_client_deriv_file(string path, ref WfpDerivArray deriv);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int wfp_load_client_deriv_file(string path, ref WfpDerivArray outDeriv);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern IntPtr wfp_server_start(
            string listenAddr,
            ref WfpServiceKey key,
            int paddingProfile,
            int probeMode,
            string decoyAddr,
            string exitAddr,
            int circuitOnly);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int wfp_server_addr(IntPtr srv, byte[] buf, UIntPtr bufCap);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern ushort wfp_server_port(IntPtr srv);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern UIntPtr wfp_server_active_sessions(IntPtr srv);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void wfp_server_stop(IntPtr srv);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern IntPtr wfp_client_connect(
            string serverAddr,
            ref WfpDerivArray deriv,
            int paddingProfile,
            string title,
            int timeoutMs);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int wfp_session_get_metrics(IntPtr sess, out WfpQosSnapshot outSnap);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int wfp_session_rekey(IntPtr sess);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void wfp_session_close(IntPtr sess);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern IntPtr wfp_stream_open(IntPtr sess, string targetHostPort, int proxyFlag);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int wfp_stream_write(IntPtr stream, byte[] data, UIntPtr len);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int wfp_stream_read(IntPtr stream, byte[] dst, UIntPtr cap);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void wfp_stream_shutdown_write(IntPtr stream);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void wfp_stream_close(IntPtr stream);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern IntPtr wfp_circuit_connect(
            string guardAddr,
            string middleAddr,
            string exitAddr,
            ref WfpDerivArray deriv,
            int paddingProfile,
            string title,
            int timeoutMs);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr wfp_circuit_exit_session(IntPtr circuit);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void wfp_circuit_close(IntPtr circuit);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern IntPtr wfp_socks5_start(string listenAddr, IntPtr sess, int proxyFlag);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int wfp_socks5_addr(IntPtr s5, byte[] buf, UIntPtr bufCap);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void wfp_socks5_stop(IntPtr s5);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int wfp_run_qos_benchmark(ulong bytesPerDir, UIntPtr parallelStreams, int paddingProfile, out WfpBenchResult outRes);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr wfp_stress_start(UIntPtr parallelStreams, int paddingProfile);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int wfp_stress_poll(IntPtr stress, out WfpSustainedStats outStats);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void wfp_stress_stop(IntPtr stress);

        public static string GetVersion()
        {
            return Marshal.PtrToStringAnsi(wfp_version()) ?? "";
        }

        public static string GetLastError()
        {
            return Marshal.PtrToStringAnsi(wfp_last_error()) ?? "";
        }
    }
}
