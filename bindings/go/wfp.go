// Go cgo bindings for WFP (Weave Flow Protocol) C ABI (`wfp_c.h`).
// Build with dynamic dist:
//   CGO_CFLAGS="-Idist/dynamic/include" CGO_LDFLAGS="-Ldist/dynamic/lib/<platform> -lwfp"
// Or full static dist (add -tags wfp_static):
//   CGO_CFLAGS="-Idist/static/include" CGO_LDFLAGS="-Ldist/static/lib/<platform> -lwfp_static -lstdc++ -lpthread" (Linux)

package wfp

/*
#include <stdlib.h>
#include "wfp/wfp_c.h"
*/
import "C"
import (
	"errors"
	"unsafe"
)

const (
	PaddingOff         int32 = C.WFP_PADDING_OFF
	PaddingBulk        int32 = C.WFP_PADDING_BULK
	PaddingBalanced    int32 = C.WFP_PADDING_BALANCED
	PaddingInteractive int32 = C.WFP_PADDING_INTERACTIVE

	ProbeSilent int32 = C.WFP_PROBE_SILENT
	ProbeDecoy  int32 = C.WFP_PROBE_DECOY
)

type ServiceKey = C.wfp_service_key_t
type DerivArray = C.wfp_deriv_array_t
type BenchResult = C.wfp_bench_result_t
type QosSnapshot = C.wfp_qos_snapshot_t

type Server struct{ ptr *C.wfp_server_t }
type Session struct{ ptr *C.wfp_session_t }
type Stream struct{ ptr *C.wfp_stream_t }

func Version() string { return C.GoString(C.wfp_version()) }
func LastError() string { return C.GoString(C.wfp_last_error()) }

func KeygenServer() (ServiceKey, error) {
	var k ServiceKey
	if C.wfp_keygen_server(&k) != C.WFP_OK {
		return k, errors.New(LastError())
	}
	return k, nil
}

func IssueDerivArray(key ServiceKey, clientID uint64) (DerivArray, error) {
	var d DerivArray
	if C.wfp_issue_deriv_array(&key, C.uint64_t(clientID), &d) != C.WFP_OK {
		return d, errors.New(LastError())
	}
	return d, nil
}

func VerifyDerivArray(deriv DerivArray, key ServiceKey) bool {
	return C.wfp_verify_deriv_array(&deriv, &key) == 1
}

func StartServer(listenAddr string, key ServiceKey, padding int32) (*Server, error) {
	cAddr := C.CString(listenAddr)
	defer C.free(unsafe.Pointer(cAddr))
	p := C.wfp_server_start(cAddr, &key, C.int32_t(padding), C.WFP_PROBE_SILENT, nil, nil, 0)
	if p == nil {
		return nil, errors.New(LastError())
	}
	return &Server{ptr: p}, nil
}

func (s *Server) Addr() string {
	var buf [128]C.char
	C.wfp_server_addr(s.ptr, &buf[0], C.size_t(len(buf)))
	return C.GoString(&buf[0])
}

func (s *Server) Stop() {
	if s.ptr != nil {
		C.wfp_server_stop(s.ptr)
		s.ptr = nil
	}
}

func ConnectClient(serverAddr string, deriv DerivArray, padding int32, title string, timeoutMs int32) (*Session, error) {
	cAddr := C.CString(serverAddr)
	cTitle := C.CString(title)
	defer C.free(unsafe.Pointer(cAddr))
	defer C.free(unsafe.Pointer(cTitle))
	p := C.wfp_client_connect(cAddr, &deriv, C.int32_t(padding), cTitle, C.int32_t(timeoutMs))
	if p == nil {
		return nil, errors.New(LastError())
	}
	return &Session{ptr: p}, nil
}

func (s *Session) OpenStream(target string, proxy bool) (*Stream, error) {
	cTgt := C.CString(target)
	defer C.free(unsafe.Pointer(cTgt))
	var pf C.int32_t
	if proxy {
		pf = 1
	}
	p := C.wfp_stream_open(s.ptr, cTgt, pf)
	if p == nil {
		return nil, errors.New(LastError())
	}
	return &Stream{ptr: p}, nil
}

func (s *Session) Close() {
	if s.ptr != nil {
		C.wfp_session_close(s.ptr)
		s.ptr = nil
	}
}

func (st *Stream) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	n := C.wfp_stream_write(st.ptr, (*C.uint8_t)(unsafe.Pointer(&data[0])), C.size_t(len(data)))
	if n < 0 {
		return 0, errors.New(LastError())
	}
	return int(n), nil
}

func (st *Stream) Read(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	n := C.wfp_stream_read(st.ptr, (*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n < 0 {
		return 0, errors.New(LastError())
	}
	return int(n), nil
}

func (st *Stream) Close() {
	if st.ptr != nil {
		C.wfp_stream_close(st.ptr)
		st.ptr = nil
	}
}

func RunQosBenchmark(bytesPerDir uint64, streams uint, padding int32) (BenchResult, error) {
	var res BenchResult
	if C.wfp_run_qos_benchmark(C.uint64_t(bytesPerDir), C.size_t(streams), C.int32_t(padding), &res) != C.WFP_OK {
		return res, errors.New(LastError())
	}
	return res, nil
}
