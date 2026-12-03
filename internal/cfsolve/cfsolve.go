// Package cfsolve provides CGO bindings to the cfsolve Rust VM library.
//
// Architecture (per Go 1.27 + Rust FFI Optimization Guidelines):
//
//      Go Application
//           |
//      Public Go API (this package)
//           |
//      Go FFI Wrapper (cfsolve.go)
//           |
//          cgo
//           |
//      C-Compatible ABI (cfsolve_vm.h)
//           |
//      Rust Static Library (.a)
//
// FFI design:
//   - Single coarse-grained call (batch all operations in one FFI crossing)
//   - Integer error codes translated to Go errors
//   - Rust-allocated output freed explicitly via cfsolve_free
//   - catch_unwind on the Rust side for panic safety
//   - Go wrapper hides all cgo types from consumers
//
// To rebuild after a cfsolve update:
//
//      python3 scripts/prune_cfsolve.py --commit <latest>
//
//go:build cfsolve-pruned

package cfsolve

/*
#cgo CFLAGS: -I${SRCDIR}/../../cfsolve-vm
#cgo LDFLAGS: -L${SRCDIR}/../../cfsolve-vm -lcfsolve_vm -lm -ldl -lpthread

#include <stdlib.h>

// Declare the FFI functions directly to avoid header parsing issues.
extern const char* cfsolve_analyze(const char* orch_js, const char* page_url, const char* initial_program, int* error_code);
extern const char* cfsolve_encode(const char* orch_js, const char* page_url, int* error_code);
extern const char* cfsolve_encode_with_params(const char* alphabet, const char* modulus_hex, const char* secret_hex, const char* orch_js, const char* page_url, int* error_code);
extern void cfsolve_free(char* ptr);
*/
import "C"

import (
        "encoding/json"
        "fmt"
        "unsafe"
)

// Error codes matching the C ABI.
const (
        errOK            = 0
        errInvalidInput  = 1
        errDeobfuscation = 2
        errParse         = 3
        errVMNotFound    = 4
        errInternal      = 5
)

// AnalysisResult holds the output of cfsolve_analyze.
type AnalysisResult struct {
        Deobfuscated   bool            `json:"deobfuscated"`
        VMFound        bool            `json:"vm_found"`
        InitialProgram string          `json:"initial_program"`
        RunnerName     string          `json:"runner_name"`
        EncoderName    string          `json:"encoder_name"`
        Alphabet       string          `json:"alphabet"`
        Modulus        string          `json:"modulus"`
        Secret         string          `json:"secret"`
        PostURL        string          `json:"post_url"`
        CfChl          string          `json:"cf_chl"`
        Options        json.RawMessage `json:"options"`
        Window         json.RawMessage `json:"window"`
        Built          json.RawMessage `json:"built"`
        PayloadFields  json.RawMessage `json:"payload_fields"`
        Error          string          `json:"error"`
}

// Analyze calls cfsolve's VM analysis on the orchestrator source.
//
// Single coarse-grained FFI call: deobfuscate, extract VM, disassemble,
// read installed options, extract payload fields — all in one call.
//
// The orchestrator JS (~600KB) is passed as a null-terminated C string.
// For one-shot execution, this copy is acceptable per the FFI guidelines
// (Section 7.5: "Keep the API Simple").
func Analyze(orchestratorJS string, pageURL string, initialProgram string) (*AnalysisResult, error) {
        if len(orchestratorJS) == 0 {
                return nil, fmt.Errorf("cfsolve: orchestrator JS is empty")
        }

        // Allocate C strings (one-shot, acceptable copy per guidelines).
        cOrch := C.CString(orchestratorJS)
        defer C.free(unsafe.Pointer(cOrch))

        var cPageURL *C.char
        if pageURL != "" {
                cPageURL = C.CString(pageURL)
                defer C.free(unsafe.Pointer(cPageURL))
        }

        var cInitProg *C.char
        if initialProgram != "" {
                cInitProg = C.CString(initialProgram)
                defer C.free(unsafe.Pointer(cInitProg))
        }

        // Error code output.
        var errCode C.int

        // Single FFI crossing: all work happens inside Rust.
        resultPtr := C.cfsolve_analyze(cOrch, cPageURL, cInitProg, &errCode)

        // Translate integer error code to Go error.
        if errCode != errOK {
                return nil, translateError(int(errCode))
        }

        if resultPtr == nil {
                return nil, fmt.Errorf("cfsolve: internal error (null output)")
        }
        // Free the Rust-allocated string after copying to Go.
        defer C.cfsolve_free((*C.char)(unsafe.Pointer(resultPtr)))

        // Convert C string to Go string.
        resultJSON := C.GoString(resultPtr)

        var result AnalysisResult
        if err := json.Unmarshal([]byte(resultJSON), &result); err != nil {
                return nil, fmt.Errorf("cfsolve: parsing result: %w", err)
        }

        return &result, nil
}

// Encode calls cfsolve's full VM pipeline to produce the encoded orchestrator
// payload. This runs PreparedSession (InitialRequest, encoder extraction,
// installed::read, codec construction), evaluates the payload template,
// creates a session encoder with a fresh random seed, and returns the
// encoded payload string ready to POST.
//
// The input must be the deobfuscated orchestrator JavaScript.
func Encode(orchestratorJS string, pageURL string) (string, error) {
        if len(orchestratorJS) == 0 {
                return "", fmt.Errorf("cfsolve: orchestrator JS is empty")
        }

        cOrch := C.CString(orchestratorJS)
        defer C.free(unsafe.Pointer(cOrch))

        var cPageURL *C.char
        if pageURL != "" {
                cPageURL = C.CString(pageURL)
                defer C.free(unsafe.Pointer(cPageURL))
        }

        var errCode C.int
        resultPtr := C.cfsolve_encode(cOrch, cPageURL, &errCode)

        if errCode != errOK {
                return "", translateError(int(errCode))
        }

        if resultPtr == nil {
                return "", fmt.Errorf("cfsolve: internal error (null output)")
        }

        defer C.cfsolve_free((*C.char)(unsafe.Pointer(resultPtr)))
        return C.GoString(resultPtr), nil
}

// EncodeWithParams encodes a payload using cfsolve's codec with externally-
// provided encoding parameters and the raw orchestrator JS. The FFI
// deobfuscates the JS, extracts ScriptState, builds the payload template,
// adds send-time fields, and encodes using the Rust codec.
//
// Parameters:
//   - alphabet: the 64-character encoding alphabet
//   - modulusHex: the RSA modulus as a hex string
//   - secretHex: the 16-byte secret as a hex string (32 hex chars)
//   - orchestratorJS: the raw orchestrator JavaScript source
//   - pageURL: the page URL (used for URL resolution)
func EncodeWithParams(alphabet, modulusHex, secretHex, orchestratorJS, pageURL string) (string, error) {
        if len(alphabet) == 0 || len(modulusHex) == 0 || len(secretHex) == 0 || len(orchestratorJS) == 0 {
                return "", fmt.Errorf("cfsolve: all parameters are required")
        }

        cAlphabet := C.CString(alphabet)
        defer C.free(unsafe.Pointer(cAlphabet))
        cModulus := C.CString(modulusHex)
        defer C.free(unsafe.Pointer(cModulus))
        cSecret := C.CString(secretHex)
        defer C.free(unsafe.Pointer(cSecret))
        cOrch := C.CString(orchestratorJS)
        defer C.free(unsafe.Pointer(cOrch))

        var cPageURL *C.char
        if pageURL != "" {
                cPageURL = C.CString(pageURL)
                defer C.free(unsafe.Pointer(cPageURL))
        }

        var errCode C.int
        resultPtr := C.cfsolve_encode_with_params(cAlphabet, cModulus, cSecret, cOrch, cPageURL, &errCode)

        if errCode != errOK {
                return "", translateError(int(errCode))
        }

        if resultPtr == nil {
                return "", fmt.Errorf("cfsolve: internal error (null output)")
        }

        defer C.cfsolve_free((*C.char)(unsafe.Pointer(resultPtr)))
        return C.GoString(resultPtr), nil
}

// translateError converts a C ABI error code to a Go error.
func translateError(code int) error {
        switch code {
        case errInvalidInput:
                return fmt.Errorf("cfsolve: invalid input")
        case errDeobfuscation:
                return fmt.Errorf("cfsolve: deobfuscation failed")
        case errParse:
                return fmt.Errorf("cfsolve: parse failed")
        case errVMNotFound:
                return fmt.Errorf("cfsolve: VM not found in script")
        case errInternal:
                return fmt.Errorf("cfsolve: internal error (panic)")
        default:
                return fmt.Errorf("cfsolve: unknown error code %d", code)
        }
}

// HasInstalledOptions reports whether the analysis found VM-installed options.
func (r *AnalysisResult) HasInstalledOptions() bool {
        return r.Options != nil && string(r.Options) != "null"
}

// HasWindowGlobals reports whether the analysis found VM-installed window globals.
func (r *AnalysisResult) HasWindowGlobals() bool {
        return r.Window != nil && string(r.Window) != "null"
}

// HasBuiltGlobals reports whether the analysis found VM-built function globals.
func (r *AnalysisResult) HasBuiltGlobals() bool {
        return r.Built != nil && string(r.Built) != "null"
}

// HasPayloadFields reports whether the analysis found payload template fields.
func (r *AnalysisResult) HasPayloadFields() bool {
        return r.PayloadFields != nil && string(r.PayloadFields) != "null"
}
