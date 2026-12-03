// Package cfsolvefull provides CGO bindings to the full cfsolve Rust library.
//
// Unlike the pruned cfsolve package (which only does VM analysis), this
// package wraps the complete cfsolve solver — including HTTP, TLS, cookies,
// deobfuscation, VM execution, payload encoding, and challenge clearing.
//
// The Go side passes a URL + fingerprint JSON, and cfsolve handles the entire
// solving flow internally using its own tokio runtime and HTTP stack.
//
// To rebuild after a cfsolve update:
//
//      python3 scripts/build_cfsolve_full.py --commit <latest>
//
//go:build cfsolve

package cfsolvefull

/*
#cgo CFLAGS: -I${SRCDIR}/../../cfsolve-vm-full
#cgo LDFLAGS: -L${SRCDIR}/../../cfsolve-vm-full -lcfsolve_full -lm -ldl -lpthread -lstdc++

#include <stdlib.h>

extern const char* cfsolve_solve(const char* page_url, const char* fingerprint_path, const char* proxy, const char* trusted_root_pem, int* error_code);
extern const char* cfsolve_solve_turnstile(const char* page_url, const char* fingerprint_path, const char* sitekey, const char* action, const char* cdata, const char* proxy, const char* trusted_root_pem, int blank_page, int* error_code);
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
        errOK           = 0
        errInvalidInput = 1
        errNetwork      = 2
        errChallenged   = 3
        errConfig       = 4
        errInternal     = 5
)

// SolveResult holds the output of a cfsolve solve.
type SolveResult struct {
        Kind    string   `json:"kind"`     // "token", "cleared", or "error"
        Value   string   `json:"value"`    // token or cf_clearance value
        Cookies []string `json:"cookies"`  // "name=value" strings (for "cleared")
        PageURL string   `json:"page_url"` // the protected page URL (for "cleared")
        Error   string   `json:"error"`    // error message (for "error")
}

// IsToken reports whether the solve produced a Turnstile token.
func (r *SolveResult) IsToken() bool { return r.Kind == "token" }

// IsCleared reports whether the solve cleared a challenge page.
func (r *SolveResult) IsCleared() bool { return r.Kind == "cleared" }

// IsError reports whether the solve failed.
func (r *SolveResult) IsError() bool { return r.Kind == "error" }

// SolveOptions controls how cfsolve connects to the network.
type SolveOptions struct {
        Proxy          string // optional proxy URL
        TrustedRootPEM string // optional PEM certificate to trust
}

// Solve navigates to pageURL and solves whatever is there — a Cloudflare
// challenge page or a Turnstile widget. The fingerprintPath must point to
// a valid cfsolve fingerprint JSON file (same format as the --fingerprint
// file). cfsolve loads the fingerprint and its named answer files from
// this path.
//
// This is a single coarse-grained FFI call: cfsolve handles all HTTP,
// deobfuscation, VM execution, and payload encoding internally.
func Solve(pageURL, fingerprintPath string, opts SolveOptions) (*SolveResult, error) {
        if len(pageURL) == 0 {
                return nil, fmt.Errorf("cfsolvefull: page URL is empty")
        }
        if len(fingerprintPath) == 0 {
                return nil, fmt.Errorf("cfsolvefull: fingerprint path is empty")
        }

        cURL := C.CString(pageURL)
        defer C.free(unsafe.Pointer(cURL))
        cFP := C.CString(fingerprintPath)
        defer C.free(unsafe.Pointer(cFP))

        var cProxy *C.char
        if opts.Proxy != "" {
                cProxy = C.CString(opts.Proxy)
                defer C.free(unsafe.Pointer(cProxy))
        }

        var cPEM *C.char
        if opts.TrustedRootPEM != "" {
                cPEM = C.CString(opts.TrustedRootPEM)
                defer C.free(unsafe.Pointer(cPEM))
        }

        var errCode C.int
        resultPtr := C.cfsolve_solve(cURL, cFP, cProxy, cPEM, &errCode)

        if errCode != errOK {
                return nil, translateError(int(errCode))
        }
        if resultPtr == nil {
                return nil, fmt.Errorf("cfsolvefull: internal error (null output)")
        }

        defer C.cfsolve_free((*C.char)(unsafe.Pointer(resultPtr)))
        resultJSON := C.GoString(resultPtr)

        var result SolveResult
        if err := json.Unmarshal([]byte(resultJSON), &result); err != nil {
                return nil, fmt.Errorf("cfsolvefull: parsing result: %w", err)
        }
        return &result, nil
}

// SolveTurnstile solves a specific Turnstile widget at pageURL.
//
// If sitekey is empty, solves the page's first .cf-turnstile container.
// If blankPage is true, renders the widget on a blank page (for --blank-page mode).
func SolveTurnstile(pageURL, fingerprintPath, sitekey, action, cdata string, blankPage bool, opts SolveOptions) (*SolveResult, error) {
        if len(pageURL) == 0 {
                return nil, fmt.Errorf("cfsolvefull: page URL is empty")
        }
        if len(fingerprintPath) == 0 {
                return nil, fmt.Errorf("cfsolvefull: fingerprint path is empty")
        }

        cURL := C.CString(pageURL)
        defer C.free(unsafe.Pointer(cURL))
        cFP := C.CString(fingerprintPath)
        defer C.free(unsafe.Pointer(cFP))

        var cSitekey, cAction, cData *C.char
        if sitekey != "" {
                cSitekey = C.CString(sitekey)
                defer C.free(unsafe.Pointer(cSitekey))
        }
        if action != "" {
                cAction = C.CString(action)
                defer C.free(unsafe.Pointer(cAction))
        }
        if cdata != "" {
                cData = C.CString(cdata)
                defer C.free(unsafe.Pointer(cData))
        }

        var cProxy *C.char
        if opts.Proxy != "" {
                cProxy = C.CString(opts.Proxy)
                defer C.free(unsafe.Pointer(cProxy))
        }

        var cPEM *C.char
        if opts.TrustedRootPEM != "" {
                cPEM = C.CString(opts.TrustedRootPEM)
                defer C.free(unsafe.Pointer(cPEM))
        }

        blank := 0
        if blankPage {
                blank = 1
        }

        var errCode C.int
        resultPtr := C.cfsolve_solve_turnstile(cURL, cFP, cSitekey, cAction, cData, cProxy, cPEM, C.int(blank), &errCode)

        if errCode != errOK {
                return nil, translateError(int(errCode))
        }
        if resultPtr == nil {
                return nil, fmt.Errorf("cfsolvefull: internal error (null output)")
        }

        defer C.cfsolve_free((*C.char)(unsafe.Pointer(resultPtr)))
        resultJSON := C.GoString(resultPtr)

        var result SolveResult
        if err := json.Unmarshal([]byte(resultJSON), &result); err != nil {
                return nil, fmt.Errorf("cfsolvefull: parsing result: %w", err)
        }
        return &result, nil
}

func translateError(code int) error {
        switch code {
        case errInvalidInput:
                return fmt.Errorf("cfsolvefull: invalid input")
        case errNetwork:
                return fmt.Errorf("cfsolvefull: network error")
        case errChallenged:
                return fmt.Errorf("cfsolvefull: page returned a challenge when none was expected")
        case errConfig:
                return fmt.Errorf("cfsolvefull: configuration error (invalid fingerprint)")
        case errInternal:
                return fmt.Errorf("cfsolvefull: internal error (panic)")
        default:
                return fmt.Errorf("cfsolvefull: unknown error code %d", code)
        }
}
