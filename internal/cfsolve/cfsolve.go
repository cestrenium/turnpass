// Package cfsolve provides CGO bindings to the cfsolve Rust VM library.
//
// This package links against a static library (libcfsolve_vm.a) built from
// a pruned version of cfsolve that includes only the VM, deobfuscation,
// challenge, and js modules. The static library is built by:
//
//      python3 scripts/prune_cfsolve.py
//
// The key function is Analyze, which:
//  1. Deobfuscates the orchestrator source
//  2. Extracts the VM class, runner, encoder, and initial program
//  3. Disassembles the initial VM program using cfsolve's symbolic interpreter
//  4. Reads the installed options and globals (the piece we can't do in goja)
//  5. Returns everything as a JSON string
//
// This gives us cfsolve's installed::read — the symbolic VM execution that
// tracks SetProperty effects on _cf_chl_opt and window. This is the piece
// that was missing: the goja VM couldn't complete the IIFE initialization
// (browser API stubs returned undefined), so the VM closure variables
// remained undefined. cfsolve's symbolic interpreter traces the bytecode
// directly, avoiding the need for browser APIs.
//
// To rebuild after a cfsolve update:
//
//      python3 scripts/prune_cfsolve.py --commit <latest>
//
// Build constraint: this package requires CGO_ENABLED=1 and the static
// library to be present in cfsolve-vm/. The build tag "cfsolve" must be set.
//
//go:build cfsolve

package cfsolve

/*
#cgo CFLAGS: -I${SRCDIR}/../../cfsolve-vm
#cgo LDFLAGS: -L${SRCDIR}/../../cfsolve-vm -lcfsolve_vm -lm -ldl -lpthread

#include "cfsolve_vm.h"
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"unsafe"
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
// orchestratorJS is the raw (obfuscated) orchestrator JavaScript.
// cfChlOptJSON is a JSON object of _cf_chl_opt values (can be empty).
//
// Returns the analysis result including installed options, window globals,
// built globals, and payload template fields.
func Analyze(orchestratorJS string, cfChlOptJSON string) (*AnalysisResult, error) {
	cOrch := C.CString(orchestratorJS)
	defer C.free(unsafe.Pointer(cOrch))

	var cOpts *C.char
	if cfChlOptJSON != "" {
		cOpts = C.CString(cfChlOptJSON)
		defer C.free(unsafe.Pointer(cOpts))
	}

	resultPtr := C.cfsolve_analyze(cOrch, cOpts)
	if resultPtr == nil {
		return nil, fmt.Errorf("cfsolve_analyze returned null")
	}
	defer C.cfsolve_free(resultPtr)

	resultJSON := C.GoString(resultPtr)

	var result AnalysisResult
	if err := json.Unmarshal([]byte(resultJSON), &result); err != nil {
		return nil, fmt.Errorf("parsing cfsolve result: %w", err)
	}

	if result.Error != "" {
		return &result, fmt.Errorf("cfsolve: %s", result.Error)
	}

	return &result, nil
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
