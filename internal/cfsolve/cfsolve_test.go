// Tests for the cfsolve CGO binding.
//
// These tests exercise the FFI boundary without requiring a real Cloudflare
// challenge page. They verify:
//   - Empty input is rejected before crossing the FFI boundary.
//   - The FFI call completes (Rust does not panic/crash).
//   - The JSON result is parsed into AnalysisResult correctly.
//   - Error codes are translated to Go errors.
//
// To run:
//
//      CGO_ENABLED=1 go test -tags cfsolve -v ./internal/cfsolve/

//go:build cfsolve-pruned

package cfsolve

import (
        "encoding/json"
        "strings"
        "testing"
)

func TestAnalyzeEmptyInput(t *testing.T) {
        _, err := Analyze("", "https://example.com/", "")
        if err == nil {
                t.Fatal("expected error for empty orchestrator JS")
        }
        if !strings.Contains(err.Error(), "empty") {
                t.Fatalf("expected 'empty' in error, got: %v", err)
        }
}

func TestAnalyzeInvalidJS(t *testing.T) {
        // Pass minimal invalid JS. The FFI call should succeed (return CFSOLVE_OK)
        // because cfsolve_analyze always returns a JSON result, even on failure.
        // The result will have deobfuscated=false and an error message.
        result, err := Analyze("not valid javascript at all", "https://example.com/", "")
        if err != nil {
                // Some cfsolve versions return an error code for completely invalid
                // input; that's acceptable as long as it's a translated error, not a
                // panic/crash.
                t.Logf("Analyze returned error (acceptable for invalid JS): %v", err)
                return
        }
        if result == nil {
                t.Fatal("expected non-nil result for invalid JS")
        }
        // The result should indicate deobfuscation failed.
        if result.Deobfuscated {
                t.Error("expected Deobfuscated=false for invalid JS")
        }
        // The error field should be non-empty (deobfuscation failed).
        if result.Error == "" {
                t.Error("expected non-empty Error field for invalid JS")
        }
        t.Logf("invalid JS result: deobfuscated=%v vm_found=%v error=%q",
                result.Deobfuscated, result.VMFound, result.Error)
}

func TestAnalyzeResultJSONShape(t *testing.T) {
        // Verify that the JSON returned by cfsolve_analyze has the expected
        // top-level fields. We use a minimal JS snippet that contains "cf-chl"
        // so cfsolve's deobfuscation path at least runs (it won't find a real VM
        // but should produce a well-formed result).
        js := `var x = "cf-chl"; var y = 1 + 1;`
        result, err := Analyze(js, "https://example.com/", "")
        if err != nil {
                // If cfsolve returns an error code, it's because deobfuscation failed
                // on this minimal snippet — acceptable.
                t.Logf("Analyze returned error (acceptable): %v", err)
                return
        }
        if result == nil {
                t.Fatal("expected non-nil result")
        }

        // Verify all fields are present in the JSON (even if zero-valued).
        // Re-marshal and check keys exist.
        raw, err := json.Marshal(result)
        if err != nil {
                t.Fatalf("failed to re-marshal result: %v", err)
        }
        var m map[string]interface{}
        if err := json.Unmarshal(raw, &m); err != nil {
                t.Fatalf("failed to unmarshal re-marshalled result: %v", err)
        }

        expectedKeys := []string{
                "deobfuscated", "vm_found",
                "initial_program", "runner_name", "encoder_name",
                "alphabet", "modulus", "secret",
                "post_url", "cf_chl",
                "options", "window", "built", "payload_fields",
                "error",
        }
        for _, k := range expectedKeys {
                if _, ok := m[k]; !ok {
                        t.Errorf("missing key %q in result JSON", k)
                }
        }

        t.Logf("result: deobfuscated=%v vm_found=%v error=%q",
                result.Deobfuscated, result.VMFound, result.Error)
}

func TestAnalyzeWithPageURL(t *testing.T) {
        // Verify that passing a page URL works (cfsolve uses it for URL resolution).
        // Empty page URL is handled inside Rust (defaults to https://example.com/).
        result, err := Analyze(`var x = "cf-chl";`, "https://blocked.example.com/", "")
        if err != nil {
                t.Logf("Analyze returned error (acceptable): %v", err)
                return
        }
        if result == nil {
                t.Fatal("expected non-nil result")
        }
        // Should not crash — that's the main assertion.
        t.Logf("page URL test: deobfuscated=%v vm_found=%v", result.Deobfuscated, result.VMFound)
}

func TestAnalyzeWithInitialProgram(t *testing.T) {
        // Verify that passing a (invalid) initial program doesn't crash.
        // cfsolve will try to base64-decode it and fail gracefully.
        result, err := Analyze(`var x = "cf-chl";`, "https://example.com/", "not-valid-base64!!!")
        if err != nil {
                t.Logf("Analyze returned error (acceptable): %v", err)
                return
        }
        if result == nil {
                t.Fatal("expected non-nil result")
        }
        // If an initial program was provided but is invalid base64, the error
        // field should mention the decode failure.
        t.Logf("initial program test: deobfuscated=%v vm_found=%v error=%q",
                result.Deobfuscated, result.VMFound, result.Error)
}

func TestTranslateError(t *testing.T) {
        tests := []struct {
                code     int
                contains string
        }{
                {1, "invalid input"},
                {2, "deobfuscation"},
                {3, "parse"},
                {4, "VM not found"},
                {5, "internal error"},
                {99, "unknown error code"},
        }
        for _, tt := range tests {
                err := translateError(tt.code)
                if err == nil {
                        t.Errorf("code %d: expected non-nil error", tt.code)
                        continue
                }
                if !strings.Contains(err.Error(), tt.contains) {
                        t.Errorf("code %d: expected error containing %q, got %q", tt.code, tt.contains, err.Error())
                }
        }
}

func TestAnalysisResultAccessors(t *testing.T) {
        // Test the Has* accessor methods with nil and non-nil values.
        r := &AnalysisResult{}
        if r.HasInstalledOptions() {
                t.Error("expected false for nil Options")
        }
        if r.HasWindowGlobals() {
                t.Error("expected false for nil Window")
        }
        if r.HasBuiltGlobals() {
                t.Error("expected false for nil Built")
        }
        if r.HasPayloadFields() {
                t.Error("expected false for nil PayloadFields")
        }

        // Test with "null" JSON literal (which is what cfsolve returns for
        // missing fields).
        r.Options = []byte("null")
        if r.HasInstalledOptions() {
                t.Error("expected false for 'null' Options")
        }

        r.Options = []byte(`{"key":"value"}`)
        if !r.HasInstalledOptions() {
                t.Error("expected true for non-null Options")
        }
}
