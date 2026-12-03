// Stub for when the cfsolve full static library is not available.
// Build with -tags cfsolve to enable the real CGO implementation.

//go:build !cfsolve

package cfsolvefull

import "fmt"

// SolveResult holds the output of a cfsolve solve.
type SolveResult struct {
	Kind    string   `json:"kind"`
	Value   string   `json:"value"`
	Cookies []string `json:"cookies"`
	PageURL string   `json:"page_url"`
	Error   string   `json:"error"`
}

func (r *SolveResult) IsToken() bool   { return r.Kind == "token" }
func (r *SolveResult) IsCleared() bool { return r.Kind == "cleared" }
func (r *SolveResult) IsError() bool   { return r.Kind == "error" }

// SolveOptions controls how cfsolve connects to the network.
type SolveOptions struct {
	Proxy          string
	TrustedRootPEM string
}

// Solve is a stub that returns an error when the cfsolve full static library
// is not available.
func Solve(pageURL, fingerprintPath string, opts SolveOptions) (*SolveResult, error) {
	return nil, fmt.Errorf("cfsolve full static library not available (build with -tags cfsolve)")
}

// SolveTurnstile is a stub that returns an error when the cfsolve full static
// library is not available.
func SolveTurnstile(pageURL, fingerprintPath, sitekey, action, cdata string, blankPage bool, opts SolveOptions) (*SolveResult, error) {
	return nil, fmt.Errorf("cfsolve full static library not available (build with -tags cfsolve)")
}
