// Solver integration with the full cfsolve static library.
//
// When built with -tags cfsolve, the solver delegates the entire solving
// flow to cfsolve's Rust implementation (HTTP, deobfuscation, VM execution,
// payload encoding, cookie management). The Go-side orchestration code in
// solver.go is bypassed.
//
// Without -tags cfsolve, the old Go-side orchestration runs (goja VM,
// AST template extraction, Go codec).

//go:build cfsolve

package solver

import (
	"context"
	"fmt"

	"github.com/cestrenium/turnpass/internal/cfsolvefull"
)

// solveWithCfsolveFull delegates the solve to the full cfsolve static library.
// Returns an Outcome with either a token or a clearance.
func (s *Solver) solveWithCfsolveFull(ctx context.Context, pageURL string, opts Options) (Outcome, error) {
	fpPath := s.profilePath
	if fpPath == "" {
		return Outcome{}, fmt.Errorf("cfsolve: browser profile path not set")
	}

	solveOpts := cfsolvefull.SolveOptions{
		Proxy: opts.Proxy,
	}
	if len(opts.TrustedRoot) > 0 {
		solveOpts.TrustedRootPEM = string(opts.TrustedRoot)
	}

	if opts.Sink != nil {
		opts.Sink.Progress(fmt.Sprintf("cfsolve: solving %s", pageURL))
	}

	result, err := cfsolvefull.Solve(pageURL, fpPath, solveOpts)
	if err != nil {
		return Outcome{}, err
	}

	if result.IsError() {
		return Outcome{}, fmt.Errorf("cfsolve: %s", result.Error)
	}

	if result.IsToken() {
		if opts.Sink != nil {
			opts.Sink.Progress(fmt.Sprintf("cfsolve: got token (%d chars)", len(result.Value)))
		}
		return Outcome{Kind: OutcomeToken, Token: result.Value}, nil
	}

	if result.IsCleared() {
		if opts.Sink != nil {
			opts.Sink.Progress(fmt.Sprintf("cfsolve: got clearance (%d cookies)", len(result.Cookies)))
		}
		return Outcome{
			Kind: OutcomeCleared,
			Clearance: Clearance{
				Clearance: result.Value,
				Cookies:   result.Cookies,
				Page:      &FetchedPage{URL: result.PageURL},
			},
		}, nil
	}

	return Outcome{}, fmt.Errorf("cfsolve: unexpected result kind %q", result.Kind)
}

// solveTurnstileWithCfsolveFull delegates the Turnstile solve to cfsolve.
func (s *Solver) solveTurnstileWithCfsolveFull(ctx context.Context, req Turnstile, opts Options) (string, error) {
	fpPath := s.profilePath
	if fpPath == "" {
		return "", fmt.Errorf("cfsolve: browser profile path not set")
	}

	solveOpts := cfsolvefull.SolveOptions{
		Proxy: opts.Proxy,
	}
	if len(opts.TrustedRoot) > 0 {
		solveOpts.TrustedRootPEM = string(opts.TrustedRoot)
	}

	var sitekey, action, cdata string
	blankPage := false
	if req.Widget != nil {
		sitekey = req.Widget.Sitekey
		action = req.Widget.Action
		cdata = req.Widget.CData
	}
	if req.Page == PageBlank {
		blankPage = true
	}

	if opts.Sink != nil {
		opts.Sink.Progress(fmt.Sprintf("cfsolve: solving turnstile for %s (sitekey=%s)", req.URL, sitekey))
	}

	result, err := cfsolvefull.SolveTurnstile(req.URL, fpPath, sitekey, action, cdata, blankPage, solveOpts)
	if err != nil {
		return "", err
	}

	if result.IsError() {
		return "", fmt.Errorf("cfsolve: %s", result.Error)
	}

	if result.IsToken() {
		if opts.Sink != nil {
			opts.Sink.Progress(fmt.Sprintf("cfsolve: got token (%d chars)", len(result.Value)))
		}
		return result.Value, nil
	}

	return "", fmt.Errorf("cfsolve: expected token, got %q", result.Kind)
}
