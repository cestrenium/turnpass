// Stub for when the cfsolve full static library is not available.
// The solver methods return an error directing the user to build with
// -tags cfsolve.

//go:build !cfsolve

package solver

import (
	"context"
	"fmt"
)

func (s *Solver) solveWithCfsolveFull(ctx context.Context, pageURL string, opts Options) (Outcome, error) {
	return Outcome{}, fmt.Errorf("cfsolve full static library not available (build with -tags cfsolve)")
}

func (s *Solver) solveTurnstileWithCfsolveFull(ctx context.Context, req Turnstile, opts Options) (string, error) {
	return "", fmt.Errorf("cfsolve full static library not available (build with -tags cfsolve)")
}
