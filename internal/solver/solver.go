// Package solver provides the unified solver interface for Cloudflare
// Turnstile widgets and challenge pages.
//
// A Solver is constructed once per browser profile and shared across solves.
// Each solve gets its own transport, cookie jar and proxy. Solves can run
// concurrently.
//
// The Outcome is a typed sum: either a Turnstile token was acquired, or a
// Cloudflare challenge was cleared and a cf_clearance cookie is available.
package solver

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"time"

	"github.com/cestrenium/turnpass/internal/browserprofile"
	tperr "github.com/cestrenium/turnpass/internal/errors"
	"github.com/cestrenium/turnpass/internal/transport"
)

type OutcomeKind int

const (
	// OutcomeToken means a Turnstile token was acquired.
	OutcomeToken OutcomeKind = iota
	// OutcomeCleared means a Cloudflare challenge was cleared.
	OutcomeCleared
)

// Outcome is the result of a unified Solve call.
type Outcome struct {
	Kind      OutcomeKind
	Token     string    // set when Kind == OutcomeToken
	Clearance Clearance // set when Kind == OutcomeCleared
}

// Clearance holds the result of clearing a Cloudflare challenge.
type Clearance struct {
	Clearance string   // the cf_clearance cookie value
	Cookies   []string // "name=value" strings for all cookies for the page
	Page      *FetchedPage
}

// PageSource tells the solver where the page's HTML comes from.
type PageSource int

const (
	// PageNavigate fetches the page. A challenge page in its place fails the
	// solve with Challenged.
	PageNavigate PageSource = iota
	// PageHTML uses caller-supplied HTML.
	PageHTML
	// PageBlank renders the named widget on a blank page at the supplied URL.
	PageBlank
)

// Widget specifies which Turnstile widget to solve.
type Widget struct {
	Sitekey string
	Action  string
	CData   string
}

// Turnstile is a Turnstile solve request.
type Turnstile struct {
	URL    string
	Page   PageSource
	HTML   string // used when Page == PageHTML
	Widget *Widget
}

// FetchedPage is a challenge page fetched by the caller.
type FetchedPage struct {
	URL            string
	Status         int
	HTML           string
	ReferrerPolicy string
	SetCookies     []string
}

// Options configures one solve.
type Options struct {
	Proxy       string
	TrustedRoot []byte
	Timeout     time.Duration
	Sink        Sink
}

// Sink receives progress messages and artifacts during a solve.
type Sink interface {
	Progress(msg string)
	Artifact(name string, data []byte) error
}

// DiscardSink ignores everything.
type DiscardSink struct{}

func (DiscardSink) Progress(string)               {}
func (DiscardSink) Artifact(string, []byte) error { return nil }

// Solver solves Turnstile widgets and clears Cloudflare challenge pages.
type Solver struct {
	browser *browserprofile.Browser
	// profilePath is the filesystem path to the browser profile JSON file.
	// Used by the cfsolve full static library to load the fingerprint + answers.
	profilePath string
}

// New returns a Solver backed by the given browser profile.
func New(b *browserprofile.Browser) *Solver { return &Solver{browser: b} }

// NewWithProfile returns a Solver backed by the given browser profile, with
// the profile's file path stored for use by the cfsolve full static library.
func NewWithProfile(b *browserprofile.Browser, profilePath string) *Solver {
	return &Solver{browser: b, profilePath: profilePath}
}

// SolveTurnstile solves the specified widget and returns the token.
func (s *Solver) SolveTurnstile(ctx context.Context, req Turnstile, opts Options) (string, error) {
	if req.URL == "" {
		return "", tperr.NewConfig(fmt.Errorf("url is required"))
	}
	if s.profilePath == "" {
		return "", tperr.NewConfig(fmt.Errorf("cfsolve full static library is required (build with -tags cfsolve and use NewWithProfile)"))
	}
	return s.solveTurnstileWithCfsolveFull(ctx, req, opts)
}

// Clear navigates to the page and clears the Cloudflare challenge.
func (s *Solver) Clear(ctx context.Context, pageURL string, opts Options) (Clearance, error) {
	if pageURL == "" {
		return Clearance{}, tperr.NewConfig(fmt.Errorf("url is required"))
	}
	if s.profilePath == "" {
		return Clearance{}, tperr.NewConfig(fmt.Errorf("cfsolve full static library is required (build with -tags cfsolve and use NewWithProfile)"))
	}
	outcome, err := s.solveWithCfsolveFull(ctx, pageURL, opts)
	if err != nil {
		return Clearance{}, err
	}
	if outcome.Kind == OutcomeCleared {
		return outcome.Clearance, nil
	}
	return Clearance{}, tperr.NewUnsupported(fmt.Errorf("cfsolve: expected clearance, got %v", outcome.Kind))
}

// ClearFetched clears a challenge page already fetched by the caller.
func (s *Solver) ClearFetched(ctx context.Context, page FetchedPage, opts Options) (Clearance, error) {
	return s.Clear(ctx, page.URL, opts)
}

// Solve navigates to the page, then clears a challenge or solves the page's
// first Turnstile widget.
func (s *Solver) Solve(ctx context.Context, pageURL string, opts Options) (Outcome, error) {
	if pageURL == "" {
		return Outcome{}, tperr.NewConfig(fmt.Errorf("url is required"))
	}
	if s.profilePath == "" {
		return Outcome{}, tperr.NewConfig(fmt.Errorf("cfsolve full static library is required (build with -tags cfsolve and use NewWithProfile)"))
	}
	return s.solveWithCfsolveFull(ctx, pageURL, opts)
}

func (s *Solver) buildClient(opts Options) (*transport.BrowserClient, error) {
	cfg := transport.Config{
		Fingerprint: s.browser.Fingerprint,
		Proxy:       opts.Proxy,
		TrustedRoot: opts.TrustedRoot,
		Timeout:     opts.Timeout,
	}
	return transport.New(cfg)
}

type PageDocument struct {
	URL     string
	Status  int
	HTML    string
	Headers map[string][]string
}

func ReadDocument(ctx context.Context, c *transport.BrowserClient, kind, rawURL string) (*PageDocument, error) {
	resp, err := c.Get(ctx, kind, rawURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &PageDocument{URL: rawURL, Status: resp.StatusCode, HTML: string(body), Headers: resp.Header.Clone()}, nil
}

const blankPageHTML = "<!DOCTYPE html><html><head></head><body></body></html>"

// ensure url import is used
var _ = url.Parse
