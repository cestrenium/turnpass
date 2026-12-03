// Command exeio-bypass is a PoC for bypassing exe.io shortlinks.
//
// Flow:
//  1. Navigate to the exe.io shortlink URL (follow redirect to exeygo.com)
//  2. Extract the CSRF token + hidden fields from the entry form
//  3. Submit the form to get the captcha page (same URL, same form, now with Turnstile)
//  4. Extract the Turnstile sitekey from the captcha page
//  5. Solve the Turnstile using cfsolve (via the turnpass solver)
//  6. Submit the form again with the Turnstile token in cf-turnstile-response
//  7. Follow the redirect to get the final destination URL

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/cestrenium/turnpass/internal/browserprofile"
	"github.com/cestrenium/turnpass/internal/solver"
	"golang.org/x/net/publicsuffix"
)

var userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"

var (
	sitekeyRe     = regexp.MustCompile(`data-sitekey="([^"]+)"`)
	hiddenInputRe = regexp.MustCompile(`<input[^>]*type="hidden"[^>]*name="([^"]*)"[^>]*value="([^"]*)"`)
	formActionRe  = regexp.MustCompile(`<form[^>]*action="([^"]*)"`)
)

func main() {
	shortlinkURL := flag.String("u", "", "exe.io shortlink URL (required)")
	profilePath := flag.String("f", "", "browser profile JSON file (required)")
	verbose := flag.Bool("v", false, "verbose output")
	flag.Parse()

	if *shortlinkURL == "" || *profilePath == "" {
		fmt.Fprintln(os.Stderr, "exeio-bypass: -u and -f are required")
		flag.Usage()
		os.Exit(1)
	}

	result, err := bypass(*shortlinkURL, *profilePath, *verbose)
	if err != nil {
		fmt.Fprintf(os.Stderr, "exeio-bypass: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(result)
}

func bypass(shortlinkURL, profilePath string, verbose bool) (string, error) {
	if verbose {
		log.SetFlags(log.Ltime)
	}

	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return "", fmt.Errorf("cookie jar: %w", err)
	}
	client := &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
	}

	// Step 1: Navigate to the exe.io shortlink (follow redirect to exeygo.com).
	if verbose {
		log.Printf("step 1: navigating to %s", shortlinkURL)
	}
	resp, err := fetch(client, "GET", shortlinkURL, "", nil)
	if err != nil {
		return "", fmt.Errorf("step 1: %w", err)
	}
	if verbose {
		log.Printf("  landed at: %s (status %d)", resp.FinalURL, resp.StatusCode)
	}

	// Step 2: Extract hidden fields and submit the entry form.
	if verbose {
		log.Printf("step 2: submitting entry form")
	}
	formData := extractHiddenInputs(resp.Body)
	resp, err = fetch(client, "POST", resp.FinalURL, resp.FinalURL, formData)
	if err != nil {
		return "", fmt.Errorf("step 2: %w", err)
	}
	if verbose {
		log.Printf("  landed at: %s (status %d)", resp.FinalURL, resp.StatusCode)
	}

	// Step 3: Extract the Turnstile sitekey.
	if verbose {
		log.Printf("step 3: extracting Turnstile sitekey")
	}
	sitekey := extractSitekey(resp.Body)
	if sitekey == "" {
		os.WriteFile("/tmp/exeio-captcha-page.html", []byte(resp.Body), 0644)
		return "", fmt.Errorf("step 3: sitekey not found")
	}
	if verbose {
		log.Printf("  sitekey: %s", sitekey)
	}

	// Step 4: Solve the Turnstile using cfsolve with blank-page mode.
	// The blank-page mode renders the widget on a blank page at the given URL,
	// producing a token that's valid for that URL+sitekey combination.
	if verbose {
		log.Printf("step 4: solving Turnstile (blank-page mode, sitekey=%s)", sitekey)
	}
	token, err := solveTurnstileBlank(profilePath, resp.FinalURL, sitekey, verbose)
	if err != nil {
		return "", fmt.Errorf("step 4: %w", err)
	}
	if verbose {
		log.Printf("  token: %d chars", len(token))
	}

	// Step 5: Submit the form with the Turnstile token.
	if verbose {
		log.Printf("step 5: submitting Turnstile token")
	}
	formData = extractHiddenInputs(resp.Body)
	formData.Set("cf-turnstile-response", token)
	resp, err = fetch(client, "POST", resp.FinalURL, resp.FinalURL, formData)
	if err != nil {
		return "", fmt.Errorf("step 5: %w", err)
	}
	if verbose {
		log.Printf("  landed at: %s (status %d)", resp.FinalURL, resp.StatusCode)
	}

	// Step 6: Submit the go-link form (submit-form) to get the destination.
	goAction := extractFormAction(resp.Body, "submit-form")
	if goAction == "" {
		goAction = findGoAction(resp.Body)
	}
	if goAction != "" {
		goAction = resolveURL(resp.FinalURL, goAction)
		goFormData := extractHiddenInputs(resp.Body)
		if verbose {
			log.Printf("step 6: submitting go-link form to %s", goAction)
		}
		noRedirectClient := &http.Client{
			Jar:     client.Jar,
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		goResp, err := fetch(noRedirectClient, "POST", goAction, resp.FinalURL, goFormData)
		if err != nil {
			return "", fmt.Errorf("step 6: %w", err)
		}
		if verbose {
			log.Printf("  go response: status=%d", goResp.StatusCode)
		}
		if goResp.StatusCode >= 300 && goResp.StatusCode < 400 {
			if loc := goResp.Headers.Get("Location"); loc != "" {
				destURL := resolveURL(goAction, loc)
				if verbose {
					log.Printf("  redirect to: %s", destURL)
				}
				if !isExeygoURL(destURL) {
					return destURL, nil
				}
			}
		}
		destURL := findDestinationURL(goResp.Body)
		if destURL != "" {
			return destURL, nil
		}
	}

	return resp.FinalURL, nil
}

// solveTurnstileBlank solves a Turnstile widget using cfsolve's blank-page mode.
// This renders the widget on a blank page at the given URL, producing a token
// that's valid for that URL+sitekey combination without needing the page's
// session cookies.
func solveTurnstileBlank(profilePath, pageURL, sitekey string, verbose bool) (string, error) {
	b, err := browserprofile.Read(profilePath)
	if err != nil {
		return "", fmt.Errorf("load profile: %w", err)
	}
	absPath, _ := filepath.Abs(profilePath)
	s := solver.NewWithProfile(b, absPath)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	opts := solver.Options{
		Timeout: 120 * time.Second,
		Sink:    verboseSink{verbose},
	}
	return s.SolveTurnstile(ctx, solver.Turnstile{
		URL:    pageURL,
		Page:   solver.PageBlank,
		Widget: &solver.Widget{Sitekey: sitekey},
	}, opts)
}

type httpResponse struct {
	StatusCode int
	Body       string
	FinalURL   string
	Headers    http.Header
}

func fetch(client *http.Client, method, urlStr, referer string, formData url.Values) (*httpResponse, error) {
	var body io.Reader
	if formData != nil {
		body = strings.NewReader(formData.Encode())
	}
	req, err := http.NewRequest(method, urlStr, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
	if formData != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &httpResponse{
		StatusCode: resp.StatusCode,
		Body:       string(respBody),
		FinalURL:   resp.Request.URL.String(),
		Headers:    resp.Header,
	}, nil
}

func extractHiddenInputs(html string) url.Values {
	data := url.Values{}
	for _, m := range hiddenInputRe.FindAllStringSubmatch(html, -1) {
		data.Set(m[1], m[2])
	}
	return data
}

// extractFormAction finds the action attribute of a form with the given ID.
func extractFormAction(html, formID string) string {
	re := regexp.MustCompile(`<form[^>]*id="` + regexp.QuoteMeta(formID) + `"[^>]*>`)
	formTag := re.FindString(html)
	if formTag == "" {
		return ""
	}
	if m := formActionRe.FindStringSubmatch(formTag); len(m) > 1 {
		return m[1]
	}
	return ""
}

// findGoAction finds any form action containing /go/.
func findGoAction(html string) string {
	re := regexp.MustCompile(`<form[^>]*action="([^"]*/go/[^"]*)"`)
	if m := re.FindStringSubmatch(html); len(m) > 1 {
		return m[1]
	}
	return ""
}

func extractSitekey(html string) string {
	if m := sitekeyRe.FindStringSubmatch(html); len(m) > 1 {
		return m[1]
	}
	return ""
}

func solveTurnstile(profilePath, pageURL, sitekey string, verbose bool) (string, error) {
	b, err := browserprofile.Read(profilePath)
	if err != nil {
		return "", fmt.Errorf("load profile: %w", err)
	}
	absPath, _ := filepath.Abs(profilePath)
	s := solver.NewWithProfile(b, absPath)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	opts := solver.Options{
		Timeout: 120 * time.Second,
		Sink:    verboseSink{verbose},
	}
	return s.SolveTurnstile(ctx, solver.Turnstile{
		URL:    pageURL,
		Page:   solver.PageNavigate,
		Widget: &solver.Widget{Sitekey: sitekey},
	}, opts)
}

type verboseSink struct{ enabled bool }

func (v verboseSink) Progress(msg string) {
	if v.enabled {
		log.Printf("  cfsolve: %s", msg)
	}
}
func (v verboseSink) Artifact(name string, data []byte) error { return nil }

func isExeygoURL(u string) bool {
	parsed, err := url.Parse(u)
	if err != nil {
		return false
	}
	host := parsed.Hostname()
	return host == "exe.io" || host == "exeygo.com" ||
		strings.HasSuffix(host, ".exe.io") || strings.HasSuffix(host, ".exeygo.com")
}

func resolveURL(base, ref string) string {
	if ref == "" {
		return base
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		return ref
	}
	refURL, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	return baseURL.ResolveReference(refURL).String()
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func findDestinationURL(html string) string {
	// Look for meta refresh redirect.
	metaRe := regexp.MustCompile(`url=([^"'>]+)`)
	if m := metaRe.FindStringSubmatch(html); len(m) > 1 {
		if !isExeygoURL(m[1]) {
			return m[1]
		}
	}
	// Look for window.location redirect in JavaScript.
	jsRe := regexp.MustCompile(`(?:window\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']`)
	for _, m := range jsRe.FindAllStringSubmatch(html, -1) {
		if !isExeygoURL(m[1]) && !strings.Contains(m[1], "cloudflare") {
			return m[1]
		}
	}
	// Look for any non-exeygo, non-tracking URL in an <a> tag or data attribute.
	urlRe := regexp.MustCompile(`(?:href|data-url|data-destination)="([^"]+)"`)
	for _, m := range urlRe.FindAllStringSubmatch(html, -1) {
		u := m[1]
		if !isExeygoURL(u) &&
			!strings.Contains(u, "cloudflare") &&
			!strings.Contains(u, "challenges.cloudflare") &&
			!strings.Contains(u, "turnstile") &&
			!strings.Contains(u, "exe.io/img") &&
			!strings.Contains(u, "centratag") &&
			u != "https://exe.io" {
			return u
		}
	}
	return ""
}
