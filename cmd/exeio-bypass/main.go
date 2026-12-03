// Command exeio-bypass is a PoC for bypassing exe.io shortlinks.
//
// Uses turnpass's uTLS transport (matching the browser profile's TLS
// fingerprint) for all HTTP requests, and cfsolve for Turnstile solving.
//
// Flow:
//  1. Navigate to exe.io shortlink (uTLS) → redirect to exeygo.com
//  2. Submit the entry form (extract only that form's hidden fields)
//  3. Extract the Turnstile sitekey from the captcha page
//  4. Solve the Turnstile using cfsolve (blank-page mode, same IP)
//  5. Submit the form with the Turnstile token
//  6. Submit the go-link form to /go/<id> → 302 to destination

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/cestrenium/turnpass/internal/browserprofile"
	"github.com/cestrenium/turnpass/internal/solver"
	"github.com/cestrenium/turnpass/internal/transport"
)

var (
	sitekeyRe     = regexp.MustCompile(`data-sitekey="([^"]+)"`)
	hiddenInputRe = regexp.MustCompile(`<input[^>]*type="hidden"[^>]*name="([^"]*)"[^>]*value="([^"]*)"`)
	formOpenRe    = regexp.MustCompile(`<form[^>]*>`)
	formActionRe  = regexp.MustCompile(`action="([^"]*)"`)
	formIDRe      = regexp.MustCompile(`id="([^"]*)"`)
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

	// Load the browser profile.
	b, err := browserprofile.Read(profilePath)
	if err != nil {
		return "", fmt.Errorf("load profile: %w", err)
	}

	// Create a uTLS HTTP client matching the browser fingerprint.
	client, err := transport.New(transport.Config{
		Fingerprint: b.Fingerprint,
		Timeout:     30 * time.Second,
	})
	if err != nil {
		return "", fmt.Errorf("create transport: %w", err)
	}

	ctx := context.Background()

	// Step 1: Navigate to the exe.io shortlink (follow redirect to exeygo.com).
	if verbose {
		log.Printf("step 1: navigating to %s", shortlinkURL)
	}
	resp, err := client.Get(ctx, "navigation", shortlinkURL)
	if err != nil {
		return "", fmt.Errorf("step 1: %w", err)
	}
	body := readBody(resp)
	currentURL := resp.Request.URL.String()
	if verbose {
		log.Printf("  landed at: %s (status %d)", currentURL, resp.StatusCode)
	}

	// Step 2: Submit the entry form.
	if verbose {
		log.Printf("step 2: submitting entry form")
	}
	os.WriteFile("/tmp/exeio-step1.html", []byte(body), 0644)
	formData := extractFormInputs(body, "free-submit-form")
	if len(formData) == 0 {
		return "", fmt.Errorf("step 2: entry form not found")
	}
	if verbose {
		log.Printf("  form data: %s", formData.Encode())
	}
	resp, err = client.Post(ctx, "form", currentURL, "application/x-www-form-urlencoded", strings.NewReader(formData.Encode()))
	if err != nil {
		return "", fmt.Errorf("step 2: %w", err)
	}
	body = readBody(resp)
	currentURL = resp.Request.URL.String()
	if verbose {
		log.Printf("  landed at: %s (status %d)", currentURL, resp.StatusCode)
	}

	// Step 3: Extract the Turnstile sitekey.
	if verbose {
		log.Printf("step 3: extracting Turnstile sitekey")
	}
	sitekey := extractSitekey(body)
	if sitekey == "" {
		os.WriteFile("/tmp/exeio-captcha-page.html", []byte(body), 0644)
		return "", fmt.Errorf("step 3: sitekey not found")
	}
	if verbose {
		log.Printf("  sitekey: %s", sitekey)
	}

	// Step 4: Solve the Turnstile using cfsolve (blank-page mode).
	if verbose {
		log.Printf("step 4: solving Turnstile (blank-page, sitekey=%s)", sitekey)
	}
	token, err := solveTurnstile(profilePath, currentURL, sitekey, verbose)
	if err != nil {
		return "", fmt.Errorf("step 4: %w", err)
	}
	if verbose {
		log.Printf("  token: %d chars", len(token))
	}

	// Step 5: Submit the form with the Turnstile token.
	// Include ALL hidden inputs from the page (not just free-submit-form)
	// because the `to` field is in lp-lang-menu and is needed by the server.
	if verbose {
		log.Printf("step 5: submitting Turnstile token")
	}
	formData = extractAllHiddenInputs(body)
	formData.Set("cf-turnstile-response", token)
	if verbose {
		log.Printf("  form data: %s", formData.Encode())
	}
	resp, err = client.Post(ctx, "form", currentURL, "application/x-www-form-urlencoded", strings.NewReader(formData.Encode()))
	if err != nil {
		return "", fmt.Errorf("step 5: %w", err)
	}
	body = readBody(resp)
	currentURL = resp.Request.URL.String()
	if verbose {
		log.Printf("  landed at: %s (status %d)", currentURL, resp.StatusCode)
		for _, m := range formOpenRe.FindAllString(body, -1) {
			log.Printf("  form: %s", m)
		}
		if strings.Contains(body, `"pass"`) {
			log.Printf("  pass field found in response")
		} else {
			log.Printf("  WARNING: no pass field — Turnstile may have been rejected")
		}
	}

	// Step 6: Submit the go-link form (submit-form) to get the destination.
	// Wait for the counter — exeygo enforces a countdown before the pass
	// becomes valid. The counter value is in app_vars.counter_value (default 6).
	counter := extractCounter(body)
	waitSec := counter + 1
	if verbose {
		log.Printf("step 6: waiting %ds for counter...", waitSec)
	}
	time.Sleep(time.Duration(waitSec) * time.Second)
	goAction, goData := extractForm(body, "submit-form")
	if goAction == "" {
		// Fallback: look for any form with /go/ in the action.
		goAction, goData = extractFormByPattern(body, `/go/`)
	}
	if goAction != "" {
		goAction = resolveURL(currentURL, goAction)
		// Add `to` field — the server may need it to identify the link.
		if toVal := extractAllHiddenInputs(body).Get("to"); toVal != "" {
			goData.Set("to", toVal)
		}
		if verbose {
			log.Printf("step 6: submitting go-link form to %s", goAction)
			log.Printf("  go form data: %s", goData.Encode())
		}
		// POST with Origin, Referer — the /go/ endpoint checks Origin for CSRF.
		goOrigin := ""
		if u, err := url.Parse(goAction); err == nil {
			goOrigin = u.Scheme + "://" + u.Host
		}
		resp, err = client.Do(ctx, "form", "POST", goAction,
			strings.NewReader(goData.Encode()),
			map[string]string{
				"Content-Type":     "application/x-www-form-urlencoded",
				"X-Requested-With": "XMLHttpRequest",
				"Referer":          currentURL,
				"Origin":           goOrigin,
			})
		if err != nil {
			return "", fmt.Errorf("step 6: %w", err)
		}
		body = readBody(resp)
		os.WriteFile("/tmp/exeio-go-response.html", []byte(body), 0644)
		goFinalURL := resp.Request.URL.String()
		if verbose {
			log.Printf("  go response: status=%d, body=%d bytes, url=%s", resp.StatusCode, len(body), goFinalURL)
		}
		// Check if we were redirected to the destination.
		if !isExeygoURL(goFinalURL) {
			return goFinalURL, nil
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			loc := resp.Header.Get("Location")
			if loc != "" {
				destURL := resolveURL(goAction, loc)
				if verbose {
					log.Printf("  redirect to: %s", destURL)
				}
				if !isExeygoURL(destURL) {
					return destURL, nil
				}
			}
		}
		// Check body for destination.
		if dest := findDestinationURL(body); dest != "" {
			return dest, nil
		}
	} else {
		if verbose {
			log.Printf("step 6: no go-link form found")
		}
	}

	// If we didn't get a redirect, check the current page.
	if !isExeygoURL(currentURL) {
		return currentURL, nil
	}
	if dest := findDestinationURL(body); dest != "" {
		return dest, nil
	}
	return "", fmt.Errorf("did not leave exeygo (final: %s)", currentURL)
}

// extractForm finds a form by ID and returns its action + hidden inputs.
// Only extracts inputs within that specific form, not the entire page.
func extractForm(html, formID string) (string, url.Values) {
	// Find all <form ...> opening tags.
	openTags := formOpenRe.FindAllStringIndex(html, -1)
	for _, idx := range openTags {
		tag := html[idx[0]:idx[1]]
		// Check if this form has the desired ID.
		idMatch := formIDRe.FindStringSubmatch(tag)
		if idMatch == nil || idMatch[1] != formID {
			continue
		}
		// Find the closing </form> after this opening tag.
		closeIdx := strings.Index(html[idx[1]:], "</form>")
		if closeIdx < 0 {
			closeIdx = len(html) - idx[1]
		}
		inner := html[idx[1] : idx[1]+closeIdx]
		// Extract action from the opening tag.
		action := ""
		if m := formActionRe.FindStringSubmatch(tag); len(m) > 1 {
			action = m[1]
		}
		// Extract hidden inputs from the form's inner HTML.
		data := url.Values{}
		for _, m := range hiddenInputRe.FindAllStringSubmatch(inner, -1) {
			data.Set(m[1], m[2])
		}
		return action, data
	}
	return "", nil
}

// extractFormByPattern finds a form whose action matches the pattern.
func extractFormByPattern(html, pattern string) (string, url.Values) {
	openTags := formOpenRe.FindAllStringIndex(html, -1)
	for _, idx := range openTags {
		tag := html[idx[0]:idx[1]]
		action := ""
		if m := formActionRe.FindStringSubmatch(tag); len(m) > 1 {
			action = m[1]
		}
		if !strings.Contains(action, pattern) {
			continue
		}
		closeIdx := strings.Index(html[idx[1]:], "</form>")
		if closeIdx < 0 {
			closeIdx = len(html) - idx[1]
		}
		inner := html[idx[1] : idx[1]+closeIdx]
		data := url.Values{}
		for _, m := range hiddenInputRe.FindAllStringSubmatch(inner, -1) {
			data.Set(m[1], m[2])
		}
		return action, data
	}
	return "", nil
}

// extractFormInputs returns only the hidden inputs from a specific form.
func extractFormInputs(html, formID string) url.Values {
	_, data := extractForm(html, formID)
	if data == nil {
		data = url.Values{}
	}
	return data
}

// extractAllHiddenInputs returns ALL hidden inputs from the entire page.
// Used when the server needs fields from multiple forms (e.g., `to` from
// lp-lang-menu + `_token` from free-submit-form).
func extractAllHiddenInputs(html string) url.Values {
	data := url.Values{}
	for _, m := range hiddenInputRe.FindAllStringSubmatch(html, -1) {
		data.Set(m[1], m[2])
	}
	return data
}

func extractSitekey(html string) string {
	if m := sitekeyRe.FindStringSubmatch(html); len(m) > 1 {
		return m[1]
	}
	return ""
}

// findCentratagURL finds the centratag.js tracking script URL.
func findCentratagURL(html string) string {
	re := regexp.MustCompile(`src="(https?://[^"]*centratag[^"]*)"`)
	if m := re.FindStringSubmatch(html); len(m) > 1 {
		return m[1]
	}
	return ""
}

// extractCounter reads the countdown value from app_vars.counter_value.
// Returns 6 (the default) if not found.
func extractCounter(html string) int {
	re := regexp.MustCompile(`counter_value['"]\s*:\s*['"]?(\d+)`)
	if m := re.FindStringSubmatch(html); len(m) > 1 {
		var n int
		fmt.Sscanf(m[1], "%d", &n)
		if n > 0 {
			return n
		}
	}
	// Also check data attributes.
	re2 := regexp.MustCompile(`data-counter="(\d+)"`)
	if m := re2.FindStringSubmatch(html); len(m) > 1 {
		var n int
		fmt.Sscanf(m[1], "%d", &n)
		if n > 0 {
			return n
		}
	}
	return 6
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
		Page:   solver.PageBlank,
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

func readBody(resp *http.Response) string {
	if resp == nil || resp.Body == nil {
		return ""
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return ""
	}
	return string(b)
}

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
	baseURL, _ := url.Parse(base)
	refURL, _ := url.Parse(ref)
	return baseURL.ResolveReference(refURL).String()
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
	// Look for non-exeygo URLs in href/data attributes.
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
