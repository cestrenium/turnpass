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

	// Step 2: Extract hidden fields from the entry form.
	if verbose {
		log.Printf("step 2: extracting entry form fields")
	}
	formData := extractHiddenInputs(resp.Body)
	if verbose {
		log.Printf("  form data: %v", formData)
	}

	// Step 3: Submit the form to get the captcha page.
	if verbose {
		log.Printf("step 3: submitting entry form")
	}
	resp, err = fetch(client, "POST", resp.FinalURL, resp.FinalURL, formData)
	if err != nil {
		return "", fmt.Errorf("step 3: %w", err)
	}
	if verbose {
		log.Printf("  landed at: %s (status %d)", resp.FinalURL, resp.StatusCode)
	}

	// Step 4: Extract the Turnstile sitekey.
	if verbose {
		log.Printf("step 4: extracting Turnstile sitekey")
	}
	sitekey := extractSitekey(resp.Body)
	if sitekey == "" {
		os.WriteFile("/tmp/exeio-captcha-page.html", []byte(resp.Body), 0644)
		return "", fmt.Errorf("step 4: sitekey not found (page saved to /tmp/exeio-captcha-page.html)")
	}
	if verbose {
		log.Printf("  sitekey: %s", sitekey)
	}

	// Step 5: Solve the Turnstile using cfsolve.
	if verbose {
		log.Printf("step 5: solving Turnstile (sitekey=%s)", sitekey)
	}
	token, err := solveTurnstile(profilePath, resp.FinalURL, sitekey, verbose)
	if err != nil {
		return "", fmt.Errorf("step 5: %w", err)
	}
	if verbose {
		log.Printf("  token: %d chars", len(token))
	}

	// Step 6: Submit the form again with the Turnstile token.
	if verbose {
		log.Printf("step 6: submitting Turnstile token")
	}
	// Re-extract the hidden fields (they may have changed) and add the token.
	formData = extractHiddenInputs(resp.Body)
	formData.Set("cf-turnstile-response", token)
	resp, err = fetch(client, "POST", resp.FinalURL, resp.FinalURL, formData)
	if err != nil {
		return "", fmt.Errorf("step 6: %w", err)
	}
	if verbose {
		log.Printf("  landed at: %s (status %d)", resp.FinalURL, resp.StatusCode)
	}

	// Step 7: Check if we got redirected to the destination.
	finalURL := resp.FinalURL
	if isExeygoURL(finalURL) {
		// The page might have a meta refresh or JavaScript redirect.
		destURL := findDestinationURL(resp.Body)
		if destURL != "" {
			return destURL, nil
		}
		// Check for go-link form.
		goData := extractHiddenInputs(resp.Body)
		if len(goData) > 0 {
			if verbose {
				log.Printf("step 7: submitting go-link form")
			}
			resp, err = fetch(client, "POST", resp.FinalURL, resp.FinalURL, goData)
			if err != nil {
				return "", fmt.Errorf("step 7: %w", err)
			}
			if verbose {
				log.Printf("  landed at: %s (status %d)", resp.FinalURL, resp.StatusCode)
			}
			if !isExeygoURL(resp.FinalURL) {
				return resp.FinalURL, nil
			}
			destURL = findDestinationURL(resp.Body)
			if destURL != "" {
				return destURL, nil
			}
		}
		return "", fmt.Errorf("did not leave exeygo (final: %s)", resp.FinalURL)
	}
	return finalURL, nil
}

type httpResponse struct {
	StatusCode int
	Body       string
	FinalURL   string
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
	}, nil
}

func extractHiddenInputs(html string) url.Values {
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

func findDestinationURL(html string) string {
	// Look for meta refresh redirect.
	metaRe := regexp.MustCompile(`url=([^"'>]+)`)
	if m := metaRe.FindStringSubmatch(html); len(m) > 1 {
		if !isExeygoURL(m[1]) {
			return m[1]
		}
	}
	// Look for any non-exeygo URL in the page.
	urlRe := regexp.MustCompile(`https?://[^\s"'<>]+`)
	for _, m := range urlRe.FindAllString(html, -1) {
		if !isExeygoURL(m) && !strings.Contains(m, "cloudflare") &&
			!strings.Contains(m, "challenges.cloudflare") &&
			!strings.Contains(m, "turnstile") &&
			!strings.Contains(m, "exe.io/img") {
			return m
		}
	}
	return ""
}
