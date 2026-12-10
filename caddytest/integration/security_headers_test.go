package integration

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddytest"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/securityheaders"
)

// TestSecurityHeadersAllResponseClasses drives a real in-process Caddy server
// with the security_headers handler across the four response classes called out
// by the acceptance contract: static assets, API responses, error pages and
// redirects. The error-chain case places the directive inside handle_errors,
// matching Caddy's separate error routing chain.
func TestSecurityHeadersAllResponseClasses(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "static"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "static", "app.js"),
		[]byte("console.log('asset')\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// adversarialUpstream sends duplicated, forged and weakened security
	// headers, like a misconfigured or compromised backend behind the proxy.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Add("Content-Security-Policy", "default-src *; script-src 'unsafe-inline'")
		w.Header().Add("Content-Security-Policy", "default-src 'unsafe-eval'")
		w.Header().Set("Strict-Transport-Security", "max-age=0")
		_, _ = w.Write([]byte(`{"proxied":true}`))
	}))
	defer upstream.Close()
	upstreamAddress := strings.TrimPrefix(upstream.URL, "http://")

	config := fmt.Sprintf(`
{
	skip_install_trust
	admin localhost:2999
	http_port 9080
	grace_period 1ns
}
http://localhost:9080 {
	security_headers

	handle /static/* {
		root * %q
		file_server
	}

	handle /api/* {
		header Content-Type "application/json"
		respond "{\"ok\":true}" 200
	}

	handle /proxy/* {
		reverse_proxy %s
	}

	handle /redirect {
		redir http://localhost:9080/target 302
	}

	handle /error-page {
		respond "error page body" 404
	}

	handle /boom {
		error "boom" 500
	}

	handle_errors {
		security_headers
		respond "custom error page" 418
	}
}
`, filepath.ToSlash(root), upstreamAddress)

	tester := caddytest.NewTester(t)
	tester.InitServer(config, "caddyfile")

	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	expected := make(map[securityheaders.Class]map[string]string)
	for _, rule := range securityheaders.DefaultRules() {
		headers := make(map[string]string, len(rule.Headers))
		for _, headerRule := range rule.Headers {
			headers[headerRule.Name] = headerRule.Value
		}
		expected[rule.Class] = headers
	}

	assertHeaders := func(t *testing.T, response *http.Response, class securityheaders.Class) {
		t.Helper()
		for name, want := range expected[class] {
			values := response.Header.Values(name)
			if len(values) != 1 {
				t.Errorf("[%s] %s: want exactly one value, got %v", class, name, values)
				continue
			}
			if values[0] != want {
				t.Errorf("[%s] %s: value mismatch\nwant %q\n got %q", class, name, want, values[0])
			}
		}
	}

	tests := []struct {
		path       string
		wantStatus int
		class      securityheaders.Class
		wantBody   string
	}{
		{"/static/app.js", http.StatusOK, securityheaders.ClassStatic, "console.log('asset')"},
		{"/api/orders", http.StatusOK, securityheaders.ClassAPI, `{"ok":true}`},
		{"/error-page", http.StatusNotFound, securityheaders.ClassError, "error page body"},
		{"/redirect", http.StatusFound, securityheaders.ClassRedirect, ""},
		{"/boom", http.StatusTeapot, securityheaders.ClassError, "custom error page"},
		{"/proxy/api", http.StatusOK, securityheaders.ClassAPI, `{"proxied":true}`},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			response, err := client.Get("http://localhost:9080" + tc.path)
			if err != nil {
				t.Fatalf("GET %s: %v", tc.path, err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatalf("reading body: %v", err)
			}
			if response.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", response.StatusCode, tc.wantStatus, string(body))
			}
			if tc.wantBody != "" && !strings.Contains(string(body), tc.wantBody) {
				t.Fatalf("body %q does not contain %q", string(body), tc.wantBody)
			}
			assertHeaders(t, response, tc.class)
			if response.Header.Get("Content-Security-Policy") == "" ||
				response.Header.Get("Strict-Transport-Security") == "" {
				t.Fatal("CSP and HSTS must be present on every response class")
			}
		})
	}
}
