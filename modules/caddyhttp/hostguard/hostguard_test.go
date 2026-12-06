// Copyright 2015 Matthew Holt and The Caddy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package hostguard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestNormalizeHost(t *testing.T) {
	for i, tc := range []struct {
		name string
		in   string
		want string
		err  bool
	}{
		{name: "plain lower", in: "example.com", want: "example.com"},
		{name: "uppercase folded", in: "EXAMPLE.COM", want: "example.com"},
		{name: "mixed case folded", in: "Api.Example.COM", want: "api.example.com"},
		{name: "host with port", in: "example.com:8443", want: "example.com"},
		{name: "uppercase host with port", in: "EXAMPLE.com:443", want: "example.com"},
		{name: "ipv4 with port", in: "10.0.0.1:8080", want: "10.0.0.1"},
		{name: "ipv4 bare", in: "10.0.0.1", want: "10.0.0.1"},
		{name: "ipv6 bracketed with port", in: "[2001:db8::1]:443", want: "2001:db8::1"},
		{name: "ipv6 bracketed", in: "[2001:DB8::1]", want: "2001:db8::1"},
		{name: "ipv6 canonicalization", in: "[2001:0db8:0000:0000:0000:0000:0000:0001]", want: "2001:db8::1"},
		{name: "unicode idn", in: "bücher.example", want: "xn--bcher-kva.example"},
		{name: "uppercase unicode idn", in: "BÜCHER.EXAMPLE", want: "xn--bcher-kva.example"},
		{name: "punycode accepted", in: "xn--bcher-kva.example", want: "xn--bcher-kva.example"},
		{name: "unicode idn with port", in: "bücher.example:443", want: "xn--bcher-kva.example"},
		{name: "trailing dots trimmed", in: "example.com...", want: "example.com"},
		{name: "empty rejected", in: "", err: true},
		{name: "dots only rejected", in: "...", err: true},
		{name: "only port separator rejected", in: ":", err: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeHost(tc.in)
			if tc.err {
				if err == nil {
					t.Fatalf("case %d: expected error for %q, got %q", i, tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("case %d: unexpected error for %q: %v", i, tc.in, err)
			}
			if got != tc.want {
				t.Errorf("case %d (%s): normalizeHost(%q) = %q, want %q", i, tc.name, tc.in, got, tc.want)
			}
		})
	}
}

func TestAllowed(t *testing.T) {
	h := mustProvision(t, Handler{
		Target:       "api.example.com",
		AllowedHosts: []string{"api.example.com", "*.example.com", "10.0.0.1"},
	})

	for i, tc := range []struct {
		host string
		want bool
	}{
		{host: "api.example.com", want: true},
		{host: "API.Example.COM", want: true},
		{host: "api.example.com:443", want: true},
		{host: "edge.example.com", want: true},
		{host: "edge.example.com:8443", want: true},
		{host: "10.0.0.1", want: true},
		{host: "10.0.0.1:8080", want: true},
		{host: "evil.example.org", want: false},
		{host: "a.b.example.com", want: false},
		{host: "xn--bcher-kva.example", want: false},
		{host: "10.0.0.2", want: false},
		{host: "", want: false},
	} {
		normalized, err := normalizeHost(tc.host)
		if err != nil {
			if tc.want {
				t.Fatalf("case %d: unexpected normalization error for %q: %v", i, tc.host, err)
			}
			continue
		}
		if got := h.allowed(normalized); got != tc.want {
			t.Errorf("case %d: allowed(%q) = %v, want %v", i, tc.host, got, tc.want)
		}
	}
}

func TestAllowedIPAndBareWildcard(t *testing.T) {
	ipGuard := mustProvision(t, Handler{
		Target:       "2001:db8::1",
		AllowedHosts: []string{"2001:db8::1"},
	})
	for _, host := range []string{"2001:db8::1", "[2001:DB8::1]:443", "2001:0db8:0000:0000:0000:0000:0000:0001"} {
		normalized, err := normalizeHost(host)
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", host, err)
		}
		if !ipGuard.allowed(normalized) {
			t.Errorf("expected IP host %q (normalized %q) to be allowed", host, normalized)
		}
	}

	openGuard := mustProvision(t, Handler{
		Target:       "service.example.com",
		AllowedHosts: []string{"*"},
	})
	for _, host := range []string{"anything.example", "10.0.0.1:8080", "bücher.example"} {
		normalized, err := normalizeHost(host)
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", host, err)
		}
		if !openGuard.allowed(normalized) {
			t.Errorf("bare wildcard should allow %q (normalized %q)", host, normalized)
		}
	}
}

func TestServeHTTP(t *testing.T) {
	for i, tc := range []struct {
		name       string
		handler    Handler
		reqHost    string
		targetVar  string
		replTarget string
		wantStatus int
		wantVar    string
	}{
		{
			name:       "literal target, matching host",
			handler:    Handler{Target: "api.example.com", AllowedHosts: []string{"api.example.com"}},
			reqHost:    "api.example.com",
			wantStatus: 0,
			wantVar:    "api.example.com",
		},
		{
			name:       "literal target, host with port matches",
			handler:    Handler{Target: "api.example.com", AllowedHosts: []string{"api.example.com"}},
			reqHost:    "api.example.com:8443",
			wantStatus: 0,
		},
		{
			name:       "literal target, case difference still matches",
			handler:    Handler{Target: "api.example.com", AllowedHosts: []string{"api.example.com"}},
			reqHost:    "API.Example.COM",
			wantStatus: 0,
		},
		{
			name:       "literal target, mismatching host rejected",
			handler:    Handler{Target: "api.example.com", AllowedHosts: []string{"api.example.com"}},
			reqHost:    "evil.example.org",
			wantStatus: http.StatusMisdirectedRequest,
			wantVar:    "api.example.com",
		},
		{
			name:       "IP target and IP host with port match",
			handler:    Handler{Target: "10.0.0.1", AllowedHosts: []string{"10.0.0.1"}},
			reqHost:    "10.0.0.1:9000",
			wantStatus: 0,
		},
		{
			name:       "different IP rejected",
			handler:    Handler{Target: "10.0.0.1", AllowedHosts: []string{"10.0.0.1"}},
			reqHost:    "10.0.0.2",
			wantStatus: http.StatusMisdirectedRequest,
		},
		{
			name:       "IDN unicode host matches punycode allow entry",
			handler:    Handler{Target: "xn--bcher-kva.example", AllowedHosts: []string{"xn--bcher-kva.example"}},
			reqHost:    "bücher.example",
			wantStatus: 0,
		},
		{
			name:       "IDN punycode host matches unicode allow entry",
			handler:    Handler{AllowedHosts: []string{"bücher.example"}},
			reqHost:    "xn--bcher-kva.example",
			targetVar:  "xn--bcher-kva.example",
			wantStatus: 0,
			wantVar:    "xn--bcher-kva.example",
		},
		{
			name:       "placeholder target resolved from replacer",
			handler:    Handler{Target: "{target_placeholder}", AllowedHosts: []string{"api.example.com"}},
			reqHost:    "api.example.com",
			replTarget: "api.example.com",
			wantStatus: 0,
			wantVar:    "api.example.com",
		},
		{
			name:       "placeholder target mismatch rejected",
			handler:    Handler{Target: "{target_placeholder}", AllowedHosts: []string{"api.example.com"}},
			reqHost:    "evil.example.org",
			replTarget: "api.example.com",
			wantStatus: http.StatusMisdirectedRequest,
		},
		{
			name:       "default target read from request var",
			handler:    Handler{AllowedHosts: []string{"api.example.com"}},
			reqHost:    "api.example.com",
			targetVar:  "api.example.com",
			wantStatus: 0,
			wantVar:    "api.example.com",
		},
		{
			name:       "unresolved placeholder target rejected",
			handler:    Handler{Target: "{missing_placeholder}", AllowedHosts: []string{"api.example.com"}},
			reqHost:    "api.example.com",
			wantStatus: http.StatusMisdirectedRequest,
		},
		{
			name:       "empty target falls back to request host",
			handler:    Handler{AllowedHosts: []string{"api.example.com"}},
			reqHost:    "api.example.com",
			wantStatus: 0,
			wantVar:    "api.example.com",
		},
		{
			name:       "custom status code honored",
			handler:    Handler{Target: "api.example.com", AllowedHosts: []string{"api.example.com"}, StatusCode: http.StatusForbidden},
			reqHost:    "evil.example.org",
			wantStatus: http.StatusForbidden,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := mustProvision(t, tc.handler)

			req := httptest.NewRequest(http.MethodGet, "https://host/resource", nil)
			req.Host = tc.reqHost
			req.RequestURI = "/resource"
			repl := caddyhttp.NewTestReplacer(req)
			if tc.replTarget != "" {
				repl.Set("target_placeholder", tc.replTarget)
			}
			ctx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl)
			ctx = context.WithValue(ctx, caddyhttp.VarsCtxKey, map[string]any{})
			req = req.WithContext(ctx)
			if tc.targetVar != "" {
				caddyhttp.SetVar(req.Context(), targetVarKey, tc.targetVar)
			}

			reachedNext := false
			next := caddyhttp.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) error {
				reachedNext = true
				return nil
			})

			rec := httptest.NewRecorder()
			err := h.ServeHTTP(rec, req, next)

			if tc.wantStatus == 0 {
				if err != nil {
					t.Fatalf("case %d: expected next handler, got error: %v", i, err)
				}
				if !reachedNext {
					t.Fatalf("case %d: request was rejected before reaching next handler", i)
				}
			} else {
				if reachedNext {
					t.Fatalf("case %d: request unexpectedly reached next handler", i)
				}
				var handlerErr caddyhttp.HandlerError
				if !errors.As(err, &handlerErr) {
					t.Fatalf("case %d: expected HandlerError, got %v", i, err)
				}
				if handlerErr.StatusCode != tc.wantStatus {
					t.Errorf("case %d: status = %d, want %d", i, handlerErr.StatusCode, tc.wantStatus)
				}
			}

			if tc.wantVar != "" {
				if got, _ := caddyhttp.GetVar(req.Context(), targetVarKey).(string); got != tc.wantVar {
					t.Errorf("case %d: target var = %q, want %q", i, got, tc.wantVar)
				}
			}
		})
	}
}

func TestRejectLogsMismatch(t *testing.T) {
	core, logs := observer.New(zap.ErrorLevel)
	h := Handler{
		Target:       "api.example.com",
		AllowedHosts: []string{"api.example.com"},
		StatusCode:   http.StatusMisdirectedRequest,
		logger:       zap.New(core),
	}

	req := httptest.NewRequest(http.MethodGet, "https://evil.example.org/resource", nil)
	req.Host = "evil.example.org"
	req.RemoteAddr = "192.0.2.10:1234"
	if err := h.reject(req, "api.example.com", errors.New("host mismatch")); err == nil {
		t.Fatal("expected rejection error")
	}

	entries := logs.FilterMessage("rejected request: Host header is not consistent with route target").All()
	if len(entries) != 1 {
		t.Fatalf("expected one rejection log entry, got %d", len(entries))
	}
	fields := entries[0].ContextMap()
	for _, key := range []string{"host", "route_target", "remote", "method", "uri", "error"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("log entry missing field %q: %v", key, fields)
		}
	}
	if fields["host"] != "evil.example.org" {
		t.Errorf("logged host = %v, want evil.example.org", fields["host"])
	}
	if fields["route_target"] != "api.example.com" {
		t.Errorf("logged route_target = %v, want api.example.com", fields["route_target"])
	}
}

func TestDecision5000Under2ms(t *testing.T) {
	const entries = 5000
	allowed := make([]string, entries)
	for i := range allowed {
		allowed[i] = fmt.Sprintf("host-%d.example.com", i)
	}
	h := Handler{Target: "service.example.com", AllowedHosts: allowed}
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	probe, err := normalizeHost(allowed[entries-1])
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	if !h.allowed(probe) {
		t.Fatal("expected host near the end of the table to be allowed")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Millisecond {
		t.Fatalf("5000-entry decision took %v, exceeds 2ms budget", elapsed)
	}
}

func TestValidateRequiresAllowSet(t *testing.T) {
	h := Handler{Target: "api.example.com"}
	if err := h.Validate(); err == nil {
		t.Fatal("expected validation error for empty allow set, got none")
	}
}

func TestProvisionRejectsInvalidHost(t *testing.T) {
	for _, h := range []Handler{
		{Target: "api.example.com", AllowedHosts: []string{"xn--0"}},
		{Target: "xn--0", AllowedHosts: []string{"api.example.com"}},
	} {
		if err := h.Provision(caddy.Context{}); err == nil {
			t.Fatalf("expected provision error for %+v, got none", h)
		}
	}
}

func TestProvisionRejectsInvalidStatusCode(t *testing.T) {
	bad := Handler{Target: "api.example.com", AllowedHosts: []string{"api.example.com"}, StatusCode: 99}
	if err := bad.Provision(caddy.Context{}); err == nil {
		t.Fatal("expected provision error for out-of-range status code, got none")
	}
}

func mustProvision(t *testing.T, h Handler) Handler {
	t.Helper()
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision failed: %v", err)
	}
	if err := h.Validate(); err != nil {
		t.Fatalf("validation failed: %v", err)
	}
	return h
}
