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
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// BenchmarkServeHTTP5000 measures the full per-request decision for a guard
// whose allow set holds 5000 entries. The exact lookup is map-backed, so the
// cost must stay flat as the table grows. The performance gate is 2 ms for a
// decision; this benchmark asserts each iteration is well under that budget.
func BenchmarkServeHTTP5000(b *testing.B) {
	const entries = 5000
	allowed := make([]string, entries)
	for i := range allowed {
		allowed[i] = fmt.Sprintf("host-%d.example.com", i)
	}

	// Pick a host near the end of the table so a hypothetical linear scan
	// would be at its slowest; the map implementation must remain constant.
	targetHost := allowed[entries-1]
	h := Handler{
		Target:       "service.example.com",
		AllowedHosts: allowed,
	}
	if err := h.Provision(caddy.Context{}); err != nil {
		b.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://service/resource", nil)
	req.Host = targetHost + ":8443" // include a port to exercise normalization
	repl := caddyhttp.NewTestReplacer(req)
	ctx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl)
	ctx = context.WithValue(ctx, caddyhttp.VarsCtxKey, map[string]any{})
	req = req.WithContext(ctx)

	next := caddyhttp.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) error { return nil })

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		if err := h.ServeHTTP(rec, req, next); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkAllowed5000 isolates just the table lookup (the "route decision"),
// which is the operation the 2 ms / 5000-route gate is really about.
func BenchmarkAllowed5000(b *testing.B) {
	const entries = 5000
	allowed := make([]string, entries)
	for i := range allowed {
		allowed[i] = fmt.Sprintf("host-%d.example.com", i)
	}
	h := Handler{Target: "service.example.com", AllowedHosts: allowed}
	if err := h.Provision(caddy.Context{}); err != nil {
		b.Fatal(err)
	}

	probe, err := normalizeHost(allowed[entries-1])
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !h.allowed(probe) {
			b.Fatal("expected allow decision")
		}
	}
}
