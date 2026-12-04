// Copyright 2025 Matthew Holt and The Caddy Authors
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

package caddytls

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
)

func TestClassifyCertificateError(t *testing.T) {
	dnsProviderErr := errors.New(`DNS challenge failed: appending TXT record "_acme-challenge.example.test" via dns provider: lookup dns.example: no such host`)

	for _, tc := range []struct {
		name string
		err  error
		want FailureClass
	}{
		{name: "nil", err: nil, want: FailureClassNone},
		{name: "acme rate limited problem", err: acme.Problem{Type: acme.ProblemTypeRateLimited, Status: http.StatusTooManyRequests, Detail: "too many orders"}, want: FailureClassRateLimit},
		{name: "http 429 wrapped", err: fmt.Errorf("acme: HTTP 429 - urn:ietf:params:acme:error:rateLimited"), want: FailureClassRateLimit},
		{name: "acme unauthorized challenge", err: acme.Problem{Type: acme.ProblemTypeUnauthorized, Status: http.StatusForbidden, Detail: "Invalid response from http://example.test/.well-known/acme-challenge/x"}, want: FailureClassValidation},
		{name: "acme dns problem", err: acme.Problem{Type: acme.ProblemTypeDNS, Detail: "DNS problem: NXDOMAIN"}, want: FailureClassDNS},
		{name: "dns provider outage", err: dnsProviderErr, want: FailureClassDNS},
		{name: "dns propagation timeout", err: errors.New("waiting for DNS TXT record propagation timed out after 2m0s"), want: FailureClassDNS},
		{name: "validation keyword", err: errors.New("challenge failed: key authorization mismatch for http-01"), want: FailureClassValidation},
		{name: "network timeout", err: errors.New("Post \"https://acme.example/directory\": dial tcp 10.0.0.1:443: i/o timeout"), want: FailureClassNetwork},
		{name: "connection reset", err: errors.New("read tcp 127.0.0.1:54321: connection reset by peer"), want: FailureClassNetwork},
		{name: "lock busy", err: errors.New(`[example.test] Obtain: unable to acquire lock "cert_issue_example.test": lock held`), want: FailureClassStorage},
		{name: "unknown", err: errors.New("something unusual happened"), want: FailureClassUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyCertificateError(tc.err); got != tc.want {
				t.Errorf("classifyCertificateError() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIsLockBusyError(t *testing.T) {
	if !isLockBusyError(errors.New("unable to acquire lock 'x'")) {
		t.Error("expected lock busy detection")
	}
	if isLockBusyError(errors.New("rate limit exceeded")) {
		t.Error("rate limit error must not be classified as lock busy")
	}
	if isLockBusyError(nil) {
		t.Error("nil error is not lock busy")
	}
}

func TestDegradationConfigDefaultsAndJSONCompatibility(t *testing.T) {
	// Minimal legacy-style JSON without the new block must still unmarshal
	// and leave degradation disabled (backward compatibility).
	var policy AutomationPolicy
	if err := json.Unmarshal([]byte(`{"subjects":["example.com"],"issuers":[{"module":"acme"}]}`), &policy); err != nil {
		t.Fatalf("legacy policy JSON failed to unmarshal: %v", err)
	}
	if policy.Degradation != nil {
		t.Fatal("absent degradation block must remain nil")
	}

	// New config with compressed timings round-trips through JSON.
	raw := `{
		"enabled": true,
		"retry_interval": "100ms",
		"max_retry_interval": "1s",
		"failure_threshold": 2,
		"audit_log": "/tmp/degrade.jsonl",
		"alert": {"webhook_url": "http://127.0.0.1:9/hook", "timeout": "2s"},
		"backup_issuers": [{"module": "acme", "ca": "https://backup.example/directory"}]
	}`
	var cfg DegradationConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("degradation JSON failed to unmarshal: %v", err)
	}
	if !cfg.Enabled || cfg.RetryInterval != caddy.Duration(100*time.Millisecond) {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.FailureThreshold != 2 || cfg.AuditLog != "/tmp/degrade.jsonl" {
		t.Fatalf("unexpected scalar fields: %+v", cfg)
	}
	if cfg.Alert == nil || cfg.Alert.WebhookURL != "http://127.0.0.1:9/hook" || cfg.Alert.Timeout != caddy.Duration(2*time.Second) {
		t.Fatalf("unexpected alert config: %+v", cfg.Alert)
	}
	if len(cfg.BackupIssuersRaw) != 1 {
		t.Fatalf("backup issuers raw not preserved: %v", cfg.BackupIssuersRaw)
	}
	var backupRaw map[string]any
	if err := json.Unmarshal(cfg.BackupIssuersRaw[0], &backupRaw); err != nil {
		t.Fatalf("backup issuer raw is not JSON: %v", err)
	}
	if backupRaw["module"] != "acme" || backupRaw["ca"] != "https://backup.example/directory" {
		t.Fatalf("unexpected backup issuer raw: %v", backupRaw)
	}

	resolved := (&DegradationConfig{Enabled: true}).resolved()
	if time.Duration(resolved.RetryInterval) != defaultDegradationRetryInterval {
		t.Errorf("default retry interval = %v, want %v", resolved.RetryInterval, defaultDegradationRetryInterval)
	}
	if time.Duration(resolved.MaxRetryInterval) != defaultDegradationMaxRetryInterval {
		t.Errorf("default max retry interval = %v", resolved.MaxRetryInterval)
	}
	if resolved.FailureThreshold != 1 || resolved.SuccessThreshold != 1 || resolved.AttemptTimeout <= 0 {
		t.Errorf("defaults not applied: %+v", resolved)
	}

	// Disabled config stays inactive even with timing values.
	if (&DegradationConfig{RetryInterval: caddy.Duration(time.Second)}).active() {
		t.Error("degradation without enabled=true must be inactive")
	}
}

func TestDegradationBackoffSchedule(t *testing.T) {
	m := NewDegradationManager(&TLS{logger: zap.NewNop()})
	cfg := (&DegradationConfig{
		RetryInterval:    caddy.Duration(10 * time.Millisecond),
		MaxRetryInterval: caddy.Duration(80 * time.Millisecond),
	}).resolved()
	now := time.Unix(1_000_000, 0)
	want := []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond, 80 * time.Millisecond}
	for attempt, w := range want {
		got := m.nextRetryTime(attempt+1, cfg, now).Sub(now)
		if got != w {
			t.Errorf("attempt %d: backoff = %v, want %v", attempt+1, got, w)
		}
	}
}

func TestDegradationStateTransitionsAndTrail(t *testing.T) {
	tlsApp := &TLS{logger: zap.NewNop()}
	m := NewDegradationManager(tlsApp)
	sink := &sliceAuditSink{}
	m.AddAuditSink(sink)
	reg := prometheus.NewRegistry()
	m.Metrics().register(reg)

	ap := &AutomationPolicy{
		SubjectsRaw: []string{"app.example.test"},
		subjects:    []string{"app.example.test"},
		Issuers:      []certmagic.Issuer{newAutomationTestIssuer(t, "primary-ca")},
	}
	cfg := (&DegradationConfig{Enabled: true, RetryInterval: caddy.Duration(time.Second)}).resolved()
	m.RegisterPolicy(ap, cfg)

	// A rate-limit failure transitions to degraded and leaves a trail record.
	rateErr := acme.Problem{Type: acme.ProblemTypeRateLimited, Status: http.StatusTooManyRequests, Detail: "rate limit"}
	m.onOperationFailure(nil, "app.example.test", rateErr, "acme")
	st, ok := m.StatusFor("app.example.test")
	if !ok || st.State != DegradationStateDegraded {
		t.Fatalf("expected degraded state, got %+v ok=%v", st, ok)
	}
	if st.FailureClass != FailureClassRateLimit || st.TotalFailures != 1 {
		t.Fatalf("unexpected state after failure: %+v", st)
	}
	if gauge := testutil.ToFloat64(m.Metrics().state.WithLabelValues("app.example.test", "app.example.test")); gauge != 1 {
		t.Errorf("degraded gauge = %v, want 1", gauge)
	}
	records := sink.Records()
	if len(records) != 1 || records[0].Event != EventCertDegraded || records[0].FailureClass != FailureClassRateLimit {
		t.Fatalf("expected one degraded audit record, got %+v", records)
	}

	// A success recovers and writes the recovery trail.
	m.onOperationSuccess("app.example.test", "primary-ca", true)
	st, _ = m.StatusFor("app.example.test")
	if st.State != DegradationStateHealthy || st.TotalRecoveries != 1 {
		t.Fatalf("expected recovered healthy state, got %+v", st)
	}
	if gauge := testutil.ToFloat64(m.Metrics().state.WithLabelValues("app.example.test", "app.example.test")); gauge != 0 {
		t.Errorf("degraded gauge after recovery = %v, want 0", gauge)
	}
	records = sink.Records()
	if len(records) != 2 || records[1].Event != EventCertRecovered {
		t.Fatalf("expected degraded+recovered audit records, got %+v", records)
	}
}

func TestJSONLAuditSinkPersistsTrail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "events.jsonl")
	sink, err := newJSONLAuditSink(path)
	if err != nil {
		t.Fatal(err)
	}
	sink.WriteAuditRecord(AuditRecord{Time: time.Now().UTC(), Event: EventCertDegraded, Subject: "a.example", FailureClass: FailureClassDNS})
	sink.WriteAuditRecord(AuditRecord{Time: time.Now().UTC(), Event: EventCertRecovered, Subject: "a.example"})
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL lines, got %d: %s", len(lines), data)
	}
	var rec AuditRecord
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatalf("invalid JSONL record: %v", err)
	}
	if rec.Event != EventCertDegraded || rec.FailureClass != FailureClassDNS || rec.Subject != "a.example" {
		t.Fatalf("unexpected record: %+v", rec)
	}
}

func TestDegradationAdminHandler(t *testing.T) {
	tlsApp := &TLS{logger: zap.NewNop()}
	m := NewDegradationManager(tlsApp)
	m.ensureSubject("api.example.test", "api.example.test")
	m.mu.Lock()
	m.states["api.example.test"].State = DegradationStateDegraded
	m.states["api.example.test"].FailureClass = FailureClassValidation
	m.mu.Unlock()
	tlsApp.degradation = m

	// GET collection
	req := httptest.NewRequest(http.MethodGet, "/tls/degradation", nil)
	rec := httptest.NewRecorder()
	if err := tlsApp.handleDegradationAdmin(rec, req); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Enabled      bool            `json:"enabled"`
		DegradedCount int            `json:"degraded_count"`
		Subjects     []SubjectStatus `json:"subjects"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if !listResp.Enabled || listResp.DegradedCount != 1 || len(listResp.Subjects) != 1 {
		t.Fatalf("unexpected list response: %+v", listResp)
	}

	// GET one subject
	req = httptest.NewRequest(http.MethodGet, "/tls/degradation?subject=api.example.test", nil)
	rec = httptest.NewRecorder()
	if err := tlsApp.handleDegradationAdmin(rec, req); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"state":"degraded"`) {
		t.Fatalf("single subject response code=%d body=%s", rec.Code, rec.Body.String())
	}

	// GET unknown subject -> 404
	req = httptest.NewRequest(http.MethodGet, "/tls/degradation?subject=nope.example", nil)
	rec = httptest.NewRecorder()
	_ = tlsApp.handleDegradationAdmin(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown subject, got %d", rec.Code)
	}

	// POST retry -> 202 with queued count (no registrations -> 0)
	req = httptest.NewRequest(http.MethodPost, "/tls/degradation/retry", strings.NewReader(`{"subject":"api.example.test"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	if err := tlsApp.handleDegradationAdmin(rec, req); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"queued":0`) {
		t.Fatalf("retry response code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Method not allowed on retry path with GET
	req = httptest.NewRequest(http.MethodGet, "/tls/degradation/retry", nil)
	rec = httptest.NewRecorder()
	_ = tlsApp.handleDegradationAdmin(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}

	// No manager configured -> enabled false empty list
	emptyTLS := &TLS{logger: zap.NewNop()}
	req = httptest.NewRequest(http.MethodGet, "/tls/degradation", nil)
	rec = httptest.NewRecorder()
	if err := emptyTLS.handleDegradationAdmin(rec, req); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("expected disabled response, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestDegradationAdminModuleRoutes(t *testing.T) {
	routes := DegradationAdminAPI{}.Routes()
	if len(routes) != 2 {
		t.Fatalf("expected 2 admin routes, got %d", len(routes))
	}
	patterns := map[string]bool{}
	for _, route := range routes {
		patterns[route.Pattern] = true
		if route.Handler == nil {
			t.Fatalf("route %s has nil handler", route.Pattern)
		}
	}
	if !patterns["/tls/degradation"] || !patterns["/tls/degradation/"] {
		t.Fatalf("unexpected route patterns: %v", patterns)
	}
	info := DegradationAdminAPI{}.CaddyModule()
	if info.ID != "admin.api.tls_degradation" {
		t.Fatalf("unexpected module ID: %s", info.ID)
	}
}
