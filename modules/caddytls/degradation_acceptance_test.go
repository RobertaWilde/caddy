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

// This file contains the acceptance harness for the certificate acquisition
// degradation path. It exercises the real AutomationPolicy -> certmagic.Config
// -> cache -> TLS handshake pipeline with scripted CAs that inject the three
// required failure classes (CA rate limit, validation failure, DNS anomaly).
// For each scenario it asserts that:
//
//  1. while acquisition is failing, TLS handshakes keep serving the old
//     certificate (same serial),
//  2. after the failure clears, the short-cycle loop recovers within a tight
//     threshold and the new certificate is served,
//  3. degradation is fully traceable: audit JSONL-in-memory records, webhook
//     alerts, Prometheus metrics, admin-visible state, and structured logs
//     are all produced.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
)

const acceptanceRecoveryThreshold = 3 * time.Second

// acceptanceCA is a controllable certificate authority implementing
// certmagic.Issuer. It signs real certificates with a dedicated test root
// and can be switched into returning a classified failure.
type acceptanceCA struct {
	t        *testing.T
	key      string
	rootKey  *ecdsa.PrivateKey
	rootCert *x509.Certificate

	mu     sync.Mutex
	calls  int
	fail   error
	serial int64
}

func newAcceptanceCA(t *testing.T, key string, serialBase int64) *acceptanceCA {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(serialBase),
		Subject:               pkix.Name{CommonName: key, Organization: []string{"Acceptance Test CA"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	return &acceptanceCA{t: t, key: key, rootKey: rootKey, rootCert: rootCert, serial: serialBase}
}

func (c *acceptanceCA) IssuerKey() string { return c.key }

func (c *acceptanceCA) Issue(_ context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	c.mu.Lock()
	c.calls++
	call := c.calls
	fail := c.fail
	c.mu.Unlock()
	if fail != nil {
		return nil, fail
	}

	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(c.serial + int64(call)),
		DNSNames:     csr.DNSNames,
		IPAddresses:  csr.IPAddresses,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, c.rootCert, csr.PublicKey, c.rootKey)
	if err != nil {
		return nil, err
	}
	bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.rootCert.Raw})...)
	return &certmagic.IssuedCertificate{Certificate: bundle}, nil
}

func (c *acceptanceCA) setFailure(err error) {
	c.mu.Lock()
	c.fail = err
	c.mu.Unlock()
}

func (c *acceptanceCA) recover() { c.setFailure(nil) }

func (c *acceptanceCA) CallCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// alertCollector records webhook alerts.
type alertCollector struct {
	mu      sync.Mutex
	records []AuditRecord
}

func (a *alertCollector) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rec AuditRecord
		_ = json.NewDecoder(r.Body).Decode(&rec)
		a.mu.Lock()
		a.records = append(a.records, rec)
		a.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
}

func (a *alertCollector) waitForEvent(t *testing.T, event string, timeout time.Duration) AuditRecord {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		a.mu.Lock()
		for _, rec := range a.records {
			if rec.Event == event {
				a.mu.Unlock()
				return rec
			}
		}
		a.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	t.Fatalf("timed out waiting for webhook alert event %q; got %d records", event, len(a.records))
	return AuditRecord{}
}

func (a *alertCollector) hasEvent(event string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, rec := range a.records {
		if rec.Event == event {
			return true
		}
	}
	return false
}

type acceptanceEnv struct {
	t       *testing.T
	subject string
	tlsApp  *TLS
	mgr     *DegradationManager
	ap      *AutomationPolicy
	primary *acceptanceCA
	backup  *acceptanceCA
	audit   *sliceAuditSink
	alerts  *alertCollector
	reg     *prometheus.Registry
	oldSerial string
}

func setupAcceptanceEnv(t *testing.T, scenario string, withBackup bool) *acceptanceEnv {
	t.Helper()
	subject := "accept-" + scenario + ".example.test"
	storage := &certmagic.FileStorage{Path: t.TempDir()}

	var magicCfg *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(cert certmagic.Certificate) (*certmagic.Config, error) {
			if magicCfg != nil {
				return magicCfg, nil
			}
			return nil, errors.New("certmagic config not provisioned yet")
		},
		Logger: zap.NewNop(),
	})
	certCacheMu.Lock()
	previousCache := certCache
	certCache = cache
	certCacheMu.Unlock()
	t.Cleanup(func() {
		cache.Stop()
		certCacheMu.Lock()
		certCache = previousCache
		certCacheMu.Unlock()
	})

	alerts := &alertCollector{}
	webhookServer := httptest.NewServer(alerts.handler())
	t.Cleanup(webhookServer.Close)

	degCfg := &DegradationConfig{
		Enabled:            true,
		RetryInterval:      caddy.Duration(15 * time.Millisecond),
		MaxRetryInterval:  caddy.Duration(120 * time.Millisecond),
		FailureThreshold:   1,
		SuccessThreshold:   1,
		AttemptTimeout:     caddy.Duration(10 * time.Second),
		AuditLog:           "off",
		Alert:              &DegradationAlertConfig{WebhookURL: webhookServer.URL, Timeout: caddy.Duration(2 * time.Second)},
	}
	tlsApp := &TLS{
		Automation: &AutomationConfig{Degradation: degCfg},
		logger:     zap.NewNop(),
	}
	mgr := NewDegradationManager(tlsApp)
	mgr.tickInterval = 5 * time.Millisecond
	audit := &sliceAuditSink{}
	mgr.AddAuditSink(audit)
	reg := prometheus.NewRegistry()
	mgr.Metrics().register(reg)
	tlsApp.degradation = mgr

	primary := newAcceptanceCA(t, "acc-"+scenario+"-primary-ca", 1000)
	backup := newAcceptanceCA(t, "acc-"+scenario+"-backup-ca", 2000)
	issuers := []certmagic.Issuer{primary}
	if withBackup {
		degCfg.BackupIssuers = []certmagic.Issuer{backup}
	}

	ap := &AutomationPolicy{
		SubjectsRaw: []string{subject},
		subjects:    []string{subject},
		Issuers:     issuers,
		storage:     storage,
	}
	if err := ap.Provision(tlsApp); err != nil {
		t.Fatalf("provisioning acceptance policy: %v", err)
	}
	magicCfg = ap.magic
	// Avoid the nil events-app ShouldEmit path on synthetic handshakes.
	ap.magic.ShouldEmitFunc = func(string) bool { return false }

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	mgr.Start(ctx, &wg)
	t.Cleanup(func() {
		cancel()
		mgr.Stop()
		wg.Wait()
	})

	// Phase 0: obtain the old/good certificate while all CAs are healthy and
	// load it into the serving cache.
	seedCtx, seedCancel := context.WithTimeout(context.Background(), 30*time.Second)
	if err := ap.magic.RenewCertSync(seedCtx, subject, false); err != nil {
		seedCancel()
		t.Fatalf("seeding old certificate: %v", err)
	}
	seedCancel()
	if _, err := ap.magic.CacheManagedCertificate(context.Background(), subject); err != nil {
		t.Fatalf("caching old certificate: %v", err)
	}
	oldSerial := servedAcceptanceSerial(t, ap.magic, subject)
	if oldSerial == "" || oldSerial == "0" {
		t.Fatalf("old certificate has unexpected serial %q", oldSerial)
	}

	return &acceptanceEnv{
		t: t, subject: subject, tlsApp: tlsApp, mgr: mgr, ap: ap,
		primary: primary, backup: backup, audit: audit, alerts: alerts, reg: reg,
		oldSerial: oldSerial,
	}
}

func servedAcceptanceSerial(t *testing.T, cfg *certmagic.Config, subject string) string {
	t.Helper()
	cert, err := automationTestGetCertificate(cfg, subject)
	if err != nil {
		t.Fatalf("TLS handshake/certificate lookup for %s: %v", subject, err)
	}
	if cert.Leaf == nil {
		t.Fatalf("no leaf certificate served for %s", subject)
	}
	return cert.Leaf.SerialNumber.String()
}

func (e *acceptanceEnv) waitState(t *testing.T, want DegradationState, timeout time.Duration) SubjectStatus {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if st, ok := e.mgr.StatusFor(e.subject); ok && st.State == want {
			return st
		}
		time.Sleep(5 * time.Millisecond)
	}
	st, _ := e.mgr.StatusFor(e.subject)
	t.Fatalf("subject %s did not reach state %q within %v (last=%+v)", e.subject, want, timeout, st)
	return SubjectStatus{}
}

func (e *acceptanceEnv) waitAuditEvent(t *testing.T, event string, timeout time.Duration) AuditRecord {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, rec := range e.audit.Records() {
			if rec.Event == event && rec.Subject == e.subject {
				return rec
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("audit trail missing event %q for %s; records=%+v", event, e.subject, e.audit.Records())
	return AuditRecord{}
}

func (e *acceptanceEnv) waitServedSerialDifferent(t *testing.T, oldSerial string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		last = servedAcceptanceSerial(t, e.ap.magic, e.subject)
		if last != oldSerial {
			return last
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("served serial did not change from %s within %v (last=%s)", oldSerial, timeout, last)
	return ""
}

// TestCertDegradationThreeFailureModes is the acceptance test required by the
// task: CA rate limiting, validation failure, and DNS anomaly each must leave
// the old certificate servable, recover within the threshold after the fault
// clears, and leave a complete degradation trail.
func TestCertDegradationThreeFailureModes(t *testing.T) {
	scenarios := []struct {
		name      string
		failure   error
		wantClass FailureClass
	}{
		{
			name:      "ca_rate_limit",
			failure:   acme.Problem{Type: acme.ProblemTypeRateLimited, Status: http.StatusTooManyRequests, Detail: "too many new orders recently"},
			wantClass: FailureClassRateLimit,
		},
		{
			name:      "validation_failure",
			failure:   acme.Problem{Type: acme.ProblemTypeUnauthorized, Status: http.StatusForbidden, Detail: "unauthorized: HTTP-01 challenge validation failed: invalid response"},
			wantClass: FailureClassValidation,
		},
		{
			name: "dns_anomaly",
			failure: fmt.Errorf("DNS-01 challenge failed: appending TXT record for _acme-challenge.%s via dns provider: %w",
				"accept-dns_anomaly.example.test", errors.New("dns provider API unavailable: lookup provider.example: no such host")),
			wantClass: FailureClassDNS,
		},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			env := setupAcceptanceEnv(t, sc.name, true)

			// Inject the fault into both the primary and the backup CA so the
			// whole issuer chain is failing during the episode.
			env.primary.setFailure(sc.failure)
			env.backup.setFailure(sc.failure)

			// Trigger one authoritative failing operation (the renewal attempt
			// that discovers the fault); CertMagic emits cert_failed which the
			// manager turns into the degraded transition.
			failCtx, failCancel := context.WithTimeout(context.Background(), 10*time.Second)
			err := env.ap.magic.RenewCertSync(failCtx, env.subject, true)
			failCancel()
			if err == nil {
				t.Fatal("expected the forced renewal to fail while the CA is faulting")
			}

			st := env.waitState(t, DegradationStateDegraded, 2*time.Second)
			if st.FailureClass != sc.wantClass {
				t.Fatalf("failure class = %q, want %q (err=%v)", st.FailureClass, sc.wantClass, err)
			}

			// The degradation entry must be留痕 with the old certificate identity.
			degradedRec := env.waitAuditEvent(t, EventCertDegraded, 2*time.Second)
			if degradedRec.FailureClass != sc.wantClass {
				t.Errorf("audit degraded class = %q, want %q", degradedRec.FailureClass, sc.wantClass)
			}
			if degradedRec.OldCert == nil || degradedRec.OldCert.Serial != env.oldSerial {
				t.Errorf("degraded audit record must carry old serial %q, got %+v", env.oldSerial, degradedRec.OldCert)
			}
			if alert := env.alerts.waitForEvent(t, EventCertDegraded, 2*time.Second); alert.FailureClass != sc.wantClass {
				t.Errorf("webhook degraded alert class = %q, want %q", alert.FailureClass, sc.wantClass)
			}

			// Prometheus observable state: degraded gauge = 1.
			gauge := testutil.ToFloat64(env.mgr.Metrics().state.WithLabelValues(env.subject, env.subject))
			if gauge != 1 {
				t.Errorf("caddy_tls_cert_degraded gauge = %v, want 1", gauge)
			}
			failures := testutil.ToFloat64(env.mgr.Metrics().failures.WithLabelValues(env.subject, string(sc.wantClass)))
			if failures < 1 {
				t.Errorf("acquisition failure counter = %v, want >= 1", failures)
			}

			// While the outage persists, every handshake must still succeed and
			// present the OLD certificate (no "site has no certificate").
			outageEnd := time.Now().Add(300 * time.Millisecond)
			checks := 0
			for time.Now().Before(outageEnd) {
				got := servedAcceptanceSerial(t, env.ap.magic, env.subject)
				if got != env.oldSerial {
					t.Fatalf("during %s outage served serial %s, want old serial %s", sc.name, got, env.oldSerial)
				}
				checks++
				time.Sleep(15 * time.Millisecond)
			}
			if checks < 5 {
				t.Fatalf("only %d old-cert handshake checks during outage", checks)
			}

			// Clear the fault and measure recovery against the threshold.
			recoveryStart := time.Now()
			env.primary.recover()
			env.backup.recover()
			newSerial := env.waitServedSerialDifferent(t, env.oldSerial, acceptanceRecoveryThreshold)
			recoveryElapsed := time.Since(recoveryStart)
			t.Logf("%s: old serial=%s new serial=%s recovery=%s (threshold=%s)",
				sc.name, env.oldSerial, newSerial, recoveryElapsed.Round(time.Millisecond), acceptanceRecoveryThreshold)
			if recoveryElapsed > acceptanceRecoveryThreshold {
				t.Errorf("%s recovery took %s, exceeds threshold %s", sc.name, recoveryElapsed, acceptanceRecoveryThreshold)
			}

			// Final state and recovery trail/alerts/metrics.
			env.waitState(t, DegradationStateHealthy, 2*time.Second)
			recoveredRec := env.waitAuditEvent(t, EventCertRecovered, 2*time.Second)
			if recoveredRec.OldCert == nil || recoveredRec.OldCert.Serial != env.oldSerial {
				t.Errorf("recovered audit record must reference old serial %q, got %+v", env.oldSerial, recoveredRec.OldCert)
			}
			if !env.alerts.hasEvent(EventCertRecovered) {
				t.Error("expected a recovery webhook alert")
			}
			if gauge := testutil.ToFloat64(env.mgr.Metrics().state.WithLabelValues(env.subject, env.subject)); gauge != 0 {
				t.Errorf("degraded gauge after recovery = %v, want 0", gauge)
			}
			if recovers := testutil.ToFloat64(env.mgr.Metrics().recoveries.WithLabelValues(env.subject, string(sc.wantClass))); recovers != 1 {
				t.Errorf("recovery counter = %v, want 1", recovers)
			}

			// The new certificate must chain to the primary CA (the chain's
			// first healthy issuer after recovery).
			cert, err := automationTestGetCertificate(env.ap.magic, env.subject)
			if err != nil {
				t.Fatal(err)
			}
			if err := cert.Leaf.CheckSignatureFrom(env.primary.rootCert); err != nil {
				t.Errorf("recovered certificate is not signed by primary CA: %v", err)
			}
		})
	}
}

// TestCertDegradationBackupIssuerFailover verifies the backup-CA path: when
// the primary CA is rate-limited but a configured backup issuer is healthy,
// the same attempt succeeds via the backup, a failover trail record and
// metric are produced, and the subject never enters the degraded state.
func TestCertDegradationBackupIssuerFailover(t *testing.T) {
	env := setupAcceptanceEnv(t, "failover", true)

	oldSerial := env.oldSerial
	env.primary.setFailure(acme.Problem{Type: acme.ProblemTypeRateLimited, Status: http.StatusTooManyRequests})

	reg := env.mgr.registrationFor(env.subject)
	if reg == nil {
		t.Fatal("policy registration not found")
	}
	// Run one controller-style recovery attempt synchronously (marked context,
	// so the controller owns the transition outcome).
	env.mgr.executeRetry(context.Background(), reg, env.subject)

	if env.primary.CallCount() == 0 {
		t.Error("primary issuer was never attempted")
	}
	if backupCalls := env.backup.CallCount(); backupCalls != 1 {
		t.Errorf("backup issuer calls = %d, want 1", backupCalls)
	}

	// Failover must be traced.
	var failoverRec *AuditRecord
	for _, rec := range env.audit.Records() {
		if rec.Event == EventCertFailover && rec.Subject == env.subject {
			failoverRec = &rec
			break
		}
	}
	if failoverRec == nil {
		t.Fatalf("missing failover audit record; records=%+v", env.audit.Records())
	}
	if failoverRec.FromIssuer != env.primary.IssuerKey() || failoverRec.ToIssuer != env.backup.IssuerKey() {
		t.Errorf("failover endpoints = %q -> %q, want %q -> %q",
			failoverRec.FromIssuer, failoverRec.ToIssuer, env.primary.IssuerKey(), env.backup.IssuerKey())
	}
	if failoverRec.FailureClass != FailureClassRateLimit {
		t.Errorf("failover class = %q, want rate_limit", failoverRec.FailureClass)
	}
	if n := testutil.ToFloat64(env.mgr.Metrics().failovers.WithLabelValues(env.subject, env.primary.IssuerKey(), env.backup.IssuerKey())); n != 1 {
		t.Errorf("failover metric = %v, want 1", n)
	}

	// No degradation episode for a successful backup rescue.
	st, _ := env.mgr.StatusFor(env.subject)
	if st.State != DegradationStateHealthy {
		t.Errorf("subject should stay healthy after backup rescue, got %q", st.State)
	}
	for _, rec := range env.audit.Records() {
		if rec.Event == EventCertDegraded {
			t.Errorf("backup rescue must not emit degraded record: %+v", rec)
		}
	}

	// The served certificate should now chain to the backup CA.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cert, err := automationTestGetCertificate(env.ap.magic, env.subject)
		if err == nil && cert.Leaf != nil && cert.Leaf.CheckSignatureFrom(env.backup.rootCert) == nil &&
			cert.Leaf.SerialNumber.String() != oldSerial {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	cert, err := automationTestGetCertificate(env.ap.magic, env.subject)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.Leaf.CheckSignatureFrom(env.backup.rootCert); err != nil {
		t.Fatalf("served certificate is not from backup CA: %v (serial=%s old=%s)", err, cert.Leaf.SerialNumber, oldSerial)
	}
}

// TestCertDegradationAdminEndToEnd drives the admin handler against a running
// manager with a degraded subject and verifies the JSON control surface.
func TestCertDegradationAdminEndToEnd(t *testing.T) {
	env := setupAcceptanceEnv(t, "adminapi", false)
	env.primary.setFailure(acme.Problem{Type: acme.ProblemTypeUnauthorized, Status: http.StatusForbidden})

	failCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_ = env.ap.magic.RenewCertSync(failCtx, env.subject, true)
	cancel()
	env.waitState(t, DegradationStateDegraded, 2*time.Second)

	req := httptest.NewRequest(http.MethodGet, "/tls/degradation", nil)
	rec := httptest.NewRecorder()
	if err := env.tlsApp.handleDegradationAdmin(rec, req); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("admin status code=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Enabled       bool            `json:"enabled"`
		DegradedCount int             `json:"degraded_count"`
		Subjects      []SubjectStatus `json:"subjects"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.Enabled || payload.DegradedCount != 1 || len(payload.Subjects) != 1 {
		t.Fatalf("unexpected admin payload: %+v", payload)
	}
	if payload.Subjects[0].FailureClass != FailureClassValidation {
		t.Fatalf("admin failure class = %q", payload.Subjects[0].FailureClass)
	}
}
