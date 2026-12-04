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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
)

const (
	// DegradationStateHealthy means certificate acquisition is succeeding
	// and no degradation episode is active.
	DegradationStateHealthy DegradationState = "healthy"

	// DegradationStateDegraded means acquisition has failed and Caddy is
	// serving the last known good certificate while the short-cycle retry
	// loop and backup issuers work to recover.
	DegradationStateDegraded DegradationState = "degraded"
)

// Failure classes group acquisition failures for metrics, logs, alerts, and
// the retry strategy.
const (
	// FailureClassNone indicates no failure (successful operation).
	FailureClassNone FailureClass = ""

	FailureClassRateLimit  FailureClass = "rate_limit"
	FailureClassValidation FailureClass = "validation"
	FailureClassDNS        FailureClass = "dns"
	FailureClassNetwork    FailureClass = "network"
	FailureClassStorage    FailureClass = "storage"
	FailureClassUnknown    FailureClass = "unknown"
)

// Caddy events emitted on degradation transitions. Users can subscribe to
// these with the events app to route alerts to any event handler.
const (
	// EventCertDegraded is emitted when a subject enters the degraded state.
	EventCertDegraded = "tls_cert_degraded"
	// EventCertRecovered is emitted when a degraded subject recovers.
	EventCertRecovered = "tls_cert_recovered"
	// EventCertFailover is emitted when a backup issuer rescues an attempt
	// after a preceding issuer failed.
	EventCertFailover = "tls_cert_issuer_failover"
)

// Default timing for the short-cycle recovery loop. These are shorter than
// CertMagic's regular renewal backoff so a transient CA/DNS incident is
// ridden out quickly while the old certificate keeps being served.
const (
	defaultDegradationRetryInterval    = 30 * time.Second
	defaultDegradationMaxRetryInterval = 5 * time.Minute
	defaultDegradationAttemptTimeout   = 2 * time.Minute
	defaultDegradationAlertTimeout     = 5 * time.Second
	defaultDegradationTickInterval     = 500 * time.Millisecond
	defaultBusyRetryDelay              = time.Second
	// failoverWindow bounds how long after a failed issuer a later success
	// by another issuer is considered a same-attempt failover.
	failoverWindow = 10 * time.Second
)

// DegradationState is the current degradation status of one subject.
type DegradationState string

// FailureClass categorizes a certificate acquisition failure.
type FailureClass string

// DegradationConfig configures the certificate acquisition degradation path:
// backup CAs/issuers, a short-cycle retry loop, alerting, and an auditable
// trail of degradation state.
//
// It is optional and opt-in. When omitted or disabled, Caddy's certificate
// management behaves exactly as before this feature existed.
type DegradationConfig struct {
	// Enabled turns on the degradation controller for the policy, or for
	// every automation policy when set on automation.degradation.
	Enabled bool `json:"enabled,omitempty"`

	// BackupIssuers are additional certificate issuers (for example a
	// secondary ACME CA) appended to the policy's issuer chain. Each
	// acquisition or renewal attempt tries issuers in order, so a
	// rate-limited or failing primary CA is transparently followed by these
	// backup CAs; per-issuer outcomes are tracked.
	BackupIssuersRaw []json.RawMessage `json:"backup_issuers,omitempty" caddy:"namespace=tls.issuance inline_key=module"`

	// BackupIssuers are the decoded backup issuer modules; populated during
	// provisioning and Caddyfile adaptation.
	BackupIssuers []certmagic.Issuer `json:"-"`

	// RetryInterval is the base interval of the short-cycle recovery loop
	// while a subject is degraded. Each consecutive failed retry doubles the
	// wait up to MaxRetryInterval. Default: 30s.
	RetryInterval caddy.Duration `json:"retry_interval,omitempty"`

	// MaxRetryInterval caps the exponential backoff of the short-cycle
	// recovery loop. Default: 5m.
	MaxRetryInterval caddy.Duration `json:"max_retry_interval,omitempty"`

	// FailureThreshold is the number of consecutive failed acquisition
	// operations before a subject is marked degraded and alerts fire.
	// Default: 1 (the first total failure enters degradation).
	FailureThreshold int `json:"failure_threshold,omitempty"`

	// SuccessThreshold is the number of consecutive successful operations
	// required before a degraded subject is marked recovered. Default: 1.
	SuccessThreshold int `json:"success_threshold,omitempty"`

	// AttemptTimeout bounds a single controller-driven renewal attempt,
	// including waiting for the per-name certificate lock. Default: 2m.
	AttemptTimeout caddy.Duration `json:"attempt_timeout,omitempty"`

	// AuditLog is the path to an append-only JSONL file receiving every
	// degradation transition and failover record. When empty while the
	// controller is active, records are written to
	// <data_dir>/tls/degradation/events.jsonl. Use "off" to disable the
	// file trail; structured logs, metrics, Caddy events, and the admin API
	// still record the state.
	AuditLog string `json:"audit_log,omitempty"`

	// Alert configures outbound alerts on degradation state changes.
	Alert *DegradationAlertConfig `json:"alert,omitempty"`
}

// DegradationAlertConfig configures alerts sent when degradation state
// changes.
type DegradationAlertConfig struct {
	// WebhookURL receives a JSON POST of each degradation, recovery, and
	// failover record; the request body is an AuditRecord.
	WebhookURL string `json:"webhook_url,omitempty"`

	// WebhookHeaders are optional extra HTTP headers sent with webhook alerts.
	WebhookHeaders map[string]string `json:"webhook_headers,omitempty"`

	// Timeout for the webhook HTTP request. Default: 5s.
	Timeout caddy.Duration `json:"timeout,omitempty"`
}

// active reports whether the configuration enables the degradation path.
func (c *DegradationConfig) active() bool {
	return c != nil && c.Enabled
}

// resolved returns a copy of c with defaulted timing and thresholds. It is
// nil-safe.
func (c *DegradationConfig) resolved() *DegradationConfig {
	if c == nil {
		return nil
	}
	d := *c
	if d.RetryInterval <= 0 {
		d.RetryInterval = caddy.Duration(defaultDegradationRetryInterval)
	}
	if d.MaxRetryInterval <= 0 {
		d.MaxRetryInterval = caddy.Duration(defaultDegradationMaxRetryInterval)
	}
	if d.MaxRetryInterval < d.RetryInterval {
		d.MaxRetryInterval = d.RetryInterval
	}
	if d.FailureThreshold <= 0 {
		d.FailureThreshold = 1
	}
	if d.SuccessThreshold <= 0 {
		d.SuccessThreshold = 1
	}
	if d.AttemptTimeout <= 0 {
		d.AttemptTimeout = caddy.Duration(defaultDegradationAttemptTimeout)
	}
	if d.Alert != nil && d.Alert.Timeout <= 0 {
		alert := *d.Alert
		alert.Timeout = caddy.Duration(defaultDegradationAlertTimeout)
		d.Alert = &alert
	}
	return &d
}

// provisionBackupIssuers loads the configured backup issuer modules through
// the Caddy module system so they are unmarshaled and provisioned like any
// other tls.issuance module.
func (c *DegradationConfig) provisionBackupIssuers(ctx caddy.Context) error {
	if len(c.BackupIssuersRaw) == 0 {
		return nil
	}
	val, err := ctx.LoadModule(c, "BackupIssuersRaw")
	if err != nil {
		return fmt.Errorf("loading backup issuers: %v", err)
	}
	for _, issVal := range val.([]any) {
		issuer, ok := issVal.(certmagic.Issuer)
		if !ok {
			return fmt.Errorf("backup issuer module %T is not a certmagic.Issuer", issVal)
		}
		c.BackupIssuers = append(c.BackupIssuers, issuer)
	}
	return nil
}

// ServingCertInfo is a compact, JSON-serializable description of the
// certificate served for a subject during a degradation episode.
type ServingCertInfo struct {
	Serial            string    `json:"serial"`
	Issuer            string    `json:"issuer,omitempty"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	FingerprintSHA256 string    `json:"fingerprint_sha256,omitempty"`
}

func servingCertInfoFromCertificate(cert certmagic.Certificate) *ServingCertInfo {
	if cert.Leaf == nil {
		return nil
	}
	sum := sha256.Sum256(cert.Leaf.Raw)
	return &ServingCertInfo{
		Serial:            cert.Leaf.SerialNumber.String(),
		Issuer:            cert.Leaf.Issuer.String(),
		NotBefore:         cert.Leaf.NotBefore,
		NotAfter:          cert.Leaf.NotAfter,
		FingerprintSHA256: hex.EncodeToString(sum[:]),
	}
}

// SubjectStatus is the observable degradation state of one subject.
type SubjectStatus struct {
	Subject              string           `json:"subject"`
	State                DegradationState `json:"state"`
	FailureClass         FailureClass     `json:"failure_class,omitempty"`
	LastError            string           `json:"last_error,omitempty"`
	LastIssuer           string           `json:"last_issuer,omitempty"`
	PrimaryIssuer        string           `json:"primary_issuer,omitempty"`
	ConsecutiveFailures  int              `json:"consecutive_failures"`
	ConsecutiveSuccesses int              `json:"consecutive_successes,omitempty"`
	TotalFailures        uint64           `json:"total_failures"`
	TotalRecoveries      uint64           `json:"total_recoveries"`
	RetryAttempts        int              `json:"retry_attempts"`
	FirstDegradedAt      *time.Time       `json:"first_degraded_at,omitempty"`
	LastFailureAt        *time.Time       `json:"last_failure_at,omitempty"`
	LastSuccessAt        *time.Time       `json:"last_success_at,omitempty"`
	RecoveredAt          *time.Time       `json:"recovered_at,omitempty"`
	NextRetryAt          *time.Time       `json:"next_retry_at,omitempty"`
	ServingCert          *ServingCertInfo `json:"serving_cert,omitempty"`
	OldCert              *ServingCertInfo `json:"old_cert,omitempty"`
	Policy               string           `json:"policy,omitempty"`
}

// AuditRecord is one trail entry written to the JSONL audit log and posted
// to configured alert webhooks.
type AuditRecord struct {
	Time         time.Time         `json:"time"`
	Event        string            `json:"event"`
	Subject      string            `json:"subject"`
	State        DegradationState  `json:"state,omitempty"`
	FailureClass FailureClass      `json:"failure_class,omitempty"`
	Reason       string            `json:"reason,omitempty"`
	Issuer       string            `json:"issuer,omitempty"`
	FromIssuer   string            `json:"from_issuer,omitempty"`
	ToIssuer     string            `json:"to_issuer,omitempty"`
	Attempt      int               `json:"attempt,omitempty"`
	RetryIn      string            `json:"retry_in,omitempty"`
	Source       string            `json:"source,omitempty"`
	OldCert      *ServingCertInfo  `json:"old_cert,omitempty"`
	NewCert      *ServingCertInfo  `json:"new_cert,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
}

// AuditSink consumes degradation trail records.
type AuditSink interface {
	WriteAuditRecord(AuditRecord)
}

// sliceAuditSink collects records in memory (used by tests).
type sliceAuditSink struct {
	mu      sync.Mutex
	records []AuditRecord
}

func (s *sliceAuditSink) WriteAuditRecord(rec AuditRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, rec)
}

func (s *sliceAuditSink) Records() []AuditRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]AuditRecord(nil), s.records...)
}

// jsonlAuditSink appends JSON-encoded records to an append-only JSONL file.
type jsonlAuditSink struct {
	mu   sync.Mutex
	path string
	file *os.File
}

func newJSONLAuditSink(path string) (*jsonlAuditSink, error) {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("creating audit log directory %s: %v", dir, err)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening audit log %s: %v", path, err)
	}
	return &jsonlAuditSink{path: path, file: f}, nil
}

func (s *jsonlAuditSink) WriteAuditRecord(rec AuditRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := json.Marshal(rec)
	if err != nil {
		return
	}
	data = append(data, '\n')
	_, _ = s.file.Write(data)
}

func (s *jsonlAuditSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file != nil {
		return s.file.Close()
	}
	return nil
}

// webhookAlerter POSTs audit records as JSON to an HTTP endpoint.
type webhookAlerter struct {
	url     string
	headers http.Header
	client  *http.Client
	logger  *zap.Logger
	metrics *degradationMetrics
}

func newWebhookAlerter(cfg *DegradationAlertConfig, logger *zap.Logger, metrics *degradationMetrics) *webhookAlerter {
	headers := make(http.Header, len(cfg.WebhookHeaders))
	for k, v := range cfg.WebhookHeaders {
		headers.Set(k, v)
	}
	timeout := time.Duration(cfg.Timeout)
	if timeout <= 0 {
		timeout = defaultDegradationAlertTimeout
	}
	return &webhookAlerter{
		url:     cfg.WebhookURL,
		headers: headers,
		client:  &http.Client{Timeout: timeout},
		logger:  logger,
		metrics: metrics,
	}
}

// send delivers one alert asynchronously; alerts must never block the
// certificate management flow.
func (a *webhookAlerter) send(rec AuditRecord) {
	go func() {
		body, err := json.Marshal(rec)
		if err != nil {
			return
		}
		req, err := http.NewRequest(http.MethodPost, a.url, strings.NewReader(string(body)))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		for k, vs := range a.headers {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		resp, err := a.client.Do(req)
		if err != nil {
			a.logger.Error("degradation alert webhook delivery failed",
				zap.String("webhook", a.url),
				zap.String("subject", rec.Subject),
				zap.String("event", rec.Event),
				zap.Error(err))
			if a.metrics != nil {
				a.metrics.alerts.With(prometheus.Labels{"event": rec.Event, "channel": "webhook", "result": "error"}).Inc()
			}
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 {
			a.logger.Error("degradation alert webhook returned non-2xx",
				zap.String("webhook", a.url),
				zap.String("subject", rec.Subject),
				zap.String("event", rec.Event),
				zap.Int("status", resp.StatusCode))
			if a.metrics != nil {
				a.metrics.alerts.With(prometheus.Labels{"event": rec.Event, "channel": "webhook", "result": "http_error"}).Inc()
			}
			return
		}
		if a.metrics != nil {
			a.metrics.alerts.With(prometheus.Labels{"event": rec.Event, "channel": "webhook", "result": "success"}).Inc()
		}
	}()
}

// degradationMetrics holds the Prometheus collectors for the degradation
// subsystem, registered on the TLS app's metrics registry during provisioning.
type degradationMetrics struct {
	state          *prometheus.GaugeVec
	failures       *prometheus.CounterVec
	issuerFailures *prometheus.CounterVec
	failovers      *prometheus.CounterVec
	recoveries     *prometheus.CounterVec
	retryAttempts  *prometheus.CounterVec
	alerts         *prometheus.CounterVec
}

func newDegradationMetrics() *degradationMetrics {
	return &degradationMetrics{
		state: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "caddy",
			Subsystem: "tls",
			Name:      "cert_degraded",
			Help:      "Whether a managed certificate subject is in the acquisition-failure degradation state (1) or healthy (0).",
		}, []string{"subject", "policy"}),
		failures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "caddy",
			Subsystem: "tls",
			Name:      "cert_acquisition_failures_total",
			Help:      "Total certificate acquisition or renewal operations that failed for a subject.",
		}, []string{"subject", "failure_class"}),
		issuerFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "caddy",
			Subsystem: "tls",
			Name:      "cert_issuer_failures_total",
			Help:      "Total per-issuer certificate issuance attempts that failed, by failure class.",
		}, []string{"subject", "issuer", "failure_class"}),
		failovers: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "caddy",
			Subsystem: "tls",
			Name:      "cert_issuer_failover_total",
			Help:      "Total times a backup issuer succeeded after a preceding issuer failed within the same acquisition attempt.",
		}, []string{"subject", "from_issuer", "to_issuer"}),
		recoveries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "caddy",
			Subsystem: "tls",
			Name:      "cert_recoveries_total",
			Help:      "Total times a degraded subject recovered successful certificate acquisition.",
		}, []string{"subject", "failure_class"}),
		retryAttempts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "caddy",
			Subsystem: "tls",
			Name:      "cert_degradation_retry_attempts_total",
			Help:      "Total short-cycle recovery retry attempts driven by the degradation controller.",
		}, []string{"subject", "result"}),
		alerts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "caddy",
			Subsystem: "tls",
			Name:      "cert_degradation_alerts_total",
			Help:      "Total degradation alerts dispatched through configured channels.",
		}, []string{"event", "channel", "result"}),
	}
}

func (m *degradationMetrics) register(reg prometheus.Registerer) {
	if reg == nil {
		return
	}
	for _, c := range []prometheus.Collector{
		m.state, m.failures, m.issuerFailures, m.failovers,
		m.recoveries, m.retryAttempts, m.alerts,
	} {
		_ = reg.Register(c)
	}
}

// degradationRegistration binds one automation policy and its resolved
// degradation configuration to the shared manager.
type degradationRegistration struct {
	ap  *AutomationPolicy
	cfg *DegradationConfig

	subjectsMu sync.Mutex
	subjects   map[string]struct{}

	inflightMu sync.Mutex
	inflight   map[string]bool
}

func newDegradationRegistration(ap *AutomationPolicy, cfg *DegradationConfig) *degradationRegistration {
	reg := &degradationRegistration{
		ap:       ap,
		cfg:      cfg,
		subjects: make(map[string]struct{}),
		inflight: make(map[string]bool),
	}
	for _, subj := range ap.subjects {
		reg.subjects[subj] = struct{}{}
	}
	return reg
}

func (r *degradationRegistration) addSubject(subject string) {
	if subject == "" {
		return
	}
	r.subjectsMu.Lock()
	defer r.subjectsMu.Unlock()
	r.subjects[subject] = struct{}{}
}

func (r *degradationRegistration) subjectList() []string {
	r.subjectsMu.Lock()
	defer r.subjectsMu.Unlock()
	out := make([]string, 0, len(r.subjects))
	for subj := range r.subjects {
		out = append(out, subj)
	}
	return out
}

func (r *degradationRegistration) beginRetry(subject string) bool {
	r.inflightMu.Lock()
	defer r.inflightMu.Unlock()
	if r.inflight[subject] {
		return false
	}
	r.inflight[subject] = true
	return true
}

func (r *degradationRegistration) endRetry(subject string) {
	r.inflightMu.Lock()
	delete(r.inflight, subject)
	r.inflightMu.Unlock()
}

// DegradationManager is the per-TLS-app coordinator for certificate
// acquisition degradation: per-subject state, failure classification, the
// short-cycle retry loop, and fan-out to logs, metrics, Caddy events, the
// audit trail, and webhook alerts.
type DegradationManager struct {
	tls     *TLS
	logger  *zap.Logger
	metrics *degradationMetrics
	now     func() time.Time

	mu     sync.RWMutex
	states map[string]*SubjectStatus
	regs   []*degradationRegistration

	sinksMu    sync.Mutex
	sinks      []AuditSink
	auditPaths map[string]bool

	alertersMu sync.Mutex
	alerters   []*webhookAlerter

	chainMu          sync.Mutex
	chainLastFailure map[string]chainIssuerFailure

	kickCh chan struct{}

	running atomic.Bool

	wg     *sync.WaitGroup
	ctx    context.Context
	cancel context.CancelFunc

	// tickInterval overrides the reconciliation tick; tests use a short value.
	tickInterval time.Duration
}

type chainIssuerFailure struct {
	issuer string
	class  FailureClass
	at     time.Time
}

// degradationRetryCtxKey marks contexts belonging to the manager's own
// short-cycle retries. State transitions for those attempts are driven
// directly by executeRetry; CertMagic events for the same attempt are
// ignored by the manager to avoid double counting.
type degradationRetryCtxKey struct{}

func withDegradationRetryMarker(ctx context.Context) context.Context {
	return context.WithValue(ctx, degradationRetryCtxKey{}, true)
}

func isDegradationRetryContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	marked, _ := ctx.Value(degradationRetryCtxKey{}).(bool)
	return marked
}

// NewDegradationManager creates a manager for tlsApp. The manager is not
// running until Start is called.
func NewDegradationManager(tlsApp *TLS) *DegradationManager {
	logger := tlsApp.logger
	if logger == nil {
		logger = zap.NewNop()
	}
	return &DegradationManager{
		tls:              tlsApp,
		logger:           logger.Named("tls.degradation"),
		metrics:          newDegradationMetrics(),
		now:              time.Now,
		states:           make(map[string]*SubjectStatus),
		auditPaths:       make(map[string]bool),
		chainLastFailure: make(map[string]chainIssuerFailure),
		kickCh:           make(chan struct{}, 1),
	}
}

// Metrics returns the manager's Prometheus collectors.
func (m *DegradationManager) Metrics() *degradationMetrics { return m.metrics }

// AddAuditSink appends a trail sink.
func (m *DegradationManager) AddAuditSink(sink AuditSink) {
	if sink == nil {
		return
	}
	m.sinksMu.Lock()
	m.sinks = append(m.sinks, sink)
	m.sinksMu.Unlock()
}

// AddWebhookAlerter appends a webhook alerter, deduplicated by URL.
func (m *DegradationManager) AddWebhookAlerter(a *webhookAlerter) {
	if a == nil {
		return
	}
	m.alertersMu.Lock()
	defer m.alertersMu.Unlock()
	for _, existing := range m.alerters {
		if existing.url == a.url {
			return
		}
	}
	m.alerters = append(m.alerters, a)
}

// addFileAuditSinkForConfig opens the configured audit log, or the default
// data-dir trail when AuditLog is empty. Path "off" disables the file trail.
// Each distinct path is opened once.
func (m *DegradationManager) addFileAuditSinkForConfig(cfg *DegradationConfig) {
	path := strings.TrimSpace(cfg.AuditLog)
	if strings.EqualFold(path, "off") || path == "-" {
		return
	}
	if path == "" {
		path = filepath.Join(caddy.AppDataDir(), "tls", "degradation", "events.jsonl")
	}
	m.sinksMu.Lock()
	already := m.auditPaths[path]
	if !already {
		m.auditPaths[path] = true
	}
	m.sinksMu.Unlock()
	if already {
		return
	}
	sink, err := newJSONLAuditSink(path)
	if err != nil {
		m.logger.Error("could not open degradation audit log; trail continues via logs, metrics, events, and admin API",
			zap.String("path", path), zap.Error(err))
		return
	}
	m.AddAuditSink(sink)
}

// RegisterPolicy binds a provisioned automation policy to the manager using
// its resolved degradation configuration, wiring its audit and alert sinks and
// seeding the initial healthy state.
func (m *DegradationManager) RegisterPolicy(ap *AutomationPolicy, cfg *DegradationConfig) {
	if m == nil || ap == nil || !cfg.active() {
		return
	}
	cfg = cfg.resolved()
	reg := newDegradationRegistration(ap, cfg)

	m.mu.Lock()
	m.regs = append(m.regs, reg)
	for _, subj := range ap.subjects {
		if _, ok := m.states[subj]; !ok {
			st := &SubjectStatus{Subject: subj, State: DegradationStateHealthy, Policy: policyLabel(ap)}
			if len(ap.Issuers) > 0 {
				st.PrimaryIssuer = ap.Issuers[0].IssuerKey()
			}
			m.states[subj] = st
			m.metrics.state.With(prometheus.Labels{"subject": subj, "policy": st.Policy}).Set(0)
		}
	}
	m.mu.Unlock()

	m.addFileAuditSinkForConfig(cfg)
	if cfg.Alert != nil && strings.TrimSpace(cfg.Alert.WebhookURL) != "" {
		m.AddWebhookAlerter(newWebhookAlerter(cfg.Alert, m.logger, m.metrics))
	}
}

func policyLabel(ap *AutomationPolicy) string {
	if ap == nil {
		return ""
	}
	if len(ap.SubjectsRaw) > 0 {
		return strings.Join(ap.SubjectsRaw, ",")
	}
	return "default"
}

// Start launches the short-cycle reconciliation loop. It is idempotent.
func (m *DegradationManager) Start(ctx context.Context, wg *sync.WaitGroup) {
	if m == nil || !m.running.CompareAndSwap(false, true) {
		return
	}
	if m.tickInterval <= 0 {
		m.tickInterval = defaultDegradationTickInterval
	}
	m.wg = wg
	m.ctx, m.cancel = context.WithCancel(ctx)
	wg.Add(1)
	go func() {
		defer wg.Done()
		m.runLoop(m.ctx)
	}()
}

// Stop cancels the manager loop and in-flight retries. It is safe to call on
// a manager that was never started.
func (m *DegradationManager) Stop() {
	if m != nil && m.cancel != nil {
		m.cancel()
	}
}

// goTracked runs fn in a goroutine tracked by the manager's WaitGroup.
func (m *DegradationManager) goTracked(fn func()) {
	if m.wg != nil {
		m.wg.Add(1)
	}
	go func() {
		if m.wg != nil {
			defer m.wg.Done()
		}
		fn()
	}()
}

// Kick asks the loop to reconcile immediately (non-blocking).
func (m *DegradationManager) Kick() {
	if m == nil {
		return
	}
	select {
	case m.kickCh <- struct{}{}:
	default:
	}
}

func (m *DegradationManager) runLoop(ctx context.Context) {
	ticker := time.NewTicker(m.tickInterval)
	defer ticker.Stop()

	m.reconcile(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.reconcile(ctx)
		case <-m.kickCh:
			m.reconcile(ctx)
		}
	}
}

// Snapshot returns a point-in-time copy of all subject states.
func (m *DegradationManager) Snapshot() []SubjectStatus {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]SubjectStatus, 0, len(m.states))
	for _, st := range m.states {
		out = append(out, *st)
	}
	return out
}

// StatusFor returns the state for one subject and whether it exists.
func (m *DegradationManager) StatusFor(subject string) (SubjectStatus, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st, ok := m.states[subject]
	if !ok {
		return SubjectStatus{}, false
	}
	return *st, true
}

// RetrySubject queues an immediate recovery attempt for one subject, or all
// degraded subjects when subject is empty. It returns the number of attempts
// queued; attempts already in flight for a subject are not duplicated.
func (m *DegradationManager) RetrySubject(subject string) int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	regs := append([]*degradationRegistration(nil), m.regs...)
	m.mu.RUnlock()
	parent := m.ctx
	if parent == nil {
		parent = context.Background()
	}
	queued := 0
	for _, reg := range regs {
		for _, subj := range reg.subjectList() {
			if subject != "" && subj != subject {
				continue
			}
			if subject == "" {
				st, ok := m.StatusFor(subj)
				if !ok || st.State != DegradationStateDegraded {
					continue
				}
			}
			if reg.beginRetry(subj) {
				queued++
				r, s := reg, subj
				m.goTracked(func() {
					defer r.endRetry(s)
					m.executeRetry(parent, r, s)
				})
			}
		}
	}
	return queued
}

func (m *DegradationManager) reconcile(ctx context.Context) {
	now := m.now()
	m.mu.RLock()
	regs := append([]*degradationRegistration(nil), m.regs...)
	m.mu.RUnlock()

	for _, reg := range regs {
		for _, subj := range reg.subjectList() {
			m.mu.RLock()
			st := m.states[subj]
			due := false
			if st != nil && st.State == DegradationStateDegraded {
				due = st.NextRetryAt == nil || !now.Before(*st.NextRetryAt)
			}
			m.mu.RUnlock()
			if !due || !reg.beginRetry(subj) {
				continue
			}
			r, s := reg, subj
			m.goTracked(func() {
				defer r.endRetry(s)
				m.executeRetry(ctx, r, s)
			})
		}
	}
}

// executeRetry runs one short-cycle recovery attempt for a subject through
// the policy's CertMagic config. CertMagic events update state and schedule
// the next attempt; this method handles lock-busy/pre-emit failures and cache
// replacement after success.
func (m *DegradationManager) executeRetry(parent context.Context, reg *degradationRegistration, subject string) {
	cfg := reg.cfg
	if cfg == nil {
		cfg = (&DegradationConfig{}).resolved()
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(cfg.AttemptTimeout))
	defer cancel()
	ctx = withDegradationRetryMarker(ctx)

	oldInfo := m.currentServingCert(reg.ap, subject)
	m.metrics.retryAttempts.With(prometheus.Labels{"subject": subject, "result": "started"}).Inc()
	m.logger.Info("running short-cycle certificate recovery retry",
		zap.String("subject", subject),
		zap.Duration("retry_interval", time.Duration(cfg.RetryInterval)),
		zap.Any("old_cert", oldInfo))

	err := reg.ap.magic.RenewCertSync(ctx, subject, true)
	if err != nil {
		if isLockBusyError(err) {
			m.metrics.retryAttempts.With(prometheus.Labels{"subject": subject, "result": "lock_busy"}).Inc()
			m.scheduleBusyRetry(subject, cfg)
			return
		}
		m.metrics.retryAttempts.With(prometheus.Labels{"subject": subject, "result": "failed"}).Inc()
		// RenewCertSync emits cert_failed for failures inside the attempt;
		// report directly only for errors raised before the issuer loop.
		m.onOperationFailure(reg, subject, err, "controller")
		return
	}
	m.metrics.retryAttempts.With(prometheus.Labels{"subject": subject, "result": "success"}).Inc()

	// RenewCertSync persisted the new certificate and emitted cert_obtained;
	// make the in-memory cache serve the replacement.
	newInfo := m.reloadCertIntoCache(reg.ap, subject, oldInfo)
	if newInfo != nil {
		m.mu.Lock()
		if st := m.states[subject]; st != nil {
			st.ServingCert = newInfo
		}
		m.mu.Unlock()
	}
	// The CertMagic event for this marked attempt is ignored by the event
	// hook, so drive the recovery transition directly.
	m.onOperationSuccess(subject, m.lastIssuerKey(subject), true)
}

func (m *DegradationManager) lastIssuerKey(subject string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if st := m.states[subject]; st != nil {
		return st.LastIssuer
	}
	return ""
}

func (m *DegradationManager) currentServingCert(ap *AutomationPolicy, subject string) *ServingCertInfo {
	if ap == nil {
		return nil
	}
	certCacheMu.RLock()
	cache := certCache
	certCacheMu.RUnlock()
	if cache == nil {
		return nil
	}
	certs := cache.AllMatchingCertificates(subject)
	if len(certs) == 0 {
		return nil
	}
	chosen := certs[0]
	for _, c := range certs[1:] {
		if c.Leaf != nil && (chosen.Leaf == nil || c.Leaf.NotBefore.After(chosen.Leaf.NotBefore)) {
			chosen = c
		}
	}
	return servingCertInfoFromCertificate(chosen)
}

// reloadCertIntoCache loads the freshly renewed certificate from storage into
// the shared cache and removes the previous certificate hash so handshake
// selection deterministically picks the replacement.
func (m *DegradationManager) reloadCertIntoCache(ap *AutomationPolicy, subject string, oldInfo *ServingCertInfo) *ServingCertInfo {
	if ap == nil || ap.magic == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	newCert, err := ap.magic.CacheManagedCertificate(ctx, subject)
	if err != nil {
		m.logger.Error("could not reload recovered certificate into cache",
			zap.String("subject", subject), zap.Error(err))
		return nil
	}
	newInfo := servingCertInfoFromCertificate(newCert)

	certCacheMu.RLock()
	cache := certCache
	certCacheMu.RUnlock()
	if cache == nil || oldInfo == nil || newCert.Leaf == nil {
		return newInfo
	}
	for _, c := range cache.AllMatchingCertificates(subject) {
		info := servingCertInfoFromCertificate(c)
		if info != nil && info.FingerprintSHA256 == oldInfo.FingerprintSHA256 && c.Hash() != newCert.Hash() {
			cache.Remove([]string{c.Hash()})
		}
	}
	return newInfo
}

// HandleCertmagicEvent is attached as the CertMagic OnEvent callback for
// degradation-enabled policies. It translates authoritative cert_failed and
// cert_obtained events into degradation state transitions.
func (m *DegradationManager) HandleCertmagicEvent(_ context.Context, eventName string, data map[string]any) error {
	if m == nil {
		return nil
	}
	subject, _ := data["identifier"].(string)
	if subject == "" {
		return nil
	}
	m.ensureSubject(subject, "")
	switch eventName {
	case "cert_failed":
		err, _ := data["error"].(error)
		m.onOperationFailure(nil, subject, err, "acme")
	case "cert_obtained":
		issuer, _ := data["issuer"].(string)
		renewal, _ := data["renewal"].(bool)
		m.onOperationSuccess(subject, issuer, renewal)
	}
	return nil
}

// RecordIssuerAttempt observes one underlying issuer call. It feeds
// per-issuer metrics and detects primary-to-backup failover.
func (m *DegradationManager) RecordIssuerAttempt(subject, issuerKey string, success bool, err error) {
	if m == nil || subject == "" || issuerKey == "" {
		return
	}
	class := classifyCertificateError(err)
	if success {
		m.mu.Lock()
		if st := m.states[subject]; st != nil {
			st.LastIssuer = issuerKey
			if st.PrimaryIssuer == "" {
				st.PrimaryIssuer = issuerKey
			}
		}
		m.mu.Unlock()
		m.chainMu.Lock()
		prev, hadFailure := m.chainLastFailure[subject]
		delete(m.chainLastFailure, subject)
		m.chainMu.Unlock()
		if hadFailure && prev.issuer != issuerKey && m.now().Sub(prev.at) <= failoverWindow {
			m.metrics.failovers.With(prometheus.Labels{
				"subject":     subject,
				"from_issuer": prev.issuer,
				"to_issuer":   issuerKey,
			}).Inc()
			rec := m.baseRecord(EventCertFailover, subject)
			rec.FromIssuer = prev.issuer
			rec.ToIssuer = issuerKey
			rec.FailureClass = prev.class
			rec.Reason = "backup issuer succeeded after primary failure"
			m.emitTrail(rec)
			m.logger.Warn("certificate acquisition failed over to backup issuer",
				zap.String("subject", subject),
				zap.String("from_issuer", prev.issuer),
				zap.String("to_issuer", issuerKey),
				zap.String("failure_class", string(prev.class)))
			m.emitCaddyEvent(EventCertFailover, map[string]any{
				"subject":       subject,
				"from_issuer":   prev.issuer,
				"to_issuer":     issuerKey,
				"failure_class": string(prev.class),
			})
		}
		return
	}
	if class == FailureClassNone {
		class = FailureClassUnknown
	}
	m.metrics.issuerFailures.With(prometheus.Labels{
		"subject":       subject,
		"issuer":        issuerKey,
		"failure_class": string(class),
	}).Inc()
	m.mu.Lock()
	if st := m.states[subject]; st != nil {
		st.LastIssuer = issuerKey
	}
	m.mu.Unlock()
	m.chainMu.Lock()
	m.chainLastFailure[subject] = chainIssuerFailure{issuer: issuerKey, class: class, at: m.now()}
	m.chainMu.Unlock()
}

func (m *DegradationManager) ensureSubject(subject, policy string) *SubjectStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[subject]
	if !ok {
		st = &SubjectStatus{Subject: subject, State: DegradationStateHealthy, Policy: policy}
		m.states[subject] = st
		m.metrics.state.With(prometheus.Labels{"subject": subject, "policy": policy}).Set(0)
	}
	return st
}

func (m *DegradationManager) registrationFor(subject string) *degradationRegistration {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, reg := range m.regs {
		for _, subj := range reg.subjectList() {
			if subj == subject {
				return reg
			}
		}
	}
	return nil
}

func (m *DegradationManager) effectiveConfigFor(subject string) *DegradationConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, reg := range m.regs {
		for _, subj := range reg.subjectList() {
			if subj == subject {
				return reg.cfg
			}
		}
	}
	if len(m.regs) > 0 {
		return m.regs[0].cfg
	}
	return nil
}

// onOperationFailure updates state for a total acquisition failure and drives
// the healthy→degraded transition (trail, alerts, metrics, events, log).
func (m *DegradationManager) onOperationFailure(reg *degradationRegistration, subject string, err error, source string) {
	class := classifyCertificateError(err)
	if isLockBusyError(err) {
		m.scheduleBusyRetry(subject, m.effectiveConfigFor(subject))
		return
	}

	if reg == nil {
		reg = m.registrationFor(subject)
	}
	cfg := m.effectiveConfigFor(subject)
	threshold := 1
	if cfg != nil {
		threshold = cfg.FailureThreshold
	}

	now := m.now()
	reason := ""
	if err != nil {
		reason = err.Error()
	}

	var serving *ServingCertInfo
	if reg != nil && reg.ap != nil {
		serving = m.currentServingCert(reg.ap, subject)
	}

	m.mu.Lock()
	st := m.states[subject]
	if st == nil {
		st = &SubjectStatus{Subject: subject, State: DegradationStateHealthy}
		m.states[subject] = st
	}
	if reg != nil {
		st.Policy = policyLabel(reg.ap)
		reg.addSubject(subject)
	}

	wasDegraded := st.State == DegradationStateDegraded
	st.ConsecutiveFailures++
	st.ConsecutiveSuccesses = 0
	st.TotalFailures++
	st.LastFailureAt = &now
	st.FailureClass = class
	st.LastError = truncateString(reason, 1024)
	if st.ServingCert == nil {
		st.ServingCert = serving
	}

	degradedNow := st.ConsecutiveFailures >= threshold
	transitioned := !wasDegraded && degradedNow
	var nextRetry time.Time
	if degradedNow {
		st.State = DegradationStateDegraded
		if st.FirstDegradedAt == nil {
			st.FirstDegradedAt = &now
			st.OldCert = st.ServingCert
		}
		st.RetryAttempts++
		nextRetry = m.nextRetryTime(st.RetryAttempts, cfg, now)
		st.NextRetryAt = &nextRetry
	}
	policyLabelValue := st.Policy
	attempts := st.RetryAttempts
	oldCert := st.OldCert
	consecutive := st.ConsecutiveFailures
	nextRetryIn := ""
	if degradedNow && !nextRetry.IsZero() {
		nextRetryIn = nextRetry.Sub(now).Round(time.Millisecond).String()
	}
	m.mu.Unlock()

	m.metrics.failures.With(prometheus.Labels{"subject": subject, "failure_class": string(class)}).Inc()
	m.metrics.state.With(prometheus.Labels{"subject": subject, "policy": policyLabelValue}).Set(boolToFloat(degradedNow))

	if transitioned {
		rec := m.baseRecord(EventCertDegraded, subject)
		rec.State = DegradationStateDegraded
		rec.FailureClass = class
		rec.Reason = reason
		rec.Source = source
		rec.Attempt = attempts
		rec.RetryIn = nextRetryIn
		rec.OldCert = oldCert
		m.emitTrail(rec)
		m.logger.Error("certificate acquisition failed; entering degraded fallback and continuing to serve the last good certificate",
			zap.String("subject", subject),
			zap.String("failure_class", string(class)),
			zap.String("source", source),
			zap.Int("consecutive_failures", consecutive),
			zap.String("retry_in", nextRetryIn),
			zap.Any("old_cert", oldCert),
			zap.Error(err))
		m.emitCaddyEvent(EventCertDegraded, map[string]any{
			"subject":         subject,
			"state":           string(DegradationStateDegraded),
			"failure_class":   string(class),
			"error":           reason,
			"retry_in":        nextRetryIn,
			"old_certificate": oldCert,
		})
		m.dispatchAlert(rec)
	} else if degradedNow {
		m.logger.Warn("certificate acquisition still failing during degradation",
			zap.String("subject", subject),
			zap.String("failure_class", string(class)),
			zap.Int("retry_attempt", attempts),
			zap.String("next_retry_in", nextRetryIn),
			zap.Error(err))
	}
	m.Kick()
}

// onOperationSuccess updates state after a successful acquisition/renewal.
func (m *DegradationManager) onOperationSuccess(subject, issuer string, renewal bool) {
	now := m.now()
	reg := m.registrationFor(subject)
	cfg := m.effectiveConfigFor(subject)
	threshold := 1
	if cfg != nil {
		threshold = cfg.SuccessThreshold
	}

	m.mu.Lock()
	st := m.states[subject]
	if st == nil {
		st = &SubjectStatus{Subject: subject, State: DegradationStateHealthy}
		m.states[subject] = st
	}
	wasDegraded := st.State == DegradationStateDegraded
	previousClass := st.FailureClass
	st.ConsecutiveSuccesses++
	st.ConsecutiveFailures = 0
	st.LastSuccessAt = &now
	st.LastError = ""
	st.FailureClass = FailureClassNone
	if issuer != "" {
		st.LastIssuer = issuer
		if st.PrimaryIssuer == "" {
			st.PrimaryIssuer = issuer
		}
	}
	recovered := wasDegraded && st.ConsecutiveSuccesses >= threshold
	var oldCert *ServingCertInfo
	if recovered {
		st.State = DegradationStateHealthy
		st.RecoveredAt = &now
		st.NextRetryAt = nil
		st.RetryAttempts = 0
		st.TotalRecoveries++
		oldCert = st.OldCert
	}
	policyLabelValue := st.Policy
	m.mu.Unlock()

	m.metrics.state.With(prometheus.Labels{"subject": subject, "policy": policyLabelValue}).Set(0)

	if recovered {
		m.metrics.recoveries.With(prometheus.Labels{"subject": subject, "failure_class": string(previousClass)}).Inc()
		rec := m.baseRecord(EventCertRecovered, subject)
		rec.State = DegradationStateHealthy
		rec.FailureClass = previousClass
		rec.Issuer = issuer
		rec.OldCert = oldCert
		rec.Labels = map[string]string{"renewal": fmt.Sprintf("%t", renewal)}
		m.emitTrail(rec)
		m.logger.Info("certificate acquisition recovered after degradation; new certificate is being served",
			zap.String("subject", subject),
			zap.String("previous_failure_class", string(previousClass)),
			zap.String("issuer", issuer),
			zap.Bool("renewal", renewal),
			zap.Any("old_cert", oldCert))
		m.emitCaddyEvent(EventCertRecovered, map[string]any{
			"subject":         subject,
			"state":           string(DegradationStateHealthy),
			"failure_class":   string(previousClass),
			"issuer":          issuer,
			"renewal":         renewal,
			"old_certificate": oldCert,
		})
		m.dispatchAlert(rec)
	}

	if reg != nil && reg.ap != nil {
		if info := m.currentServingCert(reg.ap, subject); info != nil {
			m.mu.Lock()
			if st := m.states[subject]; st != nil {
				st.ServingCert = info
			}
			m.mu.Unlock()
		}
	}
}

// nextRetryTime computes exponential backoff for the n-th failed retry
// (n starts at 1): base, 2*base, 4*base, ... capped at max.
func (m *DegradationManager) nextRetryTime(attempt int, cfg *DegradationConfig, now time.Time) time.Time {
	base := defaultDegradationRetryInterval
	max := defaultDegradationMaxRetryInterval
	if cfg != nil {
		base = time.Duration(cfg.RetryInterval)
		max = time.Duration(cfg.MaxRetryInterval)
	}
	if base <= 0 {
		base = defaultDegradationRetryInterval
	}
	if max <= 0 || max < base {
		max = base
	}
	wait := base
	for i := 1; i < attempt; i++ {
		if wait >= max/2 {
			wait = max
			break
		}
		wait *= 2
	}
	if wait > max {
		wait = max
	}
	return now.Add(wait)
}

func (m *DegradationManager) scheduleBusyRetry(subject string, cfg *DegradationConfig) {
	now := m.now()
	delay := defaultBusyRetryDelay
	if cfg != nil && cfg.RetryInterval > 0 && time.Duration(cfg.RetryInterval) < delay {
		delay = time.Duration(cfg.RetryInterval)
	}
	m.mu.Lock()
	st := m.states[subject]
	if st != nil && st.State == DegradationStateDegraded {
		next := now.Add(delay)
		st.NextRetryAt = &next
	}
	m.mu.Unlock()
	m.Kick()
}

func (m *DegradationManager) baseRecord(event, subject string) AuditRecord {
	return AuditRecord{Time: m.now().UTC(), Event: event, Subject: subject}
}

func (m *DegradationManager) emitTrail(rec AuditRecord) {
	m.sinksMu.Lock()
	sinks := append([]AuditSink(nil), m.sinks...)
	m.sinksMu.Unlock()
	for _, sink := range sinks {
		sink.WriteAuditRecord(rec)
	}
}

func (m *DegradationManager) dispatchAlert(rec AuditRecord) {
	m.alertersMu.Lock()
	alerters := append([]*webhookAlerter(nil), m.alerters...)
	m.alertersMu.Unlock()
	for _, a := range alerters {
		a.send(rec)
	}
}

func (m *DegradationManager) emitCaddyEvent(eventName string, data map[string]any) {
	if m.tls == nil || m.tls.events == nil || m.tls.ctx.Context == nil {
		return
	}
	_ = m.tls.events.Emit(m.tls.ctx, eventName, data)
}

// classifyCertificateError maps an acquisition error to a FailureClass. It
// understands ACME problem documents (RFC 8555), HTTP status codes, and the
// characteristic errors from DNS providers/challenge solvers and the network.
func classifyCertificateError(err error) FailureClass {
	if err == nil {
		return FailureClassNone
	}

	var problem acme.Problem
	if errors.As(err, &problem) {
		switch problem.Type {
		case acme.ProblemTypeRateLimited:
			return FailureClassRateLimit
		case acme.ProblemTypeDNS:
			return FailureClassDNS
		case acme.ProblemTypeConnection:
			return FailureClassNetwork
		case acme.ProblemTypeUnauthorized,
			acme.ProblemTypeMalformed,
			acme.ProblemTypeBadCSR,
			acme.ProblemTypeIncorrectResponse,
			acme.ProblemTypeRejectedIdentifier,
			acme.ProblemTypeUnsupportedIdentifier,
			acme.ProblemTypeCAA,
			acme.ProblemTypeTLS,
			acme.ProblemTypeBadPublicKey:
			return FailureClassValidation
		}
		switch problem.Status {
		case http.StatusTooManyRequests:
			return FailureClassRateLimit
		case http.StatusBadRequest, http.StatusForbidden, http.StatusUnauthorized:
			return FailureClassValidation
		case http.StatusRequestTimeout, http.StatusGatewayTimeout, http.StatusBadGateway,
			http.StatusServiceUnavailable:
			return FailureClassNetwork
		}
	}

	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "unable to acquire lock") || strings.Contains(msg, "unable to obtain lock"):
		return FailureClassStorage
	case containsAny(msg, "rate limit", "rate-limited", "ratelimit", "too many requests", "429", "ratelimited"):
		return FailureClassRateLimit
	case containsAny(msg, "dns", "txt record", "txt records", "propagation", "no such host",
		"lookup ", "nameserver", "resolver", "libdns", "dns provider", "dns challenge", "dns01"):
		return FailureClassDNS
	case containsAny(msg, "challenge", "unauthorized", "validation", "invalid", "incorrect response",
		"key authorization", "http-01", "tls-alpn", "response from"):
		return FailureClassValidation
	case containsAny(msg, "connection", "deadline exceeded", "timeout", "dial ", "network",
		"connection reset", "no route to host", "connection refused", "tls: ", "eof"):
		return FailureClassNetwork
	case containsAny(msg, "storage", "permission denied", "no space", "read-only"):
		return FailureClassStorage
	default:
		return FailureClassUnknown
	}
}

// isLockBusyError reports whether err is the per-name certificate lock being
// held by another attempt or instance; transient contention that must not
// count as an acquisition failure.
func isLockBusyError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unable to acquire lock") ||
		strings.Contains(msg, "unable to obtain lock")
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if n != "" && strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func truncateString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "...(truncated)"
}

func boolToFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
