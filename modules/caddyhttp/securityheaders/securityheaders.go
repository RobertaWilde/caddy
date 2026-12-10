// Package securityheaders validates and enforces the required security
// response-header combination for every response class a reverse proxy
// serves: static assets, API responses, error pages and redirects.
//
// The engine is transport-agnostic. Table.Check inspects an http.Header map
// without mutating it and returns an observable Report with stable violation
// codes. Guard wraps any http.Handler, including an httputil.ReverseProxy,
// and normalizes the header map at write time so forged, duplicated and
// case-variant security headers cannot reach the client. The Caddy binding
// in this package registers the http.handlers.security_headers module and
// the security_headers Caddyfile directive.
package securityheaders

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Class is the response class a rule table entry applies to.
type Class string

const (
	// ClassStatic covers static assets such as CSS, JavaScript, images and fonts.
	ClassStatic Class = "static"
	// ClassAPI covers JSON and other machine-to-machine responses.
	ClassAPI Class = "api"
	// ClassError covers error pages and error status responses.
	ClassError Class = "error"
	// ClassRedirect covers 3xx redirect responses carrying a Location header.
	ClassRedirect Class = "redirect"
	// ClassPage covers ordinary HTML and other responses that match no other class.
	ClassPage Class = "page"
)

// Code is a stable, machine-readable rejection reason.
type Code string

const (
	// CodeMissing means a required header is absent under every spelling.
	CodeMissing Code = "missing"
	// CodeDuplicate means a required header appears more than once.
	CodeDuplicate Code = "duplicate"
	// CodeCaseVariant means a header name uses non-canonical casing.
	CodeCaseVariant Code = "case_variant"
	// CodeValuePolicy means a present header value fails the rule's value policy.
	CodeValuePolicy Code = "value_policy"
	// CodeNoRule means the table has no entry for the response class.
	CodeNoRule Code = "no_rule"
)

// Hard caps bound the rule table footprint. They are enforced while building
// a Table and while decoding JSON configuration, so a remote or user-supplied
// configuration can never make the validator grow without limit.
const (
	// MaxRules is the maximum number of class rule entries in one table.
	MaxRules = 32
	// MaxHeadersPerRule is the maximum number of header directives per class.
	MaxHeadersPerRule = 16
	// MaxHeaderNameLen bounds a configured header name in bytes.
	MaxHeaderNameLen = 128
	// MaxHeaderValueLen bounds a configured header value in bytes.
	MaxHeaderValueLen = 2048
	// MaxTableEncodedBytes is the hard ceiling for the JSON-encoded rule table.
	MaxTableEncodedBytes = 64 << 10
)

// ErrTableLimit is returned when a rule table crosses one of the hard caps.
var ErrTableLimit = errors.New("securityheaders: rule table exceeds the hard limit")

// ErrInvalidRule is returned when a rule is malformed or unsafe.
var ErrInvalidRule = errors.New("securityheaders: invalid rule")

// ValuePolicy optionally checks the value of an observed header. Token
// matching is case-insensitive substring matching over the header value.
type ValuePolicy struct {
	// Mode selects a built-in checker. "hsts" parses Strict-Transport-Security
	// max-age; empty or "tokens" uses RequireAll/Forbid substring checks.
	Mode string `json:"mode,omitempty"`
	// RequireAll lists tokens every observed value must contain.
	RequireAll []string `json:"require_all,omitempty"`
	// Forbid lists tokens no observed value may contain.
	Forbid []string `json:"forbid,omitempty"`
	// MinMaxAge is the minimum accepted HSTS max-age in seconds (Mode "hsts").
	MinMaxAge int `json:"min_max_age,omitempty"`
}

// HeaderRule is one required header in a class rule.
type HeaderRule struct {
	// Name is the header field name; it is canonicalized when the table builds.
	Name string `json:"name"`
	// Value is the canonical value the enforcer installs.
	Value string `json:"value,omitempty"`
	// Policy validates values already present on a response before enforcement.
	Policy *ValuePolicy `json:"policy,omitempty"`
}

// Rule is the required header combination for one response class.
type Rule struct {
	// Class selects the responses this rule applies to.
	Class Class `json:"class"`
	// Headers is the ordered set of required headers.
	Headers []HeaderRule `json:"headers"`
}

// Violation describes one rejected header condition.
type Violation struct {
	// Code is the stable rejection reason.
	Code Code `json:"code"`
	// Class is the classified response class.
	Class Class `json:"class"`
	// Header is the canonical header name the violation concerns.
	Header string `json:"header,omitempty"`
	// ObservedKey is the exact map key that triggered a spelling violation.
	ObservedKey string `json:"observed_key,omitempty"`
	// Detail is a human-readable, lowercase explanation without trailing punctuation.
	Detail string `json:"detail,omitempty"`
	// Value is a truncated offending value used as evidence.
	Value string `json:"value,omitempty"`
}

// Report is the observable result of validating one response header map.
type Report struct {
	// Class is the classified response class.
	Class Class `json:"class"`
	// OK is true when every required header is present exactly once under its
	// canonical name and satisfies its value policy.
	OK bool `json:"ok"`
	// Violations lists every problem found; it is nil on a clean report.
	Violations []Violation `json:"violations,omitempty"`
}

// Codes returns the violation codes in report order.
func (r Report) Codes() []Code {
	if len(r.Violations) == 0 {
		return nil
	}
	codes := make([]Code, 0, len(r.Violations))
	for _, violation := range r.Violations {
		codes = append(codes, violation.Code)
	}
	return codes
}

// compiledHeader is the hot-path representation of one HeaderRule.
type compiledHeader struct {
	name      string
	lower     string
	value     string
	policy    ValuePolicy
	hasPolicy bool
}

// compiledRule is the hot-path representation of one Rule.
type compiledRule struct {
	class   Class
	headers []compiledHeader
}

// Table is an immutable, bounded compiled rule table. After construction a
// Table is safe for concurrent use by any number of response goroutines.
type Table struct {
	rules       map[Class]compiledRule
	order       []Class
	headerCount int
	encodedSize int
}

// NewTable compiles and validates rules and enforces the hard caps. The
// returned table does not retain the input slice.
func NewTable(rules []Rule) (*Table, error) {
	if len(rules) > MaxRules {
		return nil, fmt.Errorf("%w: %d class rules exceed MaxRules=%d", ErrTableLimit, len(rules), MaxRules)
	}
	table := &Table{rules: make(map[Class]compiledRule, len(rules))}
	for _, rule := range rules {
		if rule.Class == "" {
			return nil, fmt.Errorf("%w: class must not be empty", ErrInvalidRule)
		}
		if len(rule.Headers) == 0 {
			return nil, fmt.Errorf("%w: class %q has no headers", ErrInvalidRule, rule.Class)
		}
		if len(rule.Headers) > MaxHeadersPerRule {
			return nil, fmt.Errorf("%w: class %q has %d headers exceed MaxHeadersPerRule=%d",
				ErrTableLimit, rule.Class, len(rule.Headers), MaxHeadersPerRule)
		}
		if _, exists := table.rules[rule.Class]; exists {
			return nil, fmt.Errorf("%w: duplicate class %q", ErrInvalidRule, rule.Class)
		}
		compiled := compiledRule{class: rule.Class}
		seenNames := make(map[string]bool, len(rule.Headers))
		for _, headerRule := range rule.Headers {
			name := strings.TrimSpace(headerRule.Name)
			if name == "" {
				return nil, fmt.Errorf("%w: header name is empty for class %q", ErrInvalidRule, rule.Class)
			}
			if len(name) > MaxHeaderNameLen {
				return nil, fmt.Errorf("%w: header name %q exceeds %d bytes", ErrTableLimit, name, MaxHeaderNameLen)
			}
			if !validHeaderToken(name) {
				return nil, fmt.Errorf("%w: header name %q contains invalid token characters", ErrInvalidRule, name)
			}
			canonical := http.CanonicalHeaderKey(name)
			if seenNames[canonical] {
				return nil, fmt.Errorf("%w: duplicate header %q in class %q", ErrInvalidRule, canonical, rule.Class)
			}
			seenNames[canonical] = true
			if len(headerRule.Value) > MaxHeaderValueLen {
				return nil, fmt.Errorf("%w: value for %q exceeds %d bytes", ErrTableLimit, canonical, MaxHeaderValueLen)
			}
			if strings.ContainsAny(headerRule.Value, "\r\n\x00") {
				return nil, fmt.Errorf("%w: value for %q contains control characters", ErrInvalidRule, canonical)
			}
			compiledHeader := compiledHeader{
				name:  canonical,
				lower: strings.ToLower(canonical),
				value: headerRule.Value,
			}
			if headerRule.Policy != nil {
				compiledHeader.policy = *headerRule.Policy
				compiledHeader.hasPolicy = true
			}
			compiled.headers = append(compiled.headers, compiledHeader)
			table.headerCount++
		}
		table.rules[rule.Class] = compiled
		table.order = append(table.order, rule.Class)
	}
	encoded, err := json.Marshal(rules)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot encode table: %v", ErrInvalidRule, err)
	}
	if len(encoded) > MaxTableEncodedBytes {
		return nil, fmt.Errorf("%w: encoded table is %d bytes, limit is %d",
			ErrTableLimit, len(encoded), MaxTableEncodedBytes)
	}
	table.encodedSize = len(encoded)
	return table, nil
}

// Len returns the number of class rule entries.
func (t *Table) Len() int {
	if t == nil {
		return 0
	}
	return len(t.order)
}

// HeaderCount returns the total number of compiled header directives.
func (t *Table) HeaderCount() int {
	if t == nil {
		return 0
	}
	return t.headerCount
}

// EncodedSize returns the JSON-encoded size of the input rules in bytes.
func (t *Table) EncodedSize() int {
	if t == nil {
		return 0
	}
	return t.encodedSize
}

// Classes returns the rule classes in construction order.
func (t *Table) Classes() []Class {
	if t == nil {
		return nil
	}
	return append([]Class(nil), t.order...)
}

// Check validates h against the rule for class without modifying h. It never
// panics on a nil table, nil header map or malformed keys; every problem is
// returned as a Violation.
func (t *Table) Check(class Class, h http.Header) Report {
	if t == nil {
		t = defaultTable
	}
	report := Report{Class: class}
	rule, ok := t.rules[class]
	if !ok {
		report.Violations = append(report.Violations, Violation{
			Code:   CodeNoRule,
			Class:  class,
			Detail: "rule table has no entry for this response class",
		})
		return report
	}
	for _, header := range rule.headers {
		report.Violations = append(report.Violations, header.check(h, class)...)
	}
	report.OK = len(report.Violations) == 0
	return report
}

// check inspects one required header across every map spelling.
func (ch compiledHeader) check(h http.Header, class Class) []Violation {
	if h == nil {
		return []Violation{{
			Code: CodeMissing, Class: class, Header: ch.name,
			Detail: "header map is nil",
		}}
	}
	var violations []Violation
	totalValues := 0
	matchedKeys := 0
	for rawKey, values := range h {
		if !foldEqual(rawKey, ch.lower) {
			continue
		}
		matchedKeys++
		if rawKey != ch.name {
			violations = append(violations, Violation{
				Code: CodeCaseVariant, Class: class, Header: ch.name, ObservedKey: rawKey,
				Detail: "header name is not in canonical form",
			})
		}
		totalValues += len(values)
		for _, value := range values {
			if detail := ch.policyViolation(value); detail != "" {
				violations = append(violations, Violation{
					Code: CodeValuePolicy, Class: class, Header: ch.name,
					Detail: detail, Value: truncateEvidence(value),
				})
			}
		}
	}
	switch {
	case totalValues == 0:
		violations = append(violations, Violation{
			Code: CodeMissing, Class: class, Header: ch.name,
			Detail: "required security header is absent",
		})
	case totalValues > 1:
		violations = append(violations, Violation{
			Code: CodeDuplicate, Class: class, Header: ch.name,
			Detail: fmt.Sprintf("header appears %d time(s) across %d key spelling(s)", totalValues, matchedKeys),
		})
	}
	return violations
}

// policyViolation returns a lowercase explanation when value fails the policy.
func (ch compiledHeader) policyViolation(value string) string {
	if !ch.hasPolicy {
		return ""
	}
	policy := ch.policy
	if strings.EqualFold(policy.Mode, "hsts") {
		return hstsViolation(value, policy.MinMaxAge)
	}
	for _, token := range policy.RequireAll {
		if !containsFold(value, token) {
			return fmt.Sprintf("value does not contain required token %q", strings.ToLower(token))
		}
	}
	for _, token := range policy.Forbid {
		if containsFold(value, token) {
			return fmt.Sprintf("value contains forbidden token %q", strings.ToLower(token))
		}
	}
	return ""
}

// hstsViolation validates the max-age directive of an HSTS value.
func hstsViolation(value string, minMaxAge int) string {
	lower := strings.ToLower(value)
	marker := "max-age"
	index := strings.Index(lower, marker)
	if index < 0 {
		return "hsts value lacks max-age directive"
	}
	pos := index + len(marker)
	for pos < len(value) && (value[pos] == ' ' || value[pos] == '\t') {
		pos++
	}
	if pos >= len(value) || value[pos] != '=' {
		return "hsts max-age is not assigned a value"
	}
	pos++
	start := pos
	for pos < len(value) && value[pos] >= '0' && value[pos] <= '9' {
		pos++
	}
	if start == pos {
		return "hsts max-age is not numeric"
	}
	maxAge := 0
	for _, digit := range value[start:pos] {
		maxAge = maxAge*10 + int(digit-'0')
	}
	if maxAge < minMaxAge {
		return fmt.Sprintf("hsts max-age=%d is below minimum %d", maxAge, minMaxAge)
	}
	return ""
}

// Classify determines the response class from the request path, status and
// response headers. It is safe to call with a nil request or header map.
func Classify(request *http.Request, status int, header http.Header) Class {
	if status >= http.StatusMultipleChoices && status < http.StatusBadRequest &&
		headerValueCI(header, "Location") != "" {
		return ClassRedirect
	}
	if status >= http.StatusBadRequest {
		return ClassError
	}
	contentType := mediaType(headerValueCI(header, "Content-Type"))
	if isJSONContentType(contentType) || requestPathIsAPI(request) {
		return ClassAPI
	}
	if isStaticContentType(contentType) || requestPathIsStatic(request) {
		return ClassStatic
	}
	return ClassPage
}

func mediaType(contentType string) string {
	if contentType == "" {
		return ""
	}
	if index := strings.IndexByte(contentType, ';'); index >= 0 {
		contentType = contentType[:index]
	}
	return strings.ToLower(strings.TrimSpace(contentType))
}

func isJSONContentType(mediaType string) bool {
	return mediaType == "application/json" ||
		mediaType == "application/problem+json" ||
		strings.HasSuffix(mediaType, "+json")
}

func isStaticContentType(mediaType string) bool {
	if mediaType == "" {
		return false
	}
	if strings.HasPrefix(mediaType, "image/") ||
		strings.HasPrefix(mediaType, "font/") ||
		strings.HasPrefix(mediaType, "video/") ||
		strings.HasPrefix(mediaType, "audio/") ||
		strings.HasPrefix(mediaType, "application/font-") {
		return true
	}
	switch mediaType {
	case "text/css",
		"text/javascript",
		"application/javascript",
		"application/x-javascript",
		"application/wasm",
		"application/vnd.ms-fontobject":
		return true
	default:
		return false
	}
}

func requestPathIsAPI(request *http.Request) bool {
	if request == nil || request.URL == nil {
		return false
	}
	path := request.URL.Path
	return path == "/api" || strings.HasPrefix(path, "/api/") ||
		path == "/apis" || strings.HasPrefix(path, "/apis/")
}

func requestPathIsStatic(request *http.Request) bool {
	if request == nil || request.URL == nil {
		return false
	}
	path := strings.ToLower(request.URL.Path)
	if strings.HasPrefix(path, "/static/") || strings.HasPrefix(path, "/assets/") {
		return true
	}
	extensions := []string{
		".css", ".js", ".mjs", ".cjs", ".map",
		".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
		".woff", ".woff2", ".ttf", ".eot",
		".mp4", ".webm", ".mp3", ".wav",
	}
	for _, extension := range extensions {
		if strings.HasSuffix(path, extension) {
			return true
		}
	}
	return false
}

// headerValueCI returns the first value for name using case-insensitive key
// matching, so directly written non-canonical map keys are still observed.
func headerValueCI(header http.Header, name string) string {
	if header == nil {
		return ""
	}
	lower := strings.ToLower(name)
	for key, values := range header {
		if foldEqual(key, lower) && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

// foldEqual reports whether s equals lower using ASCII case folding without
// allocating. Header field names are ASCII tokens.
func foldEqual(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := 0; i < len(s); i++ {
		candidate := s[i]
		if candidate >= 'A' && candidate <= 'Z' {
			candidate += 'a' - 'A'
		}
		if candidate != lower[i] {
			return false
		}
	}
	return true
}

// containsFold is an allocation-free case-insensitive substring search where
// needle is already lowercase.
func containsFold(haystack, needleLower string) bool {
	if len(needleLower) == 0 {
		return true
	}
	if len(haystack) < len(needleLower) {
		return false
	}
	for i := 0; i+len(needleLower) <= len(haystack); i++ {
		matched := true
		for j := 0; j < len(needleLower); j++ {
			candidate := haystack[i+j]
			if candidate >= 'A' && candidate <= 'Z' {
				candidate += 'a' - 'A'
			}
			if candidate != needleLower[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func validHeaderToken(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func truncateEvidence(value string) string {
	const limit = 120
	if len(value) <= limit {
		return value
	}
	return value[:limit] + "..."
}

// DefaultRules returns the built-in combination for all five classes. The
// four classes named in the deployment contract are static, api, error and
// redirect; page is the catch-all for ordinary HTML responses so no route
// falls through without the combination.
func DefaultRules() []Rule {
	const hsts = "max-age=31536000; includeSubDomains"
	common := []HeaderRule{
		{
			Name:  "Strict-Transport-Security",
			Value: hsts,
			Policy: &ValuePolicy{
				Mode:      "hsts",
				MinMaxAge: 1,
			},
		},
		{
			Name:   "X-Content-Type-Options",
			Value:  "nosniff",
			Policy: &ValuePolicy{RequireAll: []string{"nosniff"}},
		},
		{
			Name:   "X-Frame-Options",
			Value:  "DENY",
			Policy: &ValuePolicy{RequireAll: []string{"deny"}},
		},
		{
			Name:   "Referrer-Policy",
			Value:  "strict-origin-when-cross-origin",
			Policy: &ValuePolicy{RequireAll: []string{"strict-origin-when-cross-origin"}},
		},
		{
			Name:  "Permissions-Policy",
			Value: "accelerometer=(), autoplay=(), camera=(), encrypted-media=(), geolocation=(), gyroscope=(), microphone=(), midi=(), payment=(), usb=()",
		},
	}
	cspPolicy := func(required ...string) *ValuePolicy {
		tokens := append([]string{"default-src"}, required...)
		return &ValuePolicy{RequireAll: tokens, Forbid: []string{"unsafe-inline", "unsafe-eval"}}
	}
	return []Rule{
		{
			Class: ClassStatic,
			Headers: append([]HeaderRule{{
				Name:   "Content-Security-Policy",
				Value:  "default-src 'self'; base-uri 'self'; object-src 'none'; img-src 'self' data:; font-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'",
				Policy: cspPolicy("object-src", "frame-ancestors"),
			}}, common...),
		},
		{
			Class: ClassAPI,
			Headers: append([]HeaderRule{{
				Name:   "Content-Security-Policy",
				Value:  "default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'",
				Policy: cspPolicy("'none'", "frame-ancestors"),
			}}, common...),
		},
		{
			Class: ClassError,
			Headers: append([]HeaderRule{{
				Name:   "Content-Security-Policy",
				Value:  "default-src 'self'; base-uri 'self'; object-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'none'; frame-ancestors 'none'",
				Policy: cspPolicy("object-src", "frame-ancestors"),
			}}, common...),
		},
		{
			Class: ClassRedirect,
			Headers: append([]HeaderRule{{
				Name:   "Content-Security-Policy",
				Value:  "default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'",
				Policy: cspPolicy("'none'", "frame-ancestors"),
			}}, common...),
		},
		{
			Class: ClassPage,
			Headers: append([]HeaderRule{{
				Name:   "Content-Security-Policy",
				Value:  "default-src 'self'; base-uri 'self'; object-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'",
				Policy: cspPolicy("object-src", "frame-ancestors"),
			}}, common...),
		},
	}
}

// defaultTable is the compiled built-in table. Its construction cannot fail
// because DefaultRules is a package-controlled constant shape.
var defaultTable = func() *Table {
	table, err := NewTable(DefaultRules())
	if err != nil {
		panic("securityheaders: built-in rule table is invalid: " + err.Error())
	}
	return table
}()

// DefaultTable returns the shared compiled built-in table.
func DefaultTable() *Table {
	return defaultTable
}
