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

// Package hostguard enforces consistency between the request Host header
// and the host of the route target (the virtual host or upstream the
// request is about to be served by).
//
// Without an explicit allow set, a request whose Host header names a
// different host than the one the selected route is bound to can be steered
// into that route and reach a backend that was never meant to serve it,
// weakening virtual host isolation. Handler holds a static
// "Host - route target - allow set" table: every route target maps to the
// exact set of request hosts that are allowed to reach it. The decision is
// made from a precomputed index before the request is routed downstream, so
// the hot path is a couple of normalized map lookups rather than a scan of
// the configured routes.
package hostguard

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"go.uber.org/zap"
	"golang.org/x/net/idna"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	caddy.RegisterModule(Handler{})
}

// targetVarKey is the request variable, set by an earlier handler (for
// example vars), from which the route target is read when Target is empty
// or a placeholder. It is also the variable this handler publishes the
// resolved target under, so downstream handlers and logs can reference the
// decision.
const targetVarKey = "host_guard.target"

// Handler guards virtual host isolation by verifying that the request Host
// header is allowed to reach the selected route target. The check runs
// before the request is handed to the rest of the route, and a mismatch is
// rejected and logged rather than forwarded.
type Handler struct {
	// Target is the route target that requests passing through this handler
	// are bound to. It may be a literal host (for example "api.example.com")
	// or a single placeholder (for example "{http.reverse_proxy.upstream.host}"
	// or "{host_guard.target}") that resolves the target per request.
	//
	// If empty, the handler reads the route target from the
	// "host_guard.target" request variable, falling back to the normalized
	// request Host. The fallback only identifies the target for logging and
	// placeholders; the allow set is still enforced.
	Target string `json:"target,omitempty"`

	// AllowedHosts is the allow set for Target: the request hosts that are
	// permitted to reach this route target. Entries are matched after
	// normalization, so ports are ignored, comparison is case-insensitive,
	// internationalized domain names accept both Unicode and punycode forms,
	// and IP literals are canonicalized. A leading "*." matches any single
	// label depth (for example "*.example.com" matches "api.example.com").
	// A bare "*" allows every host.
	AllowedHosts []string `json:"allowed_hosts,omitempty"`

	// StatusCode is the HTTP status returned for a rejected request. It
	// defaults to 421 (Misdirected Request), the status RFC 9110 associates
	// with a request that was sent to a server that cannot produce a
	// response for the combination of scheme and authority it used.
	StatusCode int `json:"status_code,omitempty"`

	// logger receives a structured record for every rejected request.
	logger *zap.Logger

	// The fields below form the precomputed "Host - route target - allow
	// set" table. exact is an O(1) set of normalized exact hosts; wildcard
	// holds the usually-small set of wildcard rules consulted only after an
	// exact lookup misses.
	exact    map[string]struct{}
	wildcard []wildcardRule

	// targetPlaceholder is true when Target is a placeholder that must be
	// resolved per request rather than compared as a literal.
	targetPlaceholder bool

	// normalizedTarget is Target normalized once at provision time, used when
	// Target is a literal.
	normalizedTarget string
}

// wildcardRule is a precomputed wildcard allow entry. matchAll represents a
// bare "*" and matches every host. Otherwise suffix is the normalized pattern
// without the leading "*." and labels is the exact number of DNS labels a
// matching host must have (one wildcard label plus the suffix labels), so a
// "*." wildcard matches precisely one label depth as in Caddy's host matcher.
type wildcardRule struct {
	suffix   string
	labels   int
	matchAll bool
}

// CaddyModule returns the Caddy module information.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.host_guard",
		New: func() caddy.Module { return new(Handler) },
	}
}

// Provision normalizes the configured table and builds the lookup index.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger()
	if h.StatusCode == 0 {
		h.StatusCode = http.StatusMisdirectedRequest
	} else if h.StatusCode < 100 || h.StatusCode > 599 {
		return fmt.Errorf("host_guard: status_code must be between 100 and 599, got %d", h.StatusCode)
	}

	h.targetPlaceholder = false
	h.normalizedTarget = ""
	target := strings.TrimSpace(h.Target)
	if target != "" {
		h.targetPlaceholder = isPlaceholder(target)
		if !h.targetPlaceholder {
			normalized, err := normalizeHost(target)
			if err != nil {
				return fmt.Errorf("host_guard: invalid route target: %v", err)
			}
			h.normalizedTarget = normalized
		}
	}

	if len(h.AllowedHosts) == 0 {
		return nil
	}

	h.wildcard = nil
	h.exact = make(map[string]struct{}, len(h.AllowedHosts))
	for _, allowed := range h.AllowedHosts {
		allowed = strings.TrimSpace(allowed)
		if allowed == "" {
			continue
		}
		rule, ok, err := buildWildcardRule(allowed)
		if err != nil {
			return err
		}
		if ok {
			h.wildcard = append(h.wildcard, rule)
			continue
		}
		normalized, err := normalizeHost(allowed)
		if err != nil {
			return err
		}
		h.exact[normalized] = struct{}{}
	}

	return nil
}

// Validate ensures the allow set is populated.
func (h *Handler) Validate() error {
	if len(h.AllowedHosts) == 0 {
		return fmt.Errorf("host_guard: allowed_hosts must contain at least one host")
	}
	return nil
}

// ServeHTTP checks the request Host against the allow set for the resolved
// route target and rejects mismatches before routing the request onward.
func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	reqHost, err := normalizeHost(r.Host)
	if err != nil {
		return h.reject(r, "", err)
	}

	target, err := h.resolveTarget(r)
	if err != nil {
		return h.reject(r, reqHost, err)
	}
	if target == "" {
		target = reqHost
	}
	caddyhttp.SetVar(r.Context(), targetVarKey, target)

	if !h.allowed(reqHost) {
		return h.reject(r, target, fmt.Errorf("host %q is not allowed for route target %q", r.Host, target))
	}

	return next.ServeHTTP(w, r)
}

// resolveTarget returns the normalized route target for the request. An
// empty Target means the target is read from the request variable, falling
// back to the request host. An explicitly configured placeholder that cannot
// be resolved is an error: failing closed is safer than guessing which route
// target the request was meant for.
func (h Handler) resolveTarget(r *http.Request) (string, error) {
	switch {
	case h.normalizedTarget != "":
		return h.normalizedTarget, nil
	case h.targetPlaceholder:
		repl, _ := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
		resolved := ""
		if repl != nil {
			resolved = strings.TrimSpace(repl.ReplaceAll(h.Target, ""))
		}
		if resolved == "" || resolved == h.Target {
			if value, ok := caddyhttp.GetVar(r.Context(), targetVarKey).(string); ok {
				resolved = strings.TrimSpace(value)
			}
		}
		if resolved == "" || resolved == h.Target {
			return "", fmt.Errorf("host_guard: route target placeholder %q did not resolve", h.Target)
		}
		return normalizeHost(resolved)
	default:
		if value, ok := caddyhttp.GetVar(r.Context(), targetVarKey).(string); ok {
			value = strings.TrimSpace(value)
			if value != "" {
				return normalizeHost(value)
			}
		}
		return "", nil
	}
}

// allowed reports whether normalized host reqHost is in the precomputed allow
// set. Exact membership is an O(1) map lookup; wildcard entries, which are
// usually few, are checked only after an exact miss.
func (h Handler) allowed(reqHost string) bool {
	if _, ok := h.exact[reqHost]; ok {
		return true
	}
	if len(h.wildcard) == 0 {
		return false
	}
	reqLabels := strings.Count(reqHost, ".") + 1
	for _, rule := range h.wildcard {
		if rule.matchAll {
			return true
		}
		if reqLabels != rule.labels {
			continue
		}
		if reqHost == rule.suffix || strings.HasSuffix(reqHost, "."+rule.suffix) {
			return true
		}
	}
	return false
}

// reject records the decision and terminates the request with the configured
// status without routing it to the target.
func (h Handler) reject(r *http.Request, target string, cause error) error {
	status := h.StatusCode
	if status == 0 {
		status = http.StatusMisdirectedRequest
	}
	if h.logger != nil {
		h.logger.Error("rejected request: Host header is not consistent with route target",
			zap.String("host", r.Host),
			zap.String("route_target", target),
			zap.String("remote", r.RemoteAddr),
			zap.String("method", r.Method),
			zap.String("uri", r.RequestURI),
			zap.Error(cause),
		)
	}
	r.Close = true
	return caddyhttp.Error(status, cause)
}

// normalizeHost canonicalizes a host value so that comparisons are stable.
// It strips an optional port (including IPv6 brackets), lowercases, parses IP
// literals into their canonical form, and converts internationalized domain
// names to their ASCII (punycode) representation. An empty host is an error.
func normalizeHost(host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", fmt.Errorf("host_guard: cannot normalize empty host")
	}

	// SplitHostPort handles both "host:port" and "[ipv6]:port"; a missing port
	// simply leaves the value untouched.
	if hostname, _, err := net.SplitHostPort(host); err == nil {
		host = hostname
	}
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	host = strings.TrimRight(host, ".")
	if host == "" {
		return "", fmt.Errorf("host_guard: cannot normalize empty host")
	}

	// IP literals (v4 or v6) are canonicalized and never run through IDNA.
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String(), nil
	}

	lowered := strings.ToLower(host)
	ascii, err := idna.ToASCII(lowered)
	if err != nil {
		return "", fmt.Errorf("host_guard: invalid host %q: %v", host, err)
	}
	if ascii == "" {
		return "", fmt.Errorf("host_guard: cannot normalize empty host")
	}
	return ascii, nil
}

// buildWildcardRule parses a wildcard allow entry. A bare "*" matches every
// host; a "*." prefix matches exactly one label depth. The ok result is false
// for non-wildcard entries, which the caller then treats as exact hosts.
func buildWildcardRule(entry string) (rule wildcardRule, ok bool, err error) {
	switch {
	case entry == "*":
		return wildcardRule{matchAll: true}, true, nil
	case strings.HasPrefix(entry, "*."):
		suffix := strings.TrimPrefix(entry, "*.")
		normalized, normalizeErr := normalizeHost(suffix)
		if normalizeErr != nil {
			return wildcardRule{}, false, normalizeErr
		}
		suffixLabels := strings.Count(normalized, ".") + 1
		return wildcardRule{suffix: normalized, labels: suffixLabels + 1}, true, nil
	case strings.Contains(entry, "*"):
		return wildcardRule{}, false, fmt.Errorf("host_guard: wildcard %q must be \"*\" or start with \"*.\"", entry)
	default:
		return wildcardRule{}, false, nil
	}
}

// isPlaceholder reports whether value is a single Caddy placeholder.
func isPlaceholder(value string) bool {
	return strings.HasPrefix(value, "{") && strings.HasSuffix(value, "}") &&
		strings.Count(value, "{") == 1 && strings.Count(value, "}") == 1
}

// Interface guards.
var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.Validator             = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
