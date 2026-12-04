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
	"net/http"
	"strings"

	"github.com/caddyserver/caddy/v2"
)

func init() {
	caddy.RegisterModule(DegradationAdminAPI{})
}

// DegradationAdminAPI is an Admin API module that exposes the certificate
// acquisition degradation state for the active TLS app.
//
//	GET  /tls/degradation                -> current per-subject state
//	GET  /tls/degradation?subject=<name> -> one subject's state
//	POST /tls/degradation/retry          -> trigger an immediate recovery
//	                                       attempt (optional {"subject":"..."})
type DegradationAdminAPI struct{}

// CaddyModule returns the Caddy module information.
func (DegradationAdminAPI) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "admin.api.tls_degradation",
		New: func() caddy.Module { return new(DegradationAdminAPI) },
	}
}

// Routes returns the admin API routes for degradation status and control.
func (DegradationAdminAPI) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{
		{Pattern: "/tls/degradation", Handler: caddy.AdminHandlerFunc(handleDegradationAdminAPI)},
		{Pattern: "/tls/degradation/", Handler: caddy.AdminHandlerFunc(handleDegradationAdminAPI)},
	}
}

func handleDegradationAdminAPI(w http.ResponseWriter, r *http.Request) error {
	activeCtx := caddy.ActiveContext()
	app, err := activeCtx.AppIfConfigured("tls")
	if err != nil {
		writeDegradationJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": "tls app is not configured or active: " + err.Error(),
		})
		return nil
	}
	tlsApp, ok := app.(*TLS)
	if !ok {
		writeDegradationJSON(w, http.StatusInternalServerError, map[string]any{
			"error": "active tls app has unexpected type",
		})
		return nil
	}
	return tlsApp.handleDegradationAdmin(w, r)
}

// handleDegradationAdmin serves the degradation Admin API for t.
func (t *TLS) handleDegradationAdmin(w http.ResponseWriter, r *http.Request) error {
	if t.degradation == nil {
		writeDegradationJSON(w, http.StatusOK, map[string]any{
			"enabled":  false,
			"subjects": []SubjectStatus{},
		})
		return nil
	}

	path := strings.TrimPrefix(r.URL.Path, "/tls/degradation")
	path = strings.TrimPrefix(path, "/")

	switch {
	case path == "" && r.Method == http.MethodGet:
		subject := r.URL.Query().Get("subject")
		if subject != "" {
			st, ok := t.degradation.StatusFor(subject)
			if !ok {
				writeDegradationJSON(w, http.StatusNotFound, map[string]any{"error": "no degradation state for subject " + subject})
				return nil
			}
			writeDegradationJSON(w, http.StatusOK, map[string]any{"enabled": true, "subject": st})
			return nil
		}
		statuses := t.degradation.Snapshot()
		degraded := 0
		for _, st := range statuses {
			if st.State == DegradationStateDegraded {
				degraded++
			}
		}
		writeDegradationJSON(w, http.StatusOK, map[string]any{
			"enabled":        true,
			"degraded_count": degraded,
			"subjects":       statuses,
		})
		return nil

	case path == "retry" && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		var body struct {
			Subject string `json:"subject"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		queued := t.degradation.RetrySubject(strings.TrimSpace(body.Subject))
		writeDegradationJSON(w, http.StatusAccepted, map[string]any{
			"queued":  queued,
			"subject": body.Subject,
		})
		return nil

	case path == "retry":
		w.Header().Set("Allow", http.MethodPost)
		writeDegradationJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed; use POST"})
		return nil

	default:
		writeDegradationJSON(w, http.StatusNotFound, map[string]any{"error": "unknown degradation endpoint: " + r.URL.Path})
		return nil
	}
}

func writeDegradationJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

var (
	_ caddy.AdminRouter = DegradationAdminAPI{}
)
