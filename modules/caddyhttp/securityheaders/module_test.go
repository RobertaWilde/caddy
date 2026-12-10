package securityheaders

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestModuleCaddyModuleInfo(t *testing.T) {
	module := Module{}
	info := module.CaddyModule()
	if info.ID != "http.handlers.security_headers" {
		t.Fatalf("module ID = %q", info.ID)
	}
	prototype := info.New()
	if _, ok := prototype.(*Module); !ok {
		t.Fatalf("New() = %T, want *Module", prototype)
	}
}

func TestModuleProvisionValidateAndServeFourClasses(t *testing.T) {
	module := &Module{}
	if err := module.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if err := module.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if module.table == nil || module.guard == nil {
		t.Fatal("Provision did not compile table and guard")
	}

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		switch r.URL.Path {
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte("js"))
		case "/api/orders":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		case "/error":
			http.Error(w, "bad", http.StatusBadGateway)
		case "/redirect":
			http.Redirect(w, r, "/next", http.StatusPermanentRedirect)
		default:
			w.WriteHeader(http.StatusOK)
		}
		return nil
	})

	tests := []struct {
		path  string
		class Class
	}{
		{"/static/app.js", ClassStatic},
		{"/api/orders", ClassAPI},
		{"/error", ClassError},
		{"/redirect", ClassRedirect},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := newTestRequest(http.MethodGet, tc.path)
			if err := module.ServeHTTP(recorder, request, next); err != nil {
				t.Fatalf("ServeHTTP returned error: %v", err)
			}
			assertClassHeaders(t, recorder, tc.class)
		})
	}
}

func TestModuleServeHTTPCompilesLazily(t *testing.T) {
	module := &Module{AuditOnly: true}
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Security-Policy", "default-src 'unsafe-inline'")
		w.WriteHeader(http.StatusOK)
		return nil
	})
	recorder := httptest.NewRecorder()
	request := newTestRequest(http.MethodGet, "/api/x")
	if err := module.ServeHTTP(recorder, request, next); err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	if !strings.Contains(recorder.Header().Get("Content-Security-Policy"), "unsafe-inline") {
		t.Fatal("audit-only module must not rewrite headers")
	}
	if module.table == nil {
		t.Fatal("ServeHTTP should compile the module lazily")
	}
}

func TestModuleJSONConfigAndCap(t *testing.T) {
	t.Run("custom rules decode and validate", func(t *testing.T) {
		payload := `{
			"audit_only": false,
			"rules": [
				{
					"class": "api",
					"headers": [
						{"name": "Content-Security-Policy", "value": "default-src 'none'"},
						{"name": "Strict-Transport-Security", "value": "max-age=600"}
					]
				}
			]
		}`
		var module Module
		if err := json.Unmarshal([]byte(payload), &module); err != nil {
			t.Fatalf("json unmarshal: %v", err)
		}
		if err := module.Validate(); err != nil {
			t.Fatalf("Validate custom table: %v", err)
		}
		if module.table.Len() != 1 || module.table.HeaderCount() != 2 {
			t.Fatalf("compiled table counts wrong: %d rules %d headers", module.table.Len(), module.table.HeaderCount())
		}
	})

	t.Run("oversized config rejected at validation", func(t *testing.T) {
		rules := make([]Rule, MaxRules+1)
		for i := range rules {
			rules[i] = Rule{Class: Class("x"), Headers: []HeaderRule{{Name: "X-Test", Value: "v"}}}
		}
		payload, err := json.Marshal(Module{Rules: rules})
		if err != nil {
			t.Fatal(err)
		}
		var module Module
		if err := json.Unmarshal(payload, &module); err != nil {
			t.Fatal(err)
		}
		if err := module.Validate(); err == nil {
			t.Fatal("expected cap error from Validate")
		}
	})
}

func TestParseCaddyfile(t *testing.T) {
	t.Run("defaults without block", func(t *testing.T) {
		dispenser := caddyfile.NewTestDispenser(`security_headers`)
		handler, err := parseCaddyfile(httpcaddyfile.Helper{Dispenser: dispenser})
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		module, ok := handler.(*Module)
		if !ok {
			t.Fatalf("handler type %T", handler)
		}
		if len(module.Rules) != len(DefaultRules()) {
			t.Fatalf("expected default rules, got %d", len(module.Rules))
		}
	})

	t.Run("audit and set override", func(t *testing.T) {
		input := `security_headers {
			audit
			set api Content-Security-Policy "default-src 'none'; frame-ancestors 'none'"
			set static X-Custom "yes"
		}`
		dispenser := caddyfile.NewTestDispenser(input)
		handler, err := parseCaddyfile(httpcaddyfile.Helper{Dispenser: dispenser})
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		module := handler.(*Module)
		if !module.AuditOnly {
			t.Error("audit subdirective not parsed")
		}
		if err := module.Validate(); err != nil {
			t.Fatalf("validating parsed config: %v", err)
		}
		apiRule := module.table.rules[ClassAPI]
		var csp string
		for _, header := range apiRule.headers {
			if header.name == "Content-Security-Policy" {
				csp = header.value
			}
		}
		if csp != "default-src 'none'; frame-ancestors 'none'" {
			t.Fatalf("Caddyfile set override not applied: %q", csp)
		}
		staticRule := module.table.rules[ClassStatic]
		var custom bool
		for _, header := range staticRule.headers {
			if header.name == "X-Custom" && header.value == "yes" {
				custom = true
			}
		}
		if !custom {
			t.Fatal("new header from set subdirective not appended")
		}
		// The built-in combination must survive the override.
		if _, ok := module.table.rules[ClassRedirect]; !ok {
			t.Fatal("default class rules were lost during Caddyfile parsing")
		}
	})

	t.Run("unknown subdirective rejected", func(t *testing.T) {
		dispenser := caddyfile.NewTestDispenser(`security_headers { bogus }`)
		if _, err := parseCaddyfile(httpcaddyfile.Helper{Dispenser: dispenser}); err == nil {
			t.Fatal("expected error for unknown subdirective")
		}
	})

	t.Run("set missing value rejected", func(t *testing.T) {
		dispenser := caddyfile.NewTestDispenser("security_headers {\n\tset api Content-Security-Policy\n}")
		if _, err := parseCaddyfile(httpcaddyfile.Helper{Dispenser: dispenser}); err == nil {
			t.Fatal("expected error for set without value")
		}
	})
}
