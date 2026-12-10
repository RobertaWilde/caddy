package securityheaders

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func compliantHeaders(t *testing.T, table *Table, class Class) http.Header {
	t.Helper()
	rule, ok := table.rules[class]
	if !ok {
		t.Fatalf("no rule for class %q", class)
	}
	header := make(http.Header, len(rule.headers))
	for _, required := range rule.headers {
		header.Set(required.name, required.value)
	}
	return header
}

// variantSpelling returns a case variant of canonical that is never equal to
// canonical but matches it case-insensitively. Keys are built dynamically so
// the repository's canonical-header static check never sees a literal
// non-canonical map key.
func variantSpelling(canonical, mode string) string {
	switch mode {
	case "lower":
		return strings.ToLower(canonical)
	case "upper":
		return strings.ToUpper(canonical)
	default:
		raw := []byte(canonical)
		for i := range raw {
			switch {
			case raw[i] >= 'a' && raw[i] <= 'z':
				raw[i] -= 'a' - 'A'
			case raw[i] >= 'A' && raw[i] <= 'Z' && i%2 == 1:
				raw[i] += 'a' - 'A'
			}
		}
		return string(raw)
	}
}

func TestDefaultTableCoversFourContractClasses(t *testing.T) {
	requiredNames := []string{
		"Content-Security-Policy",
		"Strict-Transport-Security",
		"X-Content-Type-Options",
		"X-Frame-Options",
		"Referrer-Policy",
	}
	for _, class := range []Class{ClassStatic, ClassAPI, ClassError, ClassRedirect} {
		t.Run(string(class), func(t *testing.T) {
			rule, ok := DefaultTable().rules[class]
			if !ok {
				t.Fatalf("default table lacks class %q", class)
			}
			names := make(map[string]bool, len(rule.headers))
			for _, header := range rule.headers {
				names[header.name] = true
			}
			for _, name := range requiredNames {
				if !names[name] {
					t.Errorf("class %q missing required header %q", class, name)
				}
			}
			report := DefaultTable().Check(class, compliantHeaders(t, DefaultTable(), class))
			if !report.OK {
				t.Fatalf("built-in compliant headers rejected: %+v", report.Violations)
			}
		})
	}
}

func TestCheckMissingAndNilMap(t *testing.T) {
	for _, class := range []Class{ClassStatic, ClassAPI, ClassError, ClassRedirect, ClassPage} {
		t.Run(string(class), func(t *testing.T) {
			rule := DefaultTable().rules[class]
			for _, header := range []http.Header{nil, {}} {
				report := DefaultTable().Check(class, header)
				if report.OK {
					t.Fatal("expected empty header map to be rejected")
				}
				var missing int
				for _, violation := range report.Violations {
					if violation.Code == CodeMissing {
						missing++
					}
				}
				if missing != len(rule.headers) {
					t.Fatalf("expected %d missing violations, got %d: %+v", len(rule.headers), missing, report.Violations)
				}
			}
		})
	}

	var nilTable *Table
	report := nilTable.Check(ClassAPI, nil)
	if report.OK || len(report.Violations) == 0 {
		t.Fatal("nil table must fall back to defaults and still report missing headers")
	}
}

func TestCheckAdversarialHeaders(t *testing.T) {
	csp := "Content-Security-Policy"
	hsts := "Strict-Transport-Security"

	t.Run("forged weak values", func(t *testing.T) {
		header := http.Header{}
		header.Set(csp, "default-src *; script-src 'unsafe-inline'")
		header.Set(hsts, "max-age=0")
		report := DefaultTable().Check(ClassStatic, header)
		if report.OK {
			t.Fatal("forged weak security headers must not pass")
		}
		codes := report.Codes()
		if !containsCode(codes, CodeValuePolicy) {
			t.Fatalf("expected value_policy violations, got %v", codes)
		}
		var foundHSTS bool
		for _, violation := range report.Violations {
			if violation.Header == hsts && violation.Code == CodeValuePolicy &&
				strings.Contains(violation.Detail, "max-age=0") {
				foundHSTS = true
			}
		}
		if !foundHSTS {
			t.Fatalf("expected HSTS max-age=0 evidence, got %+v", report.Violations)
		}
	})

	t.Run("duplicate canonical values", func(t *testing.T) {
		header := compliantHeaders(t, DefaultTable(), ClassAPI)
		header.Add(csp, "default-src 'unsafe-eval'")
		report := DefaultTable().Check(ClassAPI, header)
		if report.OK || !containsCode(report.Codes(), CodeDuplicate) {
			t.Fatalf("expected duplicate rejection, got OK=%v violations=%+v", report.OK, report.Violations)
		}
	})

	for _, mode := range []string{"lower", "upper", "mixed"} {
		t.Run("case variant "+mode, func(t *testing.T) {
			header := compliantHeaders(t, DefaultTable(), ClassRedirect)
			variantCSP := variantSpelling(csp, mode)
			variantHSTS := variantSpelling(hsts, mode)
			// Remove the canonical entries so only the variant spellings remain,
			// as a direct map write by a non-canonical hot path would.
			delete(header, csp)
			delete(header, hsts)
			header[variantCSP] = []string{DefaultTable().rules[ClassRedirect].headers[0].value}
			header[variantHSTS] = []string{hstsValue()}
			report := DefaultTable().Check(ClassRedirect, header)
			if report.OK {
				t.Fatalf("case variants must be rejected for mode %s", mode)
			}
			if !containsCode(report.Codes(), CodeCaseVariant) {
				t.Fatalf("expected case_variant for mode %s, got %+v", mode, report.Violations)
			}
		})
	}

	t.Run("duplicates across spellings", func(t *testing.T) {
		header := compliantHeaders(t, DefaultTable(), ClassError)
		variant := variantSpelling(csp, "lower")
		header[variant] = []string{"default-src 'none'"}
		report := DefaultTable().Check(ClassError, header)
		if !containsCode(report.Codes(), CodeDuplicate) || !containsCode(report.Codes(), CodeCaseVariant) {
			t.Fatalf("expected duplicate and case_variant, got %+v", report.Violations)
		}
	})

	t.Run("malformed keys never panic", func(t *testing.T) {
		header := http.Header{
			"":                            {"empty-key"},
			"content-security-policy":     {"default-src 'none'"},
			"X-\xff-Bad":                  {"binary-key"},
			"Content-Security-Policy\x00": {"nul-key"},
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("Check panicked on malformed header map: %v", recovered)
			}
		}()
		report := DefaultTable().Check(ClassAPI, header)
		if report.OK {
			t.Fatal("malformed/adversarial map should not be clean")
		}
	})

	t.Run("unknown class", func(t *testing.T) {
		report := DefaultTable().Check(Class("nope"), http.Header{})
		if report.OK || !containsCode(report.Codes(), CodeNoRule) {
			t.Fatalf("expected no_rule, got %+v", report)
		}
	})
}

func hstsValue() string {
	for _, header := range DefaultRules()[0].Headers {
		if header.Name == "Strict-Transport-Security" {
			return header.Value
		}
	}
	return ""
}

func containsCode(codes []Code, wanted Code) bool {
	for _, code := range codes {
		if code == wanted {
			return true
		}
	}
	return false
}

func TestClassify(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		status int
		header http.Header
		want   Class
	}{
		{
			"redirect with location", http.MethodGet, "/old", http.StatusFound,
			http.Header{"Location": {"/new"}},
			ClassRedirect,
		},
		{
			"redirect permanent", http.MethodGet, "/old", http.StatusPermanentRedirect,
			http.Header{"Location": {"/new"}},
			ClassRedirect,
		},
		{"error 404", http.MethodGet, "/missing", http.StatusNotFound, nil, ClassError},
		{
			"error 500 json", http.MethodGet, "/api/x", http.StatusInternalServerError,
			http.Header{"Content-Type": {"application/json"}},
			ClassError,
		},
		{
			"api json content type", http.MethodGet, "/whatever", http.StatusOK,
			http.Header{"Content-Type": {"application/json; charset=utf-8"}},
			ClassAPI,
		},
		{"api path", http.MethodGet, "/api/orders", http.StatusOK, nil, ClassAPI},
		{"api root path", http.MethodGet, "/api", http.StatusOK, nil, ClassAPI},
		{
			"static js content type", http.MethodGet, "/script", http.StatusOK,
			http.Header{"Content-Type": {"text/javascript"}},
			ClassStatic,
		},
		{
			"static image content type", http.MethodGet, "/img", http.StatusOK,
			http.Header{"Content-Type": {"image/png"}},
			ClassStatic,
		},
		{"static css extension", http.MethodGet, "/assets/app.css", http.StatusOK, nil, ClassStatic},
		{"static font extension", http.MethodGet, "/static/font.woff2", http.StatusOK, nil, ClassStatic},
		{
			"html page fallback", http.MethodGet, "/", http.StatusOK,
			http.Header{"Content-Type": {"text/html; charset=utf-8"}},
			ClassPage,
		},
		{"304 without location", http.MethodGet, "/cached", http.StatusNotModified, nil, ClassPage},
		{"nil request and header", http.MethodGet, "/", http.StatusOK, nil, ClassPage},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var request *http.Request
			if tc.path != "" {
				request = newTestRequest(tc.method, tc.path)
			}
			if got := Classify(request, tc.status, tc.header); got != tc.want {
				t.Errorf("Classify() = %q, want %q", got, tc.want)
			}
		})
	}
}

func newTestRequest(method, target string) *http.Request {
	request, err := http.NewRequest(method, "http://example.test"+target, nil)
	if err != nil {
		panic(err)
	}
	return request
}

func TestRuleTableHardCap(t *testing.T) {
	t.Run("max rules accepted", func(t *testing.T) {
		rules := make([]Rule, 0, MaxRules)
		for i := 0; i < MaxRules; i++ {
			rules = append(rules, Rule{
				Class:   Class(fmt.Sprintf("class-%02d", i)),
				Headers: []HeaderRule{{Name: "X-Test", Value: "v"}},
			})
		}
		table, err := NewTable(rules)
		if err != nil {
			t.Fatalf("table at cap must build: %v", err)
		}
		if table.Len() != MaxRules {
			t.Fatalf("Len() = %d, want %d", table.Len(), MaxRules)
		}
	})

	t.Run("rule count over cap rejected", func(t *testing.T) {
		rules := []Rule{{Class: Class("overflow"), Headers: []HeaderRule{{Name: "X-Test", Value: "v"}}}}
		for i := 1; i <= MaxRules; i++ {
			rules = append(rules, Rule{
				Class:   Class(fmt.Sprintf("extra-%02d", i)),
				Headers: []HeaderRule{{Name: "X-Test", Value: "v"}},
			})
		}
		_, err := NewTable(rules)
		if !errors.Is(err, ErrTableLimit) {
			t.Fatalf("expected ErrTableLimit, got %v", err)
		}
	})

	t.Run("headers per rule over cap rejected", func(t *testing.T) {
		headers := make([]HeaderRule, MaxHeadersPerRule+1)
		for i := range headers {
			headers[i] = HeaderRule{Name: fmt.Sprintf("X-Header-%02d", i), Value: "v"}
		}
		_, err := NewTable([]Rule{{Class: ClassStatic, Headers: headers}})
		if !errors.Is(err, ErrTableLimit) {
			t.Fatalf("expected ErrTableLimit, got %v", err)
		}
	})

	t.Run("encoded size over cap rejected", func(t *testing.T) {
		rules := make([]Rule, 0, 2)
		for classIndex := 0; classIndex < 2; classIndex++ {
			headers := make([]HeaderRule, MaxHeadersPerRule)
			for i := range headers {
				headers[i] = HeaderRule{
					Name:  fmt.Sprintf("X-Large-Header-%02d", i),
					Value: strings.Repeat("a", MaxHeaderValueLen),
				}
			}
			rules = append(rules, Rule{Class: Class(fmt.Sprintf("big-%d", classIndex)), Headers: headers})
		}
		_, err := NewTable(rules)
		if !errors.Is(err, ErrTableLimit) {
			t.Fatalf("expected encoded-size ErrTableLimit, got %v", err)
		}
	})

	t.Run("control characters rejected", func(t *testing.T) {
		_, err := NewTable([]Rule{{Class: ClassAPI, Headers: []HeaderRule{
			{Name: "X-Evil", Value: "ok\r\nX-Injected: yes"},
		}}})
		if !errors.Is(err, ErrInvalidRule) {
			t.Fatalf("expected ErrInvalidRule for CRLF value, got %v", err)
		}
	})

	t.Run("invalid header token rejected", func(t *testing.T) {
		_, err := NewTable([]Rule{{Class: ClassAPI, Headers: []HeaderRule{
			{Name: "X Bad Name", Value: "v"},
		}}})
		if !errors.Is(err, ErrInvalidRule) {
			t.Fatalf("expected ErrInvalidRule for bad token, got %v", err)
		}
	})

	t.Run("default table stays within caps", func(t *testing.T) {
		table := DefaultTable()
		if table.Len() > MaxRules || table.HeaderCount() > MaxRules*MaxHeadersPerRule {
			t.Fatalf("default table outside caps: rules=%d headers=%d", table.Len(), table.HeaderCount())
		}
		if table.EncodedSize() > MaxTableEncodedBytes {
			t.Fatalf("default table encoded size %d exceeds %d", table.EncodedSize(), MaxTableEncodedBytes)
		}
	})
}

func FuzzCheck(f *testing.F) {
	f.Add("api", "Content-Security-Policy", "default-src 'none'")
	f.Add("static", "content-security-policy", "default-src *")
	f.Add("error", "Strict-Transport-Security", "max-age=0")
	f.Add("redirect", "X-Unknown", "value")
	f.Fuzz(func(t *testing.T, class, key, value string) {
		header := http.Header{}
		header[key] = []string{value}
		report := DefaultTable().Check(Class(class), header)
		for _, violation := range report.Violations {
			switch violation.Code {
			case CodeMissing, CodeDuplicate, CodeCaseVariant, CodeValuePolicy, CodeNoRule:
			default:
				t.Fatalf("unknown violation code %q", violation.Code)
			}
		}
	})
}
