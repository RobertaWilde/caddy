package securityheaders

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func noRedirectClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

type sliceObserver struct {
	mu      sync.Mutex
	reports []Report
}

func (o *sliceObserver) ObserveSecurityReport(report Report) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.reports = append(o.reports, report)
}

func (o *sliceObserver) snapshot() []Report {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]Report(nil), o.reports...)
}

// fourClassMux simulates the response producers a reverse proxy fronts:
// static assets, JSON APIs, error pages and redirects.
func fourClassMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write([]byte("console.log('asset')\n"))
	})
	mux.HandleFunc("/api/orders", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"orders": []any{}})
	})
	mux.HandleFunc("/error", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "something failed", http.StatusNotFound)
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/target", http.StatusFound)
	})
	return mux
}

func assertClassHeaders(t *testing.T, recorder *httptest.ResponseRecorder, class Class) {
	t.Helper()
	rule := DefaultTable().rules[class]
	header := recorder.Header()
	for _, required := range rule.headers {
		values := header.Values(required.name)
		if len(values) != 1 {
			t.Errorf("[%s] %s: want exactly 1 value, got %d (%v)", class, required.name, len(values), values)
			continue
		}
		if values[0] != required.value {
			t.Errorf("[%s] %s: value mismatch\nwant %q\n got %q", class, required.name, required.value, values[0])
		}
	}
	for key := range header {
		for _, required := range rule.headers {
			if foldEqual(key, required.lower) && key != required.name {
				t.Errorf("[%s] leftover non-canonical spelling %q for %s", class, key, required.name)
			}
		}
	}
}

func TestGuardFourResponseClasses(t *testing.T) {
	observer := &sliceObserver{}
	guard := NewGuard(nil).WithObserver(observer)
	handler := guard.Wrap(fourClassMux())

	tests := []struct {
		path       string
		wantStatus int
		class      Class
	}{
		{"/static/app.js", http.StatusOK, ClassStatic},
		{"/api/orders", http.StatusOK, ClassAPI},
		{"/error", http.StatusNotFound, ClassError},
		{"/redirect", http.StatusFound, ClassRedirect},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, tc.path, nil)
			handler.ServeHTTP(recorder, request)
			if recorder.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", recorder.Code, tc.wantStatus, recorder.Body.String())
			}
			assertClassHeaders(t, recorder, tc.class)
		})
	}

	reports := observer.snapshot()
	if len(reports) != len(tests) {
		t.Fatalf("observer got %d reports, want %d", len(reports), len(tests))
	}
}

func TestGuardAcceptsPreCompliantResponse(t *testing.T) {
	observer := &sliceObserver{}
	guard := NewGuard(nil).WithObserver(observer)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, required := range DefaultTable().rules[ClassAPI].headers {
			w.Header().Set(required.name, required.value)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
	})
	recorder := httptest.NewRecorder()
	guard.Wrap(next).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/ok", nil))
	assertClassHeaders(t, recorder, ClassAPI)
	reports := observer.snapshot()
	if len(reports) != 1 || !reports[0].OK {
		t.Fatalf("expected one clean report for compliant headers, got %+v", reports)
	}
}

func TestGuardNormalizesForgedDuplicateAndCaseHeaders(t *testing.T) {
	observer := &sliceObserver{}
	guard := NewGuard(nil).WithObserver(observer)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		// Forged weak policies and a duplicated CSP field.
		w.Header().Add("Content-Security-Policy", "default-src *; script-src 'unsafe-inline'")
		w.Header().Add("Content-Security-Policy", "default-src 'unsafe-eval'")
		// Direct non-canonical map write for HSTS with a disabling max-age.
		lowerHSTS := variantSpelling("Strict-Transport-Security", "lower")
		w.Header()[lowerHSTS] = []string{"max-age=0"}
		w.WriteHeader(http.StatusOK)
	})
	recorder := httptest.NewRecorder()
	guard.Wrap(next).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/assets/app.js", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d", recorder.Code)
	}
	assertClassHeaders(t, recorder, ClassStatic)

	reports := observer.snapshot()
	if len(reports) != 1 {
		t.Fatalf("expected one report, got %d", len(reports))
	}
	codes := reports[0].Codes()
	for _, wanted := range []Code{CodeDuplicate, CodeCaseVariant, CodeValuePolicy} {
		if !containsCode(codes, wanted) {
			t.Fatalf("rejection report missing %q in %v (full: %+v)", wanted, codes, reports[0].Violations)
		}
	}
	if reports[0].OK {
		t.Fatal("adversarial pre-guard report must not be OK")
	}
}

func TestGuardAuditOnlyDoesNotRewrite(t *testing.T) {
	observer := &sliceObserver{}
	guard := NewGuard(nil).WithObserver(observer)
	guard.AuditOnly = true
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'unsafe-inline'")
		w.WriteHeader(http.StatusOK)
	})
	recorder := httptest.NewRecorder()
	guard.Wrap(next).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/x", nil))
	if got := recorder.Header().Get("Content-Security-Policy"); !strings.Contains(got, "unsafe-inline") {
		t.Fatalf("audit-only mode must preserve the original header, got %q", got)
	}
	reports := observer.snapshot()
	if len(reports) != 1 || !containsCode(reports[0].Codes(), CodeValuePolicy) {
		t.Fatalf("audit-only mode must still observe the rejection: %+v", reports)
	}
}

// TestGuardReverseProxy is the direct reverse-proxy invocation path: a guarded
// http.Handler wraps an httputil.ReverseProxy in front of an adversarial
// upstream and the client receives the normalized combination for all four
// response classes.
func TestGuardReverseProxy(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.Header().Add("Content-Security-Policy", "default-src *; unsafe-inline")
			w.Header().Add("Content-Security-Policy", "default-src 'unsafe-eval'")
			w.Header().Set("Strict-Transport-Security", "max-age=0")
			_, _ = w.Write([]byte("asset"))
		case "/api/orders":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Security-Policy", "default-src *")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/error":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "script-src unsafe-inline")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		case "/redirect":
			w.Header().Set("Location", "/target")
			w.Header().Set("Content-Security-Policy", "default-src *")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	observer := &sliceObserver{}
	front := httptest.NewServer(NewGuard(nil).WithObserver(observer).Wrap(proxy))
	defer front.Close()

	client := noRedirectClient()
	tests := []struct {
		path       string
		wantStatus int
		class      Class
	}{
		{"/static/app.js", http.StatusOK, ClassStatic},
		{"/api/orders", http.StatusOK, ClassAPI},
		{"/error", http.StatusNotFound, ClassError},
		{"/redirect", http.StatusFound, ClassRedirect},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			response, err := client.Get(front.URL + tc.path)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", response.StatusCode, tc.wantStatus)
			}
			rule := DefaultTable().rules[tc.class]
			for _, required := range rule.headers {
				values := response.Header.Values(required.name)
				if len(values) != 1 || values[0] != required.value {
					t.Errorf("%s: %s = %v, want exactly %q", tc.path, required.name, values, required.value)
				}
			}
			if forged := response.Header.Get("Content-Security-Policy"); strings.Contains(forged, "unsafe") ||
				strings.Contains(forged, "*") {
				t.Errorf("%s: forged CSP survived: %q", tc.path, forged)
			}
		})
	}

	reports := observer.snapshot()
	var adversarialObservations int
	for _, report := range reports {
		if containsCode(report.Codes(), CodeDuplicate) ||
			containsCode(report.Codes(), CodeValuePolicy) {
			adversarialObservations++
		}
	}
	if adversarialObservations == 0 {
		t.Fatalf("expected observable rejections from adversarial upstream, reports=%+v", reports)
	}
}

func TestGuardConcurrentResponses(t *testing.T) {
	var observed atomic.Int64
	guard := NewGuard(nil).WithObserver(ObserverFunc(func(Report) {
		observed.Add(1)
	}))
	server := httptest.NewServer(guard.Wrap(fourClassMux()))
	defer server.Close()
	client := noRedirectClient()

	const goroutines = 32
	const requestsPerGoroutine = 25
	paths := []string{"/static/app.js", "/api/orders", "/error", "/redirect"}
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(goroutine int) {
			defer wg.Done()
			for i := 0; i < requestsPerGoroutine; i++ {
				path := paths[(goroutine+i)%len(paths)]
				response, err := client.Get(server.URL + path)
				if err != nil {
					t.Errorf("request %s: %v", path, err)
					return
				}
				_, _ = io.Copy(io.Discard, response.Body)
				response.Body.Close()
				if response.Header.Get("Content-Security-Policy") == "" ||
					response.Header.Get("Strict-Transport-Security") == "" {
					t.Errorf("concurrent response %s missing required headers", path)
				}
			}
			// Concurrent read-only validation against the shared immutable table.
			header := compliantHeaders(t, DefaultTable(), ClassAPI)
			if report := DefaultTable().Check(ClassAPI, header); !report.OK {
				t.Errorf("concurrent check failed: %+v", report.Violations)
			}
		}(g)
	}
	wg.Wait()
	if got := observed.Load(); got != int64(goroutines*requestsPerGoroutine) {
		t.Fatalf("observer count = %d, want %d", got, goroutines*requestsPerGoroutine)
	}
}

func TestGuardNilAndDefaults(t *testing.T) {
	var guard *Guard
	handler := guard.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d", recorder.Code)
	}
	if recorder.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("nil guard must fall back to the default table")
	}
}

func TestGuardWriterOptionalInterfaces(t *testing.T) {
	recorder := httptest.NewRecorder()
	guard := NewGuard(nil)
	writer := guard.newWriter(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	if _, ok := any(writer).(http.Flusher); !ok {
		t.Error("guardWriter must implement http.Flusher")
	}
	if _, ok := any(writer).(http.Hijacker); !ok {
		t.Error("guardWriter must implement http.Hijacker")
	}
	if unwrapped := writer.Unwrap(); unwrapped != http.ResponseWriter(recorder) {
		t.Error("Unwrap must return the underlying ResponseWriter")
	}
	writer.Flush()
	if recorder.Code != http.StatusOK {
		t.Fatalf("Flush should commit implicit 200, got %d", recorder.Code)
	}

	hijackWriter := guard.newWriter(httptest.NewRecorder(), nil)
	if _, _, err := hijackWriter.Hijack(); err == nil {
		t.Error("Hijack on a non-hijacking recorder must return an error, not panic")
	}
}

func ExampleGuard_Wrap() {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	proxy := httputil.NewSingleHostReverseProxy(target)
	guarded := NewGuard(nil).Wrap(proxy)
	server := httptest.NewServer(guarded)
	defer server.Close()

	response, err := http.Get(server.URL + "/api/health")
	if err != nil {
		panic(err)
	}
	defer response.Body.Close()
	fmt.Println(response.StatusCode)
	fmt.Println(response.Header.Get("Strict-Transport-Security"))
	// Output:
	// 200
	// max-age=31536000; includeSubDomains
}
