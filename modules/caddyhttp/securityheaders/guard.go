package securityheaders

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
)

// Observer receives every validation report the guard produces. Implementations
// must be safe for concurrent use because one Guard serves many responses.
type Observer interface {
	ObserveSecurityReport(Report)
}

// ObserverFunc adapts a function to an Observer.
type ObserverFunc func(Report)

// ObserveSecurityReport calls the wrapped function.
func (f ObserverFunc) ObserveSecurityReport(report Report) {
	f(report)
}

// Guard validates and enforces the rule table around an HTTP handler. A Guard
// is safe for concurrent use; the table it references must not be mutated
// after construction (Table is immutable).
type Guard struct {
	// Table is the compiled rule table; nil selects DefaultTable.
	Table *Table
	// Observer, when set, receives a report for every response at write time.
	Observer Observer
	// AuditOnly reports violations without rewriting headers.
	AuditOnly bool
}

// NewGuard returns a Guard backed by table. A nil table selects DefaultTable.
func NewGuard(table *Table) *Guard {
	if table == nil {
		table = DefaultTable()
	}
	return &Guard{Table: table}
}

// WithObserver sets the report observer and returns the guard for chaining.
func (g *Guard) WithObserver(observer Observer) *Guard {
	g.Observer = observer
	return g
}

// Wrap returns an http.Handler that guards next. It is the entry point a
// reverse proxy uses directly, for example:
//
//	proxy := httputil.NewSingleHostReverseProxy(upstream)
//	handler := securityheaders.NewGuard(nil).Wrap(proxy)
//	http.ListenAndServe(":8443", handler)
func (g *Guard) Wrap(next http.Handler) http.Handler {
	if g == nil {
		g = NewGuard(nil)
	}
	if next == nil {
		panic("securityheaders: Wrap requires a non-nil next handler")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.newWriter(w, r).serve(next)
	})
}

func (g *Guard) newWriter(w http.ResponseWriter, r *http.Request) *guardWriter {
	table := g.Table
	if table == nil {
		table = DefaultTable()
	}
	return &guardWriter{
		ResponseWriter: w,
		guard:          g,
		table:          table,
		request:        r,
	}
}

// guardWriter defers header enforcement until the status line is written, so
// headers copied by a reverse proxy or set by downstream handlers are all
// audited and normalized in one place.
type guardWriter struct {
	http.ResponseWriter
	guard       *Guard
	table       *Table
	request     *http.Request
	wroteHeader bool
}

func (w *guardWriter) serve(next http.Handler) {
	next.ServeHTTP(w, w.request)
}

// Header is promoted from the embedded ResponseWriter; declaring it keeps the
// wrapper explicit for tooling and ensures all callers see the shared map.
func (w *guardWriter) Header() http.Header {
	return w.ResponseWriter.Header()
}

// WriteHeader audits and normalizes headers before the status line reaches the
// client. Repeated calls are ignored, matching net/http's own behavior.
func (w *guardWriter) WriteHeader(statusCode int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.enforce(statusCode)
	w.ResponseWriter.WriteHeader(statusCode)
}

// Write commits the implicit 200 status before writing the body.
func (w *guardWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// Flush forwards flushing after ensuring headers are committed.
func (w *guardWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Hijack forwards connection hijacking (WebSockets and similar) to the
// underlying writer when supported.
func (w *guardWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("securityheaders: underlying ResponseWriter does not support hijacking")
	}
	return hijacker.Hijack()
}

// ReadFrom preserves efficient body copies (sendfile) when the underlying
// writer supports it, after committing the guarded headers.
func (w *guardWriter) ReadFrom(reader io.Reader) (int64, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if readerFrom, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		return readerFrom.ReadFrom(reader)
	}
	return io.Copy(w.ResponseWriter, reader)
}

// Unwrap exposes the wrapped writer to http.ResponseController and friends.
func (w *guardWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *guardWriter) enforce(statusCode int) {
	header := w.ResponseWriter.Header()
	class := Classify(w.request, statusCode, header)
	report := w.table.Check(class, header)
	if w.guard != nil && w.guard.Observer != nil {
		w.guard.Observer.ObserveSecurityReport(report)
	}
	if w.guard != nil && w.guard.AuditOnly {
		return
	}
	rule, ok := w.table.rules[class]
	if !ok {
		return
	}
	for _, required := range rule.headers {
		// Remove every spelling of the required field, including non-canonical
		// map keys and duplicate lines, then install exactly one canonical value.
		for rawKey := range header {
			if foldEqual(rawKey, required.lower) {
				delete(header, rawKey)
			}
		}
		header.Set(required.name, required.value)
	}
}
