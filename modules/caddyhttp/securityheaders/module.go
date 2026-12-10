package securityheaders

import (
	"net/http"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	caddy.RegisterModule(Module{})
}

// Module is the Caddy HTTP handler that validates and enforces the required
// security response-header combination. It is usable in any route, including
// routes that wrap reverse_proxy, file_server, redir and error handlers.
//
// With no rules configured the built-in table is used, covering static, API,
// error, redirect and ordinary page responses.
type Module struct {
	// Rules is the bounded rule table. When empty, DefaultRules is used.
	Rules []Rule `json:"rules,omitempty"`

	// AuditOnly validates and reports violations through the module logger
	// without rewriting response headers.
	AuditOnly bool `json:"audit_only,omitempty"`

	table  *Table
	guard  *Guard
	logger *zap.Logger
}

var (
	_ caddy.Module                = (*Module)(nil)
	_ caddy.Provisioner           = (*Module)(nil)
	_ caddy.Validator             = (*Module)(nil)
	_ caddyhttp.MiddlewareHandler = (*Module)(nil)
)

// CaddyModule returns the Caddy module information.
func (Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.security_headers",
		New: func() caddy.Module { return new(Module) },
	}
}

// Provision compiles the rule table and wires the module logger.
func (m *Module) Provision(ctx caddy.Context) error {
	m.logger = ctx.Logger()
	return m.compile()
}

// Validate ensures the configured table respects the hard caps.
func (m *Module) Validate() error {
	if m.table == nil {
		return m.compile()
	}
	return nil
}

func (m *Module) compile() error {
	var table *Table
	if len(m.Rules) == 0 {
		table = DefaultTable()
	} else {
		compiled, err := NewTable(m.Rules)
		if err != nil {
			return err
		}
		table = compiled
	}
	guard := NewGuard(table)
	guard.AuditOnly = m.AuditOnly
	guard.Observer = ObserverFunc(m.logReport)
	m.table = table
	m.guard = guard
	return nil
}

// ServeHTTP installs the guarded response writer and invokes the next handler.
func (m *Module) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if m.guard == nil {
		if err := m.compile(); err != nil {
			return err
		}
	}
	writer := m.guard.newWriter(w, r)
	return next.ServeHTTP(writer, r)
}

// logReport makes rejections observable in Caddy's structured logs. A clean
// report is logged at debug level; any violation is a warning with stable
// codes and the classified class.
func (m *Module) logReport(report Report) {
	if m.logger == nil {
		return
	}
	if report.OK {
		m.logger.Debug("security header combination verified",
			zap.String("class", string(report.Class)))
		return
	}
	codes := make([]string, 0, len(report.Violations))
	anomalyCodes := make([]string, 0, len(report.Violations))
	for _, violation := range report.Violations {
		codes = append(codes, string(violation.Code))
		switch violation.Code {
		case CodeDuplicate, CodeCaseVariant, CodeValuePolicy, CodeNoRule:
			anomalyCodes = append(anomalyCodes, string(violation.Code))
		}
	}
	if len(anomalyCodes) == 0 {
		// The enforcer installs every missing header itself, so absence before
		// enforcement is the expected first pass rather than an attack signal.
		m.logger.Debug("security headers missing before enforcement",
			zap.String("class", string(report.Class)),
			zap.Strings("codes", codes))
		return
	}
	m.logger.Warn("security header combination rejected",
		zap.String("class", string(report.Class)),
		zap.Strings("codes", anomalyCodes),
		zap.Int("violations", len(report.Violations)),
	)
}
