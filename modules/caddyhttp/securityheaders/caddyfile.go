package securityheaders

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	httpcaddyfile.RegisterHandlerDirective("security_headers", parseCaddyfile)
	// Run before response-producing directives so the guarded writer is in
	// place when redir, respond, file_server or reverse_proxy writes.
	httpcaddyfile.RegisterDirectiveOrder("security_headers", httpcaddyfile.Before, "header")
}

// parseCaddyfile sets up the security_headers handler from Caddyfile tokens.
// Syntax:
//
//	security_headers [<matcher>] {
//	    audit
//	    set <class> <Header-Name> <value>
//	}
//
// Without a block the built-in table is used. The set subdirective starts
// from the built-in combination and overrides one header for one class, so a
// deployment can tighten or tune a single policy without restating the set.
// Use the directive inside handle_errors as well to cover error-route
// responses produced by Caddy's separate error chain.
func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	h.Next() // consume directive name
	module := new(Module)
	rules := DefaultRules()
	ruleIndex := make(map[Class]int, len(rules))
	for i, rule := range rules {
		ruleIndex[rule.Class] = i
	}

	for nesting := h.Nesting(); h.NextBlock(nesting); {
		switch h.Val() {
		case "audit":
			module.AuditOnly = true
		case "set":
			if !h.NextArg() {
				return nil, h.ArgErr()
			}
			class := Class(h.Val())
			if !h.NextArg() {
				return nil, h.Errf("set requires <class> <header> <value>")
			}
			name := h.Val()
			if !h.NextArg() {
				return nil, h.Errf("set %s %s requires a value", class, name)
			}
			value := h.Val()
			if value == "}" || value == "{" {
				return nil, h.ArgErr()
			}
			for h.NextArg() {
				if h.Val() == "}" || h.Val() == "{" {
					break
				}
				value += " " + h.Val()
			}
			if err := upsertRuleHeader(&rules, ruleIndex, class, name, value); err != nil {
				return nil, h.Err(err.Error())
			}
		default:
			return nil, h.Errf("unrecognized subdirective: %s", h.Val())
		}
	}
	module.Rules = rules
	return module, nil
}

// upsertRuleHeader replaces an existing header value in a class rule or appends
// a new header rule and class entry.
func upsertRuleHeader(rules *[]Rule, index map[Class]int, class Class, name, value string) error {
	name = strings.TrimSpace(name)
	if !validHeaderToken(name) {
		return fmt.Errorf("invalid header name %q", name)
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("header value for %q contains control characters", name)
	}
	canonical := http.CanonicalHeaderKey(name)
	if rulePos, ok := index[class]; ok {
		rule := &(*rules)[rulePos]
		for headerPos := range rule.Headers {
			if http.CanonicalHeaderKey(rule.Headers[headerPos].Name) == canonical {
				rule.Headers[headerPos].Value = value
				return nil
			}
		}
		rule.Headers = append(rule.Headers, HeaderRule{Name: canonical, Value: value})
		return nil
	}
	*rules = append(*rules, Rule{
		Class:   class,
		Headers: []HeaderRule{{Name: canonical, Value: value}},
	})
	index[class] = len(*rules) - 1
	return nil
}
