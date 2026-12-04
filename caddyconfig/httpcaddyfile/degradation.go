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

package httpcaddyfile

import (
	"strconv"

	"github.com/caddyserver/certmagic"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

func init() {
	RegisterGlobalOption("degradation", parseDegradationOption)
}

// parseDegradationOption parses the global `degradation` Caddyfile option,
// which configures the certificate acquisition degradation path for all
// automation policies.
//
// Syntax:
//
//	degradation {
//	    retry_interval    <duration>
//	    max_retry_interval <duration>
//	    attempt_timeout   <duration>
//	    failure_threshold <int>
//	    success_threshold <int>
//	    audit_log         <path|off>
//	    alert_webhook     <url>
//	    alert_header      <name> <value>
//	    backup_ca         <acme_directory_url>
//	    backup_issuer     <module> [...] { ... }
//	}
func parseDegradationOption(d *caddyfile.Dispenser, _ any) (any, error) {
	return parseDegradationBlock(d)
}

// parseDegradationBlock parses a degradation block. The dispenser must be
// positioned at the "degradation" directive token; for nested use inside
// the `tls` directive, pass h.Dispenser.NewFromNextSegment().
func parseDegradationBlock(d *caddyfile.Dispenser) (*caddytls.DegradationConfig, error) {
	d.Next() // consume directive name
	cfg := &caddytls.DegradationConfig{Enabled: true}

	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "retry_interval", "max_retry_interval", "attempt_timeout":
			var value string
			if !d.AllArgs(&value) {
				return nil, d.ArgErr()
			}
			duration, err := caddy.ParseDuration(value)
			if err != nil {
				return nil, d.Errf("invalid duration for %s: %v", d.Val(), err)
			}
			switch d.Val() {
			case "retry_interval":
				cfg.RetryInterval = caddy.Duration(duration)
			case "max_retry_interval":
				cfg.MaxRetryInterval = caddy.Duration(duration)
			case "attempt_timeout":
				cfg.AttemptTimeout = caddy.Duration(duration)
			}

		case "failure_threshold", "success_threshold":
			var value string
			if !d.AllArgs(&value) {
				return nil, d.ArgErr()
			}
			number, err := strconv.Atoi(value)
			if err != nil || number < 1 {
				return nil, d.Errf("%s must be a positive integer", d.Val())
			}
			if d.Val() == "failure_threshold" {
				cfg.FailureThreshold = number
			} else {
				cfg.SuccessThreshold = number
			}

		case "audit_log":
			if !d.AllArgs(&cfg.AuditLog) {
				return nil, d.ArgErr()
			}

		case "alert_webhook":
			var webhookURL string
			if !d.AllArgs(&webhookURL) {
				return nil, d.ArgErr()
			}
			if cfg.Alert == nil {
				cfg.Alert = new(caddytls.DegradationAlertConfig)
			}
			cfg.Alert.WebhookURL = webhookURL

		case "alert_header":
			var name, value string
			if !d.AllArgs(&name, &value) {
				return nil, d.ArgErr()
			}
			if cfg.Alert == nil {
				cfg.Alert = new(caddytls.DegradationAlertConfig)
			}
			if cfg.Alert.WebhookHeaders == nil {
				cfg.Alert.WebhookHeaders = make(map[string]string)
			}
			cfg.Alert.WebhookHeaders[name] = value

		case "backup_ca":
			var caURL string
			if !d.AllArgs(&caURL) {
				return nil, d.ArgErr()
			}
			cfg.BackupIssuers = append(cfg.BackupIssuers, &caddytls.ACMEIssuer{CA: caURL})

		case "backup_issuer":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			moduleName := d.Val()
			unm, err := caddyfile.UnmarshalModule(d, "tls.issuance."+moduleName)
			if err != nil {
				return nil, err
			}
			issuer, ok := unm.(certmagic.Issuer)
			if !ok {
				return nil, d.Errf("module tls.issuance.%s (%T) is not a certmagic.Issuer", moduleName, unm)
			}
			cfg.BackupIssuers = append(cfg.BackupIssuers, issuer)

		default:
			return nil, d.Errf("unrecognized degradation subdirective: %s", d.Val())
		}
	}

	return cfg, nil
}
