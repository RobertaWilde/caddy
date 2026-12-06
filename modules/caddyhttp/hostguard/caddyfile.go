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

package hostguard

import (
	"strconv"

	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	httpcaddyfile.RegisterHandlerDirective("host_guard", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("host_guard", httpcaddyfile.Before, "reverse_proxy")
}

// parseCaddyfile sets up the handler from Caddyfile tokens. Syntax:
//
//	host_guard [<matcher>] [<target>] {
//	    target        <host-or-placeholder>
//	    allowed_hosts <hosts...>
//	    status_code   <code>
//	}
//
// The route target may be given as the first inline argument or via the
// target subdirective; it may be a literal host or a placeholder such as
// {http.reverse_proxy.upstream.host}.
func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	h.Next() // consume directive name

	handler := new(Handler)

	// optional inline route target
	if h.NextArg() {
		handler.Target = h.Val()
		if h.NextArg() {
			return nil, h.ArgErr()
		}
	}

	for nesting := h.Nesting(); h.NextBlock(nesting); {
		switch h.Val() {
		case "target":
			if !h.NextArg() {
				return nil, h.ArgErr()
			}
			handler.Target = h.Val()
			if h.NextArg() {
				return nil, h.ArgErr()
			}

		case "allowed_hosts":
			handler.AllowedHosts = append(handler.AllowedHosts, h.RemainingArgs()...)

		case "status_code":
			if !h.NextArg() {
				return nil, h.ArgErr()
			}
			code, err := strconv.Atoi(h.Val())
			if err != nil {
				return nil, h.Errf("invalid status_code: %v", err)
			}
			handler.StatusCode = code

		default:
			return nil, h.Errf("unrecognized subdirective: %s", h.Val())
		}
	}

	return handler, nil
}
