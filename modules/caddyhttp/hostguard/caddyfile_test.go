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
	"net/http"
	"reflect"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

func TestParseCaddyfile(t *testing.T) {
	for i, tc := range []struct {
		name      string
		input     string
		want      Handler
		wantError bool
	}{
		{
			name: "inline target with allow set",
			input: `host_guard api.example.com {
				allowed_hosts api.example.com
			}`,
			want: Handler{Target: "api.example.com", AllowedHosts: []string{"api.example.com"}},
		},
		{
			name: "block form with wildcard, idn and custom status",
			input: `host_guard {
				target {http.reverse_proxy.upstream.host}
				allowed_hosts *.example.com bücher.example 10.0.0.1
				status_code 403
			}`,
			want: Handler{
				Target:       "{http.reverse_proxy.upstream.host}",
				AllowedHosts: []string{"*.example.com", "bücher.example", "10.0.0.1"},
				StatusCode:   http.StatusForbidden,
			},
		},
		{
			name:      "unknown subdirective rejected",
			input:     `host_guard api.example.com { bogus x }`,
			wantError: true,
		},
		{
			name:      "invalid status code rejected",
			input:     "host_guard api.example.com {\n\t\t\t\tallowed_hosts api.example.com\n\t\t\t\tstatus_code nope\n\t\t\t}",
			wantError: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			helper := httpcaddyfile.Helper{Dispenser: caddyfile.NewTestDispenser(tc.input)}
			module, err := parseCaddyfile(helper)
			if tc.wantError {
				if err == nil {
					t.Fatalf("case %d: expected parse error, got none", i)
				}
				return
			}
			if err != nil {
				t.Fatalf("case %d: unexpected parse error: %v", i, err)
			}
			got := *module.(*Handler)
			if got.Target != tc.want.Target ||
				!reflect.DeepEqual(got.AllowedHosts, tc.want.AllowedHosts) ||
				got.StatusCode != tc.want.StatusCode {
				t.Errorf("case %d: parsed %+v, want %+v", i, got, tc.want)
			}
		})
	}
}
