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

package caddytls

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

func TestSNISubjectMappingsJSONForms(t *testing.T) {
	for i, tc := range []struct {
		name string
		json string
	}{
		{
			name: "array",
			json: `[{"sni":"app.example.com","subjects":["CN=client"]}]`,
		},
		{
			name: "object with subject array",
			json: `{"app.example.com":["CN=client"]}`,
		},
		{
			name: "object with subject string",
			json: `{"app.example.com":"CN=client"}`,
		},
	} {
		var mappings SNISubjectMappings
		if err := json.Unmarshal([]byte(tc.json), &mappings); err != nil {
			t.Errorf("Test %d (%s): %v", i, tc.name, err)
			continue
		}
		if len(mappings) != 1 || mappings[0].SNI != "app.example.com" ||
			!equalStrings(mappings[0].Subjects, []string{"CN=client"}) {
			t.Errorf("Test %d (%s): unexpected mappings: %+v", i, tc.name, mappings)
		}
	}
}

func TestSNISubjectMappingExactMatch(t *testing.T) {
	subject := "CN=client,O=Example"
	mappings := []SNISubjectMapping{
		{SNI: "app.example.com", Subjects: []string{subject}},
	}
	clientauth := testClientAuthWithMappings(t, mappings)

	for i, tc := range []struct {
		name      string
		sni       string
		subject   string
		wantError bool
	}{
		{name: "exact match", sni: "app.example.com", subject: subject},
		{name: "SNI case-insensitive", sni: "APP.EXAMPLE.COM", subject: subject},
		{name: "subject prefix does not match", sni: "app.example.com", subject: "CN=client", wantError: true},
		{name: "subject value does not match", sni: "app.example.com", subject: "CN=client,O=Other", wantError: true},
		{name: "subject case differs", sni: "app.example.com", subject: "CN=CLIENT,O=Example", wantError: true},
		{name: "unknown SNI", sni: "other.example.com", subject: subject, wantError: true},
		{name: "missing SNI", sni: "", subject: subject, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := clientauth.verifyConnection(connectionStateWithSubject(tc.sni, tc.subject))
			if tc.wantError && err == nil {
				t.Errorf("Test %d: expected an error but got none", i)
			}
			if !tc.wantError && err != nil {
				t.Errorf("Test %d: unexpected error: %v", i, err)
			}
		})
	}
}

func TestSNISubjectMappingMissingSubject(t *testing.T) {
	clientauth := testClientAuthWithMappings(t, []SNISubjectMapping{
		{SNI: "app.example.com", Subjects: []string{"CN=client"}},
	})
	connState := tls.ConnectionState{
		ServerName:       "app.example.com",
		PeerCertificates: []*x509.Certificate{{}},
	}
	if err := clientauth.verifyConnection(connState); err == nil {
		t.Fatal("expected a certificate without a subject to be rejected")
	}
}

func TestSNISubjectMappingMissingCertificate(t *testing.T) {
	clientauth := testClientAuthWithMappings(t, []SNISubjectMapping{
		{SNI: "app.example.com", Subjects: []string{"CN=client"}},
	})
	if err := clientauth.verifyConnection(tls.ConnectionState{ServerName: "app.example.com"}); err == nil {
		t.Fatal("expected a missing client certificate to be rejected")
	}
}

func TestSNISubjectMappingEmptyTableFailsClosed(t *testing.T) {
	clientauth := &ClientAuthentication{SNISubjectMappings: SNISubjectMappings{}}
	if err := clientauth.compileSNISubjectMappings(); err != nil {
		t.Fatal(err)
	}
	if err := clientauth.verifyConnection(connectionStateWithSubject("app.example.com", "CN=client")); err == nil {
		t.Fatal("expected an explicitly empty mapping table to reject every SNI")
	}
}

func TestSNISubjectMappingUnconfiguredDoesNotChangeClientAuth(t *testing.T) {
	clientauth := new(ClientAuthentication)
	if err := clientauth.verifyConnection(connectionStateWithSubject("app.example.com", "CN=client")); err != nil {
		t.Fatalf("unconfigured subject mapping changed client authentication behavior: %v", err)
	}
}

func TestSNISubjectMappingHandshake(t *testing.T) {
	ca := issueTestCert(t, nil, 0)
	serverCert := issueTestCert(t, &ca, x509.ExtKeyUsageServerAuth)
	clientCert := issueTestCert(t, &ca, x509.ExtKeyUsageClientAuth)

	caPool := x509.NewCertPool()
	caPool.AddCert(ca.Leaf)

	clientauth := &ClientAuthentication{
		Mode: "require_and_verify",
		ca:   InlineCAPool{pool: caPool},
		SNISubjectMappings: []SNISubjectMapping{{
			SNI:      "app.example.com",
			Subjects: []string{clientCert.Leaf.Subject.String()},
		}},
	}
	if err := clientauth.compileSNISubjectMappings(); err != nil {
		t.Fatal(err)
	}

	serverConfig := &tls.Config{Certificates: []tls.Certificate{serverCert}}
	if err := clientauth.ConfigureTLSConfig(serverConfig); err != nil {
		t.Fatalf("configuring TLS: %v", err)
	}

	for _, tc := range []struct {
		serverName string
		wantError  bool
	}{
		{serverName: "app.example.com"},
		{serverName: "other.example.com", wantError: true},
	} {
		clientConfig := &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         tc.serverName,
			Certificates:       []tls.Certificate{clientCert},
		}
		err := serverHandshake(t, serverConfig, clientConfig)
		if tc.wantError && err == nil {
			t.Errorf("SNI %q: expected handshake error but got none", tc.serverName)
		}
		if !tc.wantError && err != nil {
			t.Errorf("SNI %q: unexpected handshake error: %v", tc.serverName, err)
		}
	}
}

func TestSNISubjectMappingSubjectAcrossSites(t *testing.T) {
	subject := "CN=shared,O=Example"
	clientauth := testClientAuthWithMappings(t, []SNISubjectMapping{
		{SNI: "one.example.com", Subjects: []string{subject}},
		{SNI: "two.example.com", Subjects: []string{subject}},
	})

	for _, sni := range []string{"one.example.com", "two.example.com"} {
		if err := clientauth.verifyConnection(connectionStateWithSubject(sni, subject)); err != nil {
			t.Errorf("expected shared subject to be allowed for %s: %v", sni, err)
		}
	}
}

func TestSNISubjectMappingDoesNotCrossSites(t *testing.T) {
	clientauth := testClientAuthWithMappings(t, []SNISubjectMapping{
		{SNI: "one.example.com", Subjects: []string{"CN=one-client"}},
		{SNI: "two.example.com", Subjects: []string{"CN=two-client"}},
	})

	if err := clientauth.verifyConnection(connectionStateWithSubject("one.example.com", "CN=one-client")); err != nil {
		t.Errorf("expected one site's subject to be allowed: %v", err)
	}
	if err := clientauth.verifyConnection(connectionStateWithSubject("two.example.com", "CN=two-client")); err != nil {
		t.Errorf("expected other site's subject to be allowed: %v", err)
	}
	if err := clientauth.verifyConnection(connectionStateWithSubject("one.example.com", "CN=two-client")); err == nil {
		t.Fatal("expected a subject from another site to be rejected")
	}
}

func TestSNISubjectMappingDuplicateSNIUnionsSubjects(t *testing.T) {
	clientauth := testClientAuthWithMappings(t, []SNISubjectMapping{
		{SNI: "app.example.com", Subjects: []string{"CN=one"}},
		{SNI: "APP.EXAMPLE.COM", Subjects: []string{"CN=two"}},
	})

	for _, subject := range []string{"CN=one", "CN=two"} {
		if err := clientauth.verifyConnection(connectionStateWithSubject("app.example.com", subject)); err != nil {
			t.Errorf("expected %q to be allowed: %v", subject, err)
		}
	}
}

func TestSNISubjectMappingRejectsInvalidConfig(t *testing.T) {
	for i, tc := range []struct {
		mapping SNISubjectMapping
	}{
		{mapping: SNISubjectMapping{}},
		{mapping: SNISubjectMapping{SNI: "*.example.com", Subjects: []string{"CN=client"}}},
		{mapping: SNISubjectMapping{SNI: "{env.SITE}", Subjects: []string{"CN=client"}}},
		{mapping: SNISubjectMapping{SNI: "app.example.com"}},
		{mapping: SNISubjectMapping{SNI: "app.example.com", Subjects: []string{""}}},
	} {
		_, err := NewSNISubjectMappingTable([]SNISubjectMapping{tc.mapping})
		if err == nil {
			t.Errorf("Test %d: expected invalid mapping %+v to be rejected", i, tc.mapping)
		}
	}
}

func TestSNISubjectMappingCaddyfile(t *testing.T) {
	d := caddyfile.NewTestDispenser(`
client_auth {
	mode require_and_verify
	trust_pool inline {
		trust_der MIIDSzCCAjOgAwIBAgIUfIRObjWNUA4jxQ/0x8BOCvE2Vw4wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLRWFzeS1SU0EgQ0EwHhcNMTkwODI4MTYyNTU5WhcNMjkwODI1MTYyNTU5WjAWMRQwEgYDVQQDDAtFYXN5LVJTQSBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK5m5elxhQfMp/3aVJ4JnpN9PUSz6LlP6LePAPFU7gqohVVFVtDkChJAG3FNkNQNlieVTja/bgH9IcC6oKbROwdY1h0MvNV8AHHigvl03WuJD8g2ReVFXXwsnrPmKXCFzQyMI6TYk3m2gYrXsZOU1GLnfMRC3KAMRgE2F45twOs9hqG169YJ6mM2eQjzjCHWI6S2/iUYvYxRkCOlYUbLsMD/AhgAf1plzg6LPqNxtdlwxZnA0ytgkmhK67HtzJu0+ovUCsMv0RwcMhsEo9T8nyFAGt9XLZ63X5WpBCTUApaAUhnG0XnerjmUWb6eUWw4zev54sEfY5F3x002iQaW6cECAwEAAaOBkDCBjTAdBgNVHQ4EFgQU4CBUbZsS2GaNIkGRz/cBsD5ivjswUQYDVR0jBEowSIAU4CBUbZsS2GaNIkGRz/cBsD5ivjuhGqQYMBYxFDASBgNVBAMMC0Vhc3ktUlNBIENBghR8hE5uNY1QDiPFD/THwE4K8TZXDjAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEAKB3V4HIzoiO/Ch6WMj9bLJ2FGbpkMrcb/Eq01hT5zcfKD66lVS1MlK+cRL446Z2b2KDP1oFyVs+qmrmtdwrWgD+nfe2sBmmIHo9m9KygMkEOfG3MghGTEcS+0cTKEcoHYWYyOqQh6jnedXY8Cdm4GM1hAc9MiL3/sqV8YCVSLNnkoNysmr06/rZ0MCUZPGUtRmfd0heWhrfzAKw2HLgX+RAmpOE2MZqWcjvqKGyaRiaZks4nJkP6521aC2Lgp0HhCz1j8/uQ5ldoDszCnu/iro0NAsNtudTMD+YoLQxLqdleIh6CW+illc2VdXwj7mn6J04yns9jfE2jRjW/yTLFuQ==
	}
	sni_subject_mapping app.example.com {
		CN=client,O=Example
		CN=admin,O=Example
	}
	sni_subject_mapping other.example.com CN=other
}`)

	var ca ClientAuthentication
	if err := ca.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("parsing client_auth: %v", err)
	}
	want := []SNISubjectMapping{
		{SNI: "app.example.com", Subjects: []string{"CN=client,O=Example", "CN=admin,O=Example"}},
		{SNI: "other.example.com", Subjects: []string{"CN=other"}},
	}
	if len(ca.SNISubjectMappings) != len(want) {
		t.Fatalf("expected %d mappings, got %d: %+v", len(want), len(ca.SNISubjectMappings), ca.SNISubjectMappings)
	}
	for i := range want {
		if ca.SNISubjectMappings[i].SNI != want[i].SNI ||
			!equalStrings(ca.SNISubjectMappings[i].Subjects, want[i].Subjects) {
			t.Errorf("mapping %d: expected %+v, got %+v", i, want[i], ca.SNISubjectMappings[i])
		}
	}
}

func TestSNISubjectMappingCaddyfileTableBlock(t *testing.T) {
	d := caddyfile.NewTestDispenser(`
client_auth {
	sni_subject_mappings {
		app.example.com {
			CN=client
			CN=admin
		}
		other.example.com CN=other
	}
}`)

	var ca ClientAuthentication
	if err := ca.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("parsing client_auth: %v", err)
	}
	if len(ca.SNISubjectMappings) != 2 {
		t.Fatalf("expected 2 mappings, got %+v", ca.SNISubjectMappings)
	}
	if ca.SNISubjectMappings[0].SNI != "app.example.com" ||
		!equalStrings(ca.SNISubjectMappings[0].Subjects, []string{"CN=client", "CN=admin"}) {
		t.Errorf("unexpected first mapping: %+v", ca.SNISubjectMappings[0])
	}
	if ca.SNISubjectMappings[1].SNI != "other.example.com" ||
		!equalStrings(ca.SNISubjectMappings[1].Subjects, []string{"CN=other"}) {
		t.Errorf("unexpected second mapping: %+v", ca.SNISubjectMappings[1])
	}
}

func TestSNISubjectMappingConcurrentReplace(t *testing.T) {
	subjectA := "CN=client-a"
	subjectB := "CN=client-b"
	clientauth := testClientAuthWithMappings(t, []SNISubjectMapping{
		{SNI: "app.example.com", Subjects: []string{subjectA, subjectB}},
	})
	connStateA := connectionStateWithSubject("app.example.com", subjectA)
	connStateB := connectionStateWithSubject("app.example.com", subjectB)

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				subjects := []string{subjectA, subjectB}
				if j%2 == 0 {
					subjects = append(subjects, "CN=unused")
				}
				if err := clientauth.ReplaceSNISubjectMappings([]SNISubjectMapping{
					{SNI: "app.example.com", Subjects: subjects},
				}); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				subject := subjectA
				connState := connStateA
				if j%2 == 0 {
					subject = subjectB
					connState = connStateB
				}
				if err := clientauth.verifyConnection(connState); err != nil {
					errCh <- fmt.Errorf("subject %q was not accepted from a mapping snapshot: %w", subject, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func BenchmarkSNISubjectMapping5000VerifyConnection(b *testing.B) {
	clientauth, connState := test5000Mapping(b)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := clientauth.verifyConnection(connState); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSNISubjectMapping5000WithinHandshakeBudget(t *testing.T) {
	clientauth, connState := test5000Mapping(t)

	const iterations = 1000
	for i := 0; i < 10; i++ {
		if err := clientauth.verifyConnection(connState); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	for i := 0; i < iterations; i++ {
		if err := clientauth.verifyConnection(connState); err != nil {
			t.Fatal(err)
		}
	}
	if avg := time.Since(start) / iterations; avg > time.Millisecond {
		t.Fatalf("average handshake mapping validation took %v, exceeds 1ms budget", avg)
	}
}

func test5000Mapping(tb testing.TB) (*ClientAuthentication, tls.ConnectionState) {
	tb.Helper()
	mappings := make([]SNISubjectMapping, 5000)
	for i := range mappings {
		mappings[i] = SNISubjectMapping{
			SNI:      fmt.Sprintf("site-%d.example.com", i),
			Subjects: []string{fmt.Sprintf("CN=client-%d,O=Example", i)},
		}
	}
	clientauth := &ClientAuthentication{SNISubjectMappings: mappings}
	if err := clientauth.compileSNISubjectMappings(); err != nil {
		tb.Fatal(err)
	}
	connState := connectionStateWithSubject("site-2500.example.com", "CN=client-2500,O=Example")
	return clientauth, connState
}

func testClientAuthWithMappings(t *testing.T, mappings []SNISubjectMapping) *ClientAuthentication {
	t.Helper()
	clientauth := &ClientAuthentication{SNISubjectMappings: mappings}
	if err := clientauth.compileSNISubjectMappings(); err != nil {
		t.Fatal(err)
	}
	return clientauth
}

func connectionStateWithSubject(sni, subject string) tls.ConnectionState {
	return tls.ConnectionState{
		ServerName: sni,
		PeerCertificates: []*x509.Certificate{{
			Subject: parseTestSubject(subject),
		}},
	}
}

func parseTestSubject(subject string) pkix.Name {
	var name pkix.Name
	for _, rdn := range strings.Split(subject, ",") {
		key, value, ok := strings.Cut(rdn, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "cn":
			name.CommonName = value
		case "o":
			name.Organization = append(name.Organization, value)
		case "ou":
			name.OrganizationalUnit = append(name.OrganizationalUnit, value)
		}
	}
	return name
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
