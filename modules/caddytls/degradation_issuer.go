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

package caddytls

import (
	"context"
	"crypto/x509"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
)

// degradationIssuer is a transparent certmagic.Issuer wrapper that reports
// every issuance attempt to the DegradationManager while delegating all
// behavior (including IssuerKey and optional interfaces) to the wrapped
// issuer. Delegating IssuerKey exactly preserves CertMagic's storage layout
// and issuer selection, so enabling degradation never changes where
// certificates are persisted or which CA they are attributed to.
type degradationIssuer struct {
	manager *DegradationManager
	policy  *AutomationPolicy
	inner   certmagic.Issuer
}

func newDegradationIssuer(manager *DegradationManager, policy *AutomationPolicy, inner certmagic.Issuer) certmagic.Issuer {
	if manager == nil || inner == nil {
		return inner
	}
	return &degradationIssuer{manager: manager, policy: policy, inner: inner}
}

// IssuerKey delegates to the wrapped issuer so storage paths and cache
// attribution remain identical to the unwrapped configuration.
func (i *degradationIssuer) IssuerKey() string {
	return i.inner.IssuerKey()
}

// Issue delegates the issuance and records the outcome, classifying the
// error for metrics and failover tracking. The subject is derived from the
// CSR SANs because the Issuer interface does not receive the domain name.
func (i *degradationIssuer) Issue(ctx context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	subject := subjectFromCSR(csr)
	issued, err := i.inner.Issue(ctx, csr)
	i.manager.RecordIssuerAttempt(subject, i.inner.IssuerKey(), err == nil, err)
	return issued, err
}

// PreCheck delegates to issuers implementing certmagic.PreChecker. Background
// degradation retries are never interactive: force allowPrompts=false so a
// missing email can never block a recovery goroutine on stdin.
func (i *degradationIssuer) PreCheck(ctx context.Context, names []string, _ bool) error {
	if prechecker, ok := i.inner.(certmagic.PreChecker); ok {
		return prechecker.PreCheck(ctx, names, false)
	}
	return nil
}

// SetConfig forwards the parent CertMagic config to issuers that need it
// (notably Caddy's ACMEIssuer, which constructs its internal CertMagic
// ACMEIssuer from the config pointer).
func (i *degradationIssuer) SetConfig(cfg *certmagic.Config) {
	if setter, ok := i.inner.(ConfigSetter); ok {
		setter.SetConfig(cfg)
	}
}

// Revoke forwards revocation to issuers implementing certmagic.Revoker.
func (i *degradationIssuer) Revoke(ctx context.Context, cert certmagic.CertificateResource, reason int) error {
	if revoker, ok := i.inner.(certmagic.Revoker); ok {
		return revoker.Revoke(ctx, cert, reason)
	}
	return nil
}

// GetRenewalInfo forwards ARI lookups to issuers implementing
// certmagic.RenewalInfoGetter.
func (i *degradationIssuer) GetRenewalInfo(ctx context.Context, cert certmagic.Certificate) (acme.RenewalInfo, error) {
	if getter, ok := i.inner.(certmagic.RenewalInfoGetter); ok {
		return getter.GetRenewalInfo(ctx, cert)
	}
	return acme.RenewalInfo{}, nil
}

func subjectFromCSR(csr *x509.CertificateRequest) string {
	if csr == nil {
		return ""
	}
	if len(csr.DNSNames) > 0 {
		return csr.DNSNames[0]
	}
	if len(csr.IPAddresses) > 0 {
		return csr.IPAddresses[0].String()
	}
	if csr.Subject.CommonName != "" {
		return csr.Subject.CommonName
	}
	return ""
}

var (
	_ certmagic.Issuer     = (*degradationIssuer)(nil)
	_ certmagic.PreChecker = (*degradationIssuer)(nil)
	_ ConfigSetter         = (*degradationIssuer)(nil)
)
