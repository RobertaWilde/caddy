package caddytls

import (
	"context"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"net/http"
)

func TestDebugFailoverCache(t *testing.T) {
	env := setupAcceptanceEnv(t, "debugfo", true)
	env.primary.setFailure(acme.Problem{Type: acme.ProblemTypeRateLimited, Status: http.StatusTooManyRequests})
	reg := env.mgr.registrationFor(env.subject)
	env.mgr.executeRetry(context.Background(), reg, env.subject)

	loaded, err := env.ap.magic.CacheManagedCertificate(context.Background(), env.subject)
	t.Logf("CacheManagedCertificate err=%v serial=%s names=%v", err, loaded.Leaf.SerialNumber, loaded.Names)

	certCacheMu.RLock()
	cache := certCache
	certCacheMu.RUnlock()
	for _, c := range cache.AllMatchingCertificates(env.subject) {
		t.Logf("CACHED hash=%s serial=%s notBefore=%v", c.Hash(), c.Leaf.SerialNumber, c.Leaf.NotBefore)
	}
	st, _ := env.mgr.StatusFor(env.subject)
	t.Logf("state=%s lastIssuer=%q serving=%+v", st.State, st.LastIssuer, st.ServingCert)
	time.Sleep(100 * time.Millisecond)
}
