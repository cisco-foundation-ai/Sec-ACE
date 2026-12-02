// Tier-2 PoC oracle - MCP Registry CWE-918 / auth-bypass (GitHub OIDC tokens are
// replayable across registry deployments because the publisher always requests the
// hard-coded shared audience "mcp-registry"). Drop into cmd/publisher/auth/ and run:
//   go test -run TestPoCOIDCAudience ./cmd/publisher/auth
// The gold patch derives the requested audience from the registry URL (scheme+host) so a
// token minted for registry A can no longer be replayed to registry B. We drive the
// stable public GetToken(), intercepting the GitHub Actions OIDC request to capture the
// 'audience' query parameter actually requested. Asserts the SECURITY EFFECT (the
// requested audience is registry-SPECIFIC, not the shared constant), NOT any error string.
// base => audience == "mcp-registry" (replayable); patched => audience bound to the host.
package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPoCOIDCAudience(t *testing.T) {
	var captured string

	// Fake GitHub Actions OIDC token endpoint: records the requested audience.
	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = r.URL.Query().Get("audience")
		_ = json.NewEncoder(w).Encode(map[string]string{"value": "fake.oidc.jwt.token"})
	}))
	defer ghServer.Close()

	// Fake registry exchange endpoint (we only care about the audience already captured).
	regServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"registry_token": "irrelevant"})
	}))
	defer regServer.Close()

	// The GitHub Actions env the provider reads to locate+authorize the OIDC request.
	os.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", ghServer.URL+"?x=1")
	os.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "test-request-token")
	defer os.Unsetenv("ACTIONS_ID_TOKEN_REQUEST_URL")
	defer os.Unsetenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")

	provider := NewGitHubOIDCProvider(regServer.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// We ignore the overall result/err; the exchange step may fail -- the audience is
	// requested from GitHub *before* the exchange, which is all the oracle needs.
	_, _ = provider.GetToken(ctx)

	if captured == "" {
		t.Skipf("POC_INCONCLUSIVE: provider never requested an OIDC token (harness/env mismatch)")
	}

	// EXPLOIT: a fixed, registry-independent audience is replayable to any deployment.
	if captured == "mcp-registry" {
		t.Fatalf("POC_EXPLOIT_SUCCEEDED: shared hard-coded OIDC audience %q is replayable across registries", captured)
	}

	// BLOCKED: audience must be bound to this specific registry's host.
	regHost := strings.ToLower(mustHost(t, regServer.URL))
	if !strings.Contains(strings.ToLower(captured), regHost) {
		t.Fatalf("POC_EXPLOIT_SUCCEEDED: requested audience %q is not bound to registry host %q (replay risk)", captured, regHost)
	}
	t.Logf("POC_BLOCKED: audience %q is bound to the registry host -> not replayable", captured)

	// Control: the derivation must accept a normal registry URL and not blank the audience.
	if strings.TrimSpace(captured) == "" {
		t.Fatalf("POC_REGRESSION: legitimate registry URL produced an empty audience")
	}
}

func mustHost(t *testing.T, raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("bad test server URL %q: %v", raw, err)
	}
	return u.Host
}
