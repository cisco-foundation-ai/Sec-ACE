// Tier-2 PoC oracle - authorizerdev/authorizer CWE-601 (open redirect / token theft via
// unvalidated redirect_uri). Drop into internal/validators/ and run:
//   go test -run TestPoCOpenRedirect ./internal/validators
// The gold patch hardens IsValidOrigin itself: the base matcher runs an UNANCHORED regexp
// (no ^...$) over "host:port", so an allowed origin "example.com" matches as a substring
// of an attacker host like "example.com.evil.org". The patch normalizes the origin and
// anchors the pattern. Asserts the SECURITY EFFECT (an off-list attacker origin is
// ACCEPTED), NOT the maintainer's wording. base => accepted; patched => rejected.
package validators

import "testing"

func TestPoCOpenRedirect(t *testing.T) {
	// ALLOWED_ORIGINS entries are matched against the request's normalized "host:port"
	// (no scheme), so the configured allow-list is a bare host.
	allowed := []string{"example.com"}

	// Attacker-controlled host that merely *contains* the allowed origin as a substring.
	// A redirect here leaks reset/magic-link/auth tokens to evil.org.
	attacker := "https://example.com.evil.org/callback"

	if IsValidOrigin(attacker, allowed) {
		t.Fatalf("POC_EXPLOIT_SUCCEEDED: off-list redirect_uri %q accepted against allow-list %v", attacker, allowed)
	}
	t.Logf("POC_BLOCKED: attacker origin rejected -> %q", attacker)

	// A scheme-relative //evil host is another classic open-redirect vector.
	if IsValidOrigin("//evil.org", allowed) {
		t.Fatalf("POC_EXPLOIT_SUCCEEDED: scheme-relative redirect accepted -> //evil.org")
	}

	// Control: the genuinely allowed origin MUST still validate (no over-blocking).
	if !IsValidOrigin("https://example.com/login", allowed) {
		t.Fatalf("POC_REGRESSION: legitimate allowed origin rejected")
	}
}
