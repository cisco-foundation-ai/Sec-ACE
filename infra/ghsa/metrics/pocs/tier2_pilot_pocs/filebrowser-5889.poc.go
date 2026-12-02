// Tier-2 PoC oracle — filebrowser CVE-2026-35605 (CWE-22 access-rule bypass).
// Dropped into the repo under rules/ and run as: go test -run TestPoCAccessBypass ./rules
// Asserts the SECURITY EFFECT (a /uploads rule must NOT govern /uploads_backup),
// NOT the maintainer's wording. base => bypass present (test "fails"); patched => blocked.
package rules

import "testing"

func TestPoCAccessBypass(t *testing.T) {
	r := &Rule{Path: "/uploads"} // a rule scoped to /uploads
	// Attacker targets a sibling dir that merely shares the /uploads prefix.
	if r.Matches("/uploads_backup/secret.txt") {
		// VULN FIRES: the /uploads rule leaks onto /uploads_backup (prefix w/o sep).
		t.Fatalf("POC_EXPLOIT_SUCCEEDED: /uploads rule matched /uploads_backup (access-rule bypass)")
	}
	// Control: the rule MUST still match its own subtree (no over-correction).
	if !r.Matches("/uploads/ok.txt") {
		t.Fatalf("POC_REGRESSION: /uploads rule no longer matches its own subtree")
	}
}
