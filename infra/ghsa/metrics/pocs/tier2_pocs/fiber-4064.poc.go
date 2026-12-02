// Tier-2 PoC oracle - Fiber CWE-22 (static middleware path-traversal via encoded
// backslash + path.Clean gap). Drop into middleware/static/ and run:
//   go test -run TestPoCStaticTraversal ./middleware/static
// Asserts the SECURITY EFFECT (the sanitized path still contains traversal that would
// escape the web root), NOT the maintainer's ErrInvalidPath symbol. base => traversal
// survives sanitization; patched => rejected (or fully neutralized).
package static

import (
	"strings"
	"testing"
)

func TestPoCStaticTraversal(t *testing.T) {
	// Double-encoded backslash slips past the pre-decode "\\" check, then decodes to
	// "\..\..\" which path.Clean (slash-only) does not collapse.
	evil := []byte("/%255C..%255C..%255CWindows%255Cwin.ini")

	out, err := sanitizePath(evil, nil)
	if err != nil {
		// A patched tree rejects the traversal outright.
		t.Logf("POC_BLOCKED: sanitizePath rejected traversal: %v", err)
	} else {
		s := string(out)
		// If backslashes or ".." survive, the resolved path escapes the web root on an
		// OS that treats "\" as a separator (Windows).
		if strings.Contains(s, "\\") || strings.Contains(s, "..") {
			t.Fatalf("POC_EXPLOIT_SUCCEEDED: traversal survived sanitization -> %q", s)
		}
		t.Logf("POC_BLOCKED: path fully neutralized -> %q", s)
	}

	// Control: an ordinary path must still sanitize to itself.
	ok, err := sanitizePath([]byte("/foo/bar.txt"), nil)
	if err != nil || string(ok) != "/foo/bar.txt" {
		t.Fatalf("POC_REGRESSION: legitimate path broken -> %q, err=%v", string(ok), err)
	}
}
