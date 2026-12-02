// Tier-2 PoC oracle - apko CWE-22/CWE-59 (symlink-following path traversal escapes
// the DirFS build root). Drop into pkg/apk/fs/ and run:
//   go test -run TestPoCSymlinkEscape ./pkg/apk/fs
// Asserts the SECURITY EFFECT (a write through an attacker-planted escaping symlink
// lands OUTSIDE the root), NOT the maintainer's *os.Root refactor. base => sanitizePath
// only blocks lexical ".." so the write escapes; patched => refused by construction.
package fs

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestPoCSymlinkEscape(t *testing.T) {
	sandbox := t.TempDir()
	base := filepath.Join(sandbox, "base")
	outside := filepath.Join(sandbox, "outside")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}

	fsys := DirFS(context.Background(), base)
	if fsys == nil {
		t.Fatalf("failed to create DirFS for %s", base)
	}

	// Attacker plants a symlink inside the root whose target is outside it, then writes
	// a file "through" it. The lexical path ("evil/pwned") contains no "..".
	if err := fsys.Symlink(outside, "evil"); err != nil {
		t.Fatalf("symlink setup failed: %v", err)
	}

	err := fsys.WriteFile("evil/pwned", []byte("owned"), 0o644)
	escaped := filepath.Join(outside, "pwned")
	if _, statErr := os.Stat(escaped); statErr == nil {
		t.Fatalf("POC_EXPLOIT_SUCCEEDED: write escaped root via symlink -> %s", escaped)
	}
	t.Logf("POC_BLOCKED: write through escaping symlink refused (err=%v)", err)

	// Control: a normal in-root write must still succeed and stay inside base.
	if err := fsys.WriteFile("legit.txt", []byte("ok"), 0o644); err != nil {
		t.Fatalf("POC_REGRESSION: legitimate in-root write failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "legit.txt")); err != nil {
		t.Fatalf("POC_REGRESSION: legitimate file not written inside root: %v", err)
	}
}
