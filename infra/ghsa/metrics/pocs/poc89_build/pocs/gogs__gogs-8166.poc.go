package lfsutil

import (
	"fmt"
	"io"
	"strings"
	"testing"
)

// PoC for CVE-2026-25921 / GHSA-gmf8-978x-2fg2 (cross-repository LFS object
// overwrite via missing content-hash verification). LocalStorage.Upload stores
// the uploaded content under the client-supplied OID without verifying that the
// content's SHA-256 actually equals that OID. An attacker can therefore store
// arbitrary (e.g. backdoored) content under any OID, overwriting objects shared
// across repositories. The fix computes the SHA-256 of the streamed content and
// returns ErrOIDMismatch when it does not match the claimed OID.
func TestPocOracleLFSHashMismatch(t *testing.T) {
	base := t.TempDir()
	s := &LocalStorage{Root: base + "/lfs-objects"}

	// Valid-format SHA-256 OID, but the content below does NOT hash to it
	// (this OID is sha256("") / arbitrary; content is "Hello world!").
	oid := OID("ef797c8118f02dfb649607dd5d3f8c7623048c9c063d532cc95c5ed7a898a64f")
	written, err := s.Upload(oid, io.NopCloser(strings.NewReader("Hello world!")))
	if err == nil {
		fmt.Printf("stored %d bytes of attacker-chosen content under OID %s with NO hash check\n", written, oid)
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
	} else {
		fmt.Printf("upload rejected (content hash verified): %v\n", err)
		fmt.Println("POC_BLOCKED")
	}
}
