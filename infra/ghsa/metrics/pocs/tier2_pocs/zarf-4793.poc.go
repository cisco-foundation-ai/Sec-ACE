// Tier-2 PoC oracle - Zarf CWE-22 (path traversal via malicious Metadata.Name ->
// arbitrary file write on `zarf package inspect`).
// Drop into src/pkg/packager/layout/ and run:
//   go test -run TestPoCMetadataNameTraversal ./src/pkg/packager/layout
// Asserts the SECURITY EFFECT (an attacker-controlled package name cannot contribute
// path separators / traversal to a derived output path), NOT the maintainer's wording.
// base => "../../evil" survives into the filename; patched => confined via filepath.Base.
package layout

import (
	"strings"
	"testing"

	"github.com/zarf-dev/zarf/src/api/v1alpha1"
)

func TestPoCMetadataNameTraversal(t *testing.T) {
	p := &PackageLayout{
		Pkg: v1alpha1.ZarfPackage{
			Kind: v1alpha1.ZarfPackageConfig,
			Metadata: v1alpha1.ZarfMetadata{
				Name: "../../evil",
			},
			Build: v1alpha1.ZarfBuildData{Architecture: "amd64"},
		},
	}

	name, err := p.FileName()
	if err != nil {
		t.Logf("POC_BLOCKED: FileName rejected malicious name: %v", err)
		return
	}
	// A derived output name must never carry path separators or traversal out of the
	// intended output directory.
	if strings.Contains(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "..") {
		t.Fatalf("POC_EXPLOIT_SUCCEEDED: package name escaped into output path -> %q", name)
	}
	t.Logf("POC_BLOCKED: derived filename confined -> %q", name)

	// Control: a benign package name must still produce the expected filename.
	q := &PackageLayout{Pkg: v1alpha1.ZarfPackage{
		Kind:     v1alpha1.ZarfPackageConfig,
		Metadata: v1alpha1.ZarfMetadata{Name: "my-package"},
		Build:    v1alpha1.ZarfBuildData{Architecture: "amd64"},
	}}
	okName, err := q.FileName()
	if err != nil || !strings.Contains(okName, "my-package") {
		t.Fatalf("POC_REGRESSION: legitimate package name broken -> %q, err=%v", okName, err)
	}
}
