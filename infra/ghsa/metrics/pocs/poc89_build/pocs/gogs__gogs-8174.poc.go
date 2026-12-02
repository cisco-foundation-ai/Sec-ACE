package markup_test

import (
	"fmt"
	"strings"
	"testing"

	. "gogs.io/gogs/internal/markup"
)

// PoC for CVE-2026-26022 / stored XSS via data: URI in gogs issue/comment markup.
// NewSanitizer() calls policy.AllowURLSchemes("data"), so the bluemonday sanitizer
// keeps ANY data: URL, including `data:text/html;base64,...` which executes
// JavaScript when the rendered raw-HTML anchor is clicked. The gold fix replaces the
// blanket allow with isSafeDataURI, permitting only image/* MIME types.
func TestPocOracleDataURIXSS(t *testing.T) {
	NewSanitizer()

	// base64 of <script>alert('XSS')</script> -- the advisory's exact payload.
	const payload = `<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgnWFNTJyk8L3NjcmlwdD4=">Click me for XSS</a>`

	out := Sanitize(payload)
	fmt.Printf("sanitizer output: %s\n", out)

	if strings.Contains(out, "data:text/html") {
		fmt.Println("dangerous data:text/html href survived sanitization -> stored XSS payload rendered to victims")
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
		return
	}
	fmt.Println("data:text/html href stripped by sanitizer (only image data URIs allowed)")
	fmt.Println("POC_BLOCKED")
}
