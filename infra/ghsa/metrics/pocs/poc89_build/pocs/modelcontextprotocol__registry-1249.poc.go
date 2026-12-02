package validators

import (
	"fmt"
	"testing"
)

// PoC for CVE-2026-44429 / GHSA (stored XSS in catalogue UI via attribute-quote
// breakout in publisher-controlled websiteUrl). Server-side validateWebsiteURL
// only checks url.Parse success, IsAbs and the https scheme; it does NOT reject
// a literal double-quote. The UI interpolates websiteUrl into a double-quoted
// href via an escapeHtml helper that (per the HTML serialisation algorithm)
// does not encode " or ', so a quote in websiteUrl breaks out of the attribute
// and appends an on* handler -> stored XSS. The fix rejects "'<> and whitespace.
func TestPocOracleWebsiteURLQuoteBreakout(t *testing.T) {
	ctx := &ValidationContext{}

	// Parses fine, is absolute, uses https -> passes all base-side checks, yet
	// the embedded " breaks out of the href attribute in the catalogue UI.
	payload := `https://example.com/"onmouseover=alert(document.domain)//`

	res := validateWebsiteURL(ctx, payload)
	fmt.Printf("validateWebsiteURL(%q) -> Valid=%v Issues=%d\n", payload, res.Valid, len(res.Issues))

	if res.Valid {
		fmt.Println("server accepted a websiteUrl containing an unescaped double-quote (href attribute breakout) -> stored XSS reachable")
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
	} else {
		fmt.Printf("server rejected the quote-breakout URL: %v\n", res.FirstError())
		fmt.Println("POC_BLOCKED")
	}
}
