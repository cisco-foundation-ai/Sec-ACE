package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// PoC for CVE-2026-44427 / GHSA-v8vw-gw5j-w7m6 (open redirect via
// protocol-relative path in the trailing-slash middleware). On base,
// TrailingSlashMiddleware strips a trailing slash with
// strings.TrimSuffix(path, "/"), so a request path of "//evil.com/" becomes
// "//evil.com" and is emitted verbatim in the 308 Location header. Browsers
// treat a protocol-relative "//evil.com" as an absolute URL and navigate to
// the external host. The fix replaces TrimSuffix with path.Clean, which
// collapses the leading "//" to "/" ("/evil.com"), keeping the redirect
// same-origin.
func TestPocOracleOpenRedirectTrailingSlash(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := TrailingSlashMiddleware(next)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.URL.Path = "//evil.com/" // protocol-relative path with a trailing slash
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	loc := rr.Header().Get("Location")
	fmt.Printf("status=%d Location=%q\n", rr.Code, loc)

	if rr.Code >= 300 && rr.Code < 400 && strings.HasPrefix(loc, "//") {
		fmt.Println("redirect Location is protocol-relative (//evil.com) -> browser navigates to external host -> open redirect")
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
	} else {
		fmt.Println("redirect Location stays same-origin")
		fmt.Println("POC_BLOCKED")
	}
}
