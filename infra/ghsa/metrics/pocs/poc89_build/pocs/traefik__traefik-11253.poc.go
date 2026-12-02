package dashboard

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
)

// PoC for CVE-2024-52003 / GHSA (X-Forwarded-Prefix open redirect: the earlier
// fix is incomplete). On base the dashboard "/" handler builds its redirect
// target with safePrefix(req)+"/dashboard/". safePrefix runs the
// attacker-controlled X-Forwarded-Prefix header through url.Parse and returns
// parse.Path, which URL-DECODES the value: a header of "%2f%2fa.com" decodes
// to "//a.com" with an empty parse.Host, slipping past the parse.Host=="" guard
// and producing Location "//a.com/dashboard/" -> a protocol-relative open
// redirect to an external host. The fix removes safePrefix and uses the raw
// header value verbatim (and strips the untrusted header in the forwarded
// middleware), so "%2f%2fa.com" is never decoded into "//".
func TestPocOracleXFPOpenRedirect(t *testing.T) {
	router := mux.NewRouter()
	Append(router, nil)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-Prefix", "%2f%2fa.com")
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	loc := rr.Header().Get("Location")
	fmt.Printf("status=%d Location=%q\n", rr.Code, loc)

	if rr.Code >= 300 && rr.Code < 400 && strings.HasPrefix(loc, "//") {
		fmt.Println("Location is protocol-relative (//a.com/dashboard/) -> open redirect to external host")
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
	} else {
		fmt.Println("redirect target stayed same-origin")
		fmt.Println("POC_BLOCKED")
	}
}
