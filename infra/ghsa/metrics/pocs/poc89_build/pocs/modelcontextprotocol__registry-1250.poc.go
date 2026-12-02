package auth

import (
	"fmt"
	"net"
	"testing"
)

// PoC for CVE-2026-44430 / GHSA (unauthenticated SSRF: the HTTP namespace
// verification dialer refuses private/internal destinations via isBlockedIP,
// but the blocklist relies only on the stdlib Is* helpers plus a manual CGNAT
// range. Those do NOT cover IPv6 prefix families that embed an arbitrary IPv4
// address (6to4 2002::/16, NAT64 64:ff9b::/96 and 64:ff9b:1::/48) or routed
// site-local (fec0::/10). On base isBlockedIP() returns false for such an
// address, so safeDialContext will dial it and tunnel to RFC1918 /
// cloud-metadata space. The fix adds these prefixes to the blocklist.
func TestPocOracleSSRFv6Bypass(t *testing.T) {
	// 6to4: 2002:AABB:CCDD::/48 encodes IPv4 AA.BB.CC.DD in bits 16-47.
	// 0a000001 => 10.0.0.1 (RFC1918 internal).
	ip := net.ParseIP("2002:0a00:0001::1")
	if ip == nil {
		t.Fatalf("test setup: could not parse 6to4 address")
	}

	blocked := isBlockedIP(ip)
	fmt.Printf("isBlockedIP(%s)=%v  (6to4 embedding RFC1918 10.0.0.1)\n", ip, blocked)

	if !blocked {
		fmt.Println("6to4 address embedding an internal IPv4 is NOT blocked -> safeDialContext would dial it -> SSRF reachable")
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
	} else {
		fmt.Println("address is blocked by the dialer")
		fmt.Println("POC_BLOCKED")
	}
}
