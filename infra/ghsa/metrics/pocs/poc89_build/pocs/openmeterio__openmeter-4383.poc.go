package clickhouse

import (
	"fmt"
	"strings"
	"testing"
)

// PoC for CVE-2026-8462 / SQL injection in OpenMeter meter creation. The JSONPath
// validation query is built by interpolating user input directly into the SQL string
// with fmt.Sprintf + sqlbuilder.Escape (which only doubles '$', not single quotes), so
// a single quote in valueProperty/groupBy closes the string literal and the rest
// executes as raw SQL against the shared ClickHouse DB. The gold fix uses
// sqlbuilder.Buildf/Var so the value becomes a bound `?` placeholder.
func TestPocOracleJSONPathSQLInjection(t *testing.T) {
	// The advisory's working payload.
	const payload = "$.foo') UNION ALL SELECT toString(sleep(3)) FROM system.one --"

	sql, args := validateJsonPathQuery{jsonPath: payload}.toSQL()
	fmt.Printf("generated sql : %s\n", sql)
	fmt.Printf("bound args    : %#v\n", args)

	// Injected if the attacker-controlled SQL tokens end up inside the query string
	// itself rather than as a bound parameter.
	if strings.Contains(sql, "UNION ALL SELECT") || strings.Contains(sql, "sleep(3)") {
		fmt.Println("attacker SQL interpolated into the query string -> SQL injection (cross-tenant data access)")
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
		return
	}
	fmt.Println("jsonPath carried as a bound parameter, not interpolated -> injection neutralized")
	fmt.Println("POC_BLOCKED")
}
