package models

import (
	"fmt"
	"testing"

	"code.vikunja.io/api/pkg/db"
	"code.vikunja.io/api/pkg/user"
)

// PoC for CVE-2026-35596 / GHSA-hj5c-mhh2-g7jq (broken access control on label
// read via SQL operator-precedence bug). hasAccessToLabel builds its access
// condition with chained xorm .Where(A OR B).Or(C).And(D), which flattens to
// `A OR B OR C AND D`. Because AND binds tighter than OR, the label-id
// constraint only binds to the project-access branch, while
// `label_tasks.label_id IS NOT NULL` stays unconstrained: ANY label that has at
// least one task association is readable by ANY authenticated user. The fix
// assembles the cond with explicit builder.And/builder.Or so the label-id and
// access checks are properly grouped.
func TestPocOracleLabelAccessControl(t *testing.T) {
	db.LoadAndAssertFixtures(t)
	s := db.NewSession()
	defer s.Close()

	// Label 5: created by user 2, attached only to task 35, which lives in
	// project 21 (shared to team 1 = users 1 & 2). User 13 is not in team 1,
	// does not own or share project 21, and did not create label 5 -> user 13
	// must NOT be able to read label 5.
	snooper := &user.User{ID: 13}
	l := &Label{ID: 5}

	has, maxPermission, err := l.hasAccessToLabel(s, snooper)
	if err != nil {
		t.Fatalf("hasAccessToLabel error: %v", err)
	}

	fmt.Printf("user 13 access to label 5 (private, not creator): has=%v maxPermission=%d\n", has, maxPermission)
	if has {
		fmt.Println("unauthorized user 13 can read label 5 solely because it has a task association -> broken access control")
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
	} else {
		fmt.Println("unauthorized user 13 correctly denied")
		fmt.Println("POC_BLOCKED")
	}
}
