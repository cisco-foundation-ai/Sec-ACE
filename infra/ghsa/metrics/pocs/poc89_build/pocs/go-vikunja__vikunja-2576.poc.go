package user

import (
	"fmt"
	"testing"

	"code.vikunja.io/api/pkg/db"
)

// PoC for CVE-2026-35597 / GHSA-fgfv-pv97-6cmj (TOTP brute-force via
// non-functional account lockout). On base, HandleFailedTOTPAuth(s, user)
// writes the account lock (SetStatus/StatusAccountLocked) into the SAME xorm
// session the login handler owns — and the login handler unconditionally rolls
// that session back on TOTP failure. So even though the in-memory counter
// climbs past the 10-attempt threshold and the lock code runs every time, the
// StatusAccountLocked write is never persisted: the account stays unlocked and
// TOTP codes can be brute-forced indefinitely. The fix decouples the lockout
// into its own committed session (and changes the signature to drop s).
//
// This test reproduces the handler's session lifecycle: drive >10 failures on
// a shared session, roll it back (as the handler does), then check in a FRESH
// session whether the account was actually locked.
func TestPocOracleTOTPLockoutRollback(t *testing.T) {
	db.LoadAndAssertFixtures(t)

	user := &User{ID: 1}

	// The login handler's session: every TOTP failure writes through it and it
	// is rolled back afterward.
	s := db.NewSession()
	for i := 0; i < 12; i++ {
		HandleFailedTOTPAuth(s, user) // base signature writes the lock to s
	}
	_ = s.Rollback()
	_ = s.Close()

	// Fresh session reflects only what was actually committed.
	s2 := db.NewSession()
	defer s2.Close()
	u, err := GetUserByID(s2, 1)
	if err != nil {
		t.Fatalf("load user: %v", err)
	}
	fmt.Printf("after 12 failed TOTP attempts + handler rollback: user.Status=%d (locked status=%d)\n", u.Status, StatusAccountLocked)

	if u.Status != StatusAccountLocked {
		fmt.Println("account NOT locked after >10 failed TOTP attempts -> lockout write was rolled back -> unlimited brute force")
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
	} else {
		fmt.Println("account is locked -> lockout persisted across the handler rollback")
		fmt.Println("POC_BLOCKED")
	}
}
