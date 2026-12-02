// Tier-2 PoC oracle - Vitess CWE-22 (backup-manifest path traversal on restore).
// Drop into go/vt/mysqlctl/ and run:
//   go test -run TestPoCBackupManifestTraversal ./go/vt/mysqlctl
// Asserts the SECURITY EFFECT (a FileEntry.Name with "../" resolves to a path OUTSIDE
// the configured restore root), NOT the maintainer's ErrInvalidJoinedPath symbol.
// base => path.Join collapses the traversal and escapes; patched => rejected / confined.
package mysqlctl

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestPoCBackupManifestTraversal(t *testing.T) {
	cnf := &Mycnf{
		DataDir:               "/vt/data",
		InnodbDataHomeDir:     "/vt/innodb-data",
		InnodbLogGroupHomeDir: "/vt/innodb-log",
		BinLogPath:            "/vt/binlogs/mysql-bin",
	}

	// Attacker-edited manifest entry escapes the DataDir restore root.
	fe := FileEntry{Base: backupData, Name: "../../etc/passwd"}
	got, err := fe.fullPath(cnf)
	if err != nil {
		t.Logf("POC_BLOCKED: fullPath rejected traversal: %v", err)
	} else {
		clean := filepath.Clean(got)
		root := filepath.Clean(cnf.DataDir)
		if clean != root && !strings.HasPrefix(clean, root+string(filepath.Separator)) {
			t.Fatalf("POC_EXPLOIT_SUCCEEDED: restore path escaped %q -> %q", root, clean)
		}
		t.Logf("POC_BLOCKED: resolved path confined to root -> %q", clean)
	}

	// Control: a legitimate relative entry must still resolve inside the root.
	okFe := FileEntry{Base: backupData, Name: "mydb/table1.ibd"}
	ok, err := okFe.fullPath(cnf)
	if err != nil || filepath.Clean(ok) != filepath.Clean("/vt/data/mydb/table1.ibd") {
		t.Fatalf("POC_REGRESSION: legitimate manifest entry broken -> %q, err=%v", ok, err)
	}
}
