// Package layering holds repo-wide architecture rules as tests. It has no production code.
package layering

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEveryTestPackageInstallsTheNetworkGuard keeps a new package from forgetting TestMain: a test
// binary without internal/testnet can reach the real network unnoticed.
func TestEveryTestPackageInstallsTheNetworkGuard(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	hasTests, guarded := map[string]bool{}, map[string]bool{}
	for _, top := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, "_test.go") {
				return err
			}
			dir := filepath.ToSlash(filepath.Dir(path))
			if strings.HasSuffix(dir, "/internal/testnet") {
				return nil // the guard itself: its TestMain calls Main directly
			}
			hasTests[dir] = true
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(src), "testnet.Main(m)") {
				guarded[dir] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(hasTests) == 0 {
		t.Fatal("no test packages found; the walk is broken")
	}
	for dir := range hasTests {
		if !guarded[dir] {
			rel, _ := filepath.Rel(filepath.ToSlash(root), dir)
			t.Errorf("%s has tests but no `func TestMain(m *testing.M) { testnet.Main(m) }`", rel)
		}
	}
}
