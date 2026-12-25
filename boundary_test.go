package firecore_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const firecorePkgPrefix = "github.com/mazdakn/firecore"

// TestStandaloneBoundary enforces that firecore and all of its subpackages
// (including selector and cmd/firecore) only import Go standard library
// packages and other firecore subpackages—never darkoob packages or external
// third-party dependencies.
func TestStandaloneBoundary(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			t.Errorf("parse %s: %v", path, parseErr)
			return nil
		}
		for _, imp := range file.Imports {
			pkg, unqErr := strconv.Unquote(imp.Path.Value)
			if unqErr != nil {
				t.Errorf("%s: unquote import %s: %v", path, imp.Path.Value, unqErr)
				continue
			}
			if pkg == firecorePkgPrefix || strings.HasPrefix(pkg, firecorePkgPrefix+"/") {
				continue
			}
			firstSeg, _, _ := strings.Cut(pkg, "/")
			if strings.Contains(firstSeg, ".") {
				t.Errorf("%s imports disallowed non-stdlib package %q (firecore must stay standalone stdlib-only)", path, pkg)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk firecore tree: %v", err)
	}
}
