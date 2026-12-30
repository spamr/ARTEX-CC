package tools

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestNoChildStartsAsAnotherUser fails when code outside the tests uses
// syscall.Credential, which os/exec applies before the child's exec, while
// the child still shares the server's memory: a process of that uid could
// stop the child there and with it the server. See dropHelperName.
func TestNoChildStartsAsAnotherUser(t *testing.T) {
	t.Parallel()
	fset, files := token.NewFileSet(), 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "node_modules" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files++
		syscallNames := map[string]bool{}
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == "syscall" {
				name := "syscall"
				if imp.Name != nil {
					name = imp.Name.Name
				}
				if name == "." {
					t.Errorf("%s: a dot import of syscall hides its uses", path)
				}
				syscallNames[name] = true
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Credential" {
				if x, ok := sel.X.(*ast.Ident); ok && syscallNames[x.Name] {
					t.Errorf("%s: a child started with syscall.Credential can be stopped before its exec, and freezes the server; start it with runDropped", fset.Position(sel.Pos()))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 {
		t.Fatalf("only %d files checked", files)
	}
}
