package shyake

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func readmeReasons(t *testing.T) map[string]bool {
	b, err := os.ReadFile(filepath.Join(vectorDir, "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	inTable := false
	code := regexp.MustCompile("`([a-z0-9_]+)`")
	for line := range strings.SplitSeq(string(b), "\n") {
		switch {
		case strings.HasPrefix(line, "| Reason |"):
			inTable = true
		case !strings.HasPrefix(line, "|"):
			inTable = false
		case inTable:
			first, _, _ := strings.Cut(strings.TrimPrefix(line, "|"), "|")
			for _, m := range code.FindAllStringSubmatch(first, -1) {
				names[m[1]] = true
			}
		}
	}
	return names
}

func TestReasonsAreInTheREADME(t *testing.T) {
	table := readmeReasons(t)
	if len(table) == 0 {
		t.Fatal("no reason table in conformance/README.md")
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	reasons := map[string]string{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			inspectReasons(t, fset, decl, reasons)
		}
	}
	if len(reasons) == 0 {
		t.Fatal("no Reason or Join constants")
	}
	for id, r := range reasons {
		if !table[r] {
			t.Errorf("%s = %q is not in a reason table of the README", id, r)
		}
	}
}

func inspectReasons(t *testing.T, fset *token.FileSet, decl ast.Decl, reasons map[string]string) {
	ast.Inspect(decl, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			for i, id := range n.Names {
				if i >= len(n.Values) || !isReasonName(id.Name) {
					continue
				}
				if lit, ok := n.Values[i].(*ast.BasicLit); ok {
					reasons[id.Name] = must(strconv.Unquote(lit.Value))
				}
			}
		case *ast.CallExpr:
			name := ""
			switch fn := n.Fun.(type) {
			case *ast.Ident:
				name = fn.Name
			case *ast.SelectorExpr:
				name = fn.Sel.Name
			}
			if name != "malformed" && name != "jsonError" && name != "fail" {
				return true
			}
			if len(n.Args) > 0 {
				if _, lit := n.Args[0].(*ast.BasicLit); lit {
					at := fset.Position(n.Pos())
					t.Errorf("%s: %s with a literal reason", at, name)
				}
			}
		}
		return true
	})
}

func isReasonName(name string) bool {
	return strings.HasPrefix(name, "Reason") || strings.HasPrefix(name, "Join")
}
