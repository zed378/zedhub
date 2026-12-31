package parsers_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var (
	registryEntryRe = regexp.MustCompile("(?m)^- `((?:cmd|internal)/[^:`]+\\.go):(Fuzz[A-Za-z0-9_]+)`$")
	limitConstRe    = regexp.MustCompile("`((?:cmd|internal)/[^:`]+\\.go):([A-Za-z_][A-Za-z0-9_]*)`")
)

// TestParserInventoryMatchesCode verifies that docs/TESTING/03-PARSER-INVENTORY.md
// names every Fuzz* function in cmd/ and internal/, names no missing Fuzz*
// function, and references only limit constants that exist in the named files.
func TestParserInventoryMatchesCode(t *testing.T) {
	root := filepath.Join("..", "..")
	invPath := filepath.Join(root, "docs", "TESTING", "03-PARSER-INVENTORY.md")
	data, err := os.ReadFile(invPath)
	if err != nil {
		t.Fatalf("read inventory: %v", err)
	}
	invText := string(data)

	listedFuzz := make(map[string]bool)
	for _, m := range registryEntryRe.FindAllStringSubmatch(invText, -1) {
		key := m[1] + ":" + m[2]
		if listedFuzz[key] {
			t.Errorf("duplicate fuzz registry entry: %s", key)
		}
		listedFuzz[key] = true
	}
	if len(listedFuzz) == 0 {
		t.Fatal("inventory fuzz registry is empty")
	}

	foundFuzz := make(map[string]bool)
	fset := token.NewFileSet()
	for _, top := range []string{"cmd", "internal"} {
		base := filepath.Join(root, top)
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "dist" || d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Errorf("parse %s: %v", path, err)
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Fuzz") {
					continue
				}
				foundFuzz[rel+":"+fn.Name.Name] = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}

	var missingInCode []string
	for key := range listedFuzz {
		if !foundFuzz[key] {
			missingInCode = append(missingInCode, key)
		}
	}
	sort.Strings(missingInCode)
	for _, key := range missingInCode {
		t.Errorf("inventory lists fuzz target that does not exist: %s", key)
	}

	var missingInInv []string
	for key := range foundFuzz {
		if !listedFuzz[key] {
			missingInInv = append(missingInInv, key)
		}
	}
	sort.Strings(missingInInv)
	for _, key := range missingInInv {
		t.Errorf("fuzz target exists in code but is missing from inventory: %s", key)
	}

	// Verify every file:ConstName reference resolves to a const declaration in that file.
	constsByFile := make(map[string]map[string]bool)
	checked := make(map[string]bool)
	for _, m := range limitConstRe.FindAllStringSubmatch(invText, -1) {
		rel, name := m[1], m[2]
		if strings.HasPrefix(name, "Fuzz") {
			continue
		}
		key := rel + ":" + name
		if checked[key] {
			continue
		}
		checked[key] = true
		consts, ok := constsByFile[rel]
		if !ok {
			consts = loadFileConsts(t, fset, filepath.Join(root, filepath.FromSlash(rel)))
			constsByFile[rel] = consts
		}
		if !consts[name] {
			t.Errorf("inventory references missing const %s in %s", name, rel)
		}
	}
	if len(checked) == 0 {
		t.Fatal("inventory contained no limit constant references to verify")
	}
}

func loadFileConsts(t *testing.T, fset *token.FileSet, absPath string) map[string]bool {
	t.Helper()
	out := make(map[string]bool)
	f, err := parser.ParseFile(fset, absPath, nil, 0)
	if err != nil {
		t.Errorf("parse %s for consts: %v", absPath, err)
		return out
	}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for _, id := range vs.Names {
				out[id.Name] = true
			}
		}
	}
	return out
}
