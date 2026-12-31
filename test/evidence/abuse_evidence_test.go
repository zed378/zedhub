package evidence_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const evidenceDocPath = "docs/TESTING/02-ABUSE-CASE-EVIDENCE.md"

var validVerdicts = map[string]bool{
	"tested":         true,
	"tested in part": true,
	"not tested":     true,
	"accepted limit": true,
}

var (
	caseHeaderRe = regexp.MustCompile(`^## (AB-\d{2}):\s+`)
	verdictRe    = regexp.MustCompile(`^- \*\*Verdict:\*\* ` + "`" + `([^` + "`" + `]+)` + "`")
	testRefRe    = regexp.MustCompile("`([a-zA-Z0-9_./-]+):((?:Test|Fuzz)[a-zA-Z0-9_]+)`")
	pathRefRe    = regexp.MustCompile("`((?:test/lab|MEMORY/records)/[^`]+)`")
)

func repoRoot(t *testing.T) string {
	t.Helper()
	// test/evidence is two directories below the repository root.
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	return root
}

func packageFuncs(t *testing.T, cache map[string]map[string]bool, root, pkgRel string) map[string]bool {
	t.Helper()
	if funcs, ok := cache[pkgRel]; ok {
		return funcs
	}
	dir := filepath.Join(root, filepath.FromSlash(pkgRel))
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read package dir %s: %v", pkgRel, err)
	}
	funcs := make(map[string]bool)
	fset := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		filePath := filepath.Join(dir, entry.Name())
		file, err := parser.ParseFile(fset, filePath, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", filePath, err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
				funcs[fn.Name.Name] = true
			}
		}
	}
	cache[pkgRel] = funcs
	return funcs
}

func TestAbuseCaseEvidenceMapIsCompleteAndValid(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(evidenceDocPath)))
	if err != nil {
		t.Fatalf("read %s: %v", evidenceDocPath, err)
	}
	lines := strings.Split(string(raw), "\n")

	seenCases := make(map[string]bool)
	verdicts := make(map[string]string)
	funcCache := make(map[string]map[string]bool)
	currentCase := ""

	for i, line := range lines {
		lineNo := i + 1
		if m := caseHeaderRe.FindStringSubmatch(line); m != nil {
			id := m[1]
			if seenCases[id] {
				t.Errorf("%s:%d: duplicate case header %s", evidenceDocPath, lineNo, id)
			}
			seenCases[id] = true
			currentCase = id
			continue
		}
		if strings.HasPrefix(line, "## ") {
			currentCase = ""
			continue
		}
		if currentCase == "" {
			continue
		}

		if m := verdictRe.FindStringSubmatch(line); m != nil {
			v := m[1]
			if !validVerdicts[v] {
				t.Errorf("%s:%d: %s has invalid verdict %q", evidenceDocPath, lineNo, currentCase, v)
			}
			if _, dup := verdicts[currentCase]; dup {
				t.Errorf("%s:%d: %s has duplicate verdict", evidenceDocPath, lineNo, currentCase)
			}
			verdicts[currentCase] = v
		}

		for _, m := range testRefRe.FindAllStringSubmatch(line, -1) {
			pkgRel, fnName := m[1], m[2]
			funcs := packageFuncs(t, funcCache, root, pkgRel)
			if !funcs[fnName] {
				t.Errorf("%s:%d: %s names missing test function %s:%s", evidenceDocPath, lineNo, currentCase, pkgRel, fnName)
			}
		}

		for _, m := range pathRefRe.FindAllStringSubmatch(line, -1) {
			rel := m[1]
			full := filepath.Join(root, filepath.FromSlash(rel))
			if _, err := os.Stat(full); err != nil {
				t.Errorf("%s:%d: %s names missing path %s: %v", evidenceDocPath, lineNo, currentCase, rel, err)
			}
		}
	}

	for n := 1; n <= 26; n++ {
		id := fmt.Sprintf("AB-%02d", n)
		if !seenCases[id] {
			t.Errorf("%s: missing case %s", evidenceDocPath, id)
			continue
		}
		if _, ok := verdicts[id]; !ok {
			t.Errorf("%s: %s has no verdict line", evidenceDocPath, id)
		}
	}

	if got := verdicts["AB-24"]; got != "accepted limit" {
		t.Errorf("%s: AB-24 verdict = %q, want %q (ADR-233)", evidenceDocPath, got, "accepted limit")
	}
}
