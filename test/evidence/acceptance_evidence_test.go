package evidence_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	acceptancePlanPath = "docs/PLAN/06-ACCEPTANCE-CRITERIA.md"
	acceptanceDocPath  = "docs/TESTING/04-ACCEPTANCE-EVIDENCE.md"
)

var validAcceptanceVerdicts = map[string]bool{
	"met in the tested scope": true,
	"met in part":             true,
	"not met":                 true,
	"not in 1.0 by decision":  true,
}

var (
	acPlanRowRe      = regexp.MustCompile(`^\|\s*(AC-\d{2})\s*\|`)
	acSummaryRowRe   = regexp.MustCompile(`^\|\s*(AC-\d{2})\s*\|\s*` + "`" + `([^` + "`" + `]+)` + "`" + `\s*\|\s*(.*?)\s*\|$`)
	acHeaderRe       = regexp.MustCompile(`^## (AC-\d{2}):\s+`)
	acMissingRe      = regexp.MustCompile(`^- \*\*Missing:\*\*\s*(.*)$`)
	acGenericPathRe  = regexp.MustCompile("`((?:test/lab|test/packages|MEMORY|TASKS|docs/TESTING|scripts|console)/[^`]+|go\\.mod)`")
	acEmptyMissingRe = regexp.MustCompile(`(?i)^(none|n/a|tbd|-)\.?$`)
)

func planAcceptanceIDs(t *testing.T, root string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(acceptancePlanPath)))
	if err != nil {
		t.Fatalf("read %s: %v", acceptancePlanPath, err)
	}
	seen := make(map[string]bool)
	var ids []string
	for _, line := range strings.Split(string(raw), "\n") {
		if m := acPlanRowRe.FindStringSubmatch(line); m != nil {
			id := m[1]
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		t.Fatalf("%s: no AC rows found", acceptancePlanPath)
	}
	return ids
}

func TestAcceptanceEvidenceMapIsCompleteAndValid(t *testing.T) {
	root := repoRoot(t)
	planIDs := planAcceptanceIDs(t, root)

	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(acceptanceDocPath)))
	if err != nil {
		t.Fatalf("read %s: %v", acceptanceDocPath, err)
	}
	lines := strings.Split(string(raw), "\n")

	tableVerdicts := make(map[string]string)
	seenSections := make(map[string]bool)
	sectionVerdicts := make(map[string]string)
	sectionMissing := make(map[string]string)
	funcCache := make(map[string]map[string]bool)
	currentAC := ""

	for i, line := range lines {
		lineNo := i + 1
		if m := acSummaryRowRe.FindStringSubmatch(line); m != nil {
			id, v := m[1], m[2]
			if _, dup := tableVerdicts[id]; dup {
				t.Errorf("%s:%d: duplicate summary table row for %s", acceptanceDocPath, lineNo, id)
			}
			if !validAcceptanceVerdicts[v] {
				t.Errorf("%s:%d: summary table %s has invalid verdict %q", acceptanceDocPath, lineNo, id, v)
			}
			tableVerdicts[id] = v
			continue
		}

		if m := acHeaderRe.FindStringSubmatch(line); m != nil {
			id := m[1]
			if seenSections[id] {
				t.Errorf("%s:%d: duplicate section header %s", acceptanceDocPath, lineNo, id)
			}
			seenSections[id] = true
			currentAC = id
			continue
		}
		if strings.HasPrefix(line, "## ") {
			currentAC = ""
			continue
		}
		if currentAC == "" {
			continue
		}

		if m := verdictRe.FindStringSubmatch(line); m != nil {
			v := m[1]
			if !validAcceptanceVerdicts[v] {
				t.Errorf("%s:%d: %s has invalid verdict %q", acceptanceDocPath, lineNo, currentAC, v)
			}
			if _, dup := sectionVerdicts[currentAC]; dup {
				t.Errorf("%s:%d: %s has duplicate verdict", acceptanceDocPath, lineNo, currentAC)
			}
			sectionVerdicts[currentAC] = v
		}

		if m := acMissingRe.FindStringSubmatch(line); m != nil {
			sectionMissing[currentAC] = strings.TrimSpace(m[1])
		}

		for _, m := range testRefRe.FindAllStringSubmatch(line, -1) {
			pkgRel, fnName := m[1], m[2]
			funcs := packageFuncs(t, funcCache, root, pkgRel)
			if !funcs[fnName] {
				t.Errorf("%s:%d: %s names missing test function %s:%s", acceptanceDocPath, lineNo, currentAC, pkgRel, fnName)
			}
		}

		for _, m := range acGenericPathRe.FindAllStringSubmatch(line, -1) {
			rel := m[1]
			full := filepath.Join(root, filepath.FromSlash(rel))
			if _, err := os.Stat(full); err != nil {
				t.Errorf("%s:%d: %s names missing path %s: %v", acceptanceDocPath, lineNo, currentAC, rel, err)
			}
		}
	}

	planSet := make(map[string]bool, len(planIDs))
	for _, id := range planIDs {
		planSet[id] = true
		tv, hasTable := tableVerdicts[id]
		if !hasTable {
			t.Errorf("%s: missing summary table row for %s", acceptanceDocPath, id)
		}
		if !seenSections[id] {
			t.Errorf("%s: missing section for %s", acceptanceDocPath, id)
			continue
		}
		sv, hasSection := sectionVerdicts[id]
		if !hasSection {
			t.Errorf("%s: %s has no verdict line", acceptanceDocPath, id)
			continue
		}
		if hasTable && tv != sv {
			t.Errorf("%s: %s verdict mismatch: table=%q section=%q", acceptanceDocPath, id, tv, sv)
		}
		if sv == "met in part" || sv == "not met" {
			miss := sectionMissing[id]
			if miss == "" || acEmptyMissingRe.MatchString(miss) {
				t.Errorf("%s: %s has verdict %q but names nothing missing", acceptanceDocPath, id, sv)
			}
		}
	}

	for id := range tableVerdicts {
		if !planSet[id] {
			t.Errorf("%s: summary table has unknown criterion %s not in %s", acceptanceDocPath, id, acceptancePlanPath)
		}
	}
	for id := range seenSections {
		if !planSet[id] {
			t.Errorf("%s: section %s is not in %s", acceptanceDocPath, id, acceptancePlanPath)
		}
	}

	if got, want := len(planIDs), 30; got != want {
		t.Errorf("%s: expected %d acceptance criteria, found %d (%s)", acceptancePlanPath, want, got, fmt.Sprint(planIDs))
	}
}
