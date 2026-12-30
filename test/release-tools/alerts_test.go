package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type alertRule struct {
	name        string
	expr        string
	severity    string
	summary     string
	description string
	runbook     string
}

var (
	zedhubMetricRe = regexp.MustCompile(`zedhub_[a-zA-Z0-9_]+`)
	backtickRe     = regexp.MustCompile("`([a-z][a-z0-9_]*)`")
)

func TestAlertRules(t *testing.T) {
	root := filepath.Join("..", "..")
	alertsPath := filepath.Join(root, "deploy", "prometheus", "zedhub-alerts.yml")
	alertsTestPath := filepath.Join(root, "deploy", "prometheus", "zedhub-alerts.test.yml")
	runbooksPath := filepath.Join(root, "docs", "DEVOPS", "03-RUNBOOKS.md")
	specPath := filepath.Join(root, "MEMORY", "specs", "P4-08-metrics-logs-alerts.md")

	alertsData := readTestFile(t, alertsPath)
	alertsTestData := readTestFile(t, alertsTestPath)
	runbooksData := readTestFile(t, runbooksPath)
	specData := readTestFile(t, specPath)

	rules := parseAlertRules(string(alertsData))
	if len(rules) == 0 {
		t.Fatal("parsed zero alert rules from zedhub-alerts.yml")
	}

	anchors := parseMarkdownAnchors(string(runbooksData))
	allowedMetrics := parseSpecSection06Metrics(string(specData))
	if len(allowedMetrics) == 0 {
		t.Fatal("parsed zero metrics from section 06 of P4-08-metrics-logs-alerts.md")
	}
	testedAlerts := parsePromtoolAlertNames(string(alertsTestData))

	seen := make(map[string]bool, len(rules))
	const runbookPrefix = "docs/DEVOPS/03-RUNBOOKS.md#"
	for _, r := range rules {
		if !strings.HasPrefix(r.name, "Zedhub") {
			t.Errorf("alert %q does not start with Zedhub", r.name)
		}
		if seen[r.name] {
			t.Errorf("duplicate alert name %q", r.name)
		}
		seen[r.name] = true

		if r.severity != "critical" && r.severity != "warning" {
			t.Errorf("alert %q has invalid severity %q", r.name, r.severity)
		}
		if r.summary == "" {
			t.Errorf("alert %q is missing summary annotation", r.name)
		}
		if r.description == "" {
			t.Errorf("alert %q is missing description annotation", r.name)
		}
		if !strings.HasPrefix(r.runbook, runbookPrefix) {
			t.Errorf("alert %q runbook %q must start with %q", r.name, r.runbook, runbookPrefix)
		} else {
			anchor := strings.TrimPrefix(r.runbook, runbookPrefix)
			if !anchors[anchor] {
				t.Errorf("alert %q runbook anchor %q not found in 03-RUNBOOKS.md", r.name, anchor)
			}
		}

		for _, m := range zedhubMetricRe.FindAllString(r.expr, -1) {
			if !allowedMetrics[m] {
				t.Errorf("alert %q references unknown metric %q not in section 06", r.name, m)
			}
		}

		if !testedAlerts[r.name] {
			t.Errorf("alert %q does not appear in zedhub-alerts.test.yml", r.name)
		}
	}
}

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	// #nosec G304 -- fixed repository paths built from constants in this test.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func parseAlertRules(content string) []alertRule {
	var rules []alertRule
	var cur *alertRule
	section := ""
	exprIndent := -1

	flush := func() {
		if cur != nil {
			cur.expr = strings.TrimSpace(cur.expr)
			rules = append(rules, *cur)
			cur = nil
		}
		section = ""
		exprIndent = -1
	}

	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))

		if exprIndent >= 0 {
			if indent > exprIndent {
				cur.expr += trimmed + "\n"
				continue
			}
			exprIndent = -1
		}

		if strings.HasPrefix(trimmed, "- alert:") {
			flush()
			cur = &alertRule{name: unquoteYAML(strings.TrimPrefix(trimmed, "- alert:"))}
			continue
		}
		if cur == nil {
			continue
		}

		if strings.HasPrefix(trimmed, "expr:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "expr:"))
			if val == "|" || val == ">" || val == "|-" || val == ">-" {
				exprIndent = indent
			} else {
				cur.expr = unquoteYAML(val)
			}
			section = ""
			continue
		}
		if trimmed == "labels:" {
			section = "labels"
			continue
		}
		if trimmed == "annotations:" {
			section = "annotations"
			continue
		}

		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = unquoteYAML(val)
		switch section {
		case "labels":
			if key == "severity" {
				cur.severity = val
			}
		case "annotations":
			switch key {
			case "summary":
				cur.summary = val
			case "description":
				cur.description = val
			case "runbook":
				cur.runbook = val
			}
		}
	}
	flush()
	return rules
}

func parsePromtoolAlertNames(content string) map[string]bool {
	names := make(map[string]bool)
	for _, raw := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if strings.HasPrefix(trimmed, "alertname:") {
			name := unquoteYAML(strings.TrimPrefix(trimmed, "alertname:"))
			if name != "" {
				names[name] = true
			}
		}
	}
	return names
}

func parseMarkdownAnchors(content string) map[string]bool {
	anchors := make(map[string]bool)
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimRight(raw, "\r")
		if !strings.HasPrefix(line, "#") {
			continue
		}
		heading := strings.TrimSpace(strings.TrimLeft(line, "#"))
		if heading == "" {
			continue
		}
		var b strings.Builder
		for _, r := range strings.ToLower(heading) {
			switch {
			case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
				b.WriteRune(r)
			case r == ' ':
				b.WriteByte('-')
			}
		}
		if b.Len() > 0 {
			anchors[b.String()] = true
		}
	}
	return anchors
}

func parseSpecSection06Metrics(content string) map[string]bool {
	allowed := make(map[string]bool)
	inSection := false
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if strings.HasPrefix(line, "## 06 ") {
			inSection = true
			continue
		}
		if inSection && strings.HasPrefix(line, "## ") {
			break
		}
		if !inSection {
			continue
		}
		if strings.HasPrefix(line, "|") {
			cols := strings.Split(line, "|")
			if len(cols) < 3 {
				continue
			}
			isHist := strings.Contains(cols[2], "histogram")
			for _, m := range backtickRe.FindAllStringSubmatch(cols[1], -1) {
				name := "zedhub_" + m[1]
				allowed[name] = true
				if isHist {
					allowed[name+"_bucket"] = true
					allowed[name+"_sum"] = true
					allowed[name+"_count"] = true
				}
			}
			continue
		}
		if strings.HasPrefix(line, "**Every process:**") {
			for _, m := range backtickRe.FindAllStringSubmatch(line, -1) {
				allowed["zedhub_"+m[1]] = true
			}
		}
	}
	return allowed
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}
