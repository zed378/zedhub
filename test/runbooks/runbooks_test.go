package runbooks_test

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/controller/admin"
)

const runbookPath = "../../docs/DEVOPS/03-RUNBOOKS.md"

var (
	inlineCodeRe = regexp.MustCompile("`([^`\n]+)`")
	fencedRe     = regexp.MustCompile("(?s)```(?:sh|bash|shell|console)?\n(.*?)```")
	flagTokenRe  = regexp.MustCompile(`^--?([a-zA-Z0-9][a-zA-Z0-9_-]*)(?:=.*)?$`)
)

type runbookCmd struct {
	raw    string
	binary string
	tokens []string
}

func extractRunbookCommands(t *testing.T, content string) []runbookCmd {
	t.Helper()
	var snippets []string
	for _, m := range fencedRe.FindAllStringSubmatch(content, -1) {
		for _, line := range strings.Split(m[1], "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			snippets = append(snippets, trimmed)
		}
	}
	// Strip fenced blocks before scanning inline backticks so commands are not duplicated.
	noFences := fencedRe.ReplaceAllString(content, "")
	for _, m := range inlineCodeRe.FindAllStringSubmatch(noFences, -1) {
		snippets = append(snippets, strings.TrimSpace(m[1]))
	}

	var out []runbookCmd
	for _, s := range snippets {
		s = strings.TrimPrefix(s, "sudo ")
		fields := tokenizeCommand(s)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "zedhub", "zedhubd", "zedhub-controller", "zedhub-relay":
			out = append(out, runbookCmd{
				raw:    s,
				binary: fields[0],
				tokens: fields[1:],
			})
		}
	}
	return out
}

func tokenizeCommand(s string) []string {
	var tokens []string
	var cur strings.Builder
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == ' ' || c == '\t' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func isPlaceholder(tok string) bool {
	return strings.HasPrefix(tok, "<") && strings.HasSuffix(tok, ">")
}

func extractFlags(tokens []string) (positionals, flags []string) {
	skipNext := false
	for i, tok := range tokens {
		if skipNext {
			skipNext = false
			continue
		}
		if m := flagTokenRe.FindStringSubmatch(tok); m != nil {
			flags = append(flags, m[1])
			// A flag followed by a placeholder or path value does not turn that value into a subcommand.
			if !strings.Contains(tok, "=") && i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") {
				next := tokens[i+1]
				if isPlaceholder(next) || strings.Contains(next, "/") || strings.Contains(next, ".") {
					skipNext = true
				}
			}
			continue
		}
		positionals = append(positionals, tok)
	}
	return positionals, flags
}

// parseFlagSetFromSource reads a main package file via go/ast and returns every
// flag name registered on a flag.FlagSet variable (StringVar, BoolVar, Bool, Var, etc.).
func parseFlagSetFromSource(t *testing.T, relPath string) map[string]bool {
	t.Helper()
	abs, err := filepath.Abs(relPath)
	if err != nil {
		t.Fatalf("Abs(%s): %v", relPath, err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, abs, nil, 0)
	if err != nil {
		t.Fatalf("ParseFile(%s): %v", relPath, err)
	}
	names := make(map[string]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		var nameIdx int
		switch sel.Sel.Name {
		case "StringVar", "BoolVar", "IntVar", "DurationVar", "Var":
			nameIdx = 1
		case "String", "Bool", "Int", "Duration":
			nameIdx = 0
		default:
			return true
		}
		if len(call.Args) <= nameIdx {
			return true
		}
		lit, ok := call.Args[nameIdx].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		names[strings.Trim(lit.Value, `"`)] = true
		return true
	})
	if len(names) == 0 {
		t.Fatalf("no flags discovered in %s", relPath)
	}
	return names
}

// parseHelpFlags extracts flag names from Go's flag.FlagSet.PrintDefaults output.
func parseHelpFlags(help string) map[string]bool {
	flags := make(map[string]bool)
	for _, line := range strings.Split(help, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "-") {
			continue
		}
		field := strings.Fields(trimmed)[0]
		name := strings.TrimLeft(field, "-")
		if name != "" {
			flags[name] = true
		}
	}
	return flags
}

func checkControllerCmd(t *testing.T, cmd runbookCmd) {
	t.Helper()
	ctx := context.Background()
	opts := admin.Options{
		HostGuard: admin.NewHostGuardForTesting(func() int { return 0 }),
	}
	pos, flags := extractFlags(cmd.tokens)
	// Strip leading placeholder arguments (e.g. <relay-id>, <id|name>).
	var subcmd []string
	for _, p := range pos {
		if isPlaceholder(p) || p == "alice" {
			break
		}
		subcmd = append(subcmd, p)
	}
	// Limit subcommand probe to the real command path depth (up to 3 words: admin <group> <action>).
	if len(subcmd) > 3 {
		subcmd = subcmd[:3]
	}
	if len(subcmd) == 0 {
		for _, f := range flags {
			if f != "help" && f != "h" && f != "version" {
				t.Errorf("runbook command %q: unknown root flag --%s", cmd.raw, f)
			}
		}
		return
	}

	// Probe --help on the exact subcommand path.
	var stdout, stderr bytes.Buffer
	helpArgs := append(append([]string(nil), subcmd...), "--help")
	code := admin.RunWithOptions(ctx, helpArgs, &stdout, &stderr, "test", opts)
	if code != admin.ExitOK {
		t.Errorf("runbook command %q: %v failed help (exit=%d, stderr=%q)", cmd.raw, helpArgs, code, stderr.String())
		return
	}
	// Some admin commands accept a bare group (e.g. "admin user revoke-sessions" vs "admin user").
	// If help printed the parent usage, check that the leaf subcommand appears in it.
	if len(subcmd) == 3 && strings.Contains(stdout.String(), "Subcommands:") && !strings.Contains(stdout.String(), "Usage of zedhub-controller") {
		if !strings.Contains(stdout.String(), subcmd[2]) {
			t.Errorf("runbook command %q: subcommand %q not found in admin help", cmd.raw, strings.Join(subcmd, " "))
		}
		return
	}
	knownFlags := parseHelpFlags(stdout.String())
	for _, f := range flags {
		if !knownFlags[f] {
			t.Errorf("runbook command %q: unknown flag --%s for %q (known: %v)", cmd.raw, f, strings.Join(subcmd, " "), knownFlags)
		}
	}
}

func checkZedhubCmd(t *testing.T, cmd runbookCmd) {
	t.Helper()
	var helpBuf bytes.Buffer
	r := cli.Runner{Stdout: &helpBuf, Stderr: &helpBuf, Version: "test"}
	if code := r.Run(context.Background(), []string{"--help"}); code != 0 {
		t.Fatalf("zedhub --help exit = %d", code)
	}
	usage := helpBuf.String()
	pos, flags := extractFlags(cmd.tokens)
	if len(pos) == 0 {
		for _, f := range flags {
			if f != "help" && f != "h" && f != "version" {
				t.Errorf("runbook command %q: unknown root flag --%s", cmd.raw, f)
			}
		}
		return
	}
	sub := pos[0]
	if !strings.Contains(usage, sub) {
		t.Errorf("runbook command %q: subcommand %q not in zedhub usage", cmd.raw, sub)
		return
	}
	// Confirm each flag is accepted by cli.Runner's parser for this subcommand.
	if len(flags) == 0 {
		return
	}
	for _, f := range flags {
		var out bytes.Buffer
		rr := cli.Runner{Stdout: &out, Stderr: &out, Version: "test"}
		probe := []string{sub, "--" + f}
		if sub == "exit" && len(pos) > 1 {
			probe = []string{sub, pos[1], "--" + f}
		}
		_ = rr.Run(context.Background(), probe)
		if strings.Contains(out.String(), "flag provided but not defined") {
			t.Errorf("runbook command %q: unknown flag --%s for zedhub %s", cmd.raw, f, sub)
		}
	}
}

// TestRunbookCommandsExist reads docs/DEVOPS/03-RUNBOOKS.md and checks every
// zedhub, zedhubd, zedhub-controller, and zedhub-relay command line against the
// real help output or flag sets of the packages in process.
//
// Production change caught: renaming, removing, or changing a CLI subcommand or
// flag without updating docs/DEVOPS/03-RUNBOOKS.md (or documenting a nonexistent
// command/option in the runbook).
func TestRunbookCommandsExist(t *testing.T) {
	data, err := os.ReadFile(runbookPath)
	if err != nil {
		t.Fatalf("read runbook: %v", err)
	}
	cmds := extractRunbookCommands(t, string(data))
	if len(cmds) == 0 {
		t.Fatal("no commands extracted from runbook")
	}

	zedhubdFlags := parseFlagSetFromSource(t, "../../cmd/zedhubd/command.go")
	relayFlags := parseFlagSetFromSource(t, "../../cmd/zedhub-relay/main.go")

	seen := make(map[string]bool)
	for _, cmd := range cmds {
		if seen[cmd.raw] {
			continue
		}
		seen[cmd.raw] = true
		switch cmd.binary {
		case "zedhub-controller":
			checkControllerCmd(t, cmd)
		case "zedhub":
			checkZedhubCmd(t, cmd)
		case "zedhubd":
			_, flags := extractFlags(cmd.tokens)
			for _, f := range flags {
				if !zedhubdFlags[f] {
					t.Errorf("runbook command %q: unknown zedhubd flag --%s", cmd.raw, f)
				}
			}
		case "zedhub-relay":
			_, flags := extractFlags(cmd.tokens)
			for _, f := range flags {
				if !relayFlags[f] {
					t.Errorf("runbook command %q: unknown zedhub-relay flag --%s", cmd.raw, f)
				}
			}
		}
	}

	// Ensure the stolen-DB runbook entry itself is actually exercised by this test.
	wantSubs := []string{
		"zedhub-controller admin session revoke-all",
		"zedhub-controller admin api-token revoke-all",
		"zedhub-controller admin preauth-key revoke",
		"zedhub-controller admin user reset-password",
		"zedhub-controller admin user reset-totp",
		"zedhub-controller admin relay-key retire",
		"zedhubd --reset-identity",
	}
	for _, want := range wantSubs {
		if !slices.ContainsFunc(cmds, func(c runbookCmd) bool { return strings.HasPrefix(c.raw, want) }) {
			t.Errorf("expected runbook to contain command starting with %q", want)
		}
	}
}
