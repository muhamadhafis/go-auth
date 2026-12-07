package auth

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var mdLinkPattern = regexp.MustCompile(`\[[^\]]+\]\(([^)]+)\)`)

func TestDocsCoverExportedOptionsAndErrors(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}

	var withOptions []string
	var errSentinels []string

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s) failed: %v", name, err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && strings.HasPrefix(d.Name.Name, "With") {
					withOptions = append(withOptions, d.Name.Name)
				}
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for _, ident := range vs.Names {
						if strings.HasPrefix(ident.Name, "Err") {
							errSentinels = append(errSentinels, ident.Name)
						}
					}
				}
			}
		}
	}

	if len(withOptions) == 0 || len(errSentinels) == 0 {
		t.Fatalf("expected exported With* options and Err* sentinels, got %d options and %d errors", len(withOptions), len(errSentinels))
	}

	for _, docPath := range []string{"README.md", "llms.txt"} {
		data, err := os.ReadFile(docPath)
		if err != nil {
			t.Fatalf("ReadFile(%s) failed: %v", docPath, err)
		}
		content := string(data)

		for _, opt := range withOptions {
			if !strings.Contains(content, opt) {
				t.Errorf("%s is missing exported option %q", docPath, opt)
			}
		}
		for _, sentinel := range errSentinels {
			if !strings.Contains(content, sentinel) {
				t.Errorf("%s is missing exported sentinel error %q", docPath, sentinel)
			}
		}
		if !strings.Contains(content, "Go 1.26+") {
			t.Errorf("%s must match go.mod minimum version (Go 1.26+)", docPath)
		}

		for _, match := range mdLinkPattern.FindAllStringSubmatch(content, -1) {
			target := strings.TrimSpace(match[1])
			if target == "" || strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "#") {
				continue
			}
			relPath, _, _ := strings.Cut(target, "#")
			if _, err := os.Stat(filepath.Clean(relPath)); err != nil {
				t.Errorf("%s has broken local link %q: %v", docPath, target, err)
			}
		}
	}
}

func TestAgentGuidesAreValidAndSynced(t *testing.T) {
	skillData, err := os.ReadFile(filepath.Join("skills", "go-auth", "SKILL.md"))
	if err != nil {
		t.Fatalf("ReadFile(skills/go-auth/SKILL.md) failed: %v", err)
	}
	skill := string(skillData)
	if !strings.HasPrefix(skill, "---\n") || !strings.Contains(skill, "name: go-auth") || !strings.Contains(skill, "description:") {
		t.Fatal("skills/go-auth/SKILL.md must start with valid YAML frontmatter containing name and description")
	}
	if !strings.Contains(skill, "llms.txt") {
		t.Fatal("skills/go-auth/SKILL.md should reference llms.txt")
	}

	rootAgents, err := os.ReadFile("AGENTS.md")
	if err != nil {
		t.Fatalf("ReadFile(AGENTS.md) failed: %v", err)
	}
	dotAgents, err := os.ReadFile(filepath.Join(".agents", "AGENTS.md"))
	if err != nil {
		t.Fatalf("ReadFile(.agents/AGENTS.md) failed: %v", err)
	}
	if !bytes.Equal(rootAgents, dotAgents) {
		t.Fatal("AGENTS.md and .agents/AGENTS.md must stay identical")
	}
}
