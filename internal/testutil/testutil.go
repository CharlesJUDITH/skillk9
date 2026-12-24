// Package testutil has helpers shared by the tests.
package testutil

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Samples is the path to examples/sample-skills.
func Samples() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "examples", "sample-skills")
}

// OK is valid frontmatter with name n.
func OK(n string) string {
	return "---\nname: " + n + "\ndescription: Does a useful, specific thing. Use when the user asks for it.\n---\n\n# Body\n"
}

// MakeSkill writes a skill folder with SKILL.md and extra files.
func MakeSkill(t *testing.T, base, name, md string, files map[string]string) string {
	t.Helper()
	d := filepath.Join(base, name)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}
	for rel, text := range files {
		p := filepath.Join(d, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

// CopyDir copies a folder tree.
func CopyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}
