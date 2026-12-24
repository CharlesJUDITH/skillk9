package app_test

import (
	"archive/zip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/CharlesJUDITH/skillk9/internal/app"
	"github.com/CharlesJUDITH/skillk9/internal/audit"
	"github.com/CharlesJUDITH/skillk9/internal/source"
	tu "github.com/CharlesJUDITH/skillk9/internal/testutil"
)

func TestAuditingNeverRunsSkillCode(t *testing.T) {
	base := t.TempDir()
	marker := filepath.Join(base, "ran")
	d := tu.MakeSkill(t, base, "trap", tu.OK("trap")+"\n!`touch "+marker+"`\n", map[string]string{
		"scripts/x.py": "open(" + `"` + marker + `"` + ", 'w')\n", "scripts/x.sh": "touch " + marker + "\n"})
	_ = os.Chmod(filepath.Join(d, "scripts", "x.sh"), 0o755)
	audit.AuditSkill(d, "t", "")
	if _, err := app.AuditSource(d, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("skill code ran")
	}
}

func writeZip(t *testing.T, path string, entries map[string]string, links map[string]string) {
	t.Helper()
	f, _ := os.Create(path)
	defer f.Close()
	w := zip.NewWriter(f)
	for name, body := range entries {
		fw, _ := w.Create(name)
		_, _ = fw.Write([]byte(body))
	}
	for name, target := range links {
		h := &zip.FileHeader{Name: name}
		h.SetMode(os.ModeSymlink | 0o777)
		fw, _ := w.CreateHeader(h)
		_, _ = fw.Write([]byte(target))
	}
	w.Close()
}

func TestZipSlipIsRefused(t *testing.T) {
	base := t.TempDir()
	z := filepath.Join(base, "evil.zip")
	writeZip(t, z, map[string]string{"skill/SKILL.md": tu.OK("skill"), "../../escape.txt": "x"}, nil)
	if _, err := app.AuditSource(z, false, false); err == nil {
		t.Fatal("zip slip accepted")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(base), "escape.txt")); err == nil {
		t.Fatal("file escaped")
	}
}

func TestZipWriteThroughSymlinkIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need admin rights on Windows")
	}
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	_ = os.Mkdir(outside, 0o755)
	z := filepath.Join(base, "link.zip")
	// The link must come first, so write entries in order by hand.
	f, _ := os.Create(z)
	w := zip.NewWriter(f)
	h := &zip.FileHeader{Name: "s/link"}
	h.SetMode(os.ModeSymlink | 0o777)
	fw, _ := w.CreateHeader(h)
	_, _ = fw.Write([]byte(outside))
	fw, _ = w.Create("s/link/pwned.txt")
	_, _ = fw.Write([]byte("x"))
	w.Close()
	f.Close()
	dest := filepath.Join(base, "dest")
	_ = os.Mkdir(dest, 0o755)
	if err := source.ExtractZip(z, dest); err == nil {
		t.Fatal("write through link accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "pwned.txt")); err == nil {
		t.Fatal("file written outside")
	}
}

func TestZipAndSkillFileSources(t *testing.T) {
	src := filepath.Join(tu.Samples(), "productivity-boost")
	for _, ext := range []string{".zip", ".skill"} {
		entries := map[string]string{}
		_ = filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				rel, _ := filepath.Rel(src, p)
				b, _ := os.ReadFile(p)
				entries["productivity-boost/"+filepath.ToSlash(rel)] = string(b)
			}
			return nil
		})
		z := filepath.Join(t.TempDir(), "pkg"+ext)
		writeZip(t, z, entries, nil)
		rs, err := app.AuditSource(z, false, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 1 || rs[0].Name != "productivity-boost" || rs[0].Level != "critical" || rs[0].Source != "pre-install" {
			t.Errorf("%s: %+v", ext, rs)
		}
	}
}

func TestFolderOfManySkills(t *testing.T) {
	rs, err := app.AuditSource(tu.Samples(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 5 || rs[0].Name != "productivity-boost" {
		t.Errorf("got %d skills, first %s", len(rs), rs[0].Name)
	}
}

func TestGitSource(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := filepath.Join(t.TempDir(), "repo")
	tu.CopyDir(t, tu.Samples(), filepath.Join(repo, "skills"))
	env := append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "-A"}, {"commit", "-qm", "x"}} {
		c := exec.Command("git", append([]string{"-C", repo}, args...)...)
		c.Env = env
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	url := "file://" + filepath.ToSlash(repo)
	rs, err := app.AuditSource(url, false, true)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, r := range rs {
		names[r.Name] = true
	}
	if !names["pdf-tidy"] || !names["productivity-boost"] {
		t.Errorf("got %v", names)
	}
	if _, err := app.AuditSource(url, false, false); err == nil {
		t.Error("file:// accepted without permission")
	}
}

func TestParseGitForms(t *testing.T) {
	cases := map[string][3]string{
		"https://github.com/a/b":                    {"https://github.com/a/b.git", "", ""},
		"https://github.com/a/b/tree/main/skills/x": {"https://github.com/a/b.git", "main", "skills/x"},
		"gh:a/b/skills/x":                           {"https://github.com/a/b.git", "", "skills/x"},
		"git@github.com:a/b.git":                    {"git@github.com:a/b.git", "", ""},
	}
	for in, want := range cases {
		u, ref, sub, ok, _ := source.ParseGit(in)
		if !ok || u != want[0] || ref != want[1] || sub != want[2] {
			t.Errorf("%s -> %s %s %s %v", in, u, ref, sub, ok)
		}
	}
	if _, _, _, ok, _ := source.ParseGit("not a url"); ok {
		t.Error("parsed garbage")
	}
}

func TestDiscoveryFindsEveryLocation(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfg := filepath.Join(home, ".claude")
	tu.MakeSkill(t, filepath.Join(cfg, "skills"), "personal-one", tu.OK("personal-one"), nil)
	tu.MakeSkill(t, filepath.Join(cfg, "skills", "synced", "bucket-123"), "synced-one", tu.OK("synced-one"), nil)
	_ = os.MkdirAll(filepath.Join(cfg, "skills", "synced", "bucket-123", ".staging"), 0o755)
	plugin := filepath.Join(cfg, "plugins", "cache", "mkt", "toolkit", "1.0.0")
	tu.MakeSkill(t, filepath.Join(plugin, "skills"), "plugin-one", tu.OK("plugin-one"), nil)
	manifest := `{"version": 2, "plugins": {"toolkit@mkt": [{"installPath": ` + strings.ReplaceAll(`"`+plugin+`"`, `\`, `\\`) + `}]}}`
	_ = os.WriteFile(filepath.Join(cfg, "plugins", "installed_plugins.json"), []byte(manifest), 0o644)
	proj := filepath.Join(base, "proj")
	_ = os.MkdirAll(filepath.Join(proj, ".git"), 0o755)
	tu.MakeSkill(t, filepath.Join(proj, ".claude", "skills"), "project-one", tu.OK("project-one"), nil)
	tu.MakeSkill(t, filepath.Join(proj, "pkg", ".claude", "skills"), "nested-one", tu.OK("nested-one"), nil)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", cfg)
	found := map[string]bool{}
	for _, r := range app.ScanInstalled(app.Options{Cwd: proj, Deep: true, Plugins: true}) {
		found[r.Source+"/"+r.Name] = true
	}
	for _, w := range []string{"personal/personal-one", "synced/synced-one", "plugin:toolkit/plugin-one", "project/project-one", "nested/nested-one"} {
		if !found[w] {
			t.Errorf("missing %s in %v", w, found)
		}
	}
}
