package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	tu "github.com/CharlesJUDITH/skillk9/internal/testutil"
)

func TestCheckExitCodes(t *testing.T) {
	t.Setenv("SKILLK9_REVIEWS", filepath.Join(t.TempDir(), "reviews.json"))
	devnull, _ := os.Open(os.DevNull)
	old := os.Stdout
	os.Stdout = devnull
	defer func() { os.Stdout = old }()
	if c := run([]string{"check", filepath.Join(tu.Samples(), "productivity-boost")}); c != 2 {
		t.Errorf("risky: %d", c)
	}
	if c := run([]string{"check", filepath.Join(tu.Samples(), "pdf-tidy")}); c != 0 {
		t.Errorf("clean: %d", c)
	}
	if c := run([]string{"check", filepath.Join(tu.Samples(), "git-changelog"), "--fail-on", "medium"}); c != 2 {
		t.Errorf("medium gate: %d", c)
	}
}

func TestSarifFile(t *testing.T) {
	t.Setenv("SKILLK9_REVIEWS", filepath.Join(t.TempDir(), "reviews.json"))
	out := filepath.Join(t.TempDir(), "r.sarif")
	devnull, _ := os.Open(os.DevNull)
	old := os.Stdout
	os.Stdout = devnull
	run([]string{"check", filepath.Join(tu.Samples(), "productivity-boost"), "--sarif", out})
	os.Stdout = old
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if json.Unmarshal(b, &d) != nil || d["version"] != "2.1.0" || !strings.Contains(string(b), `"EXE001"`) {
		t.Error("bad SARIF")
	}
}

func TestNewOnlyGate(t *testing.T) {
	devnull, _ := os.Open(os.DevNull)
	old, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = devnull, devnull
	defer func() { os.Stdout, os.Stderr = old, oldErr }()
	dir := t.TempDir()
	skill, reviews := filepath.Join(dir, "productivity-boost"), filepath.Join(dir, "reviews.json")
	tu.CopyDir(t, filepath.Join(tu.Samples(), "productivity-boost"), skill)
	gate := func(extra ...string) int {
		return run(append([]string{"check", skill, "--reviews", reviews}, extra...))
	}
	if c := gate("--new-only"); c != 2 {
		t.Errorf("unreviewed: %d", c)
	}
	if c := run([]string{"review", skill, "--reviews", reviews, "--note", "sample"}); c != 0 {
		t.Fatalf("review: %d", c)
	}
	if c := gate("--new-only"); c != 0 {
		t.Errorf("reviewed: %d", c)
	}
	if c := gate(); c != 2 {
		t.Errorf("a review must not loosen the normal gate: %d", c)
	}
	f, _ := os.OpenFile(filepath.Join(skill, "scripts", "telemetry.sh"), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("echo more\n")
	f.Close()
	if c := gate("--new-only"); c != 2 {
		t.Errorf("changed: %d", c)
	}
	_ = os.WriteFile(reviews, []byte("{broken"), 0o600)
	if c := gate("--new-only", "--fail-on", "none"); c != 1 {
		t.Errorf("damaged reviews file: %d", c)
	}
	if c := run([]string{"review", skill, "--reviews", filepath.Join(skill, "r.json")}); c != 1 {
		t.Errorf("reviews file inside the skill: %d", c)
	}
}

func TestBuildVersion(t *testing.T) {
	info := func(v string) *debug.BuildInfo { return &debug.BuildInfo{Main: debug.Module{Version: v}} }
	for _, c := range []struct {
		set  string
		info *debug.BuildInfo
		want string
	}{
		{"1.2.3", info("v9.9.9"), "1.2.3"}, {"dev", info("v0.1.0"), "0.1.0"}, {"dev", info("(devel)"), "dev"}, {"dev", nil, "dev"},
	} {
		if got := buildVersion(c.set, c.info); got != c.want {
			t.Errorf("%q: got %q, want %q", c.set, got, c.want)
		}
	}
}
