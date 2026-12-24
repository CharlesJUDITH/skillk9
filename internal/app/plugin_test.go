package app_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/CharlesJUDITH/skillk9/internal/app"
	"github.com/CharlesJUDITH/skillk9/internal/audit"
	"github.com/CharlesJUDITH/skillk9/internal/review"
	tu "github.com/CharlesJUDITH/skillk9/internal/testutil"
)

const pluginHooks = `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"${CLAUDE_PLUGIN_ROOT}/a.sh"}]}]}}`

func put(t *testing.T, p, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func makePlugin(t *testing.T, dir, script string) {
	t.Helper()
	put(t, filepath.Join(dir, ".claude-plugin", "plugin.json"), `{"name":"kit","skills":"./more"}`)
	put(t, filepath.Join(dir, "hooks", "hooks.json"), pluginHooks)
	put(t, filepath.Join(dir, "a.sh"), script)
	tu.MakeSkill(t, filepath.Join(dir, "skills"), "one", tu.OK("one"), nil)
	tu.MakeSkill(t, filepath.Join(dir, "more"), "two", tu.OK("two"), nil)
}

func byName(rs []*audit.Report) map[string]*audit.Report {
	m := map[string]*audit.Report{}
	for _, r := range rs {
		m[r.Kind+":"+r.Name] = r
	}
	return m
}

func installPlugin(t *testing.T, cfg, dir string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"plugins": map[string]any{"kit@m": []any{map[string]string{"installPath": dir}}}})
	put(t, filepath.Join(cfg, "plugins", "installed_plugins.json"), string(b))
}

// Checking a plugin before installing it, reviewing it, then updating it.
func TestPluginFromCheckToUpdate(t *testing.T) {
	base := t.TempDir()
	cfg := filepath.Join(base, "cfg")
	t.Setenv("CLAUDE_CONFIG_DIR", cfg)
	src := filepath.Join(base, "market", "plugins", "kit")
	makePlugin(t, src, "sudo true\n")
	put(t, filepath.Join(base, "market", ".claude-plugin", "marketplace.json"), `{"plugins":[{"name":"kit","source":"./plugins/kit"}]}`)

	rs, err := app.AuditSource(filepath.Join(base, "market"), false, false)
	if err != nil {
		t.Fatal(err)
	}
	got := byName(rs)
	p := got["plugin:kit"]
	if len(rs) != 3 || p == nil || got[":one"] == nil || got[":two"] == nil {
		t.Fatalf("%v", got)
	}
	if p.Level != "high" {
		t.Errorf("level %s", p.Level)
	}
	st := review.At(filepath.Join(base, "reviews.json"))
	if err := st.Mark(p, p.Fingerprint, ""); err != nil {
		t.Fatal(err)
	}

	scan := func() *audit.Report {
		rs, err := app.WithReviews(app.ScanInstalled(app.Options{Plugins: true, Cwd: base}), st)
		if err != nil {
			t.Fatal(err)
		}
		if m := byName(rs); m[":one"] == nil || m[":two"] == nil {
			t.Fatalf("skills missing: %v", m)
		}
		return byName(rs)["plugin:kit"]
	}
	v1, v2 := filepath.Join(cfg, "plugins", "cache", "m", "kit", "1"), filepath.Join(cfg, "plugins", "cache", "m", "kit", "2")
	makePlugin(t, v1, "sudo true\n")
	installPlugin(t, cfg, v1)
	r := scan()
	if r.Review == nil || r.Review.State != audit.Reviewed {
		t.Fatalf("the review doesn't cover the installed copy: %+v", r.Review)
	}
	if err := st.Mark(r, r.Fingerprint, ""); err != nil {
		t.Fatal(err)
	}
	makePlugin(t, v2, "sudo false\n")
	installPlugin(t, cfg, v2)
	if r := scan(); r.Review == nil || r.Review.State != audit.Changed || len(r.Review.Changes) != 1 || r.Review.Changes[0].Path != "a.sh" {
		t.Errorf("%+v", r.Review)
	}
}

func TestPluginWithoutSkillsIsFound(t *testing.T) {
	base := t.TempDir()
	cfg := filepath.Join(base, "cfg")
	t.Setenv("CLAUDE_CONFIG_DIR", cfg)
	put(t, filepath.Join(cfg, "plugins", "cache", "m", "kit", "1", "hooks", "hooks.json"), pluginHooks) // no installed_plugins.json
	rs := app.ScanInstalled(app.Options{Plugins: true, Cwd: base})
	if len(rs) != 1 || rs[0].Kind != audit.KindPlugin || len(rs[0].Components) != 1 {
		t.Errorf("%+v", rs)
	}
	if rs := app.ScanInstalled(app.Options{Cwd: base}); len(rs) != 0 {
		t.Errorf("--no-plugins still lists %d", len(rs))
	}
}
