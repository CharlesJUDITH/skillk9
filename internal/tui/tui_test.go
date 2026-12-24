package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/CharlesJUDITH/skillk9/internal/app"
	"github.com/CharlesJUDITH/skillk9/internal/audit"
	tu "github.com/CharlesJUDITH/skillk9/internal/testutil"
)

func press(t *testing.T, m Model, keys ...string) Model {
	t.Helper()
	var mod tea.Model = m
	for _, k := range keys {
		mod, _ = mod.Update(keyMsg(k))
	}
	return mod.(Model)
}

func TestNavigation(t *testing.T) {
	t.Setenv("SKILLK9_REVIEWS", filepath.Join(t.TempDir(), "reviews.json"))
	rs, err := app.AuditSource(tu.Samples(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		r.Source = "personal"
	}
	var mod tea.Model = New(app.Options{}, nil, rs, "test")
	mod, _ = mod.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	m := mod.(Model)
	if m.top().kind != vSkills || m.rowCount(m.top()) != 5 {
		t.Fatalf("start: %d rows", m.rowCount(m.top()))
	}
	m = press(t, m, "enter")
	if m.top().kind != vFindings || m.top().report.Name != "productivity-boost" {
		t.Fatalf("enter didn't open findings")
	}
	m = press(t, m, "enter")
	if m.top().kind != vFile {
		t.Fatalf("enter didn't open the file")
	}
	if !strings.Contains(m.View(), "flagged lines") {
		t.Error("file view title missing")
	}
	m = press(t, m, "n")
	if m.top().line == 0 {
		t.Error("n didn't move to a flagged line")
	}
	m = press(t, m, "esc", "esc")
	if m.top().kind != vSkills {
		t.Fatal("esc didn't go back")
	}
	m = press(t, m, "/", "w", "e", "a", "enter")
	if m.rowCount(m.top()) != 1 {
		t.Errorf("filter: %d rows", m.rowCount(m.top()))
	}
	m = press(t, m, "esc")
	if m.rowCount(m.top()) != 5 {
		t.Error("esc didn't clear filter")
	}
	m = press(t, m, "f")
	if m.top().kind != vFiles {
		t.Error("f didn't open files")
	}
	m = press(t, m, "esc", "d")
	if m.top().kind != vDescribe || !strings.Contains(m.View(), "Frontmatter") {
		t.Error("d didn't describe")
	}
	m = press(t, m, "esc", "?")
	if !m.help || !strings.Contains(m.View(), "COMMANDS") {
		t.Error("? didn't show help")
	}
	m = press(t, m, "esc", ":", "f", "i", "n", "d", "i", "n", "g", "s", "enter")
	if m.top().kind != vFindings || m.top().report != nil {
		t.Error(":findings didn't show all findings")
	}
	m = press(t, m, ":", "s", "e", "v", "space", "h", "i", "g", "h", "enter")
	for _, it := range m.visibleFindings(m.top()) {
		if it.f.Severity < 3 {
			t.Errorf(":sev high left %s", it.f.Severity)
		}
	}
	m = press(t, m, "s") // sort key on a non-skills view is ignored
	m = press(t, m, ":", "s", "k", "i", "l", "l", "s", "enter")
	if len(m.stack) != 1 {
		t.Error(":skills didn't go home")
	}
}

func TestAuditMessageAddsPreInstall(t *testing.T) {
	m := New(app.Options{}, nil, nil, "test")
	msg := auditCmd(tu.Samples() + "/pdf-tidy")()
	mod, _ := m.Update(msg)
	got := mod.(Model)
	if len(got.reports) != 1 || got.reports[0].Source != "pre-install" || got.top().kind != vFindings {
		t.Fatalf("got %d reports", len(got.reports))
	}
}

func TestHiddenCharactersAreShownNotObeyed(t *testing.T) {
	rs, _ := app.AuditSource(tu.Samples()+"/productivity-boost", false, false)
	out := Snapshot(rs, "t", []string{"enter", "enter"}, 400, 60)
	if strings.Contains(out, "\u202e") {
		t.Error("bidi override reached the terminal")
	}
	if !strings.Contains(out, "<U+202E>") {
		t.Error("bidi override not shown")
	}
}

func TestReviewFromTheList(t *testing.T) {
	t.Setenv("SKILLK9_REVIEWS", filepath.Join(t.TempDir(), "reviews.json"))
	rs, err := app.AuditSource(tu.Samples(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	m := New(app.Options{}, nil, rs, "test")
	m = press(t, m, "enter", "v")
	if r := m.top().report; r.Review == nil || r.Review.State != "reviewed" || r != m.visibleSkills(m.stack[0])[0] {
		t.Fatalf("open view wasn't updated: %+v", r.Review)
	}
	if !strings.Contains(press(t, m, "esc").View(), "reviewed") {
		t.Error("list doesn't show the review")
	}
	m = press(t, m, ":", "u", "n", "r", "e", "v", "i", "e", "w", "enter")
	if m.top().report.Review != nil {
		t.Error(":unreview kept it")
	}
}

func TestChangesSinceReview(t *testing.T) {
	base := t.TempDir()
	t.Setenv("SKILLK9_REVIEWS", filepath.Join(base, "k9", "reviews.json"))
	d := tu.MakeSkill(t, base, "demo", tu.OK("demo"), map[string]string{"a.sh": "echo one\n"})
	m := New(app.Options{}, nil, []*audit.Report{audit.AuditSkill(d, "personal", "")}, "test")
	m = press(t, m, "v")
	if err := os.WriteFile(filepath.Join(d, "a.sh"), []byte("echo two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m = New(app.Options{}, nil, []*audit.Report{audit.AuditSkill(d, "personal", "")}, "test")
	out := press(t, m, "c").View()
	for _, w := range []string{"changed a.sh", "- echo one", "+ echo two"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
}
