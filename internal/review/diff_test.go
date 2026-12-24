package review_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/CharlesJUDITH/skillk9/internal/audit"
	"github.com/CharlesJUDITH/skillk9/internal/review"
	tu "github.com/CharlesJUDITH/skillk9/internal/testutil"
)

func show(d *review.Diff) string {
	var b strings.Builder
	for i, h := range d.Hunks {
		if i > 0 {
			b.WriteString("@")
		}
		for _, l := range h {
			b.WriteString(l.Op + l.Text + "|")
		}
	}
	return b.String()
}

func TestDiffSinceReview(t *testing.T) {
	base := t.TempDir()
	st := review.Store{Path: filepath.Join(base, "c", "reviews.json"), Copies: filepath.Join(base, "c", "copies")}
	var long []string
	for i := 1; i <= 30; i++ {
		long = append(long, fmt.Sprint("line ", i))
	}
	d := tu.MakeSkill(t, base, "demo", tu.OK("demo"), map[string]string{"a.sh": "one\ntwo\nthree\n", "gone.sh": "bye\n",
		"long.txt": strings.Join(long, "\n") + "\n", "x.sh": "same\n", "crlf.sh": "a\nb\n", "bin.dat": "a\x00b"})
	r := audit.AuditSkill(d, "personal", "")
	if err := st.Mark(r, r.Fingerprint, ""); err != nil {
		t.Fatal(err)
	}
	unix := runtime.GOOS != "windows" // Windows has no permission bits to check
	if fi, _ := os.Stat(st.Copies); unix && fi.Mode().Perm() != 0o700 {
		t.Errorf("copies are readable by others: %v", fi.Mode())
	}
	write(t, d+"/a.sh", "one\n2\nthree\nfour\n")
	write(t, d+"/new.sh", "hi\n")
	long[1], long[27] = "changed", "changed too"
	write(t, d+"/long.txt", strings.Join(long, "\n")+"\n")
	write(t, d+"/crlf.sh", "a\r\nb\r\n")
	write(t, d+"/bin.dat", "a\x00c")
	_ = os.Remove(d + "/gone.sh")
	_ = os.Chmod(d+"/x.sh", 0o755)
	r = audit.AuditSkill(d, "personal", "")
	want := map[string]string{"a.sh": " one|-two|+2| three|+four|", "new.sh": "+hi|", "gone.sh": "-bye|", "x.sh": "", "crlf.sh": "",
		"long.txt": " line 1|-line 2|+changed| line 3| line 4| line 5|@ line 25| line 26| line 27|-line 28|+changed too| line 29| line 30|"}
	if !unix {
		delete(want, "x.sh")
	}
	for p, w := range want {
		got, err := st.Diff(r, p)
		if err != nil || show(got) != w {
			t.Errorf("%s: %v %q", p, err, show(got))
		}
		if w == "" && got.Note == "" {
			t.Errorf("%s: nothing shown and no note", p)
		}
	}
	if _, err := st.Diff(r, "../c/reviews.json"); err == nil {
		t.Error("left the skill")
	}
	if _, err := (review.Store{Path: st.Path}).Diff(r, "a.sh"); !errors.Is(err, review.ErrNoCopy) {
		t.Errorf("without copies: %v", err)
	}
	write(t, d+"/a.sh", "later\n")
	if _, err := st.Diff(r, "a.sh"); err == nil {
		t.Error("compared something other than what was scanned")
	}
	if err := st.Mark(r, r.Fingerprint, ""); err == nil {
		t.Error("marked content that changed after the scan")
	}
	if err := st.Unmark(r); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(st.Copies); len(left) != 0 {
		t.Errorf("%d copies left after the review was removed", len(left))
	}
}
