package review

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/CharlesJUDITH/skillk9/internal/audit"
)

const maxCopy = 1_000_000 // larger files and binaries are compared by hash only

// ErrNoCopy means the reviewed version of a file wasn't kept.
var ErrNoCopy = errors.New("no copy of the reviewed version was kept: the file is binary or over 1 MB, or the review was made without copies")

var blobName = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Line is one line of a comparison. Op is " ", "+" or "-". Old and New are line numbers, 0 when absent.
type Line struct {
	Op   string `json:"op"`
	Old  int    `json:"old"`
	New  int    `json:"new"`
	Text string `json:"text"`
}

// Diff is what changed in one file since it was reviewed. Each hunk is a run of nearby changes.
type Diff struct {
	Path  string   `json:"path"`
	Hunks [][]Line `json:"hunks"`
	Note  string   `json:"note"`
}

func contentHash(h string) string { return strings.TrimSuffix(h, "+x") }

// keep saves copies of a skill's text files, named by their hash. It fails if a
// file no longer has the content that was shown.
func (s Store) keep(r *audit.Report) error {
	if s.Copies == "" {
		return nil
	}
	if err := os.MkdirAll(s.Copies, 0o700); err != nil {
		return err
	}
	for _, f := range r.Files {
		if f.Kind == "rest" || f.Kind == "symlink" || f.Kind == "binary" || f.Kind == "archive" || f.Size > maxCopy {
			continue
		}
		b, err := audit.ReadScanned(r, f, maxCopy)
		if err != nil {
			return err
		}
		p := filepath.Join(s.Copies, f.SHA256)
		if _, err := os.Stat(p); err == nil {
			continue
		}
		if err := WriteFile(p, b); err != nil {
			return err
		}
	}
	return nil
}

// prune deletes copies that no review refers to.
func (s Store) prune(rs []Record) {
	if s.Copies == "" {
		return
	}
	used := map[string]bool{}
	for _, r := range rs {
		for _, h := range r.Files {
			used[contentHash(h)] = true
		}
	}
	entries, _ := os.ReadDir(s.Copies)
	for _, e := range entries {
		if blobName.MatchString(e.Name()) && !used[e.Name()] {
			_ = os.Remove(filepath.Join(s.Copies, e.Name()))
		}
	}
}

func (s Store) reviewed(hash string) (string, error) {
	if t, ok := strings.CutPrefix(hash, "link:"); ok {
		return "link to " + t, nil
	}
	h := contentHash(hash)
	if s.Copies == "" || !blobName.MatchString(h) {
		return "", ErrNoCopy
	}
	b, err := os.ReadFile(filepath.Join(s.Copies, h))
	if err != nil {
		return "", ErrNoCopy
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != h {
		return "", errors.New("the kept copy of the reviewed version is damaged")
	}
	return string(b), nil
}

// Diff compares a file with the version that was reviewed.
func (s Store) Diff(r *audit.Report, path string) (*Diff, error) {
	recs, err := s.Load()
	if err != nil {
		return nil, err
	}
	rec := newIndex(recs).find(r)
	if rec == nil {
		return nil, errors.New("this skill hasn't been reviewed")
	}
	now := audit.FileHashes(r)
	oldHash, had := rec.Files[path]
	newHash, has := now[path]
	if !had && !has {
		return nil, errors.New("no such file")
	}
	d := &Diff{Path: path, Hunks: [][]Line{}}
	var before, after string
	if had {
		if before, err = s.reviewed(oldHash); err != nil {
			return nil, err
		}
	}
	if has {
		if t, ok := strings.CutPrefix(newHash, "link:"); ok {
			after = "link to " + t
		} else {
			for _, f := range r.Files {
				if f.Path == path {
					b, err := audit.ReadScanned(r, f, maxCopy)
					if err != nil {
						return nil, err
					}
					if strings.IndexByte(string(b), 0) >= 0 {
						return nil, errors.New("this is a binary file, so there are no lines to compare")
					}
					after = string(b)
				}
			}
		}
	}
	if had && has && strings.HasSuffix(oldHash, "+x") != strings.HasSuffix(newHash, "+x") {
		d.Note = "This file is now executable."
		if strings.HasSuffix(oldHash, "+x") {
			d.Note = "This file is no longer executable."
		}
	}
	d.Hunks = hunks(compareLines(split(before), split(after)))
	if len(d.Hunks) == 0 && d.Note == "" && before != after {
		d.Note = "Only line endings or the final line break changed."
	}
	return d, nil
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	for i := range lines {
		lines[i] = strings.ToValidUTF8(strings.TrimSuffix(lines[i], "\r"), "\uFFFD")
	}
	return lines
}

// compareLines is a longest-common-subsequence diff. Past a size limit it shows
// the differing middle as replaced, which is still correct, only longer.
func compareLines(a, b []string) []Line {
	var out []Line
	i, j := 0, 0
	same := func() { out = append(out, Line{" ", i + 1, j + 1, b[j]}); i, j = i+1, j+1 }
	del := func() { out = append(out, Line{"-", i + 1, 0, a[i]}); i++ }
	add := func() { out = append(out, Line{"+", 0, j + 1, b[j]}); j++ }
	for i < len(a) && j < len(b) && a[i] == b[j] {
		same()
	}
	ea, eb := len(a), len(b)
	for ea > i && eb > j && a[ea-1] == b[eb-1] {
		ea, eb = ea-1, eb-1
	}
	if n, m := ea-i, eb-j; n > 0 && m > 0 && n*m <= 9_000_000 {
		w, oi, oj := m+1, i, j
		t := make([]int32, (n+1)*w)
		for x := n - 1; x >= 0; x-- {
			for y := m - 1; y >= 0; y-- {
				if a[oi+x] == b[oj+y] {
					t[x*w+y] = t[(x+1)*w+y+1] + 1
				} else {
					t[x*w+y] = max(t[(x+1)*w+y], t[x*w+y+1])
				}
			}
		}
		for i < ea && j < eb {
			switch x, y := i-oi, j-oj; {
			case a[i] == b[j]:
				same()
			case t[(x+1)*w+y] >= t[x*w+y+1]:
				del()
			default:
				add()
			}
		}
	}
	for i < ea {
		del()
	}
	for j < eb {
		add()
	}
	for i < len(a) {
		same()
	}
	return out
}

func hunks(lines []Line) [][]Line {
	const around = 3
	out := [][]Line{}
	end := 0 // lines already in a hunk
	for i, l := range lines {
		if l.Op == " " {
			continue
		}
		from, to := max(0, i-around), min(len(lines), i+around+1)
		if len(out) > 0 && from <= end {
			if to > end {
				out[len(out)-1] = append(out[len(out)-1], lines[end:to]...)
			}
		} else {
			out = append(out, append([]Line{}, lines[from:to]...))
		}
		end = max(end, to)
	}
	return out
}
