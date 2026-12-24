// Package review remembers which skills a person has read and accepted, and
// notices when they change.
//
// A review covers content, not a name: it holds a hash of every file. It is kept
// outside the skills, so a skill can't bring its own approval.
package review

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/CharlesJUDITH/skillk9/internal/audit"
)

const version = 1

// Known is a finding that was there when the skill was reviewed.
type Known struct {
	Rule     string `json:"rule"`
	File     string `json:"file,omitempty"`
	Severity string `json:"severity"`
	Evidence string `json:"evidence,omitempty"` // only for findings about the whole skill
}

// Record is one review.
type Record struct {
	Key         string            `json:"key"`
	Name        string            `json:"name"`
	Fingerprint string            `json:"fingerprint"`
	Level       string            `json:"level"`
	Note        string            `json:"note,omitempty"`
	At          string            `json:"reviewed_at"`
	Files       map[string]string `json:"files"`
	Findings    []Known           `json:"findings"`
}

type document struct {
	Version int      `json:"version"`
	Reviews []Record `json:"reviews"`
}

// Store is a reviews file. Copies, if set, is a folder that keeps the reviewed
// text files, so a later change can be shown line by line.
type Store struct{ Path, Copies string }

// Default is this user's own store.
func Default() Store { return At(DefaultPath()) }

// At is the store at path. Only the user's own store keeps copies: a reviews file
// in a repository sits next to the version history already.
func At(path string) Store {
	s := Store{Path: path}
	if path != "" && path == DefaultPath() {
		s.Copies = filepath.Join(filepath.Dir(path), "reviewed-files")
	}
	return s
}

var mu sync.Mutex // one writer at a time in this process

// DefaultPath is $SKILLK9_REVIEWS, or reviews.json in the user's config folder.
func DefaultPath() string {
	if p := os.Getenv("SKILLK9_REVIEWS"); p != "" {
		return p
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(d, "skillk9", "reviews.json")
}

// Load reads the reviews. A missing file is an empty list; a damaged one is an error, never "no reviews".
func (s Store) Load() ([]Record, error) {
	if s.Path == "" {
		return nil, errors.New("no folder to keep reviews in; set SKILLK9_REVIEWS")
	}
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("can't read reviews: %w", err)
	}
	var d document
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("reviews file %s is damaged: %w", s.Path, err)
	}
	if d.Version != version {
		return nil, fmt.Errorf("reviews file %s has version %d, this skillk9 reads version %d", s.Path, d.Version, version)
	}
	return d.Reviews, nil
}

func (s Store) save(rs []Record) error {
	sort.Slice(rs, func(i, j int) bool { return rs[i].Key < rs[j].Key })
	b, err := json.MarshalIndent(document{version, rs}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	return WriteFile(s.Path, append(b, '\n'))
}

// WriteFile replaces a file in one step, readable only by the user.
func WriteFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // created 0600; renamed so a crash can't leave half a file
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Outside refuses a reviews file that lives inside a skill it would vouch for.
func (s Store) Outside(rs []*audit.Report) error {
	p := resolve(s.Path)
	for _, r := range rs {
		if root := resolve(r.Root); strings.HasPrefix(p, root+string(os.PathSeparator)) {
			return fmt.Errorf("the reviews file is inside the skill %s, so the skill could approve itself; keep it elsewhere", r.Root)
		}
	}
	return nil
}

// resolve follows links in the part of the path that exists.
func resolve(p string) string {
	p, _ = filepath.Abs(p)
	rest := ""
	for d := p; ; {
		if real, err := filepath.EvalSymlinks(d); err == nil {
			return filepath.Join(real, rest)
		}
		up := filepath.Dir(d)
		if up == d {
			return p
		}
		rest, d = filepath.Join(filepath.Base(d), rest), up
	}
}

// Mark records that a person has read this report. fingerprint is what they were
// shown; if the skill has been scanned again since, the review is refused.
func (s Store) Mark(r *audit.Report, fingerprint, note string) error {
	fp, err := audit.Fingerprint(r)
	if err != nil {
		return err
	}
	if fingerprint != fp {
		return errors.New("this skill changed since you opened it; read it again before you mark it")
	}
	if err := s.Outside([]*audit.Report{r}); err != nil {
		return err
	}
	rec := Record{Key: key(r), Name: r.Name, Fingerprint: fp, Level: r.Level, Note: strings.TrimSpace(note),
		At: time.Now().UTC().Format(time.RFC3339), Files: audit.FileHashes(r), Findings: []Known{}}
	for _, f := range r.Findings {
		k := Known{Rule: f.Rule, File: f.File, Severity: f.Severity.String()}
		if f.File == "" {
			k.Evidence = f.Evidence
		}
		rec.Findings = append(rec.Findings, k)
	}
	return s.edit(func() error { return s.keep(r) }, func(rs []Record) []Record { return append(without(rs, rec.Key, ""), rec) })
}

// Unmark forgets the review that covers this report.
func (s Store) Unmark(r *audit.Report) error {
	fp, _ := audit.Fingerprint(r)
	return s.edit(nil, func(rs []Record) []Record { return without(rs, key(r), fp) })
}

func (s Store) edit(first func() error, fn func([]Record) []Record) error {
	mu.Lock()
	defer mu.Unlock()
	rs, err := s.Load() // read again: another skillk9 may have written
	if err != nil {
		return err
	}
	if first != nil {
		if err := first(); err != nil {
			return err
		}
	}
	rs = fn(rs)
	if err := s.save(rs); err != nil {
		return err
	}
	s.prune(rs)
	return nil
}

func without(rs []Record, key, fingerprint string) []Record {
	out := []Record{}
	for _, r := range rs {
		if r.Key != key && (fingerprint == "" || r.Fingerprint != fingerprint) {
			out = append(out, r)
		}
	}
	return out
}

const pluginKey = "plugin itself|"

// nameKey keeps a plugin and a skill with the same name apart.
func nameKey(name string, plugin bool) string {
	if plugin {
		return pluginKey + name
	}
	return name
}

// key names the place a skill lives, so a new version is recognised as the same skill.
func key(r *audit.Report) string {
	root := filepath.ToSlash(r.Root)
	if r.Kind == audit.KindPlugin {
		_, rel, _ := strings.Cut(r.Origin, " :: ") // which one, in a folder of several
		if r.Source != "pre-install" {
			rel = ""
		}
		return pluginKey + r.Source + "|" + r.Name + "|" + rel // the path holds the version
	}
	switch {
	case r.Source == "pre-install": // the folder is temporary; go by name
		rel := ""
		if i := strings.LastIndex(r.Origin, " :: "); i >= 0 {
			rel = r.Origin[i+4:]
		}
		return "check|" + r.Name + "|" + rel
	case strings.HasPrefix(r.Source, "plugin:"): // the path holds the plugin's version
		if i := strings.LastIndex(root, "/skills/"); i >= 0 {
			root = root[i+8:]
		}
	}
	return r.Source + "|" + root
}

// index finds the review that covers a report.
type index struct{ byKey, byPrint, byName map[string]*Record }

func newIndex(recs []Record) index {
	x := index{map[string]*Record{}, map[string]*Record{}, map[string]*Record{}}
	for i := range recs {
		r := &recs[i]
		x.byKey[r.Key], x.byPrint[r.Fingerprint] = r, r
		name := nameKey(r.Name, strings.HasPrefix(r.Key, pluginKey))
		if old := x.byName[name]; old == nil || r.At > old.At {
			x.byName[name] = r
		}
	}
	return x
}

func (x index) find(r *audit.Report) *Record {
	fp, err := audit.Fingerprint(r)
	var rec *Record
	if err == nil {
		rec = x.byPrint[fp] // the same content, wherever it lives
	}
	if own := x.byKey[key(r)]; own != nil && (rec == nil || own.Fingerprint == fp) {
		rec = own
	}
	if rec == nil && r.Source == "pre-install" {
		rec = x.byName[nameKey(r.Name, r.Kind == audit.KindPlugin)] // a new version of something reviewed
	}
	return rec
}

// Apply returns copies of the reports with their review state filled in. The originals aren't touched.
func Apply(rs []*audit.Report, recs []Record) []*audit.Report {
	x := newIndex(recs)
	out := make([]*audit.Report, len(rs))
	for i, r := range rs {
		c := *r
		c.Review = nil
		c.Findings = append([]audit.Finding{}, r.Findings...)
		for j := range c.Findings {
			c.Findings[j].New = false
		}
		out[i] = &c
		if rec := x.find(r); rec != nil {
			compare(&c, rec)
		}
	}
	return out
}

func compare(r *audit.Report, rec *Record) {
	now := audit.FileHashes(r)
	st := &audit.Review{State: audit.Reviewed, At: rec.At, Note: rec.Note, Level: rec.Level, Changes: []audit.Change{}}
	for p, h := range now {
		old, ok := rec.Files[p]
		if !ok {
			st.Changes = append(st.Changes, audit.Change{Path: p, Kind: "added"})
		} else if old != h || h == "" { // no hash means no proof that it's the same
			st.Changes = append(st.Changes, audit.Change{Path: p, Kind: "changed"})
		}
	}
	for p := range rec.Files {
		if _, ok := now[p]; !ok {
			st.Changes = append(st.Changes, audit.Change{Path: p, Kind: "removed"})
		}
	}
	sort.Slice(st.Changes, func(i, j int) bool { return st.Changes[i].Path < st.Changes[j].Path })
	for i := range r.Findings {
		f := &r.Findings[i]
		// A finding is only known if its file is the one that was read: the same rule
		// can match something worse in a file that changed.
		f.New = true
		for _, k := range rec.Findings {
			sev, _ := audit.ParseSeverity(k.Severity)
			same := f.File == "" && k.Evidence == f.Evidence || f.File != "" && now[f.File] != "" && now[f.File] == rec.Files[f.File]
			if k.Rule == f.Rule && k.File == f.File && f.Severity <= sev && same {
				f.New = false
				break
			}
		}
		if f.New {
			st.New++
		}
	}
	if len(st.Changes) > 0 || st.New > 0 { // new findings in the same files: skillk9 learned a new check
		st.State = audit.Changed
	}
	r.Review = st
}
