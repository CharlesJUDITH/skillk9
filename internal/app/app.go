// Package app ties discovery, sources and the audit engine together for the CLI, TUI and web UI.
package app

import (
	"os"
	"path/filepath"
	"sync"

	"github.com/CharlesJUDITH/skillk9/internal/audit"
	"github.com/CharlesJUDITH/skillk9/internal/discover"
	"github.com/CharlesJUDITH/skillk9/internal/review"
	"github.com/CharlesJUDITH/skillk9/internal/source"
)

// Options say where to look for installed skills.
type Options struct {
	Extra   []string
	Deep    bool
	Plugins bool
	Cwd     string
}

var (
	mu      sync.Mutex
	fetched []*source.Fetched
)

// Cleanup removes temporary copies made by AuditSource(keep=true).
func Cleanup() {
	mu.Lock()
	defer mu.Unlock()
	for _, f := range fetched {
		f.Cleanup()
	}
	fetched = nil
}

// ScanInstalled audits every installed skill.
func ScanInstalled(o Options) []*audit.Report {
	var rs []*audit.Report
	for _, f := range discover.Discover(o.Cwd, o.Extra, o.Deep, o.Plugins) {
		rs = append(rs, audit.AuditSkill(f.Dir, f.Source, ""))
	}
	audit.SortReports(rs)
	return rs
}

// AuditSource audits something you haven't installed: a folder, a zip/.skill or a git URL.
// With keep, temporary copies stay until Cleanup so the UIs can show their files.
func AuditSource(src string, keep, allowFileGit bool) ([]*audit.Report, error) {
	f, err := source.Fetch(src, allowFileGit)
	if err != nil {
		return nil, err
	}
	dirs := source.FindSkills(f.Root)
	var rs []*audit.Report
	for _, d := range dirs {
		r := audit.AuditSkill(d, "pre-install", src)
		if rel, _ := filepath.Rel(f.Root, d); rel != "." && len(dirs) > 1 {
			r.Origin = src + " :: " + filepath.ToSlash(rel)
		}
		rs = append(rs, r)
	}
	if len(dirs) == 0 {
		rs = append(rs, audit.AuditSkill(f.Root, "pre-install", src))
	}
	audit.SortReports(rs)
	if keep && f.TempDir != "" {
		mu.Lock()
		fetched = append(fetched, f)
		mu.Unlock()
	} else {
		f.Cleanup()
	}
	return rs, nil
}

// WithReviews fills in each report's review state from a reviews file. If the file
// can't be read, the reports come back unreviewed along with the error.
func WithReviews(rs []*audit.Report, s review.Store) ([]*audit.Report, error) {
	recs, err := s.Load()
	if err == nil && len(recs) > 0 {
		err = s.Outside(rs)
	}
	if err != nil {
		recs = nil
	}
	return review.Apply(rs, recs), err
}

// Home replaces the user's home folder with ~ for display.
func Home(p string) string {
	h, err := os.UserHomeDir()
	if err != nil || h == "" {
		return p
	}
	if p == h {
		return "~"
	}
	if len(p) > len(h) && p[:len(h)] == h && (p[len(h)] == '/' || p[len(h)] == '\\') {
		return "~" + p[len(h):]
	}
	return p
}
