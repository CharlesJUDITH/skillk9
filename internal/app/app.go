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

// ScanInstalled audits every installed skill, and the plugins themselves.
func ScanInstalled(o Options) []*audit.Report {
	skills := discover.Discover(o.Cwd, o.Extra, o.Deep, o.Plugins)
	var plugins []discover.Plugin
	if o.Plugins {
		plugins = discover.Plugins()
	}
	rs := make([]*audit.Report, len(plugins)+len(skills))
	audit.Parallel(len(rs), func(i int) {
		if i < len(plugins) { // these take longest, so they go first
			p := plugins[i]
			rs[i] = audit.AuditPlugin(p.Dir, p.Name, p.Source, "", p.Skills, p.Entry)
			return
		}
		f := skills[i-len(plugins)]
		rs[i] = audit.AuditSkill(f.Dir, f.Source, "")
	})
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
	plugins := discover.FindPlugins(f.Root)
	for _, p := range plugins {
		r := audit.AuditPlugin(p.Dir, p.Name, "pre-install", src, p.Skills, p.Entry)
		if p.Shared { // they share a manifest too, so its name wouldn't tell them apart
			r.Name = p.Name
		}
		if rel, _ := filepath.Rel(f.Root, p.Dir); rel != "." {
			r.Origin = src + " :: " + filepath.ToSlash(rel)
		}
		rs = append(rs, r)
	}
	if len(rs) == 0 {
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
