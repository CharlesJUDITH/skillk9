// Package discover finds installed skills in the places Claude Code loads them from.
//
//	personal     ~/.claude/skills/<name>/SKILL.md   (or $CLAUDE_CONFIG_DIR/skills)
//	synced       ~/.claude/skills/synced/<account>/<name>/  (claude.ai downloads)
//	project      <dir>/.claude/skills/<name>/       (cwd and each parent up to the repo root)
//	nested       <subdir>/.claude/skills/<name>/    (below the project, with --deep)
//	enterprise   <managed dir>/.claude/skills/<name>/
//	plugin:<x>   <plugin root>/skills/<name>/       (installed plugins under ~/.claude/plugins)
//	extra        any folder passed with --path or SKILLK9_PATHS
package discover

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Location is a folder that holds skill folders (or is one).
type Location struct {
	Source string
	Path   string
}

// Found is one skill folder and where it was found.
type Found struct {
	Source string
	Dir    string
}

// ClaudeHome is $CLAUDE_CONFIG_DIR or ~/.claude.
func ClaudeHome() string {
	if v := os.Getenv("CLAUDE_CONFIG_DIR"); v != "" {
		return v
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".claude")
}

func managedDirs() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"/Library/Application Support/ClaudeCode"}
	case "windows":
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		return []string{filepath.Join(pf, "ClaudeCode")}
	default:
		return []string{"/etc/claude-code"}
	}
}

func projectDirs(start string) []string {
	cur, _ := filepath.Abs(start)
	home, _ := os.UserHomeDir()
	var out []string
	for {
		if cur != home { // ~/.claude/skills is already "personal"
			out = append(out, filepath.Join(cur, ".claude", "skills"))
		}
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return out
}

type pluginRoot struct{ name, market, dir string }

func pluginRoots(home string) []pluginRoot {
	plugins := filepath.Join(home, "plugins")
	var found []pluginRoot
	if b, err := os.ReadFile(filepath.Join(plugins, "installed_plugins.json")); err == nil {
		var doc map[string]any
		if json.Unmarshal(b, &doc) == nil {
			items, ok := doc["plugins"].(map[string]any)
			if !ok {
				items = doc
			}
			keys := make([]string, 0, len(items))
			for k := range items {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				var entries []any
				switch v := items[k].(type) {
				case []any:
					entries = v
				case map[string]any:
					entries = []any{v}
				}
				for _, e := range entries {
					if m, ok := e.(map[string]any); ok {
						if p, ok := m["installPath"].(string); ok && p != "" {
							name, market, _ := strings.Cut(k, "@")
							found = append(found, pluginRoot{name, market, p})
						}
					}
				}
			}
		}
	}
	if len(found) == 0 {
		cache := filepath.Join(plugins, "cache")
		seen := map[string]bool{}
		_ = filepath.WalkDir(cache, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(plugins, p)
			if len(strings.Split(rel, string(os.PathSeparator))) > 6 {
				return filepath.SkipDir
			}
			if dir := filepath.Dir(p); (d.Name() == "skills" || d.Name() == "hooks" || d.Name() == ".claude-plugin") && !seen[dir] {
				if _, err := os.Stat(filepath.Join(p, "marketplace.json")); err == nil {
					if _, err := os.Stat(filepath.Join(p, "plugin.json")); err != nil {
						return nil
					}
				}
				seen[dir] = true
				found = append(found, pluginRoot{filepath.Base(dir), "", dir})
				return filepath.SkipDir
			}
			return nil
		})
	}
	return found
}

// Locations lists every place skills are looked for.
func Locations(cwd string, extra []string, deep, plugins bool) []Location {
	home := ClaudeHome()
	locs := []Location{{"personal", filepath.Join(home, "skills")}, {"synced", filepath.Join(home, "skills", "synced")}}
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	for _, d := range projectDirs(cwd) {
		locs = append(locs, Location{"project", d})
	}
	if deep {
		base, _ := filepath.Abs(cwd)
		_ = filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			if d.Name() == "skills" && filepath.Base(filepath.Dir(p)) == ".claude" && filepath.Dir(filepath.Dir(p)) != base {
				locs = append(locs, Location{"nested", p})
				return filepath.SkipDir
			}
			return nil
		})
	}
	for _, m := range managedDirs() {
		locs = append(locs, Location{"enterprise", filepath.Join(m, ".claude", "skills")})
	}
	if plugins {
		for _, pr := range pluginRoots(home) {
			locs = append(locs, pluginSkillLocations(pr)...)
		}
	}
	all := append([]string{}, extra...)
	for _, p := range filepath.SplitList(os.Getenv("SKILLK9_PATHS")) {
		if p != "" {
			all = append(all, p)
		}
	}
	for _, e := range all {
		if strings.HasPrefix(e, "~") {
			h, _ := os.UserHomeDir()
			e = filepath.Join(h, e[1:])
		}
		locs = append(locs, Location{"extra", e})
	}
	return locs
}

func isSkill(dir string) bool {
	for _, n := range []string{"SKILL.md", "skill.md"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			return true
		}
	}
	return false
}

// SkillDirs lists the skill folders inside a location.
func SkillDirs(loc Location) []string {
	info, err := os.Stat(loc.Path)
	if err != nil || !info.IsDir() {
		return nil
	}
	if isSkill(loc.Path) {
		return []string{loc.Path}
	}
	entries, _ := os.ReadDir(loc.Path)
	var out []string
	for _, e := range entries {
		name := e.Name()
		child := filepath.Join(loc.Path, name)
		if strings.HasPrefix(name, ".") || (loc.Source == "personal" && name == "synced") {
			continue
		}
		st, err := os.Stat(child)
		if err != nil || !st.IsDir() {
			continue
		}
		switch {
		case isSkill(child) || e.Type()&fs.ModeSymlink != 0:
			out = append(out, child)
		case loc.Source == "synced":
			// claude.ai downloads land in synced/<account bucket>/<skill>/
			sub, _ := os.ReadDir(child)
			for _, s := range sub {
				p := filepath.Join(child, s.Name())
				if s.IsDir() && !strings.HasPrefix(s.Name(), ".") && isSkill(p) {
					out = append(out, p)
				}
			}
		case loc.Source == "extra":
			out = append(out, SkillDirs(Location{"extra", child})...)
		}
	}
	return out
}

// Discover lists every installed skill once.
func Discover(cwd string, extra []string, deep, plugins bool) []Found {
	seen := map[string]bool{}
	var out []Found
	for _, loc := range Locations(cwd, extra, deep, plugins) {
		for _, d := range SkillDirs(loc) {
			key, err := filepath.EvalSymlinks(d)
			if err != nil {
				key = d
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, Found{loc.Source, d})
		}
	}
	return out
}
