package discover

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Plugin is one installed plugin, or one found in a folder.
type Plugin struct {
	Name   string
	Source string
	Dir    string
	Skills []string       // skill folders inside it that get their own report
	Entry  map[string]any // its record in a marketplace, which can add components
}

func readObject(p string) map[string]any {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func marketplaceEntries(dir string) map[string]map[string]any {
	out := map[string]map[string]any{}
	items, _ := readObject(filepath.Join(dir, ".claude-plugin", "marketplace.json"))["plugins"].([]any)
	for _, x := range items {
		if m, ok := x.(map[string]any); ok {
			if n, ok := m["name"].(string); ok {
				out[n] = m
			}
		}
	}
	return out
}

// Plugins lists every installed plugin once.
func Plugins() []Plugin {
	home := ClaudeHome()
	seen := map[string]bool{}
	var out []Plugin
	for _, r := range pluginRoots(home) {
		key, err := filepath.EvalSymlinks(r.dir)
		if err != nil || seen[key] {
			continue
		}
		seen[key] = true
		p := Plugin{Name: r.name, Source: "plugin:" + r.name, Dir: r.dir}
		if r.market != "" {
			p.Entry = marketplaceEntries(filepath.Join(home, "plugins", "marketplaces", r.market))[r.name]
		}
		for _, loc := range pluginSkillLocations(r) {
			p.Skills = append(p.Skills, SkillDirs(loc)...)
		}
		out = append(out, p)
	}
	return out
}

// pluginSkillLocations is skills/ plus the folders its manifest adds.
func pluginSkillLocations(r pluginRoot) []Location {
	source := "plugin:" + r.name
	locs := []Location{{source, filepath.Join(r.dir, "skills")}}
	var more []string
	switch v := readObject(filepath.Join(r.dir, ".claude-plugin", "plugin.json"))["skills"].(type) {
	case string:
		more = []string{v}
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				more = append(more, s)
			}
		}
	case nil:
		if isSkill(r.dir) { // a single skill at the top of the plugin
			more = []string{"."}
		}
	}
	for _, m := range more {
		p := filepath.Join(r.dir, filepath.FromSlash(m))
		if rel, err := filepath.Rel(r.dir, p); err == nil && !strings.HasPrefix(rel, "..") && p != locs[0].Path {
			locs = append(locs, Location{source, p})
		}
	}
	return locs
}

// FindPlugins lists the plugins in a folder that isn't installed: a plugin, or a marketplace of them.
func FindPlugins(root string) []Plugin {
	entries := map[string]map[string]any{}
	names := map[string]string{}
	for n, e := range marketplaceEntries(root) {
		if src, ok := e["source"].(string); ok {
			dir := filepath.Join(root, filepath.FromSlash(src))
			if rel, err := filepath.Rel(root, dir); err == nil && !strings.HasPrefix(rel, "..") {
				if st, err := os.Lstat(dir); err == nil && st.IsDir() {
					entries[dir], names[dir] = e, n
				}
			}
		}
	}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if n := d.Name(); n == ".git" || n == "node_modules" || n == "__pycache__" {
			return filepath.SkipDir
		}
		for _, f := range []string{".claude-plugin/plugin.json", "hooks/hooks.json"} {
			if st, err := os.Lstat(filepath.Join(p, filepath.FromSlash(f))); err == nil && !st.IsDir() && names[p] == "" {
				names[p] = filepath.Base(p)
			}
		}
		return nil
	})
	var out []Plugin
	for dir, n := range names {
		p := Plugin{Name: n, Source: "pre-install", Dir: dir, Entry: entries[dir]}
		for _, loc := range pluginSkillLocations(pluginRoot{n, "", dir}) {
			p.Skills = append(p.Skills, SkillDirs(loc)...) // the same as once it's installed
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	return out
}
