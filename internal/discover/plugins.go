package discover

import (
	"encoding/json"
	"fmt"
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
	Shared bool           // other plugins of the marketplace use the same folder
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

// marketplaceEntries keeps the order of the file, and names that are used twice.
func marketplaceEntries(dir string) []map[string]any {
	var out []map[string]any
	items, _ := readObject(filepath.Join(dir, ".claude-plugin", "marketplace.json"))["plugins"].([]any)
	for _, x := range items {
		if m, ok := x.(map[string]any); ok {
			if _, ok := m["name"].(string); ok {
				out = append(out, m)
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
		if key += "|" + r.name + "@" + r.market; err != nil || seen[key] {
			continue
		}
		seen[key] = true
		p := Plugin{Name: r.name, Source: "plugin:" + r.name, Dir: r.dir}
		if r.market != "" {
			for _, e := range marketplaceEntries(filepath.Join(home, "plugins", "marketplaces", r.market)) {
				if e["name"] == r.name {
					p.Entry = e
				}
			}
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
	var out []Plugin
	inDir, used := map[string]int{}, map[string]int{}
	add := func(name, dir string, entry map[string]any) {
		inDir[dir]++
		if used[dir+"|"+name]++; used[dir+"|"+name] > 1 {
			name += fmt.Sprintf(" (%d)", used[dir+"|"+name])
		}
		out = append(out, Plugin{Name: name, Source: "pre-install", Dir: dir, Entry: entry})
	}
	for _, e := range marketplaceEntries(root) {
		if src, ok := e["source"].(string); ok {
			dir := filepath.Join(root, filepath.FromSlash(src))
			if rel, err := filepath.Rel(root, dir); err == nil && !strings.HasPrefix(rel, "..") {
				if st, err := os.Lstat(dir); err == nil && st.IsDir() {
					add(e["name"].(string), dir, e)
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
			if st, err := os.Lstat(filepath.Join(p, filepath.FromSlash(f))); err == nil && !st.IsDir() && inDir[p] == 0 {
				add(filepath.Base(p), p, nil)
			}
		}
		return nil
	})
	for i := range out {
		p := &out[i]
		p.Shared = inDir[p.Dir] > 1
		for _, loc := range pluginSkillLocations(pluginRoot{p.Name, "", p.Dir}) {
			p.Skills = append(p.Skills, SkillDirs(loc)...) // the same as once it's installed
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	return out
}
