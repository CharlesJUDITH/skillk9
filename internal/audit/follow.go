package audit

import (
	"path"
	"regexp"
	"strings"
)

// This file works out which bundled files a command or script leads to. It reads
// names out of the text, so a name built at run time can be missed; the plugin
// report counts the files nothing led to.

var (
	pluginRootVar = regexp.MustCompile(`(?i)\$\{?(CLAUDE_)?PLUGIN_ROOT\}?|%CLAUDE_PLUGIN_ROOT%`)
	leadingVar    = regexp.MustCompile(`^(\$\{?\w+\}?|\$\([^)]*\)|%\w+%)/`)
	pathToken     = regexp.MustCompile(`[\w@.+~${}%()-]*(?:[/\\][\w@.+~${}%()-]*)+|[\w@+-]+(?:\.[\w-]+)+`)
	joinedArgs    = regexp.MustCompile(`["'` + "`" + `]\s*,\s*["'` + "`" + `]`)
	pyImport      = regexp.MustCompile(`(?m)^\s*(?:from\s+(\.*[\w.]*)\s+import\s+([\w, ]+)|import\s+([\w., ]+))`)
	pyModule      = regexp.MustCompile(`\bpython[0-9.]*\s+(?:-\w+\s+)*-m\s+([\w.]+)`)
	bareWord      = regexp.MustCompile(`[\w-]+`)
	impliedExts   = []string{"", ".js", ".mjs", ".cjs", ".ts", ".py", ".sh", "/index.js", "/index.mjs", "/index.ts", "/__init__.py", "/__main__.py"}
)

var loadWords = re(`\b(require|import|source|spawn\w*|exec\w*|fork|node|bash|sh|python[0-9.]*|deno|bun|run)\b|^\s*\.\s`)

// liveCode drops comments, and also returns only the lines that load or run something.
func liveCode(text, lang string) (live, loads string) {
	var a, b strings.Builder
	for _, l := range strings.Split(text, "\n") {
		if at := commentStart(l, lang); at >= 0 {
			l = l[:at]
		}
		a.WriteString(l + "\n")
		if loadWords.MatchString(l) {
			b.WriteString(l + "\n")
		}
	}
	return a.String(), b.String()
}

// leadsTo lists the bundled files that text names. dir is the folder of the file
// holding the text. exists says whether a path relative to the plugin is a file.
func leadsTo(text, dir string, exists func(string) bool) []string {
	seen := map[string]bool{}
	var out []string
	try := func(rel string) bool {
		if rel == "" || strings.HasPrefix(rel, "..") || strings.HasPrefix(rel, "/") {
			return false
		}
		for _, ext := range impliedExts {
			if p := path.Clean(rel + ext); exists(p) {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
				return true
			}
		}
		return false
	}
	text = pluginRootVar.ReplaceAllString(text, ".")
	for _, t := range []string{text, joinedArgs.ReplaceAllString(text, "/")} {
		for _, tok := range pathToken.FindAllString(t, -1) {
			tok = strings.TrimRight(strings.ReplaceAll(tok, `\`, "/"), ".()")
			for leadingVar.MatchString(tok) {
				tok = leadingVar.ReplaceAllString(tok, "")
			}
			if strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, "~") {
				tok = strings.TrimLeft(tok, "/~")
			}
			if !try(path.Join(dir, tok)) {
				try(path.Clean(tok))
			}
		}
	}
	for _, m := range pyModule.FindAllStringSubmatch(text, -1) {
		try(strings.ReplaceAll(m[1], ".", "/"))
	}
	if strings.Contains(text, "import") {
		for _, m := range pyImport.FindAllStringSubmatch(text, -1) {
			mods, names := []string{m[1]}, bareWord.FindAllString(m[2], -1)
			if m[3] != "" {
				mods, names = strings.FieldsFunc(m[3], func(r rune) bool { return r == ',' || r == ' ' }), nil
			}
			for _, mod := range mods {
				base := []string{dir, "."}
				if dots := len(mod) - len(strings.TrimLeft(mod, ".")); dots > 0 {
					base = []string{path.Join(dir, strings.Repeat("../", dots-1))}
				}
				rel := strings.ReplaceAll(strings.TrimLeft(mod, "."), ".", "/")
				for _, b := range base {
					if rel != "" {
						try(path.Join(b, rel))
					}
					for _, n := range names {
						try(path.Join(b, rel, n))
					}
				}
			}
		}
	}
	return out
}
