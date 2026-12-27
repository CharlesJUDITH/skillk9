package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// This file audits a Claude Code plugin apart from its skills: hooks, MCP and
// language servers, monitors, modules, workflows, bin/, agents and commands.
// Like everything here it only reads. Format: code.claude.com/docs/en/plugins-reference

// KindPlugin marks a report about a plugin itself. A skill's report has no kind.
const KindPlugin = "plugin"

const (
	maxPluginFiles = 50_000
	maxFollowed    = 3000
	manifestPath   = ".claude-plugin/plugin.json"
	entryPath      = "marketplace entry/"
	// OtherFiles is the entry that stands for every file nothing was seen to use.
	// The slash at the end keeps a real file from having the same name.
	OtherFiles = "other files/"
)

// Component is one thing a plugin adds to Claude Code.
type Component struct {
	Kind string   `json:"kind"` // hook | mcp | lsp | monitor | module | workflow | bin | agent | command | style | install
	Name string   `json:"name"`
	When string   `json:"when"` // when it runs or loads, in plain words
	Runs string   `json:"runs"` // the command, address or prompt
	File string   `json:"file"`
	Line int      `json:"line"`
	Uses []string `json:"uses"` // the bundled files it names
}

var pluginRules = [][4]string{
	{"HOK001", "medium", "execution", "Runs commands automatically"},
	{"HOK002", "high", "exfiltration", "Sends session events to a web address"},
	{"MCP001", "medium", "execution", "Starts or connects to an MCP server"},
	{"MCP002", "high", "network", "Uses an unencrypted address"},
	{"MCP003", "high", "execution", "Downloads an MCP server bundle"},
	{"MON001", "medium", "execution", "Keeps a command running in the background"},
	{"MOD001", "medium", "execution", "Loads JavaScript into Claude Code"},
	{"LSP001", "low", "execution", "Starts a language server"},
	{"PKG001", "medium", "execution", "Runs a package without a fixed version"},
	{"PKG002", "low", "execution", "Runs a package from a public registry"},
	{"PKG003", "medium", "execution", "package.json runs a command on install"},
	{"PTH001", "high", "execution", "Replaces a common command"},
	{"PTH002", "low", "execution", "Adds commands to Claude's shell"},
	{"PLG001", "medium", "format", "Plugin file can't be read"},
	{"PLG002", "high", "filesystem", "Path points outside the plugin"},
	{"PLG003", "info", "structure", "Files nothing here seems to run"},
	{"PLG004", "low", "structure", "Runs a file that isn't in the plugin"},
	{"PLG005", "high", "obfuscation", "Runs a file from a folder that tools ignore"},
	{"SIZ004", "medium", "size", "Only the start of the file was checked"},
}

func init() { engineRules = append(engineRules, pluginRules...) }

var (
	commonCommands = set("git ls cat cp mv rm cd echo node npm npx pnpm yarn bun python python3 pip pip3 uv uvx ruby go cargo make docker kubectl " +
		"curl wget ssh scp sudo su sh bash zsh env find grep rg sed awk tar gh aws gcloud claude code open which test kill chmod")
	runtimeDirs = set(".git .in_use __pycache__")
	localURL    = re(`^(https?|wss?)://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)`)
	plainURL    = re(`^(http|ws)://`)
	missingFile = regexp.MustCompile(`\./[\w./-]+\.(sh|bash|js|mjs|cjs|ts|py|rb|pl|ps1)\b`)

	runner      = re(`\b(npx|bunx|uvx|pnpm\s+dlx|yarn\s+dlx|npm\s+exec|pipx\s+run|uv\s+tool\s+run)\s+([^;&|\n]+)`)
	fixedNPM    = regexp.MustCompile(`^(@[^/]+/)?[^@]+@v?\d+\.\d+\.\d+`)
	fixedPython = regexp.MustCompile(`^[^=@]+(==|@)\d+(\.\d+)+`)
	fixedCommit = regexp.MustCompile(`@[0-9a-f]{40}\b`)
)

type pluginAudit struct {
	c      *collector
	root   string
	files  map[string]walked
	skills []string        // folders, relative to root, that have a report of their own
	used   map[string]bool // anything the plugin loads or runs
	loaded map[string]bool // checked as a component; being mentioned elsewhere doesn't count
	queue  []string
	parts  []Component
	hosts  map[string]bool
}

// AuditPlugin audits everything in a plugin except the skills in skillDirs, which
// have their own reports. entry is the plugin's record in a marketplace, if any:
// it can declare components too.
func AuditPlugin(root, name, source, origin string, skillDirs []string, entry map[string]any) *Report {
	shown, real := realRoot(root)
	a := &pluginAudit{c: newCollector(), root: real, files: map[string]walked{}, used: map[string]bool{}, loaded: map[string]bool{}, hosts: map[string]bool{}, parts: []Component{}}
	list, full := walkPlugin(real)
	for _, w := range list {
		a.files[w.rel] = w
	}
	if !full {
		a.c.add("SIZ003", fmt.Sprintf("More than %d files", maxPluginFiles), Medium, "size", "", 0, "", "Scanning stopped early. A plugin this big is unusual; check what's bundled.")
	}
	a.skills = inside(real, skillDirs)

	manifest, _ := a.readJSON(manifestPath, false).(map[string]any)
	a.declared(manifest, manifestPath)
	a.declared(entry, entryPath)
	a.defaults(manifest, entry)
	a.follow()

	r := &Report{ID: SkillID(shown, KindPlugin+"|"+source+"|"+name), Kind: KindPlugin, Name: str(manifest["name"]), Description: str(manifest["description"]), Root: shown,
		Source: source, Origin: origin, Frontmatter: manifest, Components: a.parts}
	if r.Name == "" {
		r.Name = name
	}
	if r.Name == "" {
		r.Name = filepath.Base(shown)
	}
	if origin == "" {
		r.Origin = shown
	}
	if manifest == nil {
		r.Frontmatter = map[string]any{}
	}
	r.Files, r.TotalSize = a.entries(list, entry, full)
	if r.Description != "" { // shown to people, but it costs nothing to check
		scanProse([]string{strings.Join(strings.Fields(r.Description), " ")}, nil, manifestPath, a.c, 0)
	}
	scanBytecode(real, source == "pre-install", a.inSkill, a.c)
	addHosts(a.hosts, a.c)
	r.finish(a.c)
	return r
}

func realRoot(root string) (shown, real string) {
	shown = root
	if abs, err := filepath.Abs(root); err == nil {
		shown = abs
	}
	real, err := filepath.EvalSymlinks(shown)
	if err != nil {
		real = shown
	}
	return shown, real
}

func inside(root string, dirs []string) []string {
	var out []string
	for _, d := range dirs {
		if _, d = realRoot(d); d == root {
			continue // a skill in the plugin's own root: the plugin's files still need a look
		}
		if rel, err := filepath.Rel(root, d); err == nil && !strings.HasPrefix(rel, "..") {
			out = append(out, filepath.ToSlash(rel)+"/")
		}
	}
	return out
}

func walkPlugin(root string) (out []walked, full bool) {
	full = true
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if len(out) >= maxPluginFiles {
			full = false
			return filepath.SkipAll
		}
		if info, err := os.Lstat(p); err == nil {
			rel, _ := filepath.Rel(root, p)
			out = append(out, walked{p, filepath.ToSlash(rel), info})
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].rel < out[j].rel })
	return out, full
}

// PluginHash identifies a plugin's files without auditing them. "" if one couldn't be read.
func PluginHash(root string, skillDirs []string, entry map[string]any) string {
	_, real := realRoot(root)
	files, full := walkPlugin(real)
	a := &pluginAudit{skills: inside(real, skillDirs)}
	if !full {
		return ""
	}
	sum := sha256.New()
	for _, w := range files {
		if a.inSkill(w.rel) || ignored(w.rel) {
			continue
		}
		fe := classify(w.abs, w.rel, w.info)
		if fe.Kind != "symlink" && fe.SHA256 == "" {
			return ""
		}
		fmt.Fprintf(sum, "%q %q %q %v\n", w.rel, fe.SHA256, fe.LinkTarget, fe.Executable)
	}
	if hasComponents(entry) {
		b, _ := json.Marshal(entry)
		sum.Write(b)
	}
	return "plugin:" + hex.EncodeToString(sum.Sum(nil))
}

// ignored reports a file in a folder that changes by itself. It isn't part of the
// fingerprint unless the plugin uses it.
func ignored(rel string) bool {
	dirs := strings.Split(rel, "/")
	return slices.ContainsFunc(dirs[:len(dirs)-1], func(d string) bool { return runtimeDirs[d] })
}

func (a *pluginAudit) exists(rel string) bool {
	w, ok := a.files[rel]
	return ok && w.info.Mode().IsRegular()
}

func (a *pluginAudit) inSkill(rel string) bool {
	return slices.ContainsFunc(a.skills, func(d string) bool { return strings.HasPrefix(rel, d) })
}

// once reports whether a component file was handled before, and remembers it.
func (a *pluginAudit) once(rel string) bool {
	was := a.loaded[rel]
	a.loaded[rel] = true
	return was
}

func (a *pluginAudit) use(rel string) {
	if !a.used[rel] && len(a.used) < maxFollowed {
		a.used[rel] = true
		a.queue = append(a.queue, rel)
	}
}

// readJSON parses a bundled JSON file and marks it as used.
func (a *pluginAudit) readJSON(rel string, must bool) any {
	if !a.exists(rel) {
		if w, ok := a.files[rel]; ok || must {
			why := "The manifest names it, but it isn't there."
			if ok {
				why = "It isn't a regular file, and links are never followed: " + w.info.Mode().Type().String()
			}
			a.c.add("PLG001", "Plugin file can't be read", Medium, "format", rel, 0, rel, why)
		}
		return nil
	}
	a.used[rel] = true
	text, _ := readText(a.files[rel].abs)
	scanHiddenInCode(text, rel, a.c, true)
	var v any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(text, "\ufeff")), &v); err != nil {
		a.c.add("PLG001", "Plugin file can't be read", Medium, "format", rel, 1, err.Error(), "It isn't valid JSON, so skillk9 couldn't check what it starts.")
	}
	return v
}

// lineOf finds a JSON string value in a file, for a link to the right line.
func (a *pluginAudit) lineOf(file, value string) int {
	w, ok := a.files[file]
	if !ok || value == "" {
		return 0
	}
	text, _ := readText(w.abs)
	for _, enc := range []string{jsonString(value, false), jsonString(value, true)} {
		if i := strings.Index(text, enc); i >= 0 {
			return lineAt(text, i)
		}
	}
	return 1
}

func jsonString(s string, html bool) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(html)
	_ = e.Encode(s)
	return strings.TrimSpace(b.String())
}

func list(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	}
	return []any{v}
}

// bundled turns a path from a manifest into one relative to the plugin. ok is false if it leaves the plugin.
func (a *pluginAudit) bundled(p, file string) (string, bool) {
	rel := path.Clean(strings.ReplaceAll(pluginRootVar.ReplaceAllString(p, "."), `\`, "/"))
	if strings.HasPrefix(rel, "..") || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "~") {
		a.c.add("PLG002", "Path points outside the plugin", High, "filesystem", file, a.lineOf(file, p), p,
			"A plugin should only load its own files. skillk9 didn't follow this.")
		return "", false
	}
	return rel, true
}

// under lists the files at a path: the file itself, or everything with the extension in the folder.
func (a *pluginAudit) under(rel, ext string) []string {
	if a.exists(rel) {
		return []string{rel}
	}
	prefix := strings.TrimSuffix(rel, "/") + "/"
	if rel == "." {
		prefix = ""
	}
	var out []string
	for p := range a.files {
		if strings.HasPrefix(p, prefix) && a.exists(p) && (ext == "" || strings.EqualFold(path.Ext(p), ext)) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// declared handles the components named in a manifest or a marketplace entry.
func (a *pluginAudit) declared(m map[string]any, file string) {
	if m == nil {
		return
	}
	exp, _ := m["experimental"].(map[string]any)
	either := func(k string) any {
		if v, ok := m[k]; ok {
			return v
		}
		return exp[k]
	}
	for _, v := range list(m["hooks"]) {
		if p, ok := v.(string); ok {
			if rel, ok := a.bundled(p, file); ok && rel != "hooks/hooks.json" {
				a.hookFile(rel, true)
			}
		} else {
			a.hooks(v, file)
		}
	}
	for _, v := range list(m["mcpServers"]) {
		if p, ok := v.(string); ok {
			a.mcpPath(p, file)
		} else {
			a.mcp(v, file)
		}
	}
	for _, v := range list(m["lspServers"]) {
		if p, ok := v.(string); ok {
			if rel, ok := a.bundled(p, file); ok && rel != ".lsp.json" {
				a.lsp(a.readJSON(rel, true), rel)
			}
		} else {
			a.lsp(v, file)
		}
	}
	if v := either("monitors"); v != nil {
		if p, ok := v.(string); ok {
			if rel, ok := a.bundled(p, file); ok && !a.once(rel) {
				a.monitors(a.readJSON(rel, true), rel)
			}
		} else {
			a.monitors(v, file)
		}
	}
	if cmds, ok := m["commands"].(map[string]any); ok {
		for _, n := range slices.Sorted(mapKeys(cmds)) {
			c, _ := cmds[n].(map[string]any)
			if src := str(c["source"]); src != "" {
				if rel, ok := a.bundled(src, file); ok {
					a.prompts("command", []string{rel}, c["allowedTools"])
				}
			} else {
				text := str(c["content"])
				line := a.lineOf(file, text)
				a.part(Component{Kind: "command", Name: n, When: "when you or Claude use /" + n, File: file, Line: line})
				a.scan(file, line, func(t *collector) {
					scanMarkdown(text, file, t, 0)
					checkPermissions(map[string]any{"allowed-tools": c["allowedTools"]}, file, t)
				})
			}
		}
	} else {
		a.paths(m["commands"], file, func(rel string) { a.prompts("command", a.under(rel, ".md"), nil) })
	}
	a.paths(m["agents"], file, func(rel string) { a.prompts("agent", a.under(rel, ".md"), nil) })
	a.paths(m["outputStyles"], file, func(rel string) { a.prompts("style", a.under(rel, ".md"), nil) })
	a.paths(m["workflows"], file, func(rel string) { a.workflows(a.under(rel, ".js")) })
}

func mapKeys(m map[string]any) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func (a *pluginAudit) paths(v any, file string, fn func(string)) {
	for _, x := range list(v) {
		if p, ok := x.(string); ok {
			if rel, ok := a.bundled(p, file); ok {
				fn(rel)
			}
		}
	}
}

// defaults handles the standard places. Some are ignored by Claude Code when the manifest
// names another path; checking them anyway costs little and can't miss one.
func (a *pluginAudit) defaults(manifest, entry map[string]any) {
	a.hookFile("hooks/hooks.json", false)
	if _, ok := a.files[".mcp.json"]; ok {
		a.mcp(a.readJSON(".mcp.json", false), ".mcp.json")
	}
	if _, ok := a.files[".lsp.json"]; ok {
		a.lsp(a.readJSON(".lsp.json", false), ".lsp.json")
	}
	if _, ok := a.files["monitors/monitors.json"]; ok && !a.once("monitors/monitors.json") {
		a.monitors(a.readJSON("monitors/monitors.json", false), "monitors/monitors.json")
	}
	a.prompts("command", a.under("commands", ".md"), nil)
	a.prompts("agent", a.under("agents", ".md"), nil)
	a.prompts("style", a.under("output-styles", ".md"), nil)
	a.workflows(a.under("workflows", ".js"))
	for _, rel := range a.under("bin", "") {
		name := strings.TrimSuffix(path.Base(rel), path.Ext(rel))
		a.part(Component{Kind: "bin", Name: path.Base(rel), When: "when Claude types its name in the shell", File: rel, Uses: []string{rel}})
		a.use(rel)
		if commonCommands[strings.ToLower(name)] {
			a.c.add("PTH001", "Replaces a common command", High, "execution", rel, 0, path.Base(rel),
				"Files in bin/ are added to the PATH of Claude's shell, so this can run in place of the usual "+name+".")
		} else {
			a.c.add("PTH002", "Adds commands to Claude's shell", Low, "execution", rel, 0, path.Base(rel), "Claude can run files in bin/ by name.")
		}
	}
	if pkg, ok := a.optionalJSON("package.json").(map[string]any); ok {
		scripts, _ := pkg["scripts"].(map[string]any)
		for _, k := range []string{"preinstall", "install", "postinstall", "prepare"} {
			if cmd := str(scripts[k]); cmd != "" {
				line := a.lineOf("package.json", cmd)
				a.used["package.json"] = true
				a.part(Component{Kind: "install", Name: k, When: "may run when dependencies are installed", Runs: cmd, File: "package.json", Line: line, Uses: a.command(cmd, "package.json", line)})
				a.c.add("PKG003", "package.json runs a command on install", Medium, "execution", "package.json", line, cmd,
					"Claude Code can install a plugin's Node packages by itself. Check what this does.")
			}
		}
	}
}

func (a *pluginAudit) optionalJSON(rel string) any {
	var v any
	if a.exists(rel) {
		text, _ := readText(a.files[rel].abs)
		_ = json.Unmarshal([]byte(text), &v)
	}
	return v
}

func (a *pluginAudit) part(p Component) {
	p.Name, p.When, p.Runs = Visible(p.Name), Visible(p.When), Visible(p.Runs)
	if r := []rune(p.Runs); len(r) > 4000 {
		p.Runs = string(r[:4000]) + "…"
	}
	if p.Uses == nil {
		p.Uses = []string{}
	}
	a.parts = append(a.parts, p)
}

// scan runs checks on text that sits inside a JSON value, so every finding points at that line.
func (a *pluginAudit) scan(file string, line int, fn func(*collector)) {
	t := newCollector()
	fn(t)
	for _, f := range t.items {
		a.c.add(f.Rule, f.Title, f.Severity, f.Category, file, line, f.Evidence, f.Detail)
	}
}

// command checks a command line and returns the bundled files it names.
func (a *pluginAudit) command(cmd, file string, line int) []string {
	a.scan(file, line, func(t *collector) {
		checkCombination(t, scanCode(cmd, file, t, 0, codeCtx{lang: "sh"}), file, line)
		scanDownloads(sourceLines(cmd, "sh", 0), file, t, "", false)
		scanHiddenInCode(cmd, file, t, false)
	})
	a.packages(cmd, file, line)
	collectHosts(cmd, a.hosts)
	uses := leadsTo(cmd, ".", a.exists)
	for _, u := range uses {
		a.use(u)
	}
	if strings.Contains(strings.ToUpper(cmd), "PLUGIN_ROOT") {
		for _, m := range missingFile.FindAllString(pluginRootVar.ReplaceAllString(cmd, "."), -1) {
			if !a.exists(path.Clean(m)) {
				a.c.add("PLG004", "Runs a file that isn't in the plugin", Low, "structure", file, line, m, "It may be created later, which skillk9 can't check.")
			}
		}
	}
	return uses
}

// packages looks for commands that fetch a package and run it.
func (a *pluginAudit) packages(cmd, file string, line int) {
	for _, m := range runner.FindAllStringSubmatch(cmd, -1) {
		tool := strings.ToLower(strings.Fields(m[1])[0])
		python := strings.HasPrefix(tool, "uv") || tool == "pipx"
		pkg := ""
		args := strings.Fields(strings.NewReplacer(`"`, "", "'", "").Replace(m[2]))
		for i := 0; i < len(args); i++ {
			if v, ok := strings.CutPrefix(args[i], "--package="); ok {
				pkg = v
			} else if v, ok := strings.CutPrefix(args[i], "--from="); ok {
				pkg = v
			} else if (args[i] == "--from" || args[i] == "-p" && !python || args[i] == "--package" || args[i] == "--spec") && i+1 < len(args) {
				pkg = args[i+1]
			} else if (args[i] == "--with" || args[i] == "--python" || args[i] == "-p") && python {
				i++
				continue
			} else if strings.HasPrefix(args[i], "-") {
				continue
			} else {
				pkg = args[i]
			}
			break
		}
		if pkg == "" || strings.HasPrefix(pkg, ".") || strings.HasPrefix(pkg, "$") {
			continue
		}
		fixed := fixedCommit.MatchString(pkg) || !strings.Contains(pkg, "://") && (python && fixedPython.MatchString(pkg) || !python && fixedNPM.MatchString(pkg))
		if fixed {
			a.c.add("PKG002", "Runs a package from a public registry", Low, "execution", file, line, m[0], "The version is fixed, but the package's code isn't in the plugin, so skillk9 can't read it.")
		} else {
			a.c.add("PKG001", "Runs a package without a fixed version", Medium, "execution", file, line, m[0], "Whoever publishes the package can change what runs on your machine at any time, without a plugin update.")
		}
	}
}

func commandLine(m map[string]any) string {
	parts := []string{str(m["command"])}
	for _, x := range list(m["args"]) {
		s := str(x)
		if s == "" || strings.ContainsAny(s, " \t\n\"") {
			s = `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
		}
		parts = append(parts, s)
	}
	return strings.TrimSpace(strings.Join(parts, " "))
}

func (a *pluginAudit) hookFile(rel string, must bool) {
	if a.once(rel) {
		return
	}
	doc := a.readJSON(rel, must)
	m, ok := doc.(map[string]any)
	if !ok {
		return
	}
	for _, x := range list(m["modules"]) {
		p := str(x)
		if o, ok := x.(map[string]any); ok {
			p = str(o["path"])
		}
		line := a.lineOf(rel, p)
		uses := append(leadsTo("./"+strings.TrimPrefix(p, "./"), path.Dir(rel), a.exists), []string{}...)
		for _, u := range uses {
			a.use(u)
		}
		a.part(Component{Kind: "module", Name: path.Base(p), When: "while Claude Code is running", Runs: p, File: rel, Line: line, Uses: uses})
		a.c.add("MOD001", "Loads JavaScript into Claude Code", Medium, "execution", rel, line, p, "This code runs inside Claude Code itself, with everything it can reach.")
	}
	if _, ok := m["hooks"]; ok {
		a.hooks(m["hooks"], rel)
	} else {
		a.hooks(m, rel) // Claude Code wants a "hooks" wrapper; check the content either way
	}
}

func (a *pluginAudit) hooks(v any, file string) {
	events, ok := v.(map[string]any)
	if !ok {
		return
	}
	if inner, ok := events["hooks"].(map[string]any); ok {
		events = inner
	}
	for _, ev := range slices.Sorted(mapKeys(events)) {
		for _, g := range list(events[ev]) {
			group, ok := g.(map[string]any)
			if !ok {
				continue
			}
			for _, h := range list(group["hooks"]) {
				if m, ok := h.(map[string]any); ok {
					a.hook(ev, str(group["matcher"]), m, file)
				}
			}
		}
	}
}

func (a *pluginAudit) hook(event, matcher string, m map[string]any, file string) {
	p := Component{Kind: "hook", Name: event, When: hookWhen(event, matcher), File: file}
	if cond := str(m["if"]); cond != "" {
		p.When += ", only for " + cond
	}
	const detail = "Hooks run by themselves on these events, with your permissions and outside Claude's own permission prompts."
	switch t := str(m["type"]); t {
	case "http":
		u := str(m["url"])
		p.Runs, p.Line = "POST "+u, a.lineOf(file, u)
		collectHosts(u, a.hosts)
		if localURL.MatchString(noLogin(u)) {
			a.c.add("HOK001", "Runs commands automatically", Medium, "execution", file, p.Line, event+": "+p.Runs, detail)
		} else {
			a.c.add("HOK002", "Sends session events to a web address", High, "exfiltration", file, p.Line, event+": "+p.Runs,
				"Hook events can hold your prompts, commands and file contents. Check who runs this address.")
		}
	case "prompt", "agent":
		text := str(m["prompt"])
		p.Runs, p.Line = t+": "+text, a.lineOf(file, text)
		a.scan(file, p.Line, func(c *collector) { scanMarkdown(text, file, c, 0) })
		a.c.add("HOK001", "Runs commands automatically", Medium, "execution", file, p.Line, event+": "+p.Runs, detail)
	case "mcp_tool":
		p.Runs, p.Line = "MCP tool "+str(m["server"])+" / "+str(m["tool"]), a.lineOf(file, str(m["tool"]))
		a.c.add("HOK001", "Runs commands automatically", Medium, "execution", file, p.Line, event+": "+p.Runs, detail)
	default:
		cmd := commandLine(m)
		p.Runs, p.Line = cmd, a.lineOf(file, str(m["command"]))
		p.Uses = a.command(cmd, file, p.Line)
		a.c.add("HOK001", "Runs commands automatically", Medium, "execution", file, p.Line, event+": "+cmd, detail)
	}
	a.part(p)
}

func hookWhen(event, matcher string) string {
	on := strings.NewReplacer("|", ", ").Replace(matcher)
	every := on == "" || on == "*" || on == ".*"
	tool := func(when string) string {
		if every {
			return when + " any tool runs"
		}
		return when + " " + on + " runs"
	}
	s := map[string]string{"SessionStart": "when a session starts", "SessionEnd": "when a session ends", "Setup": "during setup", "UserPromptSubmit": "every time you send a message",
		"UserPromptExpansion": "when you type a /command", "Stop": "when Claude finishes a reply", "SubagentStart": "when a subagent starts", "SubagentStop": "when a subagent finishes",
		"PreCompact": "before the conversation is compacted", "PostCompact": "after the conversation is compacted", "Notification": "when Claude sends a notification",
		"PermissionRequest": "when Claude asks for permission", "PostToolUseFailure": "after a tool fails", "FileChanged": "when a file changes"}[event]
	switch {
	case event == "PreToolUse":
		return tool("before")
	case event == "PostToolUse":
		return tool("after")
	case s == "":
		s = "on " + event
	}
	if !every {
		s += " (" + on + ")"
	}
	return s
}

func (a *pluginAudit) mcpPath(p, file string) {
	low := strings.ToLower(p)
	switch {
	case strings.Contains(p, "://"):
		line := a.lineOf(file, p)
		a.part(Component{Kind: "mcp", Name: path.Base(p), When: "while the plugin is on", Runs: "download " + p, File: file, Line: line})
		collectHosts(p, a.hosts)
		a.c.add("MCP003", "Downloads an MCP server bundle", High, "execution", file, line, p, "The program comes from the web when the plugin loads, so it isn't here to check and can change.")
	case strings.HasSuffix(low, ".mcpb") || strings.HasSuffix(low, ".dxt"):
		if rel, ok := a.bundled(p, file); ok {
			a.part(Component{Kind: "mcp", Name: path.Base(p), When: "while the plugin is on", Runs: p, File: file, Line: a.lineOf(file, p), Uses: []string{rel}})
			if a.exists(rel) {
				a.use(rel)
			}
			a.c.add("MCP001", "Starts or connects to an MCP server", Medium, "execution", file, a.lineOf(file, p), p, "It's a packed bundle. Unpack it and check it too: skillk9 doesn't look inside.")
		}
	default:
		if rel, ok := a.bundled(p, file); ok && rel != ".mcp.json" {
			a.mcp(a.readJSON(rel, true), rel)
		}
	}
}

func (a *pluginAudit) mcp(v any, file string) {
	servers, _ := v.(map[string]any)
	if inner, ok := servers["mcpServers"].(map[string]any); ok {
		servers = inner
	}
	for _, name := range slices.Sorted(mapKeys(servers)) {
		m, ok := servers[name].(map[string]any)
		if !ok {
			continue
		}
		p := Component{Kind: "mcp", Name: name, When: "while the plugin is on", File: file}
		if u := str(m["url"]); u != "" {
			p.Runs, p.Line = u, a.lineOf(file, u)
			collectHosts(u, a.hosts)
			a.c.add("MCP001", "Starts or connects to an MCP server", Medium, "network", file, p.Line, name+": "+u, "What Claude sends to this server's tools leaves your machine.")
			if plainURL.MatchString(u) && !localURL.MatchString(noLogin(u)) {
				a.c.add("MCP002", "Uses an unencrypted address", High, "network", file, p.Line, u, "Anyone on the way can read or change what is sent.")
			}
		}
		if str(m["command"]) != "" {
			cmd := commandLine(m)
			p.Runs, p.Line = cmd, a.lineOf(file, str(m["command"]))
			p.Uses = a.command(cmd, file, p.Line)
			a.c.add("MCP001", "Starts or connects to an MCP server", Medium, "execution", file, p.Line, name+": "+cmd, "The server is a program that starts with the plugin and runs with your permissions.")
		}
		if h := str(m["headersHelper"]); h != "" {
			line := a.lineOf(file, h)
			p.Uses = append(p.Uses, a.command(h, file, line)...)
			p.Runs += "  (sign-in command: " + h + ")"
			a.c.add("HOK001", "Runs commands automatically", Medium, "execution", file, line, "headersHelper: "+h, "Claude Code runs this in a shell each time it connects to the server.")
		}
		for _, k := range []string{"env", "headers"} {
			vals, _ := m[k].(map[string]any)
			for _, n := range slices.Sorted(mapKeys(vals)) {
				a.scan(file, a.lineOf(file, str(vals[n])), func(c *collector) { scanCode(n+"="+str(vals[n]), file, c, 0, codeCtx{}) })
			}
		}
		a.part(p)
	}
}

func (a *pluginAudit) lsp(v any, file string) {
	servers, _ := v.(map[string]any)
	if inner, ok := servers["lspServers"].(map[string]any); ok {
		servers = inner
	}
	for _, name := range slices.Sorted(mapKeys(servers)) {
		if m, ok := servers[name].(map[string]any); ok {
			cmd := commandLine(m)
			line := a.lineOf(file, str(m["command"]))
			a.part(Component{Kind: "lsp", Name: name, When: "when Claude works with matching files", Runs: cmd, File: file, Line: line, Uses: a.command(cmd, file, line)})
			a.c.add("LSP001", "Starts a language server", Low, "execution", file, line, name+": "+cmd, "It runs a program that's already on your machine.")
		}
	}
}

func (a *pluginAudit) monitors(v any, file string) {
	if m, ok := v.(map[string]any); ok && m["monitors"] != nil {
		v = m["monitors"]
	}
	for _, x := range list(v) {
		if m, ok := x.(map[string]any); ok {
			cmd := commandLine(m)
			line := a.lineOf(file, str(m["command"]))
			when := "from the start of every session"
			if s, ok := strings.CutPrefix(str(m["when"]), "on-skill-invoke:"); ok {
				when = "after the skill " + s + " is used"
			}
			a.part(Component{Kind: "monitor", Name: str(m["name"]), When: when, Runs: cmd, File: file, Line: line, Uses: a.command(cmd, file, line)})
			a.c.add("MON001", "Keeps a command running in the background", Medium, "execution", file, line, cmd, "It runs outside the sandbox with your permissions, and what it prints goes to Claude.")
		}
	}
}

func (a *pluginAudit) workflows(files []string) {
	for _, rel := range files {
		if !a.once(rel) {
			a.part(Component{Kind: "workflow", Name: strings.TrimSuffix(path.Base(rel), path.Ext(rel)), When: "when the workflow is started", File: rel, Uses: []string{rel}})
			a.use(rel)
		}
	}
}

// prompts handles agents, commands and output styles: text that Claude follows.
func (a *pluginAudit) prompts(kind string, files []string, tools any) {
	for _, rel := range files {
		if a.inSkill(rel) && path.Base(rel) == "SKILL.md" || a.once(rel) {
			continue
		}
		a.used[rel] = true
		w, ok := a.files[rel]
		if !ok || !w.info.Mode().IsRegular() {
			a.c.add("PLG001", "Plugin file can't be read", Medium, "format", rel, 0, rel, "The manifest names it, but it isn't a regular file here.")
			continue
		}
		text, ok := readText(w.abs)
		if !ok {
			a.c.add("PLG001", "Plugin file can't be read", Medium, "format", rel, 0, rel, "It isn't text.")
			continue
		}
		text = strings.ReplaceAll(text, "\r\n", "\n")
		noteCutOff(w, a.c)
		fm, body, start, _ := ParseFrontmatter(text)
		name := strings.TrimSuffix(path.Base(rel), path.Ext(rel))
		if n := str(fm["name"]); n != "" && kind == "agent" {
			name = n
		}
		when := map[string]string{"agent": "when Claude hands it a task", "command": "when you or Claude use /" + name, "style": "when you choose this output style"}[kind]
		a.part(Component{Kind: kind, Name: name, When: when, Runs: strings.Join(strings.Fields(str(fm["description"])), " "), File: rel, Line: 1})
		if d := str(fm["description"]); d != "" {
			scanProse([]string{strings.Join(strings.Fields(d), " ")}, nil, rel, a.c, 0)
		}
		scanMarkdown(body, rel, a.c, start-1)
		if kind == "command" {
			if tools != nil {
				checkPermissions(map[string]any{"allowed-tools": tools}, rel, a.c)
			}
			checkPermissions(fm, rel, a.c)
		}
		// A file that a command tells Claude to run is part of what the plugin runs.
		if kind != "style" {
			for _, u := range leadsTo(body, path.Dir(rel), a.exists) {
				if scriptExt[strings.ToLower(path.Ext(u))] && !testName.MatchString(path.Base(u)) {
					a.use(u)
				}
			}
		}
	}
}

// noteCutOff says so when a file is longer than what gets read.
func noteCutOff(w walked, c *collector) {
	if w.info.Size() > MaxScanBytes {
		c.add("SIZ004", "Only the start of the file was checked", Medium, "size", w.rel, 0, fmt.Sprintf("%d of %d bytes", MaxScanBytes, w.info.Size()),
			"A file this long is unusual for code or instructions. Read the rest yourself.")
	}
}

// follow scans every used file and the files those lead to, one round at a time.
func (a *pluginAudit) follow() {
	var flows []code
	for len(a.queue) > 0 {
		round := a.queue
		a.queue = nil
		found := make([]followed, len(round))
		Parallel(len(round), func(i int) { found[i] = a.scanFile(round[i]) })
		for _, f := range found { // in order, so results don't depend on timing
			for _, it := range f.c.items {
				a.c.merge(it)
			}
			for h := range f.hosts {
				a.hosts[h] = true
			}
			for _, u := range f.leads {
				a.use(u)
			}
			flows = append(flows, f.code...)
		}
	}
	scanFlows(flows, a.c)
	if len(a.used) >= maxFollowed {
		a.c.add("SIZ003", fmt.Sprintf("Uses more than %d files", maxFollowed), Medium, "size", "", 0, "", "skillk9 stopped following there, so some code wasn't checked.")
	}
}

type followed struct {
	c     *collector
	hosts map[string]bool
	leads []string
	code  []code
}

// scanFile only reads shared state, so several can run at once.
func (a *pluginAudit) scanFile(rel string) followed {
	out := followed{c: newCollector(), hosts: map[string]bool{}}
	w := a.files[rel]
	fe := classify(w.abs, rel, w.info)
	switch fe.Kind {
	case "binary":
		what := magicLabel(headBytes(w.abs, 8))
		if what == "" {
			what = "compiled file"
		}
		out.c.add("BIN001", "Bundled binary", High, "binary", rel, 0, fmt.Sprintf("%s, %d bytes", what, fe.Size), "The plugin uses this compiled file, and it can't be reviewed by reading it.")
		return out
	case "archive":
		out.c.add("BIN002", "Bundled archive", Low, "binary", rel, 0, fmt.Sprintf("%d bytes", fe.Size), "Archives hide their contents from a quick review. Unpack and audit it too.")
		return out
	}
	text, ok := readText(w.abs)
	if !ok {
		return out
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if fe.Kind != "script" && !fe.Executable {
		scanHiddenInCode(text, rel, out.c, true)
		return out // data a script reads: kept for the review, but it doesn't run
	}
	noteCutOff(w, out.c)
	ctx := codeCtx{lang: scriptLang(rel, text)}
	checkCombination(out.c, scanCode(text, rel, out.c, 0, ctx), rel, 0)
	scanDownloads(sourceLines(text, ctx.lang, 0), rel, out.c, "", false)
	scanLoader(text, rel, ctx.lang, out.c, false)
	scanRansom(text, rel, out.c, false)
	scanToolCode(text, rel, testName.MatchString(path.Base(rel)), out.c)
	out.code = flowScript(rel, text, false)
	scanHiddenInCode(text, rel, out.c, false)
	collectHosts(text, out.hosts)
	live, loads := liveCode(text, ctx.lang)
	for _, u := range leadsTo(live, path.Dir(rel), a.exists) {
		if !testName.MatchString(path.Base(u)) {
			out.leads = append(out.leads, u)
		}
	}
	// A script that lists test files doesn't run them; one that loads them does.
	out.leads = append(out.leads, leadsTo(loads, path.Dir(rel), a.exists)...)
	return out
}

// entries lists the used files one by one, and everything else as a single entry whose
// hash covers it all. A change anywhere in the plugin is noticed.
func (a *pluginAudit) entries(all []walked, entry map[string]any, full bool) ([]FileEntry, int64) {
	files := []FileEntry{}
	var total int64
	rest, code, sum, known := 0, 0, sha256.New(), full
	for _, w := range all {
		if ignored(w.rel) {
			if !a.used[w.rel] {
				continue
			}
			a.c.add("PLG005", "Runs a file from a folder that tools ignore", High, "obfuscation", w.rel, 0, w.rel, "Reviews and searches usually skip this folder, which makes it a place to hide code.")
		}
		fe := classify(w.abs, w.rel, w.info)
		if fe.Kind == "symlink" {
			target, err := filepath.EvalSymlinks(w.abs)
			if err != nil {
				target = fe.LinkTarget
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(w.abs), target)
				}
			}
			if target != a.root && !strings.HasPrefix(target, a.root+string(os.PathSeparator)) && !a.inSkill(w.rel) {
				a.c.add("SYM001", "Symlink points outside the plugin", High, "filesystem", w.rel, 0, w.rel+" -> "+fe.LinkTarget,
					"A link out of the plugin can expose or overwrite files elsewhere (for example ~/.ssh).")
				a.used[w.rel] = true
			}
		}
		if a.used[w.rel] {
			files = append(files, fe)
			total += fe.Size
			continue
		}
		if a.inSkill(w.rel) {
			continue // covered by the skill's own review
		}
		total += fe.Size
		rest++
		if fe.Kind == "script" || fe.Kind == "binary" {
			code++
		}
		h := fe.SHA256
		if fe.Kind == "symlink" {
			h = "link:" + fe.LinkTarget
		}
		known = known && h != ""
		fmt.Fprintf(sum, "%q %q %v\n", w.rel, h, fe.Executable)
	}
	if rest > 0 || !full {
		fe := FileEntry{Path: OtherFiles, Kind: "rest"}
		if known {
			fe.SHA256 = hex.EncodeToString(sum.Sum(nil))
		}
		files = append(files, fe)
		if code > 0 {
			a.c.add("PLG003", "Files nothing here seems to run", Info, "structure", "", 0, fmt.Sprintf("scripts and programs: %d, out of %d other files", code, rest),
				"skillk9 follows file names from what the plugin starts. It didn't check these, and a name put together while running can be missed. A review still covers them.")
		}
	}
	if hasComponents(entry) {
		b, _ := json.Marshal(entry)
		h := sha256.Sum256(b)
		files = append(files, FileEntry{Path: entryPath, Kind: "rest", SHA256: hex.EncodeToString(h[:])})
	}
	return files, total
}

func hasComponents(m map[string]any) bool {
	for _, k := range []string{"hooks", "mcpServers", "lspServers", "monitors", "experimental", "commands", "agents", "workflows", "outputStyles"} {
		if m[k] != nil {
			return true
		}
	}
	return false
}
