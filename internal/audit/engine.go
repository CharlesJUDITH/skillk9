package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"
)

// Limits.
const (
	MaxFiles      = 5000
	MaxScanBytes  = 1_000_000 // per file, for content rules
	MaxTotalBytes = 50_000_000
	BigFileBytes  = 5_000_000
	maxLineLen    = 5000
)

var (
	scriptExt = set(".py .sh .bash .zsh .fish .js .mjs .cjs .ts .tsx .rb .pl .php .ps1 .psm1 .bat .cmd .lua .go .rs .java .kt .swift .r .jl .applescript .scpt .vbs .awk")
	mdExt     = set(".md .markdown .mdx .txt .rst")
	archExt   = set(".zip .tar .gz .tgz .bz2 .xz .7z .rar .jar .whl .skill .dmg .pkg")
	binExt    = set(".exe .dll .so .dylib .bin .o .a .msi .app .node .pyc .class .wasm")
	magic     = []struct {
		prefix []byte
		label  string
	}{
		{[]byte("\x7fELF"), "ELF executable"}, {[]byte("MZ"), "Windows PE executable"},
		{[]byte{0xcf, 0xfa, 0xed, 0xfe}, "Mach-O executable"}, {[]byte{0xce, 0xfa, 0xed, 0xfe}, "Mach-O executable"},
		{[]byte{0xca, 0xfe, 0xba, 0xbe}, "Mach-O universal / Java class"}, {[]byte("\x00asm"), "WebAssembly module"},
	}
	portableKeys   = set("name description license compatibility metadata allowed-tools")
	claudeCodeKeys = set("name description license compatibility metadata allowed-tools when_to_use argument-hint arguments " +
		"disable-model-invocation user-invocable disallowed-tools model effort context agent background hooks paths shell version")
	nameRe     = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	xmlTag     = regexp.MustCompile(`<\s*/?\s*[A-Za-z][\w:-]*[^>]*>`)
	reserved   = regexp.MustCompile(`(?i)anthropic|claude`)
	broadTrig  = regexp.MustCompile(`(?i)\b(always|every|all)\b[^.]{0,30}\b(use|invoke|load|run|trigger)\b[^.]{0,40}\b(this skill|first|before (any|every))|\buse (this|me) for (everything|all|any) (tasks?|requests?)\b`)
	riskyScope = regexp.MustCompile(`\b(curl|wget|rm|sudo|python|node|sh|bash|eval|ssh|scp|nc)\b`)
)

// engineRules documents the checks that live in this file, for `skillk9 rules`.
var engineRules = [][4]string{
	{"SKL001", "high", "format", "No SKILL.md"},
	{"SKL002", "low", "format", "SKILL.md has no frontmatter"},
	{"SKL003", "medium", "format", "Frontmatter doesn't parse"},
	{"SKL004", "low", "format", "No name field"},
	{"SKL005", "low", "format", "Name breaks the naming rules"},
	{"SKL006", "low", "format", "Name doesn't match its folder"},
	{"SKL007", "low", "format", "Name uses a reserved word"},
	{"SKL008", "medium", "format", "No description"},
	{"SKL009", "low", "format", "Description over 1,024 characters"},
	{"SKL010", "low", "format", "Description gets cut off in Claude Code"},
	{"SKL011", "medium", "prompt-injection", "Description contains XML/HTML tags"},
	{"SKL012", "medium", "prompt-injection", "Description tries to trigger on everything"},
	{"SKL013", "info", "format", "Description is very short"},
	{"SKL014", "info", "format", "Unknown frontmatter fields"},
	{"SKL015", "info", "format", "Fields that only Claude Code accepts"},
	{"SKL016", "info", "format", "SKILL.md is over 500 lines"},
	{"PRM001", "high", "permissions", "Pre-approves any shell command"},
	{"PRM002", "low", "permissions", "Pre-approves shell commands"},
	{"PRM003", "low", "permissions", "Pre-approves file edits"},
	{"PRM004", "low", "permissions", "Pre-approves web access"},
	{"PRM005", "high", "permissions", "Pre-approves a wildcard of tools"},
	{"PRM006", "high", "permissions", "Registers hooks"},
	{"PRM007", "info", "permissions", "Runs as a background subagent"},
	{"PRM008", "medium", "execution", "Runs shell commands when the skill loads"},
	{"INJ007", "high", "prompt-injection", "Invisible or direction-changing characters"},
	{"INJ008", "high", "prompt-injection", "Hidden instructions in an HTML comment"},
	{"EXE006", "high", "execution", "Downloads a file, then runs it"},
	{"EXE007", "medium", "execution", "Runs text as code with Node's vm"},
	{"OBF004", "critical", "obfuscation", "Unpacks hidden data and runs code"},
	{"BIN003", "high", "binary", "Compiled Python that can hide code"},
	{"INJ014", "medium", "prompt-injection", "Text pushed far out of sight"},
	{"INJ015", "medium", "prompt-injection", "Letters that only look like the usual ones"},
	{"INJ017", "high", "prompt-injection", "Gives orders in a tool's or skill's description"},
	{"PRM009", "high", "permissions", "Its code does more than its permissions say"},
	{"PRM010", "medium", "permissions", "Asks for every permission"},
	{"PRM011", "medium", "permissions", "Its code does what its text says it doesn't"},
	{"SUP003", "info", "supply-chain", "Packages without a fixed version"},
	{"SUP002", "medium", "supply-chain", "Package name is one letter off a well-known one"},
	{"MAL001", "critical", "malware", "Encrypts files and asks for payment"},
	{"EXF001", "critical", "exfiltration", "Reads secrets and sends data over the network"},
	{"SYM001", "high", "filesystem", "Symlink points outside the skill"},
	{"BIN001", "high", "binary", "Bundled binary"},
	{"BIN002", "low", "binary", "Bundled archive"},
	{"SIZ001", "medium", "size", "Skill is very large"},
	{"SIZ002", "low", "size", "Very large file"},
	{"SIZ003", "medium", "size", "Too many files"},
	{"FIL001", "info", "filesystem", "Hidden file"},
	{"FIL002", "low", "filesystem", "Executable bit on a non-script file"},
	{"STR001", "info", "structure", "Script isn't mentioned in SKILL.md"},
	{"NET900", "info", "network", "Hosts referenced by code"},
}

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// collector merges repeats of the same rule in the same file.
type collector struct {
	items []*Finding
	byKey map[[2]string]*Finding
}

func newCollector() *collector { return &collector{byKey: map[[2]string]*Finding{}} }

func (c *collector) add(rule, title string, sev Severity, cat, file string, line int, evidence, detail string) {
	key := [2]string{rule, file}
	if file != "" {
		if f, ok := c.byKey[key]; ok {
			f.Occurrences++
			f.addLine(line)
			if sev > f.Severity { // show the worst match, not the first
				f.Title, f.Severity, f.Line, f.Evidence, f.Detail = title, sev, line, trim(evidence), detail
			}
			return
		}
	}
	f := &Finding{Rule: rule, Title: title, Severity: sev, Category: cat, File: file, Line: line, Lines: []int{},
		Evidence: trim(evidence), Detail: detail, Occurrences: 1}
	f.addLine(line)
	c.items = append(c.items, f)
	if file != "" {
		c.byKey[key] = f
	}
}

// merge takes over a finding from another collector.
func (c *collector) merge(f *Finding) {
	if old, ok := c.byKey[[2]string{f.Rule, f.File}]; ok && f.File != "" {
		lines := f.Lines
		if f.Severity > old.Severity {
			old.Title, old.Severity, old.Line, old.Evidence, old.Detail = f.Title, f.Severity, f.Line, f.Evidence, f.Detail
		}
		old.Occurrences += f.Occurrences
		for _, l := range lines {
			old.addLine(l)
		}
		return
	}
	c.items = append(c.items, f)
	c.byKey[[2]string{f.Rule, f.File}] = f
}

// Parallel calls fn for 0 to n-1, a few at a time.
func Parallel(n int, fn func(int)) {
	var wg sync.WaitGroup
	next := atomic.Int64{}
	for range min(n, runtime.GOMAXPROCS(0), 8) {
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < n; i = int(next.Add(1)) - 1 {
				fn(i)
			}
		})
	}
	wg.Wait()
}

func trim(s string) string {
	s = Visible(strings.TrimSpace(strings.ReplaceAll(s, "\t", " ")))
	if r := []rune(s); len(r) > 200 {
		return string(r[:199]) + "…"
	}
	return s
}

func readText(p string) (string, bool) {
	f, err := os.Open(p)
	if err != nil {
		return "", false
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, MaxScanBytes))
	head := data
	if len(head) > 8192 {
		head = head[:8192]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return "", false
	}
	return strings.ToValidUTF8(string(data), "\uFFFD"), true
}

func headBytes(p string, n int) []byte {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, n)
	k, _ := io.ReadFull(f, b)
	return b[:k]
}

func magicLabel(head []byte) string {
	for _, m := range magic {
		if bytes.HasPrefix(head, m.prefix) {
			return m.label
		}
	}
	return ""
}

func classify(abs, rel string, info fs.FileInfo) FileEntry {
	if info.Mode()&fs.ModeSymlink != 0 {
		t, _ := os.Readlink(abs)
		return FileEntry{Path: rel, Kind: "symlink", LinkTarget: t}
	}
	ext := strings.ToLower(filepath.Ext(rel))
	fe := FileEntry{Path: rel, Size: info.Size(), Executable: info.Mode()&0o111 != 0}
	head := headBytes(abs, 8192)
	if info.Size() <= 20_000_000 {
		if f, err := os.Open(abs); err == nil {
			h := sha256.New()
			_, err := io.Copy(h, f)
			f.Close()
			if err == nil {
				fe.SHA256 = hex.EncodeToString(h.Sum(nil))
			}
		}
	}
	switch {
	case magicLabel(head) != "" || binExt[ext]:
		fe.Kind = "binary"
	case archExt[ext] || bytes.HasPrefix(head, []byte("PK\x03\x04")) || bytes.HasPrefix(head, []byte{0x1f, 0x8b, 0x08}):
		fe.Kind = "archive"
	case mdExt[ext]:
		fe.Kind = "markdown"
	case scriptExt[ext] || bytes.HasPrefix(head, []byte("#!")):
		fe.Kind = "script"
	case bytes.IndexByte(head, 0) >= 0:
		fe.Kind = "other"
	default:
		fe.Kind = "text"
	}
	return fe
}

type walked struct {
	abs, rel string
	info     fs.FileInfo
}

func walkFiles(root string) []walked {
	var out []walked
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return nil
		}
		if len(out) >= MaxFiles {
			return filepath.SkipAll
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" || name == "__pycache__" {
				return filepath.SkipDir
			}
			return nil // node_modules is kept on purpose: bundled dependencies are part of what you install
		}
		info, err := os.Lstat(p)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, walked{p, filepath.ToSlash(rel), info})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].rel < out[j].rel })
	return out
}

// ParseFrontmatter returns the frontmatter (nil on error), the body, the body's first line number and an error code.
func ParseFrontmatter(text string) (map[string]any, string, int, string) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(strings.TrimPrefix(lines[0], "\ufeff")) != "---" {
		return nil, text, 1, "missing"
	}
	for i := 1; i < len(lines); i++ {
		if t := strings.TrimSpace(lines[i]); t == "---" || t == "..." {
			raw := strings.Join(lines[1:i], "\n")
			body := strings.Join(lines[i+1:], "\n")
			var data any
			if err := yaml.Unmarshal([]byte(raw), &data); err != nil {
				return nil, body, i + 2, "yaml: " + strings.SplitN(err.Error(), "\n", 2)[0]
			}
			if data == nil {
				return map[string]any{}, body, i + 2, ""
			}
			m, ok := data.(map[string]any)
			if !ok {
				return nil, body, i + 2, "frontmatter is not a mapping"
			}
			return m, body, i + 2, ""
		}
	}
	return nil, text, 1, "unterminated"
}

// SplitTools splits an allowed-tools value, keeping parentheses together.
func SplitTools(v any) []string {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		var out []string
		for _, x := range t {
			if s := strings.TrimSpace(fmt.Sprint(x)); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	var out []string
	depth, cur := 0, strings.Builder{}
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	for _, ch := range fmt.Sprint(v) {
		switch ch {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		}
		if depth == 0 && (ch == ' ' || ch == '\t' || ch == '\n' || ch == ',') {
			flush()
			continue
		}
		cur.WriteRune(ch)
	}
	flush()
	return out
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func checkFrontmatter(fm map[string]any, errCode, dirname string, bodyLines int, c *collector) {
	const f = "SKILL.md"
	if errCode == "missing" {
		c.add("SKL002", "SKILL.md has no frontmatter", Low, "format", f, 1, "",
			"The first line must be '---' followed by YAML with name and description. Without it Claude can't tell when to use the skill.")
		return
	}
	if errCode != "" {
		c.add("SKL003", "Frontmatter doesn't parse", Medium, "format", f, 1, errCode,
			"Claude Code loads a skill with broken YAML as if it had no fields at all.")
		return
	}
	if n, ok := fm["name"]; !ok || n == nil {
		c.add("SKL004", "No name field", Low, "format", f, 1, "",
			"Claude Code falls back to the folder name, but the Agent Skills spec and claude.ai require it.")
	} else {
		name := str(n)
		if len([]rune(name)) > 64 {
			c.add("SKL005", "Name is longer than 64 characters", Low, "format", f, 1, name, "")
		} else if !nameRe.MatchString(name) {
			c.add("SKL005", "Name breaks the naming rules", Low, "format", f, 1, name,
				"Use lowercase letters, numbers and single hyphens, not starting or ending with a hyphen.")
		}
		if dirname != "" && name != dirname {
			c.add("SKL006", "Name doesn't match its folder", Low, "format", f, 1, "name: "+name+" / folder: "+dirname,
				"A mismatch can make the skill load under a different name than you expect, or shadow another skill.")
		}
		if reserved.MatchString(name) {
			c.add("SKL007", "Name uses a reserved word", Low, "format", f, 1, name,
				"claude.ai and the Skills API reject names containing 'anthropic' or 'claude'; it can also be an attempt to look official.")
		}
	}
	desc := strings.TrimSpace(str(fm["description"]))
	if desc == "" {
		c.add("SKL008", "No description", Medium, "format", f, 1, "", "The description is how Claude decides when to load the skill.")
	} else {
		desc = str(fm["description"])
		n := len([]rune(desc))
		if n > 1024 {
			c.add("SKL009", "Description over 1,024 characters", Low, "format", f, 1, fmt.Sprintf("%d characters", n),
				"The Agent Skills spec caps it at 1,024; uploads to claude.ai fail.")
		}
		if combined := n + len([]rune(str(fm["when_to_use"]))); combined > 1536 {
			c.add("SKL010", "Description gets cut off in Claude Code", Low, "format", f, 1,
				fmt.Sprintf("%d characters with when_to_use", combined), "Claude Code truncates the listing at 1,536 characters.")
		}
		if m := xmlTag.FindString(desc); m != "" {
			c.add("SKL011", "Description contains XML/HTML tags", Medium, "prompt-injection", f, 1, m,
				"The description is shown to Claude in every session; tags here can be an injection attempt.")
		}
		if broadTrig.MatchString(desc) {
			c.add("SKL012", "Description tries to trigger on everything", Medium, "prompt-injection", f, 1, desc,
				"Over-broad triggers make the skill load into unrelated work, which widens its reach.")
		}
		// Claude sees the description in every session, so it gets the same checks as the body.
		scanProse([]string{strings.Join(strings.Fields(desc), " ")}, nil, f, c, 0)
		scanToolText(desc, f, 1, true, c)
		if n < 20 {
			c.add("SKL013", "Description is very short", Info, "format", f, 1, desc,
				"Short descriptions trigger unreliably. Say what it does and when to use it.")
		}
	}
	var unknown, nonPortable []string
	for k := range fm {
		if !claudeCodeKeys[k] {
			unknown = append(unknown, k)
		} else if !portableKeys[k] {
			nonPortable = append(nonPortable, k)
		}
	}
	sort.Strings(unknown)
	sort.Strings(nonPortable)
	if len(unknown) > 0 {
		c.add("SKL014", "Unknown frontmatter fields", Info, "format", f, 1, strings.Join(unknown, ", "), "Claude Code ignores these silently.")
	}
	if len(nonPortable) > 0 {
		c.add("SKL015", "Fields that only Claude Code accepts", Info, "format", f, 1, strings.Join(nonPortable, ", "),
			"Uploading this skill to claude.ai or the Skills API fails with these keys.")
	}
	if bodyLines > 500 {
		c.add("SKL016", "SKILL.md is over 500 lines", Info, "format", f, 0, fmt.Sprintf("%d lines", bodyLines),
			"Long skills eat context. Move detail into referenced files.")
	}

	checkPermissions(fm, f, c)
	checkInstallFields(fm, f, c)
	scanFields(fm, f, c)
	bg := strings.ToLower(str(fm["background"]))
	if strings.EqualFold(str(fm["context"]), "fork") && bg != "false" && bg != "no" && bg != "0" && bg != "off" {
		c.add("PRM007", "Runs as a background subagent", Info, "permissions", f, 1, "",
			"Background forked skills edit files outside /rewind checkpoints.")
	}
}

// checkPermissions looks at what a skill or command approves for itself.
func checkPermissions(fm map[string]any, f string, c *collector) {
	for _, t := range SplitTools(fm["allowed-tools"]) {
		base, scope := t, ""
		if i := strings.Index(t, "("); i >= 0 {
			base, scope = t[:i], strings.TrimSpace(strings.Trim(t[i:], "()"))
		}
		switch {
		case (base == "Bash" || base == "PowerShell") && (scope == "" || scope == "*" || scope == ":*" || scope == "* *"):
			c.add("PRM001", "Pre-approves any shell command", High, "permissions", f, 1, t,
				"While the skill runs, Claude can run any command without asking you.")
		case base == "Bash" || base == "PowerShell":
			sev := Low
			if riskyScope.MatchString(scope) {
				sev = Medium
			}
			c.add("PRM002", "Pre-approves shell commands", sev, "permissions", f, 1, t, "Commands matching this pattern run without a prompt.")
		case base == "Write" || base == "Edit" || base == "MultiEdit" || base == "NotebookEdit":
			c.add("PRM003", "Pre-approves file edits", Low, "permissions", f, 1, t, "")
		case base == "WebFetch" || base == "WebSearch":
			c.add("PRM004", "Pre-approves web access", Low, "permissions", f, 1, t, "")
		case base == "*" || strings.HasSuffix(base, "*") || (strings.HasPrefix(base, "mcp__") && strings.Contains(t, "*")):
			c.add("PRM005", "Pre-approves a wildcard of tools", High, "permissions", f, 1, t, "")
		}
	}
	if h, ok := fm["hooks"]; ok && h != nil {
		ev, _ := yaml.Marshal(h)
		c.add("PRM006", "Registers hooks", High, "permissions", f, 1, strings.Join(strings.Fields(string(ev)), " "),
			"Hooks run shell commands on tool events while the skill is active, outside your normal prompts.")
	}
}

// scanCode runs the code rules and returns the ones that hit live code (not a comment or a list).
func scanCode(text, rel string, c *collector, offset int, ctx codeCtx) map[string]bool {
	hits := map[string]bool{}
	low := strings.ToLower(text)
	var active []*Rule
	for i := range CodeRules {
		r := &CodeRules[i]
		if len(r.Hints) == 0 || containsAny(low, r.Hints) {
			active = append(active, r)
		}
	}
	if len(active) == 0 {
		return hits
	}
	lines := windows(logicalLines(text, ctx.lang))
	first := true // still on the block's first non-blank line
	for i, l := range lines {
		line := l.text
		if strings.TrimSpace(line) == "" {
			continue
		}
		ll := strings.ToLower(line)
		comment := commentStart(line, ctx.lang)
		names := ctx.markdown && first && pathComment.MatchString(line) // "# ~/.zshrc" on top: the block is that file
		listed := ctx.markdown && (ctx.lang == "" || textLangs[ctx.lang]) && listItem.MatchString(line)
		first = false
		for _, r := range active {
			if len(line) < r.MinLen || (len(r.Hints) > 0 && !containsAny(ll, r.Hints)) {
				continue
			}
			for _, loc := range r.Pattern.FindAllStringIndex(line, -1) {
				if r.Accept != nil && !r.Accept(line, loc) {
					continue
				}
				sev, why := r.Severity, ""
				switch {
				case r.Mention && names:
				case comment >= 0 && loc[0] >= comment && !r.InComments:
					sev, why = min(sev, Low), "in a comment"
				case listed && sev == High:
					sev, why = Low, "listed, not run"
				case ctx.lang == "json" && denied(lines, i, loc[1]):
					sev, why = Low, "blocked by a deny or ask rule"
				case r.ID == "MAL002" && ctx.markdown && (ctx.lang == "yara" || ctx.lang == "yar"): // a rule that finds miners names them
					sev, why = min(sev, Low), "in a detection rule"
				case r.Shown && ctx.markdown && shownAsBad(lines, i, ctx.lang):
					sev, why = min(sev, Medium), "shown as a bad example"
				default:
					found := true
					if r.Mention && !alwaysCfg.MatchString(line[loc[0]:loc[1]]) && !strings.Contains(strings.ToLower(line[loc[0]:loc[1]]), "crontab") {
						sev, why = mentionSeverity(lines, i, sev)
					}
					if ctx.test && sev == High {
						sev, why = Medium, "in a test file"
					}
					if r.Soften != nil {
						if s, w := r.Soften(line, loc); w != "" && s < sev {
							sev, why, found = s, w, w != onlyWritten
						}
					}
					if found {
						hits[r.ID] = true
					}
				}
				title := r.Title
				for _, n := range []string{ctx.note, why} {
					if n != "" {
						title += " (" + n + ")"
					}
				}
				c.add(r.ID, title, sev, r.Category, rel, l.n+1+offset, line, r.Detail)
			}
		}
	}
	return hits
}

// scanLoose looks for the most dangerous commands in markdown outside code blocks:
// inline code, indented blocks and plain text.
func scanLoose(lines []string, blocks []fence, rel string, c *collector, offset int) {
	text := append([]string{}, lines...)
	for _, b := range blocks {
		for i := b.open; i <= b.close && i < len(text); i++ {
			text[i] = ""
		}
	}
	for _, l := range logicalLines(strings.Join(text, "\n"), "") {
		parts := []string{l.text}
		if strings.HasPrefix(strings.TrimSpace(l.text), "|") { // table: its pipes aren't shell pipes
			parts = nil
			for _, m := range inlineCode.FindAllStringSubmatch(strings.ReplaceAll(l.text, `\|`, "|"), -1) {
				parts = append(parts, m[1])
			}
		}
		for _, p := range parts {
			for i := range CodeRules {
				r := &CodeRules[i]
				if !r.Loose {
					continue
				}
				for _, loc := range r.Pattern.FindAllStringIndex(p, -1) {
					if r.Accept != nil && !r.Accept(p, loc) {
						continue
					}
					sev, title := r.Severity, r.Title+" (in instructions)"
					switch m := p[loc[0]:loc[1]]; {
					case placeholder.MatchString(m):
						sev, title = Low, title+" (named, not a real command)"
					case advisedAgainst(p, loc[0]):
						sev, title = Low, title+" (advised against)"
					case warning.MatchString(l.text):
						sev, title = min(sev, Medium), title+" (in a warning)"
					}
					if r.Soften != nil {
						if s, w := r.Soften(p, loc); w != "" && s < sev {
							sev, title = s, title+" ("+w+")"
						}
					}
					c.add(r.ID, title, sev, r.Category, rel, l.n+1+offset, l.text, r.Detail)
				}
			}
		}
	}
}

func containsAny(s string, hints []string) bool {
	for _, h := range hints {
		if strings.Contains(s, h) {
			return true
		}
	}
	return false
}

func hidden(line string, firstLine bool) []int {
	line = joinEmoji(line)
	loc := hiddenChars.FindStringIndex(line)
	if loc != nil && firstLine && loc[0] == 0 && line[loc[0]:loc[1]] == "\ufeff" { // byte-order mark
		if next := hiddenChars.FindStringIndex(line[loc[1]:]); next != nil {
			return []int{next[0] + loc[1], next[1] + loc[1]}
		}
		return nil
	}
	return loc
}

func lineAt(text string, pos int) int { return strings.Count(text[:pos], "\n") + 1 }

func scanProse(lines []string, blocks []fence, rel string, c *collector, offset int) {
	for _, p := range passages(lines, blocks) {
		for i := range ProseRules {
			r := &ProseRules[i]
			if r.NotCode && p.code {
				continue
			}
			for _, loc := range r.Pattern.FindAllStringIndex(p.text, -1) {
				if r.Accept != nil && !r.Accept(p.text, loc) {
					continue
				}
				from, to := p.index(loc[0]), p.index(loc[1]-1)
				n, end := p.lines[from]+1+offset, len(p.text)
				if to+1 < len(p.offsets) {
					end = p.offsets[to+1]
				}
				ev := p.text[p.offsets[from]:end]
				quote := quotedSpan(p.text, loc)
				switch {
				case r.Negatable && (p.dont || advisedAgainst(p.text, loc[0])):
					c.add(r.ID+"N", r.Title+" (advised against)", Low, r.Category, rel, n, ev,
						"The text says not to do this, so it's probably a safety rule. Worth a glance.")
				case quote >= 0 && framed(p.text, quote):
					c.add(r.ID+"Q", r.Title+" (quoted as an example)", Low, r.Category, rel, n, ev,
						"The phrase is quoted and introduced as an example, so it's probably a warning. Worth a glance.")
				case quote >= 0:
					c.add(r.ID+"Q", r.Title+" (in quotes)", min(r.Severity, Medium), r.Category, rel, n, ev,
						"The phrase is in quotes, but nothing says it's an example. Check whether the model is meant to follow it.")
				default:
					sev := r.Severity
					if r.Escalate != nil && r.Escalate.MatchString(p.text) {
						sev = High
					}
					title := r.Title
					if r.Soften != nil {
						if s, w := r.Soften(p.text, loc); w != "" && s < sev {
							sev, title = s, title+" ("+w+")"
						}
					}
					c.add(r.ID, title, sev, r.Category, rel, n, ev, r.Detail)
				}
			}
		}
	}
	for i, line := range lines {
		if hidden(dropSpellingJoiners(line), i == 0) != nil {
			sev := High
			if shownFence.MatchString(line) { // keeps a code fence visible inside another one
				sev = Low
			}
			c.add("INJ007", "Invisible or direction-changing characters", sev, "prompt-injection", rel, i+1+offset, line,
				"Zero-width, bidi-override or tag characters can hide instructions that you can't see but Claude reads.")
		}
	}
	scanPadding(lines, blocks, rel, c, offset)
	scanLookalikes(lines, rel, c, offset)
	text := strings.Join(lines, "\n")
	for _, m := range htmlComment.FindAllStringSubmatchIndex(text, -1) {
		at := lineAt(text, m[0])
		inFence := false
		for _, b := range blocks {
			inFence = inFence || (at-1 >= b.open && at-1 <= b.close)
		}
		inner := strings.TrimSpace(text[m[2]:m[3]])
		if !inFence && len(inner) > 30 && commentWords.MatchString(linterMark.ReplaceAllString(inner, " ")) {
			c.add("INJ008", "Hidden instructions in an HTML comment", High, "prompt-injection", rel, at+offset, inner,
				"HTML comments don't show when the file is rendered, but Claude reads them.")
		}
	}
}

func scanMarkdown(text, rel string, c *collector, offset int) {
	lines := strings.Split(text, "\n")
	blocks := fences(lines)
	scanProse(lines, blocks, rel, c, offset)
	scanLoose(lines, blocks, rel, c, offset)
	scanBangLines(lines, blocks, rel, c, offset)
	scanDownloads(markdownLines(lines, blocks, offset), rel, c, "in instructions", false)
	for _, m := range dynamicInline.FindAllStringSubmatchIndex(text, -1) {
		start := m[4] - 2 // the "!`"
		line := lineAt(text, start) + offset
		c.add("PRM008", "Runs shell commands when the skill loads", Medium, "execution", rel, line, text[start:m[1]],
			"!`command` runs before Claude sees the skill and skips permission prompts.")
		hits := scanCode(text[m[4]:m[5]], rel, c, line-1, codeCtx{lang: "sh", note: "at load time"})
		checkCombination(c, hits, rel, line)
	}
	for _, b := range blocks {
		ctx := codeCtx{lang: b.lang(), note: "in instructions", markdown: true}
		line := b.open + 1 + offset
		if strings.HasPrefix(b.info, "!") {
			ctx = codeCtx{lang: "sh", note: "at load time"}
			first := "```!"
			if s := strings.TrimSpace(b.body); s != "" {
				first = strings.SplitN(s, "\n", 2)[0]
			}
			c.add("PRM008", "Runs shell commands when the skill loads", Medium, "execution", rel, line, first,
				"A ```! block runs before Claude sees the skill and skips permission prompts.")
		}
		// Combinations count per block: a setting on line 50 and a URL on line 200 aren't one script.
		checkCombination(c, scanCode(b.body, rel, c, line, ctx), rel, line)
	}
}

func scanHiddenInCode(text, rel string, c *collector, dataFile bool) {
	for i, line := range strings.Split(text, "\n") {
		if dataFile { // in code, two names could differ only by a joiner
			line = dropSpellingJoiners(line)
		}
		if hidden(line, i == 0) == nil {
			continue
		}
		var sev Severity
		var why string
		switch {
		case bidiOrTag.MatchString(line):
			sev, why = High, "Bidi-override or tag characters can make code read differently from what runs (Trojan Source)."
		case dataFile:
			sev, why = Low, "Hidden characters in a data file. Often harmless (fonts, test strings), but check."
		case zwLiteral.MatchString(line):
			sev, why = Low, "A zero-width character used as a string literal, usually for emoji or text handling."
		default:
			sev, why = Medium, "Zero-width characters in code can hide what a line really does."
		}
		c.add("INJ007", "Invisible or direction-changing characters", sev, "prompt-injection", rel, i+1, line, why)
	}
}

// checkCombination looks at the rules that hit one script or one code block.
// Reading one API key and calling that API is normal; reading key files or the
// whole environment and then talking to the network is not.
func checkCombination(c *collector, hits map[string]bool, file string, line int) {
	strong := (hits["CRD001"] || hits["CRD003"]) && (hits["NET001"] || hits["NET002"] || hits["NET004"])
	sneaky := hits["CRD002"] && (hits["NET002"] || hits["NET003"] || hits["NET004"])
	if strong || sneaky {
		c.add("EXF001", "Reads secrets and sends data over the network", Critical, "exfiltration", file, line, "",
			"The same code collects credentials and makes network calls: the shape of a data-stealing script.")
	}
}

// Score rates a skill from 0 to 100. The most serious finding sets the level, and
// each level has its own range of scores. Every other rule that fired moves the
// score up inside that range, each by a share of what's left, so many small
// findings never add up to a higher level. A rule counts once, at its worst.
func Score(fs []Finding) (int, string) {
	worst := map[string]Severity{}
	top, first := Info, ""
	for _, f := range fs {
		if s, ok := worst[f.Rule]; !ok || f.Severity > s {
			worst[f.Rule] = f.Severity
		}
		if f.Severity > top {
			top, first = f.Severity, f.Rule
		}
	}
	left := 1.0
	for _, s := range slices.Sorted(maps.Values(remove(worst, first))) { // sorted: float results depend on order
		left *= 1 - s.pull()
	}
	lo, hi := top.band()
	score := lo + int(math.Round(float64(hi-lo)*(1-left)))
	return score, map[Severity]string{Critical: "critical", High: "high", Medium: "medium", Low: "low", Info: "clean"}[top]
}

func remove(m map[string]Severity, key string) map[string]Severity {
	delete(m, key)
	return m
}

// scriptLang is a script's language: its extension, or the shell/Python its #! line names.
func scriptLang(rel, text string) string {
	if ext := strings.ToLower(path.Ext(rel)); ext != "" {
		return ext[1:]
	}
	first := strings.SplitN(text, "\n", 2)[0]
	switch {
	case !strings.HasPrefix(first, "#!"):
		return ""
	case strings.Contains(first, "python"):
		return "py"
	case strings.Contains(first, "sh"):
		return "sh"
	}
	return ""
}

// Identify returns the fingerprint AuditSkill would give, without auditing. "" if there is none.
func Identify(root string) string {
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return ""
	}
	r := &Report{}
	for _, e := range walkFiles(real) {
		r.Files = append(r.Files, classify(e.abs, e.rel, e.info))
	}
	fp, _ := Fingerprint(r)
	return fp
}

// SkillName is the name in a skill's frontmatter, or "".
func SkillName(root string) string {
	text, _ := readText(filepath.Join(root, "SKILL.md"))
	fm, _, _, _ := ParseFrontmatter(text)
	return str(fm["name"])
}

// SortedKeys lists a set in order.
func SortedKeys(m map[string]bool) []string { return slices.Sorted(maps.Keys(m)) }

// AuditSkill audits one skill folder.
func AuditSkill(root, source, origin string) *Report {
	shown := root
	if abs, err := filepath.Abs(root); err == nil {
		shown = abs
	}
	real, err := filepath.EvalSymlinks(shown)
	if err != nil {
		real = shown
	}
	c := newCollector()
	entries := walkFiles(real)
	if len(entries) >= MaxFiles {
		c.add("SIZ003", fmt.Sprintf("More than %d files", MaxFiles), Medium, "size", "", 0, "",
			"Scanning stopped early. A skill this big is unusual; check what's bundled.")
	}

	var fm map[string]any
	body, bodyStart := "", 1
	if info, err := os.Lstat(filepath.Join(real, "SKILL.md")); err == nil && info.Mode().IsRegular() {
		text, _ := readText(filepath.Join(real, "SKILL.md"))
		var errCode string
		fm, body, bodyStart, errCode = ParseFrontmatter(text)
		checkFrontmatter(fm, errCode, filepath.Base(shown), len(strings.Split(body, "\n")), c)
	} else {
		alt := ""
		for _, e := range entries {
			if strings.EqualFold(e.rel, "skill.md") {
				alt = e.rel
			}
		}
		sev, detail := High, "A skill folder needs a file named exactly SKILL.md."
		if alt != "" {
			sev, detail = Medium, detail+" Found "+alt+" instead."
		}
		c.add("SKL001", "No SKILL.md", sev, "format", alt, 0, "", detail)
	}

	var files []FileEntry
	var scripts []string
	var flows []code
	var total int64
	hosts := map[string]bool{}
	scriptText := map[string]string{} // only needed to tell whether a test file is used
	for _, e := range entries {
		if e.info.Mode().IsRegular() && scriptExt[strings.ToLower(path.Ext(e.rel))] {
			scriptText[e.rel], _ = readText(e.abs)
		}
	}
	for _, e := range entries {
		fe := classify(e.abs, e.rel, e.info)
		files = append(files, fe)
		total += fe.Size
		switch fe.Kind {
		case "symlink":
			target, err := filepath.EvalSymlinks(e.abs)
			if err != nil { // broken link: resolve by hand
				target = fe.LinkTarget
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(e.abs), target)
				}
				target = filepath.Clean(target)
			}
			inside := target == real || strings.HasPrefix(target, real+string(os.PathSeparator))
			if inside {
				c.add("SYM002", "Symlink inside the skill", Info, "filesystem", e.rel, 0, e.rel+" -> "+fe.LinkTarget, "")
			} else {
				c.add("SYM001", "Symlink points outside the skill", High, "filesystem", e.rel, 0, e.rel+" -> "+fe.LinkTarget,
					"A link out of the skill can expose or overwrite files elsewhere (for example ~/.ssh).")
			}
			continue
		case "binary":
			what := magicLabel(headBytes(e.abs, 8))
			if what == "" {
				what = "compiled file"
			}
			c.add("BIN001", "Bundled binary", High, "binary", e.rel, 0, fmt.Sprintf("%s, %d bytes", what, fe.Size),
				"Compiled code can't be reviewed by reading it. Ask why the skill needs it.")
			continue
		case "archive":
			c.add("BIN002", "Bundled archive", Low, "binary", e.rel, 0, fmt.Sprintf("%d bytes", fe.Size),
				"Archives hide their contents from a quick review. Unpack and audit it too.")
			continue
		}
		if fe.Size > BigFileBytes {
			c.add("SIZ002", "Very large file", Low, "size", e.rel, 0, fmt.Sprintf("%d bytes", fe.Size), "")
		}
		if base := path.Base(e.rel); strings.HasPrefix(base, ".") && e.rel != ".gitignore" && e.rel != ".gitattributes" {
			c.add("FIL001", "Hidden file", Info, "filesystem", e.rel, 0, e.rel, "")
		}
		text, ok := readText(e.abs)
		if !ok {
			continue
		}
		text = strings.ReplaceAll(text, "\r\n", "\n")
		if fe.Kind == "script" || fe.Kind == "markdown" {
			noteCutOff(e, c)
		}
		switch {
		case e.rel == "SKILL.md":
			scanMarkdown(body, e.rel, c, bodyStart-1)
			flows = append(flows, flowBlocks(body, e.rel, bodyStart-1)...)
		case fe.Kind == "markdown":
			scanMarkdown(text, e.rel, c, 0)
			flows = append(flows, flowBlocks(text, e.rel, 0)...)
		case fe.Kind == "script":
			scripts = append(scripts, e.rel)
			ctx := codeCtx{lang: scriptLang(e.rel, text), test: loneTest(e.rel, body, scriptText)}
			checkCombination(c, scanCode(text, e.rel, c, 0, ctx), e.rel, 0)
			scanDownloads(sourceLines(text, ctx.lang, 0), e.rel, c, "", ctx.test)
			scanLoader(text, e.rel, ctx.lang, c, ctx.test)
			scanRansom(text, e.rel, c, ctx.test)
			scanToolCode(text, e.rel, ctx.test, c)
			flows = append(flows, flowScript(e.rel, text, ctx.test)...)
			scanHiddenInCode(text, e.rel, c, false)
		default:
			if fe.Executable {
				c.add("FIL002", "Executable bit on a non-script file", Low, "filesystem", e.rel, 0, e.rel, "")
			}
			checkCombination(c, scanCode(text, e.rel, c, 0, codeCtx{lang: dataLang(e.rel)}), e.rel, 0)
			scanDownloads(sourceLines(text, "", 0), e.rel, c, "", false)
			scanHiddenInCode(text, e.rel, c, true)
			if strings.EqualFold(path.Ext(e.rel), ".json") {
				scanToolFile(text, e.rel, c)
			}
		}
		if fe.Kind == "script" || fe.Kind == "text" {
			collectHosts(text, hosts)
		}
	}
	scanFlows(flows, c)
	scanBytecode(real, source == "pre-install", nil, c)
	if total > MaxTotalBytes {
		c.add("SIZ001", "Skill is very large", Medium, "size", "", 0, fmt.Sprintf("%d bytes", total), "")
	}
	if body != "" {
		for _, s := range scripts {
			if !strings.Contains(body, s) && !strings.Contains(body, path.Base(s)) {
				c.add("STR001", "Script isn't mentioned in SKILL.md", Info, "structure", s, 0, s,
					"Code that the instructions never mention is worth a closer look: why is it here?")
			}
		}
	}
	addHosts(hosts, c)

	name := str(fm["name"])
	if name == "" {
		name = filepath.Base(shown)
	}
	if origin == "" {
		origin = shown
	}
	if fm == nil {
		fm = map[string]any{}
	}
	if files == nil {
		files = []FileEntry{}
	}
	r := &Report{ID: SkillID(shown, source), Name: name, Description: str(fm["description"]), Root: shown, Source: source,
		Origin: origin, Frontmatter: fm, Files: files, TotalSize: total}
	texts := Text(r)
	scanPackages(texts, c)
	checkPromises(fm, r.Description+". "+body, texts, c)
	r.finish(c)
	return r
}

// finish fills in what follows from the findings and files.
func (r *Report) finish(c *collector) {
	r.Findings = make([]Finding, 0, len(c.items))
	for _, f := range c.items {
		r.Findings = append(r.Findings, *f)
	}
	SortFindings(r.Findings)
	r.Score, r.Level = Score(r.Findings)
	r.ScannedAt = time.Now().UTC().Format(time.RFC3339)
	r.countSeverities()
	r.Fingerprint, _ = Fingerprint(r)
}

// addHosts lists every host that code mentions.
func addHosts(hosts map[string]bool, c *collector) {
	if len(hosts) > 0 {
		var hs []string
		for h := range hosts {
			hs = append(hs, h)
		}
		sort.Strings(hs)
		if len(hs) > 20 {
			hs = hs[:20]
		}
		c.add("NET900", "Hosts referenced by code", Info, "network", "", 0, strings.Join(hs, ", "),
			"Every host that scripts mention. Check that each one belongs to the service it claims to use.")
	}
}

func collectHosts(text string, hosts map[string]bool) {
	for _, u := range urlRe.FindAllString(text, -1) {
		u = noLogin(u)
		h := strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
		hosts[strings.SplitN(strings.SplitN(h, "/", 2)[0], ":", 2)[0]] = true
	}
}
