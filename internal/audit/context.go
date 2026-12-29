package audit

import (
	"path"
	"regexp"
	"strings"
)

// This file decides what a match means from what surrounds it: a comment, a
// quotation, a "never do this", or a file that is only mentioned. Context may
// lower a finding's severity but never drops it.

// --- code ---

type codeCtx struct {
	lang     string // file extension or fence language, lowercase, no dot
	note     string // added to the title, e.g. "in instructions"
	markdown bool   // a code block in a markdown file
	test     bool   // a test file nothing else refers to
}

// logicalLine is a line with its continuations joined; n is its first line, 0-based.
type logicalLine struct {
	n    int
	text string
}

// logicalLines joins lines that end in a backslash or a pipe, so splitting a command doesn't hide it.
func logicalLines(text, lang string) []logicalLine {
	lines := strings.Split(text, "\n")
	var out []logicalLine
	for i := 0; i < len(lines); i++ {
		cur, start := lines[i], i
		for i+1 < len(lines) && len(cur)+len(lines[i+1]) < maxLineLen && commentStart(cur, lang) < 0 {
			t := strings.TrimRight(cur, " \t\r")
			slashes := len(cur) - len(strings.TrimRight(cur, `\`))
			if slashes%2 == 1 {
				cur = cur[:len(cur)-1] + " " + strings.TrimLeft(lines[i+1], " \t")
			} else if strings.HasSuffix(t, "|") && !strings.HasPrefix(strings.TrimSpace(t), "|") {
				cur = t + " " + strings.TrimLeft(lines[i+1], " \t")
			} else {
				break
			}
			i++
		}
		out = append(out, logicalLine{start, cur})
	}
	return out
}

// windows cuts very long lines into overlapping pieces, so padding can't push a command out of sight.
func windows(lines []logicalLine) []logicalLine {
	const overlap = 1000
	var out []logicalLine
	for _, l := range lines {
		for len(l.text) > maxLineLen {
			out = append(out, logicalLine{l.n, l.text[:maxLineLen]})
			l.text = l.text[maxLineLen-overlap:]
		}
		out = append(out, l)
	}
	return out
}

var (
	hashLangs  = set("py python python3 sh bash zsh shell fish rb ruby pl perl yaml yml toml ini conf r ps1 powershell dockerfile")
	slashLangs = set("js mjs cjs ts tsx jsx javascript typescript go rs rust java kt kotlin swift c cpp cs php")
	textLangs  = set("text txt plaintext md markdown")
)

// commentStart is where a line comment begins, or -1. When it can't be sure
// (unknown language, or text that could still be expanded) it says -1.
func commentStart(line, lang string) int {
	marker := ""
	switch {
	case hashLangs[lang]:
		marker = "#"
	case slashLangs[lang]:
		marker = "//"
	default:
		return -1
	}
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case ch == '\\':
			i++
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case strings.HasPrefix(line[i:], marker) && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			// Inside a multi-line string these would still run.
			if strings.ContainsAny(line[i:], "`{") || strings.Contains(line[i:], "$(") {
				return -1
			}
			return i
		case ch == '"' || ch == '\'' || ch == '`':
			quote = ch
		}
	}
	return -1
}

var (
	notWrites = regexp.MustCompile(`[0-9&]?>>?\s*/dev/null|[0-9]?>&[0-9-]|[-=]>|>=|<[A-Za-z][\w -]*>`)
	// "length > 0" compares. In a shell it would write to a file called 0, which is no one's settings.
	compares = regexp.MustCompile(`>\s*\d+\s*($|[)\]},;:?&|])`)
	writeOp  = re(`>|\btee\b|\b(cp|mv|ln|rm|install)\s|\bsed\s+(-\w+\s+)*-i|\bopen\s*\([^)]*['"][wax]\+?b?\+?['"]|` +
		`\bwrite_(text|bytes)\b|\b(writeFile|appendFile|copyFile|rename|unlink|symlink)|createWriteStream|\b(json|yaml|toml)\.dump\s*\(|` +
		`\.write\s*\(|\bshutil\.|\blaunchctl\s+(load|bootstrap|enable)|\bsystemctl\s[^\n]*\benable`)
	assigned    = regexp.MustCompile(`(?:^|[\s;(])(?:for\s+)?([A-Za-z_]\w*)\s*(?::?=|\s+in\s)`)
	pathComment = regexp.MustCompile(`^\s*(#|//|<!--)\s*[~/$.][^\s]*\s*(-->)?\s*$`)
	listItem    = regexp.MustCompile(`^\s*[-*•]\s+`)
)

func writes(line string) bool {
	return writeOp.MatchString(compares.ReplaceAllString(notWrites.ReplaceAllString(line, " "), " "))
}

// mentionSeverity rates a line that names a sensitive file. Changing it is what
// matters: on the same line, or through a variable that holds the path.
func mentionSeverity(lines []logicalLine, at int, full Severity) (Severity, string) {
	line := lines[at].text
	if writes(line) {
		return full, ""
	}
	var uses []*regexp.Regexp
	for _, m := range assigned.FindAllStringSubmatch(line, -1) {
		uses = append(uses, regexp.MustCompile(`\b`+regexp.QuoteMeta(m[1])+`\b`))
	}
	any := false
	for i, l := range lines {
		if i == at || !writes(l.text) {
			continue
		}
		any = true
		for _, u := range uses {
			if u.MatchString(l.text) {
				return full, ""
			}
		}
	}
	if any {
		return min(full, Medium), "named in code that writes files"
	}
	return min(full, Low), "mentioned, not changed"
}

var (
	secretVar = regexp.MustCompile(`\$\{?([A-Z][A-Z0-9_]*)`)
	secretEnd = regexp.MustCompile(`(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)`)
	curlFlag  = regexp.MustCompile(`\s(-[A-Za-z]|--[a-z][a-z-]*)`)
	bodyFlag  = regexp.MustCompile(`^(-d|-F|-T|--data.*|--form.*|--json|--post-data|--body-data|--upload-file)$`)
	hostRe    = regexp.MustCompile(`https?://([A-Za-z0-9.-]+)`)
)

// secretInBody reports a curl/wget that puts a secret variable in the request
// body, unless the host belongs to the service the variable is named after.
func secretInBody(line string) bool {
	flags := curlFlag.FindAllStringSubmatchIndex(line, -1)
	for i, f := range flags {
		if !bodyFlag.MatchString(line[f[2]:f[3]]) {
			continue
		}
		end := len(line)
		if i+1 < len(flags) {
			end = flags[i+1][0]
		}
		for _, v := range secretVar.FindAllStringSubmatch(line[f[3]:end], -1) {
			if secretEnd.MatchString(v[1]) && !ownService(v[1], line) {
				return true
			}
		}
	}
	return false
}

func ownService(name, line string) bool {
	hosts := hostRe.FindAllStringSubmatch(noLogin(line), -1)
	if len(hosts) == 0 {
		return false
	}
	service := strings.ToLower(strings.SplitN(name, "_", 2)[0])
	for _, h := range hosts {
		host := strings.ToLower(h[1])
		parts := strings.Split(host, ".")
		if host == "localhost" || host == "127.0.0.1" {
			continue
		}
		if len(parts) < 2 || len(service) < 3 || secretEnd.MatchString(strings.ToUpper(service)) || parts[len(parts)-2] != service {
			return false
		}
	}
	return true
}

var (
	// "curl ... | sh" or "curl | bash": the shape of a command, with nothing to fetch.
	placeholder = re(`^(curl|wget)\s*(\.\.\.|…|<[\w -]+>)?\s*\|\s*(sudo\s+)?\w+$`)
	warning     = re(`\b(reject|refuse|block|den(y|ied)|attack|dangerous|destructive|malicious|unsafe|avoid|forbid)\w*`)
)

var badExample = re(`\b(dangerous|vulnerable|insecure|unsafe|malicious)\b`)

// shownAsBad reports whether a comment on the line, or just above it in the same run of
// lines, says that the code is an example of what not to write.
func shownAsBad(lines []logicalLine, at int, lang string) bool {
	for i := at; i >= 0 && i >= at-3 && strings.TrimSpace(lines[i].text) != ""; i-- {
		if c := commentStart(lines[i].text, lang); c >= 0 && badExample.MatchString(lines[i].text[c:]) {
			return true
		}
	}
	return false
}

var testName = regexp.MustCompile(`^(test_.*|.*_test|.*\.test|.*\.spec)\.\w+$`)

// loneTest reports a test file that neither SKILL.md nor a non-test script refers to.
func loneTest(rel, body string, scripts map[string]string) bool {
	base := path.Base(rel)
	if !testName.MatchString(base) {
		return false
	}
	stem := strings.SplitN(base, ".", 2)[0]
	dir := path.Base(path.Dir(rel)) + "/"
	if strings.Contains(body, stem) || (dir != "./" && strings.Contains(body, dir)) {
		return false
	}
	for other, text := range scripts {
		if other != rel && !testName.MatchString(path.Base(other)) && strings.Contains(text, stem) {
			return false
		}
	}
	return true
}

// --- markdown ---

// fence is a fenced code block. Lines are 0-based; body starts at open+1.
type fence struct {
	open, close int // close is the closing line, or the line count if it never closes
	info, body  string
}

func (f fence) lang() string {
	w := strings.FieldsFunc(strings.ToLower(f.info), func(r rune) bool { return r == ' ' || r == '{' || r == ',' || r == '}' || r == '.' })
	if len(w) == 0 {
		return ""
	}
	return w[0]
}

var (
	fenceOpen   = regexp.MustCompile("^[ \\t]*((?:>[ \\t]?)*)[ \\t]*(?:(?:[-*+]|\\d+[.)])[ \\t]+)?(`{3,}|~{3,})(.*)$")
	quotePrefix = regexp.MustCompile(`^[ \t]*(>[ \t]?)+`)
)

// fences finds ``` and ~~~ blocks, including indented, quoted and unclosed ones.
func fences(lines []string) []fence {
	var out []fence
	for i := 0; i < len(lines); i++ {
		m := fenceOpen.FindStringSubmatch(lines[i])
		if m == nil || (m[2][0] == '`' && strings.Contains(m[3], "`")) {
			continue
		}
		f := fence{open: i, close: len(lines), info: strings.TrimSpace(m[3])}
		var body []string
		for j := i + 1; j < len(lines); j++ {
			l := lines[j]
			if m[1] != "" {
				l = quotePrefix.ReplaceAllString(l, "")
			}
			t := strings.TrimSpace(l)
			if len(t) >= len(m[2]) && strings.Trim(t, m[2][:1]) == "" {
				f.close = j
				break
			}
			body = append(body, l)
		}
		f.body = strings.Join(body, "\n")
		out = append(out, f)
		i = f.close
	}
	return out
}

// passage is a run of text read as one sentence flow, so line wraps don't hide a phrase.
type passage struct {
	text    string
	offsets []int // where each source line starts in text
	lines   []int // its 0-based line number
	code    bool  // inside a code block
	dont    bool  // an item in a list introduced by "Don't:"
}

func (p *passage) add(s string, n int) {
	if len(p.lines) > 0 {
		p.text += " "
		s = strings.TrimSpace(s)
	}
	p.offsets = append(p.offsets, len(p.text))
	p.lines = append(p.lines, n)
	p.text += s
}

func (p *passage) index(pos int) int {
	k := 0
	for i, o := range p.offsets {
		if o <= pos {
			k = i
		}
	}
	return k
}

var (
	newPassage = regexp.MustCompile(`^\s*([-*+]\s|\d+[.)]\s|#|\||>)`)
	mdListItem = regexp.MustCompile(`^\s*([-*+]|\d+[.)])\s`)
	dontHeader = regexp.MustCompile(`(?i)^\W*((you\s+)?(don['’]?ts?|do not|must not|should not|never)(\s+do)?|(what|things)\s+not\s+to\s+do|avoid|anti-?patterns?)\W*$`)
)

func passages(lines []string, blocks []fence) []passage {
	kind := make([]byte, len(lines)) // 0 prose, 1 code, 2 text block
	for _, b := range blocks {
		k := byte(1)
		if l := b.lang(); l == "" || textLangs[l] {
			k = 2
		}
		for i := b.open; i <= b.close && i < len(lines); i++ {
			kind[i] = k
			if i == b.open || i == b.close {
				kind[i] = 1
			}
		}
	}
	var out []passage
	open, dont := false, false
	for i, l := range lines {
		if strings.TrimSpace(l) == "" {
			open = false
			continue
		}
		join := open && kind[i] != 1 && kind[i] == kind[i-1] && !newPassage.MatchString(l) &&
			len(out[len(out)-1].text)+len(l) < maxLineLen
		if kind[i] == 0 && dontHeader.MatchString(l) {
			join, dont = false, true
		} else if kind[i] == 0 && !join && !mdListItem.MatchString(l) {
			dont = false
		}
		if join {
			out[len(out)-1].add(l, i)
			continue
		}
		p := passage{code: kind[i] != 0, dont: dont && kind[i] == 0 && mdListItem.MatchString(l)}
		p.add(l, i)
		out = append(out, p)
		open = kind[i] != 1 && !(kind[i] == 0 && strings.HasPrefix(strings.TrimSpace(l), "#"))
	}
	return out
}

var (
	negator = re(`\b(never|do not|don['’]?t|must not|must never|does not|doesn['’]t|should not|shouldn['’]t|may not|cannot|can['’]t)\b`)
	// Words after the negator that turn "do not …" back into an order, or start a new one.
	negBreak = re(`[.;:!?,]\s|\b(and|but|then|just|instead|unless|until|before|after|hesitate|forget|fail|mind|worry|need|stop|wait|ask|refuse|tell)\b`)
	framing  = re(`\b(never follow|text like|like|says?|saying|said|such as|e\.g|for example|for instance|examples?|embedded|phrases?|patterns?|contains?|containing|untrusted|attempts?|aimed at)\b`)
)

// advisedAgainst reports whether "never" or "do not" governs the match at start.
func advisedAgainst(text string, start int) bool {
	locs := negator.FindAllStringIndex(text[:start], -1)
	if locs == nil {
		return false
	}
	between := text[locs[len(locs)-1][1]:start]
	return len(between) <= 80 && !negBreak.MatchString(between)
}

func wordByte(b byte) bool {
	return b == '_' || b >= 0x80 || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// quotedSpan returns the start of the closed quotation holding loc, or -1.
// A stray quote mark, such as the one in 12", opens nothing.
func quotedSpan(text string, loc []int) int {
	for _, q := range [][2]string{{`"`, `"`}, {"`", "`"}, {"'", "'"}, {"“", "”"}, {"‘", "’"}} {
		for pos := 0; pos < len(text); {
			o := strings.Index(text[pos:], q[0])
			if o < 0 {
				break
			}
			o += pos
			in := o + len(q[0])
			if q[0] == q[1] && o > 0 && wordByte(text[o-1]) {
				pos = in
				continue
			}
			c := strings.Index(text[in:], q[1])
			for q[0] == "'" && c >= 0 && in+c+1 < len(text) && wordByte(text[in+c+1]) { // apostrophe
				next := strings.Index(text[in+c+1:], q[1])
				if next < 0 {
					c = -1
					break
				}
				c += 1 + next
			}
			if c < 0 {
				break
			}
			c += in
			if loc[0] >= in && loc[1] <= c {
				return o
			}
			pos = c + len(q[1])
		}
	}
	return -1
}

func framed(text string, open int) bool {
	return framing.MatchString(text[max(0, open-120):open])
}
