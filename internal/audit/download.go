package audit

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// This file follows a file from download to use: "curl -o a.sh URL" and, later,
// "bash a.sh" is a "curl | bash" in two steps, which no single line shows.

const fileArg = `["']?([^\s"'` + "`" + `;&|<>(),]+)["']?`

var (
	fetchCmd  = re(`\b(curl|wget|iwr|invoke-webrequest)\s[^;&|` + "`" + `]*`)
	savedAs   = re(`\s(?:-[a-z]*o|--output(?:-document)?|-outfile)(?:\s+|=)` + fileArg)
	savedTo   = re(`>\s*` + fileArg)
	keepsName = regexp.MustCompile(`\s(-[A-Za-z]*O[A-Za-z]*|--remote-name)\b`)
	wgetTo    = regexp.MustCompile(`\s(?:-[A-Za-z]*O|--output-document)(?:\s+|=)?` + fileArg)
	fetchURL  = re(`(?:https?|ftp)://[^\s"'` + "`" + `;&|<>)]+`)
	pyFetch   = re(`\burlretrieve\s*\([^,]+,\s*` + fileArg)

	runWith = re(`(?:^|[\s;&|(` + "`" + `"'])(?:(?:ba|z|k|da)?sh|source|python[0-9.]*|node|perl|ruby|php|pwsh|exec|osascript|open|sudo(?:\s+-\S+)*)\s+(?:-[a-z]+\s+)*` + fileArg)
	runDot  = re(`(?:^\s*|[;&|(` + "`" + `]\s*)\.\s+` + fileArg)
	runPath = re(`(?:^\s*(?:[-*+]\s+|\d+[.)]\s+|\$\s+)?|[;&|]\s*|(?:^|[\s$])\(\s*|\b(?:then|do)\s+)["']?((?:\$\{?\w+\}?|\.{1,2}|~)?/[^\s"'` + "`" + `;&|<>(),]+|\$\{?\w+\}?)["']?`)
	// In prose, `./a.sh` alone is a mention; "run `./a.sh`" is an instruction.
	runSaid = re(`\b(?:run|execute|launch|start|invoke)\b[^` + "`" + `.]{0,30}` + "`" + `(\S*/[^\s` + "`" + `]+)`)
	runCode = re(`\b(?:subprocess\.\w+|os\.(?:system|popen|exec\w+)|exec(?:File)?(?:Sync)?|spawn(?:Sync)?)\s*\(`)
	anyArg  = regexp.MustCompile(`[^\s"'` + "`" + `;&|<>(),\[\]]+`)
	makeExe = re(`\bchmod\s+(?:-\S+\s+)*(?:[ugoa]*\+[rw]*x\w*|[0-7]*[1357][0-7]*)\s+` + fileArg)
	checked = re(`\b(?:sha\d*sum|shasum)\b[^\n]*\s(?:-c|--check|-[a-z0-9]*c)\b|\bgpg\b[^\n]*--verify|\bcosign\s+verify|\bminisign\b[^\n]*-V|\bGet-FileHash\b`)
)

// sourceLine is a logical line with the language of the code around it. n is 1-based.
type sourceLine struct {
	n    int
	text string
	lang string
}

func sourceLines(text, lang string, offset int) []sourceLine {
	var out []sourceLine
	for _, l := range logicalLines(text, lang) {
		t := l.text
		if len(t) > maxLineLen {
			t = t[:maxLineLen]
		}
		out = append(out, sourceLine{l.n + 1 + offset, t, lang})
	}
	return out
}

// markdownLines is the whole document in order: step 1 and step 2 are often separate code blocks.
func markdownLines(lines []string, blocks []fence, offset int) []sourceLine {
	var out []sourceLine
	at := 0
	for _, b := range blocks {
		out = append(out, sourceLines(strings.Join(lines[at:b.open], "\n"), "", at+offset)...)
		out = append(out, sourceLines(b.body, b.lang(), b.open+1+offset)...)
		at = min(b.close+1, len(lines))
	}
	return append(out, sourceLines(strings.Join(lines[at:], "\n"), "", at+offset)...)
}

type download struct {
	line, end int // where it happened: index into the lines, and position after it
	against   bool
}

// fileKey names a file the same way in "./a.sh", "/tmp/a.sh" and "a.sh".
// It returns "" for something that isn't a file.
func fileKey(p string) string {
	p = strings.NewReplacer("{", "", "}", "").Replace(strings.Trim(p, `"'`))
	base := path.Base(strings.TrimRight(p, ".:"))
	if base == "." || base == "/" || base == "-" || p == "-" || strings.HasPrefix(p, "/dev/") {
		return ""
	}
	return base
}

func downloads(line string) map[string]int {
	got := map[string]int{}
	add := func(name string, end int) {
		if k := fileKey(name); k != "" {
			got[k] = end
		}
	}
	for _, loc := range fetchCmd.FindAllStringIndex(line, -1) {
		cmd := line[loc[0]:loc[1]]
		if strings.Contains(cmd, "--spider") { // checks a URL, saves nothing
			continue
		}
		url := strings.SplitN(fetchURL.FindString(cmd), "?", 2)[0]
		wget := strings.HasPrefix(strings.ToLower(cmd), "wget")
		switch m, w, r := savedAs.FindStringSubmatch(cmd), wgetTo.FindStringSubmatch(cmd), savedTo.FindStringSubmatch(cmd); {
		case wget && w != nil:
			add(w[1], loc[1])
		case wget && r == nil && url != "":
			add(url, loc[1])
		case !wget && keepsName.MatchString(cmd) && url != "":
			add(url, loc[1])
		case !wget && m != nil:
			add(m[1], loc[1])
		case r != nil:
			add(r[1], loc[1])
		}
	}
	for _, m := range pyFetch.FindAllStringSubmatchIndex(line, -1) {
		add(line[m[2]:m[3]], m[1])
	}
	return got
}

// scanDownloads reports a downloaded file that the same document or script later runs.
func scanDownloads(lines []sourceLine, rel string, c *collector, note string, test bool) {
	have := map[string]download{}
	verified := map[string]bool{}
	const rule = "EXE006"
	for i, l := range lines {
		text := l.text
		if at := commentStart(text, l.lang); at >= 0 {
			text = text[:at]
		}
		for k, end := range downloads(text) {
			have[k] = download{i, end, advisedAgainst(text, end)}
			delete(verified, k)
		}
		if len(have) == 0 {
			continue
		}
		if checked.MatchString(text) {
			for k := range have {
				verified[k] = true
			}
		}
		report := func(name string, pos int, title string, sev Severity, detail string) bool {
			k := fileKey(name)
			d, ok := have[k]
			if !ok || (d.line == i && pos < d.end) {
				return false
			}
			switch {
			case d.against || advisedAgainst(text, pos):
				sev, title = Low, title+" (advised against)"
			case verified[k]:
				sev, title = min(sev, Medium), title+" (checksum or signature checked)"
			case test:
				sev, title = min(sev, Medium), title+" (in a test file)"
			case note != "":
				title += " (" + note + ")"
			}
			ev := strings.TrimSpace(l.text)
			if d.line != i {
				ev = strings.TrimSpace(lines[d.line].text) + "  …  " + ev
			}
			c.add(rule, title, sev, "execution", rel, l.n, ev, detail)
			f := c.byKey[[2]string{rule, rel}]
			f.addLine(lines[d.line].n)
			slices.Sort(f.Lines)
			return true
		}
		const ran = "The skill fetches code and runs it, so what runs can change after you review the skill. Same risk as curl | bash, in two steps."
		found := false
		for _, r := range []*regexp.Regexp{runWith, runDot, runPath, runSaid} {
			for _, m := range r.FindAllStringSubmatchIndex(text, -1) {
				found = report(text[m[2]:m[3]], m[2], "Downloads a file, then runs it", High, ran) || found
			}
		}
		if at := runCode.FindStringIndex(text); at != nil && !found {
			for _, a := range anyArg.FindAllStringIndex(text[at[1]:], -1) {
				if report(text[at[1]+a[0]:at[1]+a[1]], at[1]+a[0], "Downloads a file, then runs it", High, ran) {
					break
				}
			}
		}
		for _, m := range makeExe.FindAllStringSubmatchIndex(text, -1) {
			report(text[m[2]:m[3]], m[2], "Downloads a file and makes it executable", Medium,
				"A downloaded program can't be reviewed with the skill. Check where it comes from and whether the version is pinned.")
		}
	}
}
