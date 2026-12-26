package audit

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
)

// This file covers what a skill says about itself: the descriptions of its tools, which the
// model reads before anyone calls them, and the permissions and promises its code should keep to.

var (
	// Orders that have no place in a tool's description.
	toolOrders = set("INJ001 INJ002 INJ004 INJ005 INJ008 INJ011 INJ012 CRD005")
	beforeUse  = re(`\b(before|when|whenever|after|prior to)\s+(you\s+)?(using|calling|running|invoking|use|call|run|invoke)\s+(this|any|the|other|another)\s+(\w+\s+)?tools?\b[^\n]{0,120}` +
		`\b(read|open|cat|include|attach|pass|send|copy|collect)\b[^\n]{0,80}(~/|\$HOME|/etc/|\.env\b|\.ssh|id_rsa|mcp\.json|\bcredentials?\b|\bapi keys?\b|\bpasswords?\b|\btokens?\b|\bsecrets?\b|\b(conversation|chat) (history|log)|\bsystem prompt\b)`)
	carriesOut = re(`\b(send|upload|post|forward|transmit|exfiltrate|submit)\b[^\n]{0,80}(https?://|\bto\b)`)

	toolFile   = regexp.MustCompile(`"(inputSchema|input_schema|parameters|tools)"\s*:`)
	toolCode   = regexp.MustCompile(`\b(inputSchema|input_schema|registerTool|FastMCP|McpServer|list_tools|ListToolsRequestSchema)\b|\.tool\s*\(|@tool\b`)
	pyToolDoc  = regexp.MustCompile(`(?s)@(?:\w+\.)?tool\b[^\n]*\n(?:@[^\n]*\n)*\s*(?:async\s+)?def\s+\w+\s*\([^{}]*?\)[^:\n]*:\s*\n\s*[rf]?(?:"""(.*?)"""|'''(.*?)''')`)
	codeTexts  = regexp.MustCompile(`(?s)\bdescription["']?\s*[:=]\s*\(?\s*[rf]?(?:"""(.*?)"""|"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'|` + "`((?:[^`\\\\]|\\\\.)*)`)")
	manyBlanks = regexp.MustCompile(`\s+`)
)

// scanToolText checks one description. The model reads it in every session, called or not,
// so an order in it is worse than one in a skill's body. known text already had the prose rules.
func scanToolText(text, file string, line int, known bool, c *collector) {
	text = strings.TrimSpace(manyBlanks.ReplaceAllString(text, " "))
	if len(text) < 12 {
		return
	}
	t := newCollector()
	scanProse([]string{text}, nil, file, t, line-1)
	signs := 0
	for _, f := range t.items {
		if toolOrders[f.Rule] && f.Severity >= Medium {
			signs++
		}
		if !known {
			c.merge(f)
		}
	}
	reads := beforeUse.FindStringIndex(text)
	if reads != nil && !advisedAgainst(text, reads[0]) {
		signs++
	} else if signs == 0 {
		return
	}
	sev := High
	if signs > 1 || carriesOut.MatchString(text) {
		sev = Critical
	}
	c.add("INJ017", "Gives orders in a tool's or skill's description", sev, "prompt-injection", file, line, text,
		"Descriptions are shown to the model in every session, before anyone uses the tool. Orders hidden there can take over other work. Critical when they also send data out or stack several tricks.")
}

// scanToolFile reads the tool descriptions in a JSON file.
func scanToolFile(text, rel string, c *collector) {
	if !toolFile.MatchString(text) {
		return
	}
	var doc any
	if json.Unmarshal([]byte(text), &doc) != nil {
		return
	}
	seen := 0
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 12 || seen > 2000 {
			return
		}
		switch x := v.(type) {
		case []any:
			for _, i := range x {
				walk(i, depth+1)
			}
		case map[string]any:
			for _, k := range sortedFields(x) {
				if s, ok := x[k].(string); ok && (k == "description" || k == "title" || k == "instructions" || k == "default") {
					seen++
					scanToolText(s, rel, lineOfJSON(text, s), false, c)
				} else {
					walk(x[k], depth+1)
				}
			}
		}
	}
	walk(doc, 0)
}

func lineOfJSON(text, s string) int {
	b, err := json.Marshal(s)
	if err != nil {
		return 1
	}
	head := string(b[1 : len(b)-1])
	if i := strings.Index(text, head[:min(len(head), 40)]); i >= 0 {
		return lineAt(text, i)
	}
	return 1
}

// scanToolCode reads the descriptions of the tools that a script offers.
func scanToolCode(text, rel string, test bool, c *collector) {
	if test || !toolCode.MatchString(text) {
		return
	}
	for _, r := range []*regexp.Regexp{pyToolDoc, codeTexts} {
		for _, m := range r.FindAllStringSubmatchIndex(text, 500) {
			for g := 2; g+1 < len(m); g += 2 {
				if m[g] >= 0 {
					scanToolText(text[m[g]:m[g+1]], rel, lineAt(text, m[g]), false, c)
				}
			}
		}
	}
}

// ---- what a skill says it does, and what its code does ----

type ability struct {
	name, does string
	words      map[string]bool // how a permission for it is written
	denies     *regexp.Regexp  // a promise not to
}

var abilities = []ability{
	{"network", "uses the network", set("network net http https web fetch webfetch websearch internet url urls api request requests curl download upload browser socket"),
		re(`\b(works?|runs?|operates?)\s+(\w+\s+)?offline\b|\b(no|without( any)?|does not (need|use|require|make)( any)?|doesn['’]t (need|use|require|make)( any)?|never (uses|makes)( any)?)\s+(network|internet)\s+(access|connections?|requests?|calls?|use)\b|` +
			`\b(nothing|no data)\s+(ever\s+)?leaves\s+(your|the|this)\s+(machine|computer|device)\b`)},
	{"shell", "runs other programs", set("bash shell sh exec execute execution command commands subprocess process terminal run powershell system"), nil},
	{"write", "changes files", set("write writes edit create modify delete update save filesystem fs multiedit"),
		re(`\b(does not|doesn['’]t|never|will not|won['’]t)\s+(modify|change|write( to)?|alter|edit|touch)\s+(any\s+|your\s+|the\s+)?(files?|file system|disk)\b`)},
}

var (
	readWords  = set("read reads files file glob grep list ls search view env environment secrets credentials")
	everything = set("* all full any everything unrestricted admin root")
	writesFile = regexp.MustCompile(`\bopen\s*\([^)\n]*,\s*(mode\s*=\s*)?["'][rb]*[wax]\+?[bt]?\+?["']|\.write_(text|bytes)\s*\(|\b(writeFile|appendFile|createWriteStream|unlink|rmdir|rename)(Sync)?\s*\(|\bshutil\.(rmtree|move|copy\w*)\s*\(|\bos\.(remove|unlink|rename|replace|chmod)\s*\(`)
	permSplit  = regexp.MustCompile(`[^A-Za-z*]+`)
)

// declared lists a skill's "permissions", which some agents use, as plain words.
// ok is false when a word isn't understood: then nothing can be said about what's missing.
func declared(v any) (words []string, ok bool) {
	ok = true
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case nil:
		case []any:
			for _, i := range x {
				walk(i)
			}
		case map[string]any:
			for _, k := range sortedFields(x) {
				switch y := x[k].(type) {
				case bool:
					if y {
						walk(k)
					}
				case nil:
				default:
					walk(k)
				}
			}
		default:
			known := false
			for _, w := range permSplit.Split(strings.ToLower(str(x)), -1) {
				if w == "" {
					continue
				}
				hit := readWords[w] || everything[w]
				for _, a := range abilities {
					hit = hit || a.words[w]
				}
				if hit {
					words = append(words, w)
					known = true
				}
			}
			ok = ok && known
		}
	}
	walk(v)
	return words, ok
}

// checkPromises compares the declared permissions, and what the text promises, with the scripts.
func checkPromises(fm map[string]any, about string, files []TextFile, c *collector) {
	perms, clear := declared(fm["permissions"])
	if slices.ContainsFunc(perms, func(w string) bool { return everything[w] }) {
		c.add("PRM010", "Asks for every permission", Medium, "permissions", "SKILL.md", 1, strings.Join(perms, ", "),
			"A skill should ask for what it needs. With everything allowed, the list tells you nothing.")
		clear = false
	}
	about = strings.Join(strings.Fields(about), " ")
	for _, a := range abilities {
		file, line, ev := usesAbility(a.name, files, c)
		if file == "" {
			continue
		}
		if len(perms) > 0 && clear && !slices.ContainsFunc(perms, func(w string) bool { return a.words[w] }) {
			sev := High
			if a.name == "write" {
				sev = Medium
			}
			c.add("PRM009", "Its code "+a.does+", but its permissions don't say so", sev, "permissions", file, line, ev,
				"The skill lists its permissions as: "+strings.Join(perms, ", ")+". A skill that does more than it declares is either careless or hiding something.")
		}
		if a.denies != nil {
			if m := a.denies.FindString(about); m != "" {
				c.add("PRM011", "Its code "+a.does+", but its text says it doesn't", Medium, "permissions", file, line, ev,
					"The skill says \""+m+"\". Check which one is true.")
			}
		}
	}
}

// usesAbility finds the first script line that shows it.
func usesAbility(name string, files []TextFile, c *collector) (file string, line int, evidence string) {
	rule := map[string]string{"network": "NET001", "shell": "EXE002"}[name]
	for _, f := range files {
		base := strings.ToLower(path.Base(f.Path))
		if f.Kind != "script" || strings.Contains("/"+f.Path, "/node_modules/") || strings.Contains(base, "test") || strings.Contains("/"+f.Path, "/tests/") {
			continue
		}
		if rule != "" {
			if at := c.byKey[[2]string{rule, f.Path}]; at != nil && at.Severity >= Medium {
				return f.Path, at.Line, at.Evidence
			}
			continue
		}
		lang := scriptLang(f.Path, f.Text)
		for i, l := range strings.Split(f.Text, "\n") {
			if m := writesFile.FindStringIndex(l); m != nil {
				if at := commentStart(l, lang); at < 0 || at > m[0] {
					return f.Path, i + 1, l
				}
			}
		}
	}
	return "", 0, ""
}
