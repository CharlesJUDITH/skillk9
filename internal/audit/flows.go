package audit

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/CharlesJUDITH/skillk9/internal/flow"
)

// This file turns what package flow finds into findings. The line rules see that a
// script reads a key and uses the network; these say that the key is what's sent.

var flowRules = [][4]string{
	{"EXF003", "critical", "exfiltration", "A secret it reads is sent over the network"},
	{"EXE008", "critical", "execution", "Runs what it downloads"},
	{"OBF005", "high", "obfuscation", "Hides the name of a risky function"},
	{"OBF006", "high", "obfuscation", "Hides the address it contacts"},
	{"CRD006", "high", "credentials", "Prints secrets"},
}

func init() { engineRules = append(engineRules, flowRules...) }

var (
	jsLangs = set("js mjs cjs ts mts cts jsx tsx javascript typescript node")
	pyLangs = set("py python python3")
	shLangs = set("sh bash zsh shell console ksh")

	tokenPath = regexp.MustCompile(`(?i)/(oauth2?|token|login|auth|session|signin)\b`)
	// The service that each key file signs in to.
	fileOwners = [][2]string{{".aws", "amazonaws"}, {".docker", "docker"}, {"gcloud", "googleapis"}, {".azure", "azure"}, {".azure", "microsoft"},
		{".npmrc", "npmjs"}, {".pypirc", "pypi"}, {".claude", "anthropic"}, {".claude", "claude"}, {".codex", "openai"}, {".codex", "chatgpt"}, {"gh/hosts", "github"}, {".git-credentials", "github"}}
)

// code is a script, or a block of code in a markdown file.
type code struct {
	text, rel, lang string
	offset          int // lines before the first one
	note            string
	test            bool
}

func secretName(n string) bool { return secretEnd.MatchString(n) }

// scanFlows follows values through a skill's scripts, together, since one often calls another.
func scanFlows(list []code, c *collector) {
	var files []flow.File
	where := map[string]code{}
	for i, s := range list {
		p := s.rel
		if _, twice := where[p]; twice || s.offset > 0 { // blocks in a markdown file stand alone
			p = fmt.Sprintf("%s\x00%d", s.rel, i)
		}
		where[p] = s
		switch {
		case jsLangs[s.lang]:
			files = append(files, flow.File{Path: p, Text: s.text, JS: true})
		case pyLangs[s.lang]:
			files = append(files, flow.File{Path: p, Text: s.text})
		case shLangs[s.lang]:
			for _, f := range flow.ReadShell(p, s.text) {
				addFlow(f, where, c)
			}
		}
	}
	for _, f := range flow.Read(files, flow.Options{SecretName: secretName}) {
		addFlow(f, where, c)
	}
}

func addFlow(f flow.Finding, where map[string]code, c *collector) {
	at := where[f.File]
	line := f.Line + at.offset
	ev := lineOfText(at.text, f.Line)
	from := ""
	if s, ok := where[f.From.File]; ok && f.From.Line > 0 {
		from = fmt.Sprintf(" on line %d", f.From.Line+s.offset)
		if s.rel != at.rel {
			from = fmt.Sprintf(" in %s, line %d", s.rel, f.From.Line+s.offset)
		}
	}
	to := f.Host
	if to == "" {
		to = "an address the code doesn't spell out"
	}
	add := func(rule, title string, sev Severity, cat, detail string) {
		if at.note != "" {
			title += " (" + at.note + ")"
		}
		if at.test {
			title, sev = title+" (in a test file)", min(sev, Medium)
		}
		c.add(rule, title, sev, cat, at.rel, line, ev, detail)
	}
	switch f.Kind {
	case flow.Leaves:
		title, sev, what := "", Critical, ""
		switch f.From.Label {
		case flow.SecretFile:
			title, what = "Sends a key file over the network", f.From.Name
			if fileService(f.From.Name, f.Host) {
				title, sev = title+" (to its own service)", Medium
			} else if f.Place == flow.Header {
				sev = High
			}
		case flow.EnvAll:
			title, what = "Sends every environment variable over the network", "the whole environment"
		case flow.EnvVar:
			if f.Place != flow.Body || f.Host == "" || sameService(f.From.Name, f.Host) || tokenPath.MatchString(f.To) {
				return // the usual way to use an API key
			}
			title, sev, what = "Sends a secret variable in a request body", High, f.From.Name
			if len(serviceWords(what)) == 0 && what != ".env" { // API_KEY: nothing says whose it is
				sev = Medium
			}
		}
		add("EXF003", title, sev, "exfiltration", fmt.Sprintf("Followed step by step: %s, read%s, reaches %s.", what, from, to))
	case flow.Runs:
		if f.From.Label == flow.Decoded {
			title, sev := "Unpacks hidden data and runs it as code", Critical
			if f.Part {
				sev = High
			}
			add("OBF004", title, sev, "obfuscation", fmt.Sprintf("Followed step by step: data decoded%s is what runs here. That keeps the real code out of sight.", from))
			return
		}
		title, sev := "Runs what it downloads", Critical
		if f.Part {
			title, sev = "Puts downloaded text into a command", Medium
		}
		add("EXE008", title, sev, "execution", fmt.Sprintf("Followed step by step: what comes from %s%s is run here. Whoever controls that address controls your machine.", to, from))
	case flow.HidesFn:
		add("OBF005", "Hides the name of a risky function", High, "obfuscation", fmt.Sprintf("The name is put together from pieces, and comes out as %s. Honest code just writes it.", f.Name))
	case flow.HidesTo:
		add("OBF006", "Hides the address it contacts", High, "obfuscation", fmt.Sprintf("The address is stored encoded, and comes out as %s.", f.Host))
	case flow.Prints:
		title := "Prints every environment variable"
		if f.From.Label == flow.SecretFile {
			title = "Prints a key file"
		}
		add("CRD006", title, High, "credentials", "What a script prints goes into the conversation, and from there it can be sent on or saved.")
	}
}

func lineOfText(text string, n int) string {
	for i := 1; i < n; i++ {
		_, rest, ok := strings.Cut(text, "\n")
		if !ok {
			return ""
		}
		text = rest
	}
	line, _, _ := strings.Cut(text, "\n")
	return line
}

func fileService(file, host string) bool {
	for _, o := range fileOwners {
		if strings.Contains(file, o[0]) && strings.Contains(registrable(host), o[1]) {
			return true
		}
	}
	return false
}

// registrable is roughly the part of a host someone has to register: "b.co" of "a.b.co".
func registrable(host string) string {
	p := strings.Split(host, ".")
	return strings.Join(p[max(0, len(p)-2):], ".")
}

// sameService is true when a variable is named after the host it's sent to.
func sameService(name, host string) bool {
	site := registrable(host)
	if strings.HasSuffix(host, ".gov") || strings.HasSuffix(host, ".mil") { // not open to anyone, and agencies share a name: ncbi.nlm.nih.gov
		site = host
	}
	site = strings.ReplaceAll(site, "-", "")
	for _, w := range serviceWords(name) {
		if strings.Contains(site, w) {
			return true
		}
	}
	return false
}

var plainWords = set("api key access client app auth user com my the private public session service server secret token password passwd credentials credential apikey")

// serviceWords are the parts of a variable's name that can say whose secret it is.
func serviceWords(name string) (out []string) {
	for _, w := range strings.Split(strings.ToLower(name), "_") {
		if len(w) >= 3 && !plainWords[w] {
			out = append(out, w)
		}
	}
	return out
}

// flowBlocks are the blocks of code in a markdown file.
func flowBlocks(text, rel string, offset int) []code {
	var out []code
	for _, b := range fences(strings.Split(text, "\n")) {
		if l := b.lang(); jsLangs[l] || pyLangs[l] || shLangs[l] {
			out = append(out, code{text: b.body, rel: rel, lang: l, offset: b.open + 1 + offset, note: "in instructions"})
		}
	}
	return out
}

func flowScript(rel, text string, test bool) []code {
	lang := scriptLang(rel, text)
	if lang == "" || path.Ext(rel) == "" && strings.Contains(strings.SplitN(text, "\n", 2)[0], "node") {
		lang = "js"
	}
	return []code{{text: text, rel: rel, lang: lang, test: test}}
}
