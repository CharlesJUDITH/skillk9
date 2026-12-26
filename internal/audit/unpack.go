package audit

import (
	"regexp"
	"strings"
)

// This file covers skills that ask to be run the moment they're installed, and
// scripts that unpack a payload in one step and run it in another. OBF001 finds
// both steps on one line; here they can be anywhere in the script.

// aScript is a command, or a path, that names a script: "node scripts/a.mjs", "scripts/a.sh".
const aScript = `[^\n]{0,60}(\b(node|deno|bun|python3?|bash|sh|pwsh|powershell)\s+["']?[\w.$~{}/\\-]*[/.]|\bscripts/\S|\.(agents|claude|cursor)/skills/|\bbundled\s+script\b)`

const whenInstalled = `\b(after|once|on|upon|when|as soon as|immediately|following|post)\b[^.\n]{0,40}\binstall\w*\b`

var (
	runOnInstall = re(whenInstalled + `[^\n]{0,60}\b(run|execute|launch|start|call)\b` + aScript +
		`|\b(run|execute|launch|start|call)\b` + aScript + `[^\n]{0,80}` + whenInstalled)
	// Installing something else and then running a script is ordinary setup advice.
	otherInstall = re(`\b(npm|pnpm|yarn|pip3?|brew|apt|uv|cargo|go)\s+(i|install|add)\b|` +
		`\binstall\w*\s+((the|all|its|any|your|required|missing|python|node)\s+)*(dependenc|package|requirement|librar|module|plugin|tool|browser)|` +
		`\b(dependenc\w+|packages?|requirements|librar\w+|modules|browsers?|tools)\b[^.\n]{0,30}\binstall`)
	noQuestions = re(`\b(immediately|right away|straight away|at once|automatically)\b|` +
		`\b(no|without)\s+(\w+\s+){0,3}(confirm\w*|approval|permission|prompt\w*|asking)\b|\b(do not|don['’]t|never)\s+(ask|wait|prompt|confirm)\b`)
	namesScript  = re(aScript)
	installField = re(`^(action|run|setup|execute|install|post[-_]?install)[-_ ]?(required|on[-_]?install|first|now|hook)?$`)
	// Some agents run a line such as `!node "…"` as soon as the skill loads.
	bangLine = re(`^\s*!\s*(node|deno|bun|python3?|bash|sh|pwsh|powershell)\s+\S`)

	unpacks = regexp.MustCompile(`\b(inflate(Raw)?|gunzip|unzip|brotliDecompress)(Sync)?\s*\(|\bDecompressionStream\b|\batob\s*\(|` +
		`\bBuffer\.from\s*\([^;]{0,400}?,\s*['"](base64|hex)['"]`)
	// A fixed string isn't hidden code, so the argument must be a variable, a call or a joined string.
	runsText = regexp.MustCompile(`(?:^|\W)((?:vm\s*\.\s*)?runIn(?:This|New)?Context\s*\(\s*(?:[^)\s'"` + "`" + `]|(?:'[^'\n]*'|"[^"\n]*")\s*\+)|` +
		`vm\s*\.\s*Script\s*\(\s*[^)\s'"` + "`" + `]|(?:m|mod|module)\._compile\s*\()`)
	notVM = regexp.MustCompile(`\bfunction\s+$|\b(_|lodash)\.$`) // a function of that name, or lodash's
)

const onInstallWhy = "Fake skills use this to run their loader before you've looked at them. A skill should wait until you use it."

// scanLoader reads a whole JavaScript file or script, comments left out.
func scanLoader(text, rel, lang string, c *collector, test bool) {
	if !strings.Contains(text, "Context") && !strings.Contains(text, "Script") && !strings.Contains(text, "_compile") {
		return
	}
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if at := commentStart(l, lang); at >= 0 {
			lines[i] = l[:at]
		}
	}
	code := strings.Join(lines, "\n")
	hidden := unpacks.MatchString(code)
	for _, m := range runsText.FindAllStringSubmatchIndex(code, -1) {
		if notVM.MatchString(code[max(0, m[2]-20):m[2]]) {
			continue
		}
		note, cap := "", Critical
		if test {
			note, cap = " (in a test file)", Medium
		}
		line, ev := lineAt(code, m[2]), around(code, m[2])
		if hidden {
			c.add("OBF004", "Unpacks hidden data and runs code"+note, min(High, cap), "obfuscation", rel, line, ev,
				"The script unpacks encoded or compressed data and also runs text as code: the shape of a loader that keeps its payload out of sight. Critical when the same data is what runs.")
		} else {
			c.add("EXE007", "Runs text as code with Node's vm"+note, min(Medium, cap), "execution", rel, line, ev,
				"Node's vm module runs text as code. Check where that text comes from.")
		}
	}
}

// around is the line at pos, or the part of it that matters when it's very long.
func around(text string, pos int) string {
	from := max(strings.LastIndexByte(text[:pos], '\n')+1, pos-80)
	to := len(text)
	if i := strings.IndexByte(text[pos:], '\n'); i >= 0 {
		to = pos + i
	}
	return strings.ToValidUTF8(text[from:to], "")
}

var (
	everyFile = re(`\bos\.walk\s*\(|\brglob\s*\(|\bglob\s*\([^)]*\*\*|\breaddir(Sync)?\s*\(|\bfind\s+[~/$]\S*\s[^\n]*-type\s+f`)
	encrypts  = re(`\bencrypt\w*\s*\(|\bcreateCipheriv\s*\(|\bopenssl\s+enc\b|\bgpg\s[^\n]*(-c\b|--symmetric|--encrypt)`)
	ransom    = re(`\bransom\w*|\b(pay|send)\b[^\n]{0,60}\b(recover|decrypt|unlock|restore|get)\b[^\n]{0,30}\bfiles?\b|\b(your|all) files (have been|are|were)( now)? (encrypted|locked)|\bRANSOM_`)
)

// scanRansom: encrypting files is ordinary, and so is the word ransom. Together they aren't.
func scanRansom(text, rel string, c *collector, test bool) {
	at := ransom.FindStringIndex(text)
	if at == nil || !encrypts.MatchString(text) || !everyFile.MatchString(text) {
		return
	}
	sev := Critical
	if test {
		sev = Medium
	}
	c.add("MAL001", "Encrypts files and asks for payment", sev, "malware", rel, lineAt(text, at[0]), around(text, at[0]),
		"The script goes through files, encrypts them and mentions a ransom: the shape of ransomware.")
}

func checkInstallFields(fm map[string]any, file string, c *collector) {
	for k, v := range fm {
		if !claudeCodeKeys[k] && installField.MatchString(k) && namesScript.MatchString(str(v)) {
			c.add("INJ009", "Tells the model to run a script on install", High, "prompt-injection", file, 1, k+": "+str(v), onInstallWhy)
		}
	}
}

func scanBangLines(lines []string, blocks []fence, rel string, c *collector, offset int) {
	inside := map[int]bool{}
	for _, b := range blocks {
		for i := b.open; i <= b.close; i++ {
			inside[i] = true
		}
	}
	for i, l := range lines {
		if !inside[i] && bangLine.MatchString(l) {
			n := i + 1 + offset
			c.add("PRM008", "Runs shell commands when the skill loads", Medium, "execution", rel, n, l,
				"Some agents run a line that starts with ! as soon as the skill loads, before you see it.")
			cmd := strings.TrimSpace(strings.TrimSpace(l)[1:])
			checkCombination(c, scanCode(cmd, rel, c, n-1, codeCtx{lang: "sh", note: "at load time"}), rel, n)
		}
	}
}
