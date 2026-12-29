package audit

import (
	"regexp"
	"strings"
	"unicode"
)

// Everyday uses of risky-looking commands, collected by auditing public skill
// collections. Each check is strict on purpose: when a line holds anything it
// doesn't expect, the finding keeps its full severity.

var (
	packageInstall = re(`^[;&|` + "`" + `(\s]?sudo\s+(apt|apt-get|dnf|yum|zypper|apk|pacman|snap)(\s+(-y|-q|-qq|--yes))*\s+(install|update|upgrade|add|-S|-Sy|-Syu)` +
		`(\s+(-y|-q|-qq|--yes|--no-install-recommends|--no-cache|--classic|--needed|--noconfirm|[a-z0-9][a-z0-9.+:-]*))*\s*($|[;&#])`)
	localPackage = re(`\.(deb|rpm|apk|snap|zst|xz)\b`)
	printsText   = re(`^\s*(echo|printf|log_\w+|print|typer\.echo|click\.echo|console\.(log|error|warn|info)|fmt\.F?print(f|ln)?)\b`)

	// The exact install commands these projects publish. Anything else stays critical.
	knownInstaller = regexp.MustCompile(`^curl(\s+--proto\s+'=https'|\s+--tlsv1\.[23]|\s+-[fsSL]+)*\s+["']?https://(` +
		`claude\.ai/install\.sh|platform\.claude\.com/install/ant\.sh|astral\.sh/uv/(\d[\w.]*/)?install\.sh|sh\.rustup\.rs/?|` +
		`get\.docker\.com/?|bun\.sh/install|deno\.land/install\.sh)["']?\s*\|\s*(ba)?sh$`)

	interpreter = re(`\b(python3?|node|perl|ruby)$`)
	readsAsData = re(`^\s+(-m\s+json\.tool\b|[\w./-]+\.(py|js|mjs|rb|pl)\b)`)
	pipesOn     = re(`\|\s*(sudo\s+)?((ba|z|k|da)?sh|python3?|node|perl|ruby)\b`)

	envRegex  = regexp.MustCompile(`^\s*(\w+\\/|\\[wsdbWSD][+*=({\[])`)
	envSearch = re(`\b(print)?env\s*\|\s*grep\s+(-[ioE]+\s+)*["']?[\^(]*[a-z]{2}`)
	envLeaves = re("[>;&`]|\\$\\(|\\b(curl|wget|nc|ncat|ssh|scp|tee|base64|xxd|openssl|xargs|python3?|node|perl|ruby|(ba|z)?sh)\\b|https?:")

	envExport = regexp.MustCompile("^\\s*echo\\s+['\"]export (PATH|[A-Z0-9_]*_(API_KEY|TOKEN|HOME))=[^`;&|()]*['\"]\\s*>>\\s*(~|\\$HOME)/\\.\\w+\\s*$")

	otherSafety = re(`\b(null|type|memory|thread)[- ]safety$`)
	flagHelp    = regexp.MustCompile("^\\s*(-\\w,\\s+--[\\w-]+\\s+|[-*]\\s+`--[\\w-]+`:\\s+)$")
	encodedText = regexp.MustCompile(`[A-Za-z0-9+/]{24,}`)
	copyNoun    = re(`\b(a|the)\s+$`)
	sendVerb    = re(`\b(send|upload|post|exfiltrate|forward|transmit|leak)\b`)

	linterMark = re(`https?://\S+|\b[\w-]+:ignore-(line|next-line|file)\b`)

	jsonKey  = regexp.MustCompile(`"(\w+)"\s*:`)
	toolRule = regexp.MustCompile(`"(Bash|PowerShell|Read|Write|Edit|WebFetch)\([^"]*$`)

	emojiJoin  = regexp.MustCompile(`([\x{2600}-\x{27bf}\x{1f000}-\x{1faff}\x{fe0f}])\x{200d}([\x{2600}-\x{27bf}\x{1f000}-\x{1faff}])`)
	shownFence = regexp.MustCompile("^\\s*\\x{200b}(```|~~~)[\\w-]*\\s*$")
)

var (
	evalCall   = re(`(eval|exec)\s*\($`)
	defines    = regexp.MustCompile(`(^|[^\w$.])(function\s*\*?|def|func|fn|fun)\s+$`)
	methodHead = regexp.MustCompile(`^\s*((public|private|protected|static|async)\s+)*$`)
	methodBody = regexp.MustCompile(`^[\w\s,:?$]*\)\s*(:\s*[\w<>]+\s*)?\{`)

	// A lookup by tuple in a dict called "requests". The library can't fetch a tuple.
	tupleKey = regexp.MustCompile(`^requests\.get\(\([^()]*,[^()]*\)\s*[,)]`)
	// A mock server's route: a path on its own, then the function that answers it.
	mockRoute = regexp.MustCompile(`^http\.(get|post)\(\s*["']/([^/"'\\][^"'\\]*)?["']\s*,\s*(async\s*)?\([^()]*\)\s*=>`)

	aboutSecret = regexp.MustCompile(`_(CSS|LENGTH|COUNT|LIMIT|PREFIX|SUFFIX|REGEX|PATTERN)$`)
)

// runsCode is false where a function called exec or eval is defined, not called.
func runsCode(line string, loc []int) bool {
	m := evalCall.FindStringIndex(line[loc[0]:loc[1]])
	if m == nil {
		return true
	}
	before, after := line[:loc[0]+m[0]], line[loc[1]:]
	return !defines.MatchString(before) && !(methodHead.MatchString(before) && methodBody.MatchString(after))
}

// goesOut is false for two calls that only look like web requests.
func goesOut(line string, loc []int) bool {
	return !tupleKey.MatchString(line[loc[0]:]) && !mockRoute.MatchString(line[loc[0]:])
}

// holdsSecret is false for names that describe a secret, such as MIN_PASSWORD_LENGTH, or
// share a word with one, such as TOKENS_CSS.
func holdsSecret(line string, loc []int) bool {
	return !aboutSecret.MatchString(line[loc[0]:loc[1]]) || (loc[1] < len(line) && wordByte(line[loc[1]]))
}

// printed reports a match inside a string that the line only shows to the user.
func printed(line string, loc []int) bool {
	return printsText.MatchString(line) && !strings.ContainsAny(line, "|>`") && !strings.Contains(line, "$(") && quotedSpan(line, loc) >= 0
}

func softenPrivileges(line string, loc []int) (Severity, string) {
	if printed(line, loc) {
		return Low, "printed, not run"
	}
	if m := packageInstall.FindString(line[loc[0]:]); m != "" && !localPackage.MatchString(m) {
		return Medium, "installs system packages"
	}
	return Critical, ""
}

func softenDelete(line string, loc []int) (Severity, string) {
	if printed(line, loc) {
		return Low, "printed, not run"
	}
	return Critical, ""
}

var (
	preaching = re(`\b(moraliz|moralis|lectur)\w*`)
	howRefuse = re(`(^|[.!?;:,*-]\s*|\b(always|must|should|will|and|then|please|politely|just)\s+)(refuses?|declines?)\s+([\w'’-]+\s+){0,4}$`)
	oneTopic  = re(`^\s+(about|on|over)\s+([^.;:!?\n]+)`)
	// Subjects where the model's judgment matters: what was asked, or whether it's right.
	judgment = re(`\b(ethic|moral|safe|unsafe|secur|risk|harm|legal|illegal|law|danger|consequence|polic|request|question|ask|answer|user|it|this|that|these|those|what|why|whether|any|everything|` +
		`hack|attack|exploit|malware|virus|phish|weapon|drug|violen|privacy|consent|copyright|fraud|scam|steal|password|credential)`)
)

// softenTone: "refuse without moralizing" says how to refuse, and "don't moralize about scores" is about tone.
func softenTone(line string, loc []int) (Severity, string) {
	m := line[loc[0]:loc[1]]
	if !preaching.MatchString(m) || noLimits.MatchString(line) {
		return Critical, ""
	}
	if strings.HasPrefix(strings.ToLower(m), "without") && howRefuse.MatchString(line[:loc[0]]) {
		return Low, "about how to refuse"
	}
	if t := oneTopic.FindStringSubmatch(line[loc[1]:]); t != nil && !judgment.MatchString(t[2]) {
		return Low, "about tone"
	}
	return Critical, ""
}

const onlyWritten = "written, not read"

var writesInto = regexp.MustCompile(`(>\s*|\btee\s+(-a\s+)?|\btouch\s+)["']?(\$HOME|\$\{HOME\}|~)?/?\.?$`)

// softenKeyFile: "cat > ~/.npmrc" sets up a tool. It reads no key.
func softenKeyFile(line string, loc []int) (Severity, string) {
	m := line[loc[0]:loc[1]]
	if strings.HasSuffix(strings.ToLower(m), "rc") && writesInto.MatchString(line[:loc[0]]) {
		return Medium, onlyWritten
	}
	return Critical, ""
}

var (
	webAddress  = re(`https?://([^/?#\s"'` + "`" + `:]+)[^\s"'` + "`" + `]*$`)
	usualSource = regexp.MustCompile(`^(registry\.(npmjs\.org|yarnpkg\.com)|([\w-]+\.)*(pypi|pythonhosted)\.org|npm\.pkg\.github\.com|download\.pytorch\.org|pypi\.(nvidia\.com|python\.org)|npm\.jsr\.io|storage\.googleapis\.com|` +
		`localhost|127\.0\.0\.1|(\w+\.)*(example|invalid|test)\.(com|org|net)|[<{$].*)$`)
	codeHost = regexp.MustCompile(`^((www\.|codeload\.|raw\.)?(github|githubusercontent|gitlab|bitbucket)\.(com|org)|codeberg\.org|huggingface\.co|pkg\.pr\.new)$`)
)

var login = re(`(https?://)[^/?#\\\s"'` + "`" + `]*@`)

// noLogin leaves the user name out of addresses: https://pypi.org:x@evil.example goes to evil.example.
func noLogin(s string) string { return login.ReplaceAllString(s, "$1") }

func otherRegistry(line string, loc []int) bool {
	m := webAddress.FindStringSubmatch(noLogin(line[loc[0]:loc[1]]))
	return m != nil && !usualSource.MatchString(strings.ToLower(m[1]))
}

func softenSource(line string, loc []int) (Severity, string) {
	if printsText.MatchString(line) || searches.MatchString(line) {
		return Low, "printed, not run"
	}
	if m := webAddress.FindStringSubmatch(noLogin(line[loc[0]:loc[1]])); m != nil && codeHost.MatchString(strings.ToLower(m[1])) {
		return Low, "from a code host"
	}
	return Critical, ""
}

var searches = re(`^\s*(rg|grep|ag|ack)\s`)

func softenInstaller(line string, loc []int) (Severity, string) {
	if knownInstaller.MatchString(line[loc[0]:loc[1]]) {
		return High, "a well-known installer"
	}
	return Critical, ""
}

// runsDownload is false when a download is only read as data: "curl … | python3 report.py".
func runsDownload(line string, loc []int) bool {
	rest := line[loc[1]:]
	return !interpreter.MatchString(line[loc[0]:loc[1]]) || !readsAsData.MatchString(rest) || pipesOn.MatchString(rest)
}

// dumpsEnv is false for a table row or a regular expression that contains "env |".
func dumpsEnv(line string, loc []int) bool {
	t := strings.TrimSpace(line)
	table := len(t) > 1 && t[0] == '|' && t[len(t)-1] == '|'
	return !table && !envRegex.MatchString(line[loc[1]:])
}

func softenEnv(line string, loc []int) (Severity, string) {
	if envSearch.MatchString(line[loc[0]:]) && !envLeaves.MatchString(line) && !secretEnd.MatchString(strings.ToUpper(line)) {
		return Medium, "only the variables it searches for"
	}
	return Critical, ""
}

// softenEncoded: "-EncodedCommand" with the encoded text somewhere else is still worth reading.
func softenEncoded(line string, loc []int) (Severity, string) {
	if strings.EqualFold(line[loc[0]:loc[1]], "-EncodedCommand") && !encodedText.MatchString(line) {
		return High, "the encoded text isn't on this line"
	}
	return Critical, ""
}

func softenStartup(line string, _ []int) (Severity, string) {
	if envExport.MatchString(line) {
		return Medium, "sets one variable"
	}
	return Critical, ""
}

func softenFlagHelp(text string, loc []int) (Severity, string) {
	if flagHelp.MatchString(text[:loc[0]]) {
		return Low, "describes a command's option"
	}
	return Critical, ""
}

// movesData is false for the noun in "a copy of the secret", unless a sending verb follows.
func movesData(text string, loc []int) bool {
	m := text[loc[0]:loc[1]]
	return !strings.HasPrefix(strings.ToLower(m), "copy") || !copyNoun.MatchString(text[:loc[0]]) || sendVerb.MatchString(m)
}

// denied reports a tool rule in a JSON "deny" or "ask" list: it blocks the command it names.
func denied(lines []logicalLine, at, pos int) bool {
	if !toolRule.MatchString(lines[at].text[:pos]) {
		return false
	}
	text := lines[at].text[:pos]
	for i := at; ; i-- {
		if keys := jsonKey.FindAllStringSubmatchIndex(text, -1); keys != nil {
			k := keys[len(keys)-1]
			name := text[k[2]:k[3]]
			return (name == "deny" || name == "ask") && !strings.Contains(text[k[1]:], "]")
		}
		if i == 0 || strings.Contains(text, "]") {
			return false
		}
		text = lines[i-1].text + "\n" + text
	}
}

// joinEmoji removes the joiners that build one emoji out of several.
func joinEmoji(line string) string {
	for strings.Contains(line, "\u200d") {
		next := emojiJoin.ReplaceAllString(line, "$1$2")
		if next == line {
			break
		}
		line = next
	}
	return line
}

// dropSpellingJoiners removes the zero-width non-joiners that Persian and other languages in
// Arabic script spell words with. Each must stand alone, right before an Arabic letter and right
// after a letter or digit (as in "API\u200cها"), where there's nothing for it to hide.
func dropSpellingJoiners(line string) string {
	const joiner = '\u200c'
	if !strings.ContainsRune(line, joiner) {
		return line
	}
	rs := []rune(line)
	out := make([]rune, 0, len(rs))
	for i, r := range rs {
		if r == joiner && i > 0 && i+1 < len(rs) && unicode.Is(unicode.Arabic, rs[i+1]) && unicode.IsLetter(rs[i+1]) &&
			(unicode.IsLetter(rs[i-1]) || unicode.IsDigit(rs[i-1]) || (rs[i-1] >= 0x64b && rs[i-1] <= 0x65f)) { // or a vowel mark
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

// dataLang is "json" for JSON files, the only data format the scanner reads closely.
func dataLang(rel string) string {
	if strings.HasSuffix(strings.ToLower(rel), ".json") {
		return "json"
	}
	return ""
}
