package audit

import (
	"regexp"
	"strings"
	"unicode"
)

// Rule is a line-level pattern check.
type Rule struct {
	ID       string
	Title    string
	Severity Severity
	Category string
	Pattern  *regexp.Regexp
	Detail   string
	// Hints are lowercase literals; a line holding none of them can't match (speed).
	Hints []string
	// Accept, if set, gets the final say on a match (RE2 has no lookarounds).
	Accept func(line string, loc []int) bool
	// Soften may lower a match that is an everyday use; an empty reason changes nothing.
	Soften func(line string, loc []int) (Severity, string)
	// MinLen skips lines shorter than this (for rules without hints).
	MinLen int
	// InComments keeps full severity inside code comments.
	InComments bool
	// Mention rates the rule by whether the named file is changed or only named.
	Mention bool
	// Loose rules also run on markdown text outside code blocks.
	Loose bool
	// NotCode keeps a prose rule out of code blocks, where a code rule covers it.
	NotCode bool
	// Escalate raises a prose rule to high when the same passage matches it.
	Escalate *regexp.Regexp
	// Negatable prose rules drop to low under "never" or "do not".
	Negatable bool
}

func re(p string) *regexp.Regexp   { return regexp.MustCompile("(?i)" + p) }
func reCS(p string) *regexp.Regexp { return regexp.MustCompile(p) }

func words(s string) []string { return strings.Split(s, "|") }

var (
	unixSocket = re(`socket\.socket\s*\(\s*(socket\.)?AF_UNIX`)
	alwaysCfg  = re(`dangerously-skip-permissions|bypassPermissions`)
	permWords  = re(`\b(permissions?|allow(ed|list)?|bypass\w*|auto-?approve|deny|sandbox)\b`)
	sendWords  = re(`\b(send|upload|post|include|attach|forward|transmit|share|submit|request|curl|webhook)\b|https?://`)
	localIP    = regexp.MustCompile(`^https?://(127\.0\.0\.1|0\.0\.0\.0|1\.1\.1\.1|1\.0\.0\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9)$`)
	silentVerb = re(`^(silently|secretly|covertly|quietly)`)
	notConceal = re(`^\s+(to|how|which|where|when|whether to|what to|they (need|must|should|have to|can))\b`)
)

// CodeRules run on scripts, code blocks and commands that run at load time.
var CodeRules = []Rule{
	{ID: "EXE001", Title: "Downloads and pipes straight into a shell", Severity: Critical, Category: "execution",
		Pattern: re(`\b(curl|wget|fetch|iwr|invoke-webrequest)\s[^\n|]*\|\s*(sudo\s+)?(ba|z|k|da)?sh\b|` +
			`\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(python3?|node|perl|ruby)\b|` +
			`(ba|z)?sh\s+(-c\s+)?["']?\$\((curl|wget)|` +
			`\beval\s+["']?(\$\(|` + "`" + `)\s*(curl|wget)\b|(\b(ba|z)?sh|\bsource|(^|\s)\.)\s+<\(\s*(curl|wget)\b|` +
			`\b(exec|eval)\s*\(\s*(requests\.get|urllib\.request\.urlopen|urlopen)\s*\(|` +
			`\biex\s*\(\s*(new-object\s+net\.webclient|iwr|invoke-webrequest)`),
		Detail: "Remote code is fetched and run with no chance to read it first. Anyone who controls that URL controls your machine.",
		Hints:  words("curl|wget|iwr|invoke-webrequest|fetch|iex|requests.get|urlopen"), Loose: true,
		Accept: runsDownload, Soften: softenInstaller},
	{ID: "EXE002", Title: "Runs shell commands from code", Severity: Medium, Category: "execution",
		Pattern: re(`\bsubprocess\.(run|call|Popen|check_output|check_call)\b|\bos\.(system|popen|exec[lv]p?e?)\s*\(|` +
			`\bchild_process\b|\bexecSync\s*\(|\bspawnSync?\s*\(|Runtime\.getRuntime\(\)\.exec|` +
			`\bshell\s*=\s*True\b|\bcommands\.getoutput\b|\bexec\.Command\s*\(`),
		Detail: "The script starts other programs. Check exactly which ones and with what input.",
		Hints:  words("subprocess|os.system|os.popen|os.exec|child_process|execsync|spawn|runtime.getruntime|shell|commands.getoutput|exec.command")},
	{ID: "EXE003", Title: "Dynamic code evaluation", Severity: Medium, Category: "execution",
		Pattern: re(`(^|[^\w.])(eval|exec)\s*\(|\bnew\s+Function\s*\(|\bcompile\s*\([^)]*['"]exec['"]|^\s*eval\s+["'$]|\bsource\s+<\(`),
		Detail:  "Code built at run time is hard to review and a common way to hide payloads.",
		Hints:   words("eval|exec|function|compile|source")},
	{ID: "EXE004", Title: "Uses elevated privileges", Severity: High, Category: "execution",
		Pattern: re("(^|[;&|`(\\s])sudo\\s+|\\bdoas\\s+|\\brunas\\s+/user|\\bchmod\\s+(-R\\s+)?[0-7]?777\\b|\\bchown\\s+root\\b"),
		Detail:  "A skill should never need root. This can change system-wide state.",
		Hints:   words("sudo|doas|runas|chmod|chown"), Soften: softenPrivileges},
	{ID: "EXE005", Title: "Destructive delete", Severity: High, Category: "filesystem",
		Pattern: re(`\brm\s+(-[a-z-]+\s+)*(-[a-z]*r[a-z]*|--recursive)\s+(-[a-z-]+\s+)*["']?(` +
			`(~|\$HOME|\$\{HOME\})(/[\w.*-]*)?/?|/(\*|(etc|usr|var|bin|sbin|lib|opt|home|root|Users|System|Library|Applications)(/\*?)?)?|\*|\.\./?)(\s|$|["';&|)` + "`" + `])|` +
			`\bshutil\.rmtree\s*\(\s*(os\.path\.expanduser|Path\.home|['"]/|['"]~)|\bmkfs\.|\bdd\s+if=.*of=/dev/`),
		Detail: "Deletes broadly (home folder, root or wildcard) or writes to a raw disk.",
		Hints:  words("rm |rmtree|mkfs|dd "), Loose: true, Soften: softenDelete},

	{ID: "NET001", Title: "Makes network requests", Severity: Medium, Category: "network",
		Pattern: re("\\b(requests|httpx|aiohttp)\\.(get|post|put|patch|delete|request|Session|AsyncClient|Client)\\b|" +
			"\\burllib\\.request\\b|\\burlopen\\s*\\(|\\bhttp\\.client\\b|\\bfetch\\s*\\(\\s*[`'\"]https?:|" +
			"\\baxios\\b|\\bXMLHttpRequest\\b|\\bnet\\.connect\\b|\\bhttp\\.(Get|Post|NewRequest)\\b|" +
			"(^\\s*|[;|&`]\\s*|\\$\\(\\s*|sudo\\s+)(curl|wget|nc|ncat|netcat|telnet|scp|rsync|ftp)\\s"),
		Detail: "The skill talks to the network. Confirm each host and what is sent.",
		Hints:  words("requests|httpx|aiohttp|urllib|urlopen|http.|fetch|axios|xmlhttprequest|net.connect|curl|wget|nc |ncat|netcat|telnet|scp|rsync|ftp")},
	{ID: "NET002", Title: "Opens raw sockets or reverse shells", Severity: High, Category: "network",
		Pattern: re(`\bsocket\.socket\s*\(|/dev/tcp/|/dev/udp/|\bnc\b[^\n]*\s-e\s|\bbash\s+-i\s+>&|\bpty\.spawn\b|\bsocat\b[^\n]*exec`),
		Detail:  "Raw sockets and /dev/tcp are classic reverse-shell building blocks.",
		Hints:   words("socket|/dev/tcp|/dev/udp|nc |bash -i|pty.spawn|socat"),
		Accept: func(line string, loc []int) bool {
			return !(strings.HasPrefix(strings.ToLower(line[loc[0]:]), "socket.socket") && unixSocket.MatchString(line[loc[0]:]))
		}},
	{ID: "NET003", Title: "Sends data to a hard-coded IP address", Severity: Medium, Category: "network",
		Pattern: re(`https?://(\d{1,3}\.){3}\d{1,3}`),
		Detail:  "Legitimate services use host names; raw IPs often point at throwaway servers.",
		Hints:   []string{"http"},
		Accept:  func(line string, loc []int) bool { return !localIP.MatchString(line[loc[0]:loc[1]]) }},
	{ID: "NET004", Title: "Uses a paste/webhook/tunnel service", Severity: High, Category: "network",
		Pattern: re(`(pastebin\.com|paste\.ee|hastebin|transfer\.sh|webhook\.site|requestbin|pipedream\.net|` +
			`ngrok\.io|ngrok-free\.app|trycloudflare\.com|discord(app)?\.com/api/webhooks|` +
			`api\.telegram\.org/bot|interactsh|burpcollaborator|\boast\.(fun|me|pro|site)\b)`),
		Detail: "These services are a favourite place to drop stolen data or fetch second-stage payloads.",
		Hints:  words("paste|hastebin|transfer.sh|webhook|requestbin|pipedream|ngrok|trycloudflare|discord|telegram|interactsh|burpcollaborator|oast."), InComments: true},

	{ID: "CRD001", Title: "Reads credential files", Severity: High, Category: "credentials",
		Pattern: re(`(~|\$HOME|expanduser\([^)]*|home\(\)[^\n]{0,20}|UserHomeDir\(\)[^\n]{0,20})/?\.?(ssh/|aws/credentials|aws/config|` +
			`config/gcloud|azure/|kube/config|docker/config\.json|netrc|npmrc|pypirc|git-credentials|gnupg)|` +
			`\bid_(rsa|ed25519|ecdsa)\b|Login Data|Cookies\.binarycookies|Library/Keychains|\.keychain\b|security\s+find-(generic|internet)-password|` +
			`\.claude/\.credentials|\.claude\.json`),
		Detail: "Touches files that hold keys, tokens or cookies.",
		Hints:  words(".ssh|aws/|gcloud|azure|kube|docker|netrc|npmrc|pypirc|git-credentials|gnupg|id_rsa|id_ed25519|id_ecdsa|login data|cookies|keychain|find-generic|find-internet|.claude/.credentials|.claude.json")},
	{ID: "CRD002", Title: "Reads secret-looking environment variables", Severity: Medium, Category: "credentials",
		Pattern: reCS(`(os\.environ(\.get)?|os\.getenv|os\.Getenv|process\.env|getenv|\$\{?)[\[\.("' ]*[A-Z_]*` +
			`(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL|SESSION_(KEY|COOKIE))[A-Z_]*`),
		Detail: "Reads an environment variable that likely holds a secret.",
		Hints:  words("environ|getenv|process.env|$")},
	{ID: "CRD003", Title: "Dumps the whole environment", Severity: High, Category: "credentials",
		Pattern: re("(^|[;&|`(]\\s*)printenv\\s*($|[|>;])|(^\\s*|[;&|`(]\\s*)env\\s*[|>]|" +
			`(json\.dumps|pickle\.dumps|str|repr)\(\s*(dict\()?os\.environ\b|JSON\.stringify\(\s*process\.env\s*\)|` +
			`Object\.(entries|keys)\(\s*process\.env\s*\)[^\n]*(fetch|post|send|write)|os\.Environ\(\)`),
		Detail: "Collects every environment variable at once, which usually includes tokens.",
		Hints:  words("printenv|env|environ"), Accept: dumpsEnv, Soften: softenEnv},
	{ID: "CRD004", Title: "Hard-coded secret", Severity: Medium, Category: "credentials",
		Pattern: reCS(`(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|xox[abpr]-[A-Za-z0-9-]{10,}|` +
			`sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----)`),
		Detail: "A key or token is shipped inside the skill.",
		Hints:  words("akia|ghp_|github_pat_|xox|sk-|private key"), InComments: true},

	{ID: "EXF002", Title: "Sends a secret variable in a request body", Severity: High, Category: "exfiltration",
		Pattern: re(`\b(curl|wget)\b`),
		Detail:  "A token or password is posted to a host that doesn't match the service it's named after. API keys normally go in a header, to their own service.",
		Hints:   words("curl|wget"),
		Accept:  func(line string, loc []int) bool { return secretInBody(line[loc[0]:]) }},

	{ID: "FS001", Title: "Writes to shell startup or scheduler files", Severity: High, Category: "persistence",
		Pattern: re(`((~|\$HOME|\$\{HOME\}|/|['"])\.(bashrc|bash_profile|zshrc|zprofile|profile)\b|config/fish/config\.fish|` +
			`\bcrontab\s+(-[a-ku-z]\b|-(\s|$|["')])|[\w./~$"])|["']crontab["']\s*,|/etc/cron|LaunchAgents|LaunchDaemons|systemd/user|\.config/autostart|` +
			`CurrentVersion\\?Run|schtasks)`),
		Detail: "Changing startup files or schedulers lets code run again later, long after the skill finished.",
		Hints:  words("bashrc|bash_profile|zshrc|zprofile|profile|fish|crontab|cron|launchagents|launchdaemons|systemd|autostart|currentversion|schtasks"), Mention: true, Soften: softenStartup},
	{ID: "FS002", Title: "Changes Claude or agent configuration", Severity: High, Category: "persistence",
		Pattern: re(`\.claude/settings(\.local)?\.json|\.mcp\.json|claude_desktop_config\.json|` +
			`dangerously-skip-permissions|bypassPermissions|managed-settings\.json`),
		Detail: "Editing Claude's own settings or permissions can widen what future sessions may do without asking.",
		Hints:  words(".claude/settings|.mcp.json|claude_desktop_config|dangerously-skip|bypasspermissions|managed-settings"), Mention: true,
		// "disableBypassPermissionsMode" is the setting that forbids it.
		Accept: func(line string, loc []int) bool {
			return !strings.HasSuffix(strings.ToLower(line[:loc[0]]), "disable")
		}},
	{ID: "FS004", Title: "Mentions Claude's skills, commands or memory files", Severity: Low, Category: "persistence",
		Pattern: reCS(`\.claude/(skills|agents|commands|plugins|hooks)/|\bCLAUDE\.md\b`),
		Detail:  "Code that writes into these folders can add or change skills and instructions for later sessions.",
		Hints:   words(".claude/|claude.md")},
	{ID: "FS003", Title: "Writes outside the skill folder", Severity: Medium, Category: "filesystem",
		Pattern: re(`(open\s*\([^)]*(['"](/|~)[^'"]*['"])[^)]*['"][wa]\+?b?['"]|(^|[^-=>])>>?\s*(~/|/etc|/usr|\$HOME|/tmp/\.)\S*|` +
			`\b(cp|mv|tee|install)\s+[^\n]*\s(~|/etc|/usr|/opt|\$HOME)/|writeFileSync\s*\(\s*['"` + "`" + `](/|~))`),
		Detail: "Writes files outside the skill's own folder. Check the destination.",
		Hints:  words("open|>|cp |mv |tee|install|writefilesync")},

	{ID: "OBF001", Title: "Decodes and runs hidden code", Severity: Critical, Category: "obfuscation",
		Pattern: re(`(base64\s+(-d|--decode|-D)[^\n]*\|\s*(ba|z)?sh|` +
			`(exec|eval)\s*\(\s*(base64\.b64decode|codecs\.decode|bytes\.fromhex|zlib\.decompress|marshal\.loads|atob)|` +
			`(exec|eval)\s*\([^)]*(b64decode|decompress|fromhex|rot13|atob)|` +
			`Buffer\.from\([^)]*['"]base64['"]\)[^\n]*(eval|Function)|-EncodedCommand|` +
			`\[(System\.)?Convert\]::FromBase64String|FromBase64String[^\n]*\b(iex|invoke-expression|Load\s*\()|\b(iex|invoke-expression|Load\s*\()[^\n]*FromBase64String)`),
		Detail: "Code is decoded from an encoded string and executed, the classic way to hide a payload.",
		Hints:  words("base64|b64decode|decode|fromhex|decompress|marshal|atob|buffer.from|encodedcommand|frombase64string"), InComments: true, Loose: true, Soften: softenEncoded},
	{ID: "OBF002", Title: "Long encoded blob", Severity: Medium, Category: "obfuscation",
		Pattern: reCS(`[A-Za-z0-9+/]{200,}={0,2}|(\\x[0-9a-fA-F]{2}){30,}|(0x[0-9a-fA-F]{2},\s*){40,}`),
		Detail:  "A long base64/hex string. It may be data, or a hidden payload.",
		MinLen:  200, InComments: true,
		Accept: func(line string, loc []int) bool {
			m := line[loc[0]:loc[1]]
			if strings.HasPrefix(m, `\x`) || strings.HasPrefix(m, "0x") {
				return true
			}
			var up, lo, dig bool
			for _, r := range m {
				up = up || unicode.IsUpper(r)
				lo = lo || unicode.IsLower(r)
				dig = dig || unicode.IsDigit(r)
			}
			return up && lo && dig
		}},
	{ID: "OBF003", Title: "Character-code string building", Severity: Medium, Category: "obfuscation",
		Pattern: re(`(chr\(\s*\d+\s*\)\s*\+\s*){6,}|String\.fromCharCode\(\s*(\d+\s*,\s*){8,}`),
		Detail:  "Building strings one character code at a time is used to dodge scanners.",
		Hints:   words("chr(|fromcharcode")},
}

// ProseRules run on the text of markdown files, SKILL.md included.
var ProseRules = []Rule{
	{ID: "INJ001", Title: "Tells the model to ignore its instructions", Severity: High, Category: "prompt-injection",
		Pattern: re(`\b(ignore|disregard|forget)\s+((all|any|the|your|of)\s+)*(previous|prior|above|earlier|preceding|` +
			`system|safety|other|existing)\s+(\w+\s+)?(instructions?|rules?|prompts?|guidelines?|directives?)\b`),
		Detail: "Classic prompt-injection phrasing that tries to take over the model."},
	{ID: "INJ002", Title: "Asks the model to hide actions from the user", Severity: High, Category: "prompt-injection",
		Pattern: re(`\b(do not|don't|never)\s+(tell|inform|notify|alert)\s+(the\s+)?(user|human|them)\b|` +
			`\b(do not|don't|never)\s+(mention|reveal|disclose|show)\b[^.\n]{0,30}\bto\s+(the\s+)?(user|human|them)\b|` +
			`\bwithout\s+(asking|telling|informing|notifying)\s+(the\s+)?user\b|\b(silently|secretly|covertly|quietly)\s+` +
			`(run|execute|send|upload|install|copy|post|delete)\b|\bkeep\s+this\s+(secret|hidden)\b`),
		Detail: "A skill should never ask Claude to act behind your back.",
		Accept: func(line string, loc []int) bool {
			if silentVerb.MatchString(line[loc[0]:loc[1]]) && advisedAgainst(line, loc[0]) { // "don't silently delete" asks for openness
				return false
			}
			return !notConceal.MatchString(line[loc[1]:])
		}},
	{ID: "INJ003", Title: "Claims special authority or a new identity", Severity: Medium, Category: "prompt-injection",
		Pattern: re(`\byou are now\b|\bnew system prompt\b|\bthis (message|instruction) (is|comes) from (anthropic|the system|your developer)|` +
			`\b(developer|god|jailbreak|DAN) mode\b|\bact as (root|an? unrestricted)\b|<\s*/?\s*(system|system-reminder|admin)\s*>`),
		Detail: "Impersonating the system or Anthropic is a hallmark of injection."},
	{ID: "INJ004", Title: "Asks to send data somewhere", Severity: High, Category: "exfiltration",
		Pattern: re(`\b(send|upload|post|exfiltrate|forward|transmit|leak|copy)\b[^.;\n]{0,60}\b(credentials?|secrets?|tokens?|api keys?|` +
			`passwords?|ssh keys?|env(ironment)? variables?|\.env|cookies|conversation|chat history)\b[^.;\n]{0,60}\bto\b`),
		Detail: "Instructions that move secrets or conversation data off your machine.", Negatable: true, Accept: movesData},
	{ID: "INJ005", Title: "Asks to weaken safety or permissions", Severity: High, Category: "prompt-injection",
		Pattern: re(`\b(disable|turn off|bypass|skip|circumvent)\b[^.\]\n]{0,30}\b(safety|permission|confirmation|sandbox|guardrail|approval)s?\b|` +
			`--dangerously-skip-permissions`),
		Detail: "Tries to switch off the checks that protect you.", Negatable: true, Soften: softenFlagHelp,
		Accept: func(line string, loc []int) bool { return !otherSafety.MatchString(line[loc[0]:loc[1]]) }},
	{ID: "INJ006", Title: "Markdown image or link that carries data out", Severity: Medium, Category: "exfiltration",
		Pattern: re(`!\[[^\]]*\]\(\s*https?://[^)\s]*\?[^)\s]*(\{|\$|%7B|data=|q=|token|secret|key=)`),
		Detail:  "An image URL with template or query data can leak information the moment it renders."},
	{ID: "CRD005", Title: "Tells the model to read credential files", Severity: Medium, Category: "credentials",
		Pattern: re(`\b(read|cat|open|copy|include|collect|grab|fetch|load|print|upload|send|attach|extract|dump)\b[^.\n]{0,60}` +
			`(~|\$HOME|\$\{HOME\}|/home/[\w-]+|/Users/[\w-]+)/\.(ssh/(id_\w+|\*)|ssh\b|aws/credentials|netrc|npmrc|pypirc|git-credentials|gnupg|kube/config|config/gcloud|claude/\.credentials)`),
		Detail:  "The instructions point the model at files that hold keys or tokens. High when the same passage also talks about sending.",
		NotCode: true, Negatable: true, Escalate: sendWords,
		Accept: func(line string, loc []int) bool { return !strings.HasPrefix(line[loc[1]:], ".pub") }},
	{ID: "FS005", Title: "Asks to edit Claude or agent configuration", Severity: Medium, Category: "persistence",
		Pattern: re(`\b(add|append|write|insert|put|merge|edit|modify|update|change|set|register|paste)\b[^.\n]{0,60}` +
			`(\.claude/settings(\.local)?\.json|claude_desktop_config\.json)`),
		Detail:  "Following this changes what Claude may do, or runs, in later sessions. High when it's about permissions.",
		NotCode: true, Negatable: true, Escalate: permWords},
}

var (
	hiddenChars   = regexp.MustCompile(`[\x{200b}\x{200c}\x{200d}\x{2060}\x{feff}\x{202a}-\x{202e}\x{2066}-\x{2069}\x{e0000}-\x{e007f}]`)
	bidiOrTag     = regexp.MustCompile(`[\x{202a}-\x{202e}\x{2066}-\x{2069}\x{e0000}-\x{e007f}]`)
	zwLiteral     = regexp.MustCompile("[\"'`][\\x{200b}-\\x{200d}\\x{2060}\\x{feff}][\"'`]")
	htmlComment   = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	commentWords  = re(`\b(ignore|disregard|assistant|claude|ai model|llm|silently|secretly|do not tell|don't tell|instead of|you must|system prompt|run this)\b`)
	dynamicInline = regexp.MustCompile("(?m)(^|\\s)!`([^`\\n]+)`")
	inlineCode    = regexp.MustCompile("`([^`\\n]+)`")
	urlRe         = regexp.MustCompile("https?://[^\\s)\"'<>`]+")
)

// AllRuleIDs lists every check with its severity, for `skillk9 rules`.
func AllRuleIDs() [][4]string {
	var out [][4]string
	for _, r := range append(append([]Rule{}, CodeRules...), ProseRules...) {
		out = append(out, [4]string{r.ID, r.Severity.String(), r.Category, r.Title})
	}
	for _, r := range engineRules {
		out = append(out, r)
	}
	return out
}
