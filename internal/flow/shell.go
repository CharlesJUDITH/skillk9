package flow

import (
	"regexp"
	"strings"
)

var (
	shAssign = regexp.MustCompile(`^\s*(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)?)?([A-Za-z_]\w*)=(.*)$`)
	shVar    = regexp.MustCompile(`\$\{?([A-Za-z_]\w*)`)
	shSubst  = regexp.MustCompile("\\$\\(|`")
	shEnv    = regexp.MustCompile("(\\$\\(|`|\\|\\s*)\\s*(printenv|env|export -p|set)\\s*(\\||\\)|`|$)")
	shUnpack = regexp.MustCompile(`\bbase64\s+(-d|-D|--decode)|\bxxd\s+-r|\bopenssl\s+(enc|base64)\b.*\s-d\b|\b(gunzip|zcat|gzip\s+-d)\b`)
	shRun    = regexp.MustCompile(`(^|[;&|({]\s*|\b(?:then|do|else|sudo|exec)\s+)(eval|(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*-c|python[\d.]*\s+-c|node\s+-e|perl\s+-e|ruby\s+-e|source\s+/dev/stdin\s+<<<|(?:ba|z|da|k)?sh\s+<<<)\s*(.*)$`)
	shPiped  = regexp.MustCompile(`\b(?:echo|printf|cat\s+<<<)\s+(.*?)\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[\d.]*|node|perl|ruby)\s*(?:-\s*)?(?:$|[;&)])`)
	shLone   = regexp.MustCompile(`^\s*["']?\$\{?([A-Za-z_]\w*)\}?["']?\s*($|[;&)#])`)
	shBody   = regexp.MustCompile(`\s(-d|--data[\w-]*|-F|--form[\w-]*|--json|-T|--upload-file|--post-data|--post-file)\b`)
	shWord   = regexp.MustCompile(`[^\s"'<>|;&()@=` + "`" + `]+`)
)

// ReadShell follows shell variables: a key file read into $X and sent, or a
// download kept in $X and run. Files and pipes on one line have their own rules.
func ReadShell(file, text string) []Finding {
	vars := map[string][]Source{}
	var out []Finding
	next := 1
	for _, l := range strings.Split(strings.ReplaceAll(text, "\\\n", " \x01"), "\n") {
		line := next
		next += 1 + strings.Count(l, "\x01") // a command over several lines
		l = strings.ReplaceAll(l, "\x01", "")
		if t := strings.TrimSpace(l); t == "" || t[0] == '#' {
			continue
		}
		used := func(s string) []Source {
			var from []Source
			for _, m := range shVar.FindAllStringSubmatch(s, -1) {
				from = merge(from, vars[m[1]])
			}
			return from
		}
		if m := shAssign.FindStringSubmatch(l); m != nil {
			from := used(m[2])
			if shSubst.MatchString(m[2]) {
				add := func(lb Label, name string) {
					from = merge(from, []Source{{Label: lb, File: file, Line: line, Name: name}})
				}
				if fetchCmd.MatchString(m[2]) {
					if h := anyHost.FindStringSubmatch(m[2]); h == nil {
						add(Network, "")
					} else if !isLocal(strings.ToLower(h[1])) {
						add(Network, strings.ToLower(h[1]))
					}
				}
				if shUnpack.MatchString(m[2]) {
					add(Decoded, "base64")
				}
				if shEnv.MatchString(m[2]) {
					add(EnvAll, "env")
				}
				if catCmd.MatchString(m[2]) || strings.Contains(m[2], "$(<") {
					for _, w := range shWord.FindAllString(m[2], -1) {
						w = strings.ReplaceAll(strings.ReplaceAll(w, "${HOME}", "~"), "$HOME", "~")
						if isSecretPath(w) {
							add(SecretFile, w)
						}
					}
				}
			}
			vars[m[1]] = from
			if !strings.Contains(m[2], ";") {
				if !fetchCmd.MatchString(m[2]) { // X=$(curl -d "$KEYS" …) still sends
					continue
				}
			}
		}
		if sendCmd.MatchString(l) {
			host := ""
			if h := anyHost.FindStringSubmatch(l); h != nil {
				host = strings.ToLower(h[1])
			}
			place := URL
			if shBody.MatchString(l) || strings.Contains(l, "|") || strings.Contains(l, "<<<") {
				place = Body
			}
			for _, s := range used(l) {
				if (s.Label == SecretFile || s.Label == EnvAll) && !isLocal(host) {
					out = append(out, Finding{Kind: Leaves, File: file, Line: line, From: s, Host: host, Place: place, To: anyHost.FindString(l)})
				}
			}
		}
		run := ""
		if m := shRun.FindStringSubmatch(l); m != nil {
			run = m[3]
		} else if m := shPiped.FindStringSubmatch(l); m != nil {
			run = m[1]
		} else if m := shLone.FindStringSubmatch(l); m != nil {
			run = "$" + m[1]
		}
		if run != "" {
			part := strings.Trim(shVar.ReplaceAllString(run, ""), "\"'{} \t") != ""
			for _, s := range used(run) {
				if s.Label == Network || s.Label == Decoded {
					f := Finding{Kind: Runs, File: file, Line: line, From: s, Part: part}
					if s.Label == Network {
						f.Host = s.Name
					}
					out = append(out, f)
				}
			}
		}
	}
	return out
}
