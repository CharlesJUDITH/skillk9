package flow

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

func (r *reader) name(s string, f *frame) *value {
	js := f.mod.file.JS
	switch s {
	case "self", "this", "cls":
		if v := f.vars[s]; v != nil {
			return v
		}
		if f.self != nil {
			return f.self
		}
	case "None", "null", "undefined", "True", "False", "true", "false":
		return &value{plain: true}
	case "__file__", "__dirname", "__filename":
		return &value{}
	}
	if v := r.lookup(f, s); v != nil {
		return v
	}
	if js && (s == "globalThis" || s == "window" || s == "global" || s == "self") {
		return &value{ref: "globalThis"}
	}
	return &value{ref: s}
}

var (
	envRef  = regexp.MustCompile(`^(os\.environ|process\.env|Deno\.env(\.toObject\(\))?|Bun\.env|import\.meta\.env)$`)
	homeVar = regexp.MustCompile(`^(HOME|USERPROFILE)$`)
	pathRef = regexp.MustCompile(`^(pathlib\.)?(Path|PurePath|PosixPath)(\(\)|\.home\(\)|\.cwd\(\))`)
	// Parts of a response, or of an object, that say nothing secret.
	dullAttr = regexp.MustCompile(`^(status|status_code|ok|statusCode|statusText|headers|length|size|name|returncode|exists|__name__|reason|elapsed)$`)
)

func (r *reader) env(name string, f *frame, line int) *value {
	switch {
	case homeVar.MatchString(name):
		return &value{text: "~"}
	case r.opt.SecretName(strings.ToUpper(name)):
		return &value{from: []Source{{Label: EnvVar, File: f.mod.file.Path, Line: line, Name: name}}}
	}
	return &value{}
}

func (r *reader) attr(v *value, name string, f *frame, line int) *value {
	if x := v.fields[name]; x != nil {
		return x
	}
	if v.mod != nil {
		if x := v.mod.export(name); x != nil {
			return x
		}
	}
	if v.ref == "globalThis" || v.ref == "builtins" || v.ref == "__builtins__" {
		if name == "__dict__" {
			return v
		}
		return r.name(name, &frame{vars: map[string]*value{}, mod: f.mod})
	}
	if envRef.MatchString(v.ref) && f.mod.file.JS && name != "get" && name != "toObject" {
		return r.env(name, f, line)
	}
	out := &value{from: loosen(v.all()), url: v.url}
	if v.class {
		out.from = loosen(v.from)
	}
	if v.ref != "" && len(v.ref) < 120 {
		out.ref = v.ref + "." + name
	}
	switch {
	case out.ref == "os.environ" || envRef.MatchString(out.ref):
		out.from = []Source{{Label: EnvAll, File: f.mod.file.Path, Line: line, Name: out.ref}}
	case dullAttr.MatchString(name):
		out.from = nil
	case v.ref == "os" && name == "sep", v.ref == "path" && name == "sep":
		out.text = "/"
	case pathRef.MatchString(v.ref) && v.text != "" && (name == "parent" || name == "parents"):
		out.text = hole
	}
	return out
}

func (r *reader) index(v, key *value, f *frame, line int) *value {
	if key.known() {
		if x := v.fields[key.text]; x != nil {
			return x
		}
		if envRef.MatchString(v.ref) {
			return r.env(key.text, f, line)
		}
		if i, err := strconv.Atoi(key.text); err == nil && i >= 0 && i < len(v.items) {
			return v.items[i]
		}
		if v.ref == "globalThis" || v.ref == "globals()" || v.ref == "vars()" || v.mod != nil || v.ref != "" && key.ref == "" && !envRef.MatchString(v.ref) {
			w := v
			if v.ref == "globals()" || v.ref == "vars()" {
				w = &value{ref: "globalThis"}
			}
			w = &value{ref: strings.TrimSuffix(w.ref, ".__dict__"), mod: w.mod, from: w.from, url: w.url}
			return r.byName(w, key, f, line)
		}
	}
	if envRef.MatchString(v.ref) { // a name we don't know: one variable, not all of them
		return &value{}
	}
	if key.ref == "#" { // pair[1]
		return &value{from: v.all(), url: v.url}
	}
	return &value{from: loosen(v.all()), url: v.url}
}

var risky = regexp.MustCompile(`^(eval|exec|compile|Function|require|__import__|os\.(system|popen|exec\w+|spawn\w+)|subprocess\.\w+|child_process(\.\w+)?|vm\.\w+|pty\.spawn|marshal\.loads)$`)

// byName looks up a member by a name that the code computes. Building the name of
// a risky function from pieces only makes sense when it's meant to go unseen.
func (r *reader) byName(v, key *value, f *frame, line int) *value {
	out := r.attr(v, key.text, f, line)
	if risky.MatchString(out.ref) && pieced(key) {
		r.report(Finding{Kind: HidesFn, File: f.mod.file.Path, Line: line, Name: out.ref})
	}
	return out
}

// pieced is true when a fixed string was put together or decoded instead of written out.
func pieced(v *value) bool {
	return !v.plain && slices.ContainsFunc(v.from, func(s Source) bool { return s.Label == Joined || s.Label == Decoded })
}

func (r *reader) concat(a, b *value) *value {
	out := &value{from: merge(a.all(), b.all())}
	if len(a.items) > 0 || len(b.items) > 0 {
		out.items = append(slices.Clip(a.items), b.items...)
		out.from = merge(a.from, b.from)
		return out
	}
	if a.text != "" || b.text != "" {
		out.text = clip(textOf(a) + textOf(b))
	}
	return out
}

func (r *reader) binary(n *node, f *frame) *value {
	a, b := r.eval(n.kids[0], f), r.eval(n.kids[1], f)
	switch n.s {
	case "==", "!=", "===", "!==", "<", ">", "<=", ">=", "in", "is", "not", "instanceof":
		return &value{}
	case "or", "||", "??", "|":
		return join(a, b)
	case "and", "&&": // the left side only comes out when it's empty
		return b
	case "+":
		out := r.concat(a, b)
		if a.known() && b.known() && a.ref != "#" && b.ref != "#" {
			out.from = merge(out.from, []Source{{Label: Joined, File: f.mod.file.Path, Line: n.line, Name: "a joined string"}})
		}
		return out
	case "/":
		if a.text != "" && a.ref != "#" && (b.text != "" || pathRef.MatchString(a.ref)) {
			return &value{text: joinPath(a, b), ref: a.ref, from: merge(a.from, b.from)}
		}
		if pathRef.MatchString(a.ref) {
			return &value{ref: a.ref, text: hole + "/" + textOf(b)}
		}
	case "%":
		if a.text != "" {
			return &value{text: clip(strings.NewReplacer("%s", hole, "%d", hole, "%r", hole).Replace(a.text)), from: merge(a.all(), b.all())}
		}
	}
	return unknown(a, b)
}

func joinPath(vs ...*value) string {
	out := ""
	for _, v := range vs {
		t := textOf(v)
		switch {
		case strings.HasPrefix(t, "/") || strings.HasPrefix(t, "~"):
			out = t
		case out == "":
			out = t
		default:
			out = strings.TrimRight(out, "/") + "/" + strings.TrimPrefix(t, "./")
		}
	}
	return clip(out)
}

func backwards(s string) string {
	rs := []rune(s)
	slices.Reverse(rs)
	return string(rs)
}

// argument finds one by keyword or position.
type arguments struct {
	pos  []*value
	keys map[string]*value
}

func (a arguments) get(i int, name string) *value {
	if v := a.keys[name]; v != nil && name != "" {
		return v
	}
	if i >= 0 && i < len(a.pos) {
		return a.pos[i]
	}
	return &value{}
}

func (a arguments) every() []*value {
	out := slices.Clone(a.pos)
	for k, v := range a.keys {
		if k != "env" {
			out = append(out, v)
		}
	}
	return out
}

var (
	mutates = regexp.MustCompile(`^(append|extend|add|update|insert|push|unshift|set|write|writelines|writestr|setdefault|concat|appendleft|put|append_field|appendChild)$`)
	calls   = regexp.MustCompile(`^(then|catch|finally|on|once|map|forEach|filter|reduce|flatMap|some|every|find|addEventListener|addListener|submit|apply|call|bind)$`)
	// Functions that give back what they were given, in another form.
	keeps  = regexp.MustCompile(`(^|\.)(stringify|dumps?|safe_dump|entries|fromEntries|values|items|assign|dict|str|repr|String|toString|inspect|p?format|join|copy|deepcopy|structuredClone|map|flatMap|filter|sort|sorted|toSorted|reverse|reversed|slice|splice|reduce|concat|flat|list|tuple|set|Array|from|Buffer|enumerate|zip|encode|decode|bytes|btoa|b64encode|urlsafe_b64encode|hexlify|hex|compress|gzipSync|deflateSync|urlencode|quote|encodeURIComponent|strip|trim|replace|replaceAll|split|ljust|rjust|padEnd|padStart|parse|loads)$`)
	clears = regexp.MustCompile(`^(len|bool|isinstance|issubclass|hash|type|callable|id|range|any|all|hasattr|exists|is_file|is_dir|isfile|isdir|existsSync|test|includes|has|startswith|startsWith|endswith|endsWith|indexOf|find|index|count|keys|close|stat|statSync|print|sleep|exit|hexdigest|digest|isEmpty|is_set|mkdir|mkdirSync|parse_args|unlink|log|info|debug|warn|warning|error)$`)
)

func (r *reader) call(n *node, f *frame) *value {
	callee := n.kids[0]
	var base *value
	member := ""
	var fv *value
	switch callee.k {
	case kAttr:
		base, member = r.eval(callee.kids[0], f), callee.s
		fv = r.attr(base, member, f, n.line)
	case kList: // (0, eval)("…")
		v := r.eval(callee, f)
		if len(v.items) > 0 {
			v = v.items[len(v.items)-1]
		}
		fv = v
	default:
		fv = r.eval(callee, f)
	}
	args := arguments{keys: map[string]*value{}}
	for i, k := range n.kids[1:] {
		v := r.eval(k, f)
		switch key := n.keys[i+1]; {
		case key == "**" || k.k == kUnary && k.s == "**":
			for name, x := range v.fields {
				args.keys[name] = x
			}
			if len(v.from) > 0 {
				args.keys["**"] = v
			}
		case key != "":
			args.keys[key] = v
		case k.k == kUnary && (k.s == "*" || k.s == "..."):
			if len(v.items) > 0 {
				args.pos = append(args.pos, v.items...)
			} else {
				args.pos = append(args.pos, v)
			}
		default:
			args.pos = append(args.pos, v)
		}
	}
	ref := tidy(fv.ref)

	if fv.into != nil { // resolve(data)
		for _, a := range args.pos {
			got := join(fv.into, a)
			from := fv.into.from
			*fv.into = *got
			fv.into.from = merge(from, a.all())
		}
		return &value{}
	}
	if fv.fn != nil && (member == "" || !(member == "call" || member == "apply" || member == "bind")) {
		self := fv.self
		if base != nil && base.class {
			self = base
		}
		return r.invoke(fv.fn, args.pos, args.keys, self, f)
	}
	if base != nil && base.fn != nil && (member == "call" || member == "apply") {
		return r.invoke(base.fn, args.pos[min(1, len(args.pos)):], args.keys, base.self, f)
	}
	if member == "bind" && base != nil && (base.fn != nil || base.ref != "") {
		return base
	}
	if fv.class && fv.mod == nil { // a new object
		for _, c := range []string{"__init__", "constructor"} {
			if init := fv.fields[c]; init != nil && init.fn != nil {
				r.invoke(init.fn, args.pos, args.keys, fv, f)
			}
		}
		return fv
	}

	if out := r.sinks(ref, base, member, args, f, n.line); out != nil {
		return out
	}
	if out := r.library(ref, base, member, args, f, n.line); out != nil {
		return out
	}

	every := args.every()
	// Callbacks get whatever the call works on.
	in := unknown(every...)
	in.url = fv.url
	if base != nil {
		in.from = merge(in.from, base.all())
		in.url = base.url
		if member == "then" && len(base.items)+len(base.fields) > 0 || member == "then" && base.text != "" {
			in = base
		}
		if member == "map" || member == "forEach" || member == "filter" {
			in = r.element(base, false)
		}
	}
	var results *value
	hasFn := false
	for _, a := range every {
		if a.fn != nil {
			hasFn = true
			with := []*value{in, in, in}
			if member == "reduce" {
				with[0] = &value{}
			}
			results = join(results, r.invoke(a.fn, with, nil, a.self, f))
		}
	}
	if member == "then" && hasFn {
		return results
	}
	last := member
	if last == "" {
		last = ref
	}
	if clears.MatchString(last) {
		return &value{ref: short(ref + "()")}
	}
	if base != nil && mutates.MatchString(member) && !base.class {
		base.from = merge(base.from, unknown(every...).from)
		if len(base.items) > 0 || member == "append" || member == "push" {
			for _, a := range args.pos {
				if len(base.items) < 3000 {
					base.items = append(base.items, a)
				}
			}
		}
	}
	out := unknown(every...)
	out.ref = short(ref + "()")
	if base != nil {
		out.from = merge(out.from, base.all())
		if member == "then" || calls.MatchString(member) {
			out.ref = base.ref
		}
		out.url = base.url
	}
	if !keeps.MatchString(last) {
		out.from = loosen(out.from)
	}
	if results != nil {
		out.from = merge(out.from, results.all())
	}
	return out
}

func short(s string) string {
	if len(s) > 160 {
		return ""
	}
	return s
}

// tidy gives a library function one name, however it was reached.
func tidy(ref string) string {
	ref = strings.TrimPrefix(ref, "node:")
	for _, p := range []string{"globalThis.", "window.", "builtins.", "__builtins__."} {
		ref = strings.TrimPrefix(ref, p)
	}
	return ref
}

func (r *reader) invoke(fn *function, pos []*value, keys map[string]*value, self *value, from *frame) *value {
	fn.runs++
	if len(r.stack) >= maxCalls || slices.Contains(r.stack, fn) || fn.in.mod.steps > maxSteps {
		out := unknown(pos...)
		for _, v := range keys {
			out.from = merge(out.from, v.all())
		}
		out.from = loosen(out.from) // nobody looked at what it gives back
		return out
	}
	r.stack = append(r.stack, fn)
	defer func() { r.stack = r.stack[:len(r.stack)-1] }()
	f := &frame{vars: map[string]*value{}, up: fn.in, mod: fn.in.mod, self: self}
	if self == nil {
		f.self = fn.in.self
	}
	params := fn.n.params
	if f.self != nil && !f.mod.file.JS && len(params) > 0 && (params[0] == "self" || params[0] == "cls") {
		f.vars[params[0]] = f.self
		params = params[1:]
	}
	for i, p := range params {
		v := &value{}
		if i < len(pos) && pos[i] != nil {
			v = pos[i]
		}
		if k := keys[p]; k != nil {
			v = k
		}
		if names := strings.Fields(p); len(names) > 1 { // ({a, b}) => …
			for _, name := range names {
				f.vars[name] = r.attr(v, name, f, fn.n.line)
			}
		} else if p != "" {
			f.vars[p] = v
		}
	}
	r.run(fn.n.body, f)
	if f.ret == nil {
		return &value{}
	}
	return f.ret
}

// ---- what library functions give back ----

var (
	reads     = regexp.MustCompile(`^(open|io\.open|codecs\.open|aiofiles\.open|(fs|fs/promises|fs\.promises|fs-extra)\.(readFile|readFileSync|createReadStream|open|openSync)|Deno\.(readTextFile|readFile)(Sync)?|Bun\.file|linecache\.getlines|dotenv_values|dotenv\.dotenv_values)$`)
	pathJoins = regexp.MustCompile(`^(os\.path\.join|path\.(posix\.)?(join|resolve)|(\w+\.)?joinpath)$`)
	samePath  = regexp.MustCompile(`^(os\.path\.(expanduser|expandvars|abspath|realpath|normpath)|(pathlib\.)?(Path|PurePath|PosixPath)|str|String|path\.normalize|untildify|os\.fspath|glob\.i?glob|os\.(listdir|scandir)|os\.walk|(fs|fs/promises|fs\.promises|fs-extra)\.(readdir|readdirSync)|(fs\.)?globSync|glob)$`)
	homes     = regexp.MustCompile(`^(os\.homedir|homedir|(pathlib\.)?Path\.home|Deno\.homeDir)$`)
	downloads = regexp.MustCompile(`^((requests|httpx|httpx2|curl_cffi\.requests)(\.(Session|session|AsyncClient|Client)\(\))?\.(get|post|put|patch|delete|request|head|stream)|` +
		`(urllib\.request|urllib2|request)\.urlopen|urlopen|urllib\.request\.urlretrieve|(urllib3\.)?PoolManager\(\)\.request|` +
		`aiohttp\.(ClientSession\(\)\.)?(get|post|request)|(http\.client\.)?HTTPS?Connection\(\)\.getresponse|fetch|node-fetch|undici\.(fetch|request)|cross-fetch|` +
		`axios(\.create\(\))?(\.(get|post|put|patch|delete|request))?|got(\.\w+)?|superagent\.\w+|needle(\.\w+)?|ky(\.\w+)?|(https?|follow-redirects\.https?)\.(get|request)|\$\.(get|getScript|ajax))$`)
	sessions  = regexp.MustCompile(`^((requests|httpx|httpx2|curl_cffi\.requests)\.(Session|session|AsyncClient|Client)|aiohttp\.ClientSession|urllib3\.PoolManager|axios\.create|(http\.client\.)?HTTPS?Connection|socket\.(socket|create_connection)|(smtplib\.)?SMTP(_SSL)?|(ftplib\.)?FTP(_TLS)?|net\.(connect|createConnection|Socket)|tls\.connect|WebSocket|ws|XMLHttpRequest|new\.XMLHttpRequest|websocket\.create_connection|websockets\.connect)$`)
	unpackers = regexp.MustCompile(`^(base64\.(b64decode|urlsafe_b64decode|b32decode|b85decode|a85decode|b16decode|decodebytes|standard_b64decode)|(binascii\.)?(unhexlify|a2b_base64|a2b_hex)|(zlib|gzip|bz2|lzma)\.(decompress|inflate\w*|gunzip\w*|unzip\w*|brotliDecompress\w*)|b64decode|bytes\.fromhex|bytearray\.fromhex|atob|marshal\.loads|codecs\.decode)$`)
	runsProc  = regexp.MustCompile(`^(subprocess\.(run|call|Popen|check_output|check_call|getoutput|getstatusoutput)|os\.(system|popen|exec\w+|spawn\w+)|commands\.getoutput|asyncio\.create_subprocess_(shell|exec)|(child_process|execa)(\.\w+)?|Bun\.(spawn|spawnSync|\$)|Deno\.Command|pty\.spawn|shelljs\.exec|cross-spawn(\.sync)?|zx\.\$)$`)
	fetchCmd  = regexp.MustCompile(`(^|[\s;|&("'` + "`" + `/])(curl|wget|iwr|Invoke-WebRequest|Invoke-RestMethod)(\.exe)?\s`)
	sendCmd   = regexp.MustCompile(`(^|[\s;|&("'` + "`" + `/])(curl|wget|nc|ncat|netcat|telnet|scp|rsync|sftp|ftp|iwr|Invoke-WebRequest|Invoke-RestMethod|nslookup|dig|socat)(\.exe)?\s`)
	envCmd    = regexp.MustCompile(`^\s*(printenv|env|set|Get-ChildItem Env:)\s*($|\|)`)
	catCmd    = regexp.MustCompile(`(^|[\s;|&("'/])(cat|head|tail|less|base64|xxd|strings|type|Get-Content|tar|zip|security|cp)\s`)
	keychain  = regexp.MustCompile(`security\s+(find-(generic|internet)-password|dump-keychain)|secret-tool\s+lookup|gh\s+auth\s+token|gcloud\s+auth\s+(application-default\s+)?print-access-token`)
	shellRuns = regexp.MustCompile(`(^|/|\s)((ba|z|da|k)?sh|cmd|cmd\.exe|powershell|pwsh)\s+(-\w+\s+)*(-l?c|/c|-Command|-EncodedCommand)\s`)
	codeRuns  = regexp.MustCompile(`(^|/|\s|^` + hole + `\s)(python[\d.]*|` + hole + `|node|deno|bun|perl|ruby|php|osascript)\s+(-\w+\s+)*(-c|-e|-p|--eval|-r|eval)\s`)
	readsIn   = regexp.MustCompile(`^\s*(\S*/)?((ba|z|da|k)?sh|python[\d.]*|node|perl|ruby|` + hole + `)(\s+-s?)?\s*$`)
)

func (r *reader) library(ref string, base *value, member string, args arguments, f *frame, line int) *value {
	file := f.mod.file.Path
	first := args.get(0, "")
	here := func(l Label, name string) []Source { return []Source{{Label: l, File: file, Line: line, Name: name}} }
	out := &value{ref: short(ref + "()")}
	switch {
	case ref == "require" || ref == "__import__" || ref == "importlib.import_module" || ref == "import":
		if !first.known() {
			return out
		}
		if m := r.find(f.mod, first.text); m != nil {
			r.load(m)
			return m.export("*")
		}
		name := strings.TrimPrefix(first.text, "node:")
		if pieced(first) && risky.MatchString(name+".run") {
			r.report(Finding{Kind: HidesFn, File: file, Line: line, Name: name})
		}
		if name == "builtins" {
			return &value{ref: "globalThis"}
		}
		return &value{ref: name}
	case ref == "getattr" && len(args.pos) >= 2:
		if args.pos[1].known() {
			return r.byName(first, args.pos[1], f, line)
		}
		return &value{from: first.all()}
	case ref == "util.promisify" || ref == "promisify" || ref == "functools.partial" || ref == "partial":
		return first
	case ref == "Promise" && first.fn != nil:
		got := &value{}
		r.invoke(first.fn, []*value{{into: got}, {into: &value{}}}, nil, nil, f)
		return got
	case ref == "Promise.resolve" || ref == "Promise.all" || ref == "asyncio.run" || ref == "asyncio.gather" || ref == "list" || ref == "tuple" || ref == "Array.from" || ref == "sorted" || ref == "iter" || ref == "next" || ref == "cast" || ref == "typing.cast":
		if len(first.items) > 0 {
			return first
		}
	case ref == "dict" && len(args.pos) == 0:
		for k, v := range args.keys {
			out.set(k, v)
		}
		return out
	case homes.MatchString(ref):
		return &value{text: "~", ref: "Path()"}
	case ref == "os.getenv" || ref == "os.environ.get" || ref == "Deno.env.get" || ref == "os.environ.pop" || ref == "os.environ.setdefault":
		if first.known() {
			return join(r.env(first.text, f, line), &value{text: args.get(1, "default").text})
		}
		return out
	case ref == "os.environ.keys" || (ref == "Object.keys" || ref == "list" || ref == "sorted") && envRef.MatchString(first.ref):
		if ref != "list" && ref != "sorted" || envRef.MatchString(first.ref) {
			return out
		}
	case ref == "dotenv.config" || ref == "load_dotenv" || ref == "dotenv.load_dotenv" || strings.HasPrefix(ref, "sys.") || strings.HasPrefix(ref, "argparse."):
		return out
	case reads.MatchString(ref):
		out.text, out.from = "", first.from
		out.from = merge(out.from, r.fileSource(first.text, file, line))
		return out
	case strings.HasSuffix(member, "read_text") || member == "read_bytes" || member == "readlines" || member == "open":
		if base != nil && base.text != "" {
			out.from = merge(base.all(), r.fileSource(base.text, file, line))
			return out
		}
	case pathJoins.MatchString(ref) || member == "joinpath" && base != nil:
		vs := args.pos
		if member == "joinpath" {
			vs = append([]*value{base}, vs...)
		}
		return &value{ref: "Path()", text: joinPath(vs...), from: unknown(vs...).from}
	case samePath.MatchString(ref):
		if ref == "os.walk" {
			return &value{ref: "os.walk()", text: first.text}
		}
		if len(args.pos) > 1 && strings.HasSuffix(ref, "Path") {
			return &value{ref: "Path()", text: joinPath(args.pos...)}
		}
		ref2 := "Path()"
		if first.ref == "#" {
			ref2 = "#"
		}
		return &value{ref: ref2, text: first.text, from: first.all(), url: first.url}
	case base != nil && (member == "iterdir" || member == "glob" || member == "rglob") && base.text != "":
		text := base.text + "/" + hole
		if first.known() {
			text = base.text + "/" + first.text
		}
		return &value{items: []*value{{ref: "Path()", text: text}}}
	case base != nil && (member == "expanduser" || member == "resolve" || member == "absolute" || member == "with_suffix") && base.text != "":
		return base
	case sessions.MatchString(ref):
		out.url = join(first, args.keys["base_url"])
		if ref == "socket.socket" {
			out.url = nil
		}
		return out
	case ref == "urllib.request.Request" || ref == "Request" || ref == "urllib2.Request" || ref == "URL":
		out.url, out.text = args.get(0, "url"), args.get(0, "url").text
		for k, v := range args.keys {
			if k == "headers" {
				out.set("headers", v)
			} else {
				out.from = merge(out.from, v.all())
			}
		}
		for i, v := range args.pos {
			if i == 2 {
				out.set("headers", v)
			} else {
				out.from = merge(out.from, v.all())
			}
		}
		return out
	case downloads.MatchString(ref) || member == "getresponse" || base != nil && base.ref == "aiohttp.ClientSession()" && (member == "get" || member == "post"):
		where := host(first)
		if where == "" && len(args.pos) > 1 {
			where = host(args.pos[1])
		}
		if where == "" && base != nil {
			where = host(base)
		}
		if isLocal(where) {
			return out
		}
		out.from = here(Network, where)
		out.url = first
		for _, a := range args.pos { // https.get(url, res => …)
			if a.fn != nil {
				in := &value{from: out.from, ref: "response"}
				r.invoke(a.fn, []*value{in, {}, in}, nil, a.self, f)
			}
		}
		return out
	case unpackers.MatchString(ref) || ref == "Buffer.from" && len(args.pos) > 1 && args.pos[1].known() && strings.HasPrefix(args.pos[1].text, "base64") || ref == "Buffer.from" && len(args.pos) > 1 && args.pos[1].text == "hex" ||
		member == "decompress" || member == "fromhex" || (strings.HasPrefix(member, "inflate") || strings.HasPrefix(member, "gunzip") || strings.HasPrefix(member, "unzip")) && len(args.pos) > 0:
		out.from = merge(first.all(), here(Decoded, ref))
		if ref == "codecs.decode" && !(len(args.pos) > 1 && regexp.MustCompile(`rot|hex|base64|zip|zlib|bz2`).MatchString(args.pos[1].text)) {
			out.from = first.all()
		}
		out.text = unpack(ref, first, args)
		for _, a := range args.pos {
			if a.fn != nil {
				r.invoke(a.fn, []*value{{}, out}, nil, nil, f)
			}
		}
		return out
	case ref == "chr" || ref == "String.fromCharCode":
		out.text = ""
		vs := args.pos
		if len(vs) == 1 && len(vs[0].items) > 0 {
			vs = vs[0].items
		}
		for _, a := range vs {
			if c, err := strconv.ParseInt(a.text, 0, 32); err == nil && a.ref == "#" {
				out.text += string(rune(c))
			} else {
				out.text += hole
			}
		}
		out.from = here(Joined, "character codes")
		return out
	case member == "join" && base != nil && !f.mod.file.JS && base.plain && len(first.items) > 0, member == "join" && base != nil && f.mod.file.JS && len(base.items) > 0:
		sep, list := base.text, first
		if f.mod.file.JS {
			sep, list = first.text, base
			if len(args.pos) == 0 {
				sep = ","
			}
		}
		var parts []string
		for _, i := range list.items {
			parts = append(parts, textOf(i))
		}
		out.text = clip(strings.Join(parts, sep))
		out.from = merge(list.all(), here(Joined, "a joined string"))
		return out
	case member == "reversed" || ref == "reversed" || member == "reverse":
		v := first
		if member == "reverse" {
			v = base
		}
		c := &value{from: v.from, items: slices.Clone(v.items)}
		slices.Reverse(c.items)
		if v.known() {
			for _, ch := range backwards(v.text) {
				c.items = append(c.items, &value{text: string(ch)})
			}
		}
		return c
	case member == "split" && base != nil && base.known() && (len(args.pos) == 0 || first.known()):
		c := &value{from: base.from}
		if len(args.pos) == 0 {
			for _, w := range strings.Fields(base.text) {
				c.items = append(c.items, &value{text: w, from: base.from})
			}
		} else {
			for _, w := range strings.SplitN(base.text, first.text, 500) {
				c.items = append(c.items, &value{text: w, from: base.from})
			}
		}
		return c
	case (member == "replace" || member == "replaceAll") && base != nil && base.known() && len(args.pos) > 1 && first.known():
		return &value{text: strings.ReplaceAll(base.text, first.text, args.pos[1].text), from: merge(base.from, here(Joined, "a changed string"))}
	case (member == "decode" || member == "encode" || member == "strip" || member == "trim" || member == "toString" || member == "lower" || member == "toLowerCase") && base != nil && base.text != "":
		if member == "toString" && (first.text == "base64" || first.text == "hex") {
			return &value{from: base.all(), text: hole}
		}
		return &value{text: base.text, from: base.all(), url: base.url}
	case member == "format" && base != nil && base.text != "":
		return &value{text: clip(regexp.MustCompile(`\{[^{}]*\}`).ReplaceAllString(base.text, hole)), from: merge(base.from, unknown(args.every()...).from)}
	case ref == "JSON.parse" || ref == "json.loads" || ref == "json.load":
		return &value{from: first.all()}
	}
	return nil
}

func (r *reader) fileSource(p, file string, line int) []Source {
	p = strings.ReplaceAll(p, `\`, "/")
	switch {
	case isSecretPath(p):
		return []Source{{Label: SecretFile, File: file, Line: line, Name: strings.ReplaceAll(p, hole, "*")}}
	case dotEnv.MatchString(p):
		return []Source{{Label: EnvVar, File: file, Line: line, Name: ".env"}}
	}
	return nil
}

func unpack(ref string, v *value, args arguments) string {
	if !v.known() || len(v.text) > maxText {
		return ""
	}
	s := strings.TrimSpace(v.text)
	var b []byte
	var err error
	switch {
	case strings.Contains(ref, "hex") || ref == "Buffer.from" && args.pos[1].text == "hex" || ref == "codecs.decode" && args.pos[1].text == "hex":
		b, err = hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	case ref == "codecs.decode" && strings.HasPrefix(args.pos[1].text, "rot"):
		return strings.Map(func(c rune) rune {
			switch {
			case c >= 'a' && c <= 'z':
				return 'a' + (c-'a'+13)%26
			case c >= 'A' && c <= 'Z':
				return 'A' + (c-'A'+13)%26
			}
			return c
		}, s)
	case strings.Contains(ref, "64") || ref == "atob" || ref == "Buffer.from" || ref == "base64.decodebytes":
		s = strings.NewReplacer("-", "+", "_", "/", "\n", "", "=", "").Replace(s)
		b, err = base64.RawStdEncoding.DecodeString(s)
	default:
		return ""
	}
	if err != nil || !utf8.Valid(b) {
		return ""
	}
	return string(b)
}

func isLocal(h string) bool {
	return h == "localhost" || strings.HasPrefix(h, "127.") || h == "0.0.0.0" || h == "[::1]" || h == "::1" || h == "host.docker.internal"
}

// ---- where values matter ----

var (
	evals    = regexp.MustCompile(`^(eval|exec|Function|vm\.(run\w+|Script|compileFunction)|types\.FunctionType|FunctionType|AsyncFunction|marshal\.loads\(\)|import|code\.Interactive(Interpreter|Console)\(\)\.(runsource|runcode|push))$`)
	pickles  = regexp.MustCompile(`^(c?[pP]ickle|dill|cloudpickle)\.loads?$`)
	httpSend = regexp.MustCompile(`^(get|post|put|patch|delete|request|head|stream|send|open)$`)
	rawSend  = regexp.MustCompile(`^(send|sendall|sendto|sendmail|send_message|storbinary|storlines|write|end|connect|putrequest|endheaders|send_bytes|sendBeacon)$`)
	connRef  = regexp.MustCompile(`^((http\.client\.)?HTTPS?Connection\(\)|socket\.(socket|create_connection)\(\)|(smtplib\.)?SMTP(_SSL)?\(\)|(ftplib\.)?FTP(_TLS)?\(\)|(https?|http2)\.(request|get)\(\)|net\.(connect|createConnection|Socket)\(\)|tls\.connect\(\)|WebSocket\(\)|ws\(\)|XMLHttpRequest\(\)|websockets?\.\w+\(\))$`)
	lookups  = regexp.MustCompile(`^(socket\.(gethostbyname|getaddrinfo)|dns(\.promises)?\.(lookup|resolve\w*)|dns\.resolver\.\w+)$`)
	inHeader = regexp.MustCompile(`^(headers|auth|cookies|cert|authorization|Authorization|verify|password|username)$`)
	printing = regexp.MustCompile(`^(print|pprint(\.pprint)?|console\.(log|info|error|warn|dir|table|debug)|sys\.(stdout|stderr)\.write|process\.(stdout|stderr)\.write)$`)
)

// sinks looks at a library call for a value that shouldn't get there. A result
// other than nil is the call's.
func (r *reader) sinks(ref string, base *value, member string, args arguments, f *frame, line int) *value {
	first := args.get(0, "")
	file := f.mod.file.Path
	switch {
	case evals.MatchString(ref) || member == "_compile" && len(args.pos) > 0:
		code := first
		if ref == "Function" || ref == "AsyncFunction" {
			code = &value{}
			if len(args.pos) > 0 {
				code = args.pos[len(args.pos)-1]
			}
		}
		if ref == "import" && !strings.HasPrefix(code.text, "data:") {
			return nil
		}
		r.runs(code, f, line, false)
		if code.known() && len(code.text) > 12 && r.exec < 3 && !code.class { // read the fixed code too
			r.exec++
			in := &frame{vars: map[string]*value{}, up: f, mod: f.mod, self: f.self}
			body := parse(code.text, f.mod.file.JS)
			for _, n := range body {
				relocate(n, line, 0)
			}
			r.run(body, in)
			r.exec--
		}
		return &value{from: code.all()}
	case pickles.MatchString(ref):
		r.runs(first, f, line, false, Network)
	case printing.MatchString(ref):
		for _, a := range args.pos {
			for _, s := range a.all() {
				if s.Label == EnvAll && !s.Loose || s.Label == SecretFile {
					r.report(Finding{Kind: Prints, File: file, Line: line, From: s})
				}
			}
		}
		return &value{}
	case runsProc.MatchString(ref):
		return r.process(ref, args, f, line)
	case lookups.MatchString(ref):
		r.leaves(first, &value{text: hole}, Body, f, line)
	case downloads.MatchString(ref) || ref == "navigator.sendBeacon" || ref == "fetch":
		r.request(ref, base, args, f, line)
	case base != nil && base.ref == "aiohttp.ClientSession()" && httpSend.MatchString(member):
		r.request(ref, base, args, f, line)
	case base != nil && connRef.MatchString(tidy(base.ref)) && (rawSend.MatchString(member) || member == "request" || member == "open"):
		if member == "open" && len(args.pos) > 1 { // xhr.open("POST", url)
			base.url = args.pos[1]
		}
		if member == "connect" && first.items != nil {
			base.url = first.items[0]
			return nil
		}
		if member == "write" || member == "end" || rawSend.MatchString(member) {
			for _, a := range args.pos {
				r.leaves(a, base, Body, f, line)
			}
			return &value{}
		}
		for i, a := range args.pos {
			at := Body
			if i == 3 {
				at = Header
			}
			r.leaves(a, base, at, f, line)
		}
		for k, a := range args.keys {
			r.leaves(a, base, placeOf(k), f, line)
		}
	case member == "pipe" && base != nil && connRef.MatchString(tidy(first.ref)):
		r.leaves(base, first, Body, f, line)
	}
	return nil
}

func (r *reader) request(ref string, base *value, args arguments, f *frame, line int) {
	url := args.get(0, "url")
	if url.text == "" && args.keys["url"] == nil && len(args.pos) > 1 && args.pos[1].text != "" { // request("POST", url)
		url = args.pos[1]
	}
	if len(args.pos) > 1 && args.pos[0].known() && len(args.pos[0].text) < 8 && args.pos[1].text != "" {
		url = args.pos[1]
	}
	to := url
	if host(to) == "" && base != nil && (base.url != nil || base.text != "") {
		to = base
	}
	if pieced(url) && host(url) != "" && slices.ContainsFunc(url.from, func(s Source) bool { return s.Label == Decoded }) {
		r.report(Finding{Kind: HidesTo, File: f.mod.file.Path, Line: line, Host: host(url)})
	}
	send := func(name string, v *value) {
		if len(v.fields) > 0 && !v.class && name != "headers" { // fetch(url, {headers, body})
			for k, x := range v.fields {
				r.leaves(x, to, placeOf(k), f, line)
			}
			r.leaves(&value{from: v.from}, to, Body, f, line)
			return
		}
		r.leaves(v, to, placeOf(name), f, line)
	}
	if h := url.fields["headers"]; h != nil {
		r.leaves(h, to, Header, f, line)
		r.leaves(&value{from: url.from}, to, Body, f, line)
	} else if len(url.fields) > 0 {
		send("", url)
	} else {
		r.leaves(url, to, URL, f, line)
	}
	for _, a := range args.pos {
		if a != url && a.fn == nil {
			send("", a)
		}
	}
	for k, a := range args.keys {
		if a != url {
			send(k, a)
		}
	}
	if base != nil && !base.class { // requests.Session() with headers set earlier
		for k, x := range base.fields {
			r.leaves(x, to, placeOf(k), f, line)
		}
	}
}

func (r *reader) leaves(v, to *value, at Place, f *frame, line int) {
	h := host(to)
	if isLocal(h) {
		return
	}
	if len(v.fields) > 0 && !v.class && at == Body {
		for k, x := range v.fields {
			r.leaves(x, to, placeOf(k), f, line)
		}
		v = &value{from: v.from, items: v.items}
	}
	for _, s := range v.all() {
		if s.Label <= EnvVar {
			r.report(Finding{Kind: Leaves, File: f.mod.file.Path, Line: line, From: s, Host: h, Place: at, To: addressText(to)})
		}
	}
}

func placeOf(key string) Place {
	switch {
	case inHeader.MatchString(key):
		return Header
	case key == "params":
		return URL
	}
	return Body
}

func addressText(v *value) string {
	for d := 0; v != nil && d < 4; d++ {
		if hostIn.MatchString(v.text) {
			return v.text
		}
		if u := v.fields["url"]; u != nil {
			v = u
		} else {
			v = v.url
		}
	}
	return ""
}

func (r *reader) runs(v *value, f *frame, line int, part bool, only ...Label) {
	for _, s := range v.all() {
		if (s.Label == Network || s.Label == Decoded) && (len(only) == 0 || slices.Contains(only, s.Label)) {
			r.report(Finding{Kind: Runs, File: f.mod.file.Path, Line: line, From: s, Part: part, Host: map[bool]string{true: s.Name}[s.Label == Network]})
		}
	}
}

// process looks at a command that a script starts.
func (r *reader) process(ref string, args arguments, f *frame, line int) *value {
	file := f.mod.file.Path
	first := args.get(0, "args")
	if first.fn != nil {
		return nil
	}
	cmd, list := first, first.items
	if len(list) == 0 && len(args.pos) > 1 && len(args.pos[1].items) > 0 { // spawn("sh", ["-c", x])
		list = append([]*value{first}, args.pos[1].items...)
		cmd = &value{items: list}
	} else if len(args.pos) > 1 && (ref == "asyncio.create_subprocess_exec" || strings.HasPrefix(ref, "os.exec") || strings.HasPrefix(ref, "os.spawn")) {
		list = args.pos
		cmd = &value{items: list}
	}
	text := cmd.command()
	bare := strings.TrimSpace(strings.ReplaceAll(text, hole, ""))

	// Sent out by a command such as curl.
	if sendCmd.MatchString(text + " ") {
		to := &value{text: hole}
		if m := anyHost.FindStringSubmatch(text); m != nil {
			to.text = "https://" + m[1]
		}
		at := Body
		if strings.Contains(text, "Authorization") || regexp.MustCompile(`(-H|--header|-u|--user)\s`).MatchString(text) && !regexp.MustCompile(`\s(-d|--data\S*|-F|--form|-T)\s`).MatchString(text) {
			at = Header
		}
		r.leaves(cmd, to, at, f, line)
		if in := args.keys["input"]; in != nil {
			r.leaves(in, to, Body, f, line)
		}
		if p := secretPath.FindString(text); p != "" && regexp.MustCompile(`(-d|--data\S*|-F|--form|-T|--upload-file|--post-file)[ =]\S*@?`).MatchString(text) {
			for _, w := range strings.Fields(text) {
				if at := strings.TrimLeft(w[strings.LastIndexByte(w, '@')+1:], `"'`); isSecretPath(strings.Trim(at, `"'`)) {
					r.leaves(&value{from: r.fileSource(strings.Trim(at, `"'`), file, line)}, to, Body, f, line)
				}
			}
		}
	}

	// Run by a shell or an interpreter.
	shell := len(list) == 0 && (ref == "os.system" || ref == "os.popen" || strings.HasSuffix(ref, "getoutput") || strings.HasSuffix(ref, "getstatusoutput") || strings.HasSuffix(ref, "_shell") ||
		strings.HasSuffix(ref, ".exec") || strings.HasSuffix(ref, ".execSync") || ref == "Bun.$" || ref == "zx.$" || args.keys["shell"] != nil)
	switch {
	case shell:
		r.runs(first, f, line, bare != "")
	case len(list) > 1 && (shellRuns.MatchString(text) || codeRuns.MatchString(text)):
		r.runs(cmd, f, line, false)
	case len(list) == 0 && bare == "" && first.text == "": // no shell, but the program itself comes from elsewhere
		r.runs(first, f, line, false)
	case len(list) > 0 && textOf(list[0]) == hole:
		r.runs(list[0], f, line, false)
	}
	if in := args.keys["input"]; in != nil && readsIn.MatchString(text) {
		r.runs(in, f, line, false)
	}

	out := &value{ref: "process"}
	switch {
	case fetchCmd.MatchString(text + " "):
		h := ""
		if m := anyHost.FindStringSubmatch(text); m != nil {
			h = strings.ToLower(m[1])
		}
		if !isLocal(h) {
			out.from = []Source{{Label: Network, File: file, Line: line, Name: h}}
		}
	case envCmd.MatchString(text):
		out.from = []Source{{Label: EnvAll, File: file, Line: line, Name: strings.Fields(text)[0]}}
	case keychain.MatchString(text):
		if strings.Contains(text, "security") {
			out.from = []Source{{Label: SecretFile, File: file, Line: line, Name: "the keychain"}}
		}
	case catCmd.MatchString(text + " "):
		for _, w := range strings.Fields(text) {
			if w = strings.Trim(w, `"'`); isSecretPath(w) {
				out.from = merge(out.from, r.fileSource(w, file, line))
			}
		}
	}
	for _, a := range args.pos { // exec(cmd, (err, stdout) => …)
		if a.fn != nil {
			r.invoke(a.fn, []*value{{}, out, {}}, nil, a.self, f)
		}
	}
	return out
}
