package audit

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Dep is a package that a skill's files name. Version is "" when it isn't fixed.
type Dep struct {
	Ecosystem, Name, Version string
	File                     string
	Line                     int
	Evidence                 string
}

var (
	reqFile  = regexp.MustCompile(`(?i)(^|[-_.])requirements([-_.]\w+)*\.(txt|in)$`)
	pyDep    = regexp.MustCompile(`^\s*["']?([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:(===?)\s*([\w.!+-]+))?`)
	pep723   = regexp.MustCompile(`(?s)# /// script\n(.*?)# ///`)
	depList  = regexp.MustCompile(`(?s)\bdependencies\s*=\s*\[(.*?)\]`)
	pipCmd   = regexp.MustCompile(`\b(?:pip3?|pipx|uv)\s+(?:tool\s+|pip\s+)?(?:install|add)\s+([^\n|;&` + "`" + `)]+)`)
	uvxCmd   = regexp.MustCompile(`\b(?:uvx|uv\s+tool\s+run|pipx\s+run)\s+([^\n|;&` + "`" + `)]+)`)
	uvRunCmd = regexp.MustCompile(`\buv\s+run\s+([^\n|;&` + "`" + `)]+)`)
	npmCmd   = regexp.MustCompile(`\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\s+([^\n|;&` + "`" + `)]+)`)
	npxCmd   = regexp.MustCompile(`\b(?:npx|bunx|pnpm dlx|yarn dlx)\s+([^\n|;&` + "`" + `)]+)`)
	pyName   = regexp.MustCompile(`^[A-Za-z0-9]([\w.-]*[A-Za-z0-9])?$`)
	npmName  = regexp.MustCompile(`^(@[a-z0-9~-][\w.~-]*/)?[a-z0-9~-][\w.~-]*$`)
	exactNum = regexp.MustCompile(`^v?\d+(\.\d+)*([-+.]?[\w.+-]+)?$`)
	loosened = regexp.MustCompile(`^[\^~=v]*(\d+\.\d+\.\d+[\w.+-]*)$`)
)

// Options of pip, uv and npm whose next word is a value, not a package.
var takesValue = set("-r -c -e -t --target --prefix --index-url --extra-index-url --registry --python --requirement --constraint --editable " +
	"--index --default-index --find-links --trusted-host --proxy --cert --client-cert --cache-dir --log --platform --python-version --implementation " +
	"--abi --no-binary --only-binary --root --src --timeout --retries --group --extra --project --directory --env-file --with-requirements " +
	"--with-editable --config-file --tag --userconfig --cache --filter")

var codeSpans = regexp.MustCompile("(?s)```.*?(?:```|$)|`[^`\n]+`")

// onlyCode blanks everything in a markdown text but its code. Line numbers stay.
func onlyCode(text string) string {
	out := []byte(text)
	keep := make([]bool, len(out))
	for _, m := range codeSpans.FindAllStringIndex(text, -1) {
		for i := m[0]; i < m[1]; i++ {
			keep[i] = true
		}
	}
	for i := range out {
		if !keep[i] && out[i] != '\n' {
			out[i] = ' '
		}
	}
	return string(out)
}

// Deps lists the packages that a skill's own files install.
func Deps(files []TextFile) []Dep {
	var out []Dep
	seen := map[string]bool{}
	add := func(d Dep) {
		key := d.Ecosystem + "\x00" + d.Name + "\x00" + d.Version
		if len(out) < 500 && !seen[key] {
			seen[key] = true
			out = append(out, d)
		}
	}
	for _, f := range files {
		if strings.Contains("/"+f.Path, "/node_modules/") || strings.Contains("/"+f.Path, "/site-packages/") {
			continue
		}
		base := path.Base(f.Path)
		lineAt := func(pos int) int { return strings.Count(f.Text[:pos], "\n") + 1 }
		py := func(spec string, line int) {
			if m := pyDep.FindStringSubmatch(spec); m != nil && pyName.MatchString(m[1]) {
				v := m[3]
				if strings.Contains(v, "*") {
					v = ""
				}
				add(Dep{Ecosystem: "PyPI", Name: strings.ToLower(m[1]), Version: v, File: f.Path, Line: line, Evidence: strings.TrimSpace(spec)})
			}
		}
		if reqFile.MatchString(base) {
			for i, l := range strings.Split(f.Text, "\n") {
				l = strings.TrimSpace(strings.SplitN(l, " #", 2)[0])
				if l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "-") && !strings.Contains(l, "://") {
					py(l, i+1)
				}
			}
			continue
		}
		lists := func(text string, from int) {
			for _, m := range depList.FindAllStringSubmatchIndex(text, -1) {
				pos := m[2]
				for _, item := range strings.SplitAfter(text[m[2]:m[3]], ",") {
					spec := strings.Trim(item, " \t\n\r,#")
					if spec != "" && !strings.Contains(spec, "://") {
						py(strings.Trim(spec, `"'`), lineAt(from+pos+strings.Index(item, strings.SplitN(spec, "\n", 2)[0])))
					}
					pos += len(item)
				}
			}
		}
		switch {
		case base == "pyproject.toml":
			lists(f.Text, 0)
		case base == "package.json":
			var p struct{ Dependencies, OptionalDependencies map[string]any }
			if json.Unmarshal([]byte(f.Text), &p) == nil {
				for _, m := range []map[string]any{p.Dependencies, p.OptionalDependencies} {
					for name, v := range m {
						spec, _ := v.(string)
						if npmName.MatchString(name) && !strings.Contains(spec, ":") && !strings.Contains(spec, "/") {
							ver := ""
							if x := loosened.FindStringSubmatch(spec); x != nil { // the lowest version it accepts
								ver = x[1]
							}
							add(Dep{Ecosystem: "npm", Name: name, Version: ver, File: f.Path, Line: lineAt(max(0, strings.Index(f.Text, `"`+name+`"`))), Evidence: name + ": " + spec})
						}
					}
				}
			}
		case strings.HasSuffix(base, ".py"):
			for _, m := range pep723.FindAllStringSubmatchIndex(f.Text, -1) {
				lists(f.Text[m[2]:m[3]], m[2])
			}
		}
		if f.Kind == "text" {
			continue
		}
		if f.Kind == "markdown" { // "pip install the requirements" in a sentence names no package
			f.Text = onlyCode(f.Text)
		}
		args := func(re *regexp.Regexp, max int, fn func(word string, line int)) {
			for _, m := range re.FindAllStringSubmatchIndex(f.Text, -1) {
				n, skip := 0, false
				for _, w := range strings.Fields(f.Text[m[2]:m[3]]) {
					w = strings.Trim(w, `"',`)
					switch {
					case skip:
						skip = false
					case takesValue[w]:
						skip = true
					case strings.HasPrefix(w, "-"):
					case strings.HasPrefix(w, "#"):
						n = max
					default:
						fn(w, lineAt(m[0]))
						n++
					}
					if n >= max {
						break
					}
				}
			}
		}
		pip := func(w string, line int) {
			// Prose follows some commands ("pip install and then"), so only fixed versions and lone words count.
			if i := strings.Index(w, "=="); i > 0 && pyName.MatchString(strings.SplitN(w[:i], "[", 2)[0]) {
				py(w, line)
			} else if pyName.MatchString(w) && !strings.HasSuffix(w, ".py") {
				py(w, line)
			}
		}
		npm := func(w string, line int) {
			name, ver := w, ""
			if i := strings.LastIndexByte(w, '@'); i > 0 {
				name, ver = w[:i], w[i+1:]
			}
			if !exactNum.MatchString(ver) || strings.Count(ver, ".") < 2 {
				ver = ""
			}
			if npmName.MatchString(name) {
				add(Dep{Ecosystem: "npm", Name: name, Version: strings.TrimPrefix(ver, "v"), File: f.Path, Line: line, Evidence: w})
			}
		}
		args(pipCmd, 30, pip)
		args(uvxCmd, 1, pip)
		// "uv run" is followed by a script and its own arguments, which can be private. Only --with names packages.
		for _, m := range uvRunCmd.FindAllStringSubmatchIndex(f.Text, -1) {
			words := strings.Fields(f.Text[m[2]:m[3]])
			for i := 0; i < len(words) && strings.HasPrefix(words[i], "-") && words[i] != "--"; i++ {
				name, list, joined := strings.Cut(words[i], "=")
				if !joined && (name == "--with" || name == "-p" || takesValue[name]) && i+1 < len(words) {
					i++
					list = words[i]
				}
				if name == "--with" {
					for _, w := range strings.Split(strings.Trim(list, `"'`), ",") {
						pip(strings.TrimSpace(w), lineAt(m[0]))
					}
				}
			}
		}
		args(npmCmd, 30, npm)
		args(npxCmd, 1, npm)
	}
	slices.SortStableFunc(out, func(a, b Dep) int { return strings.Compare(a.File+a.Name, b.File+b.Name) })
	return out
}

// Well-known packages that others imitate. Short names are left out: too many real ones are a letter apart.
var (
	popular = map[string]map[string]bool{
		"PyPI": set("requests urllib3 numpy pandas scipy matplotlib scikit-learn tensorflow torch torchvision transformers pillow opencv-python beautifulsoup4 " +
			"selenium playwright django flask fastapi uvicorn starlette sqlalchemy psycopg2 psycopg2-binary pymysql pymongo redis celery boto3 botocore " +
			"cryptography paramiko pycryptodome pyyaml python-dotenv python-dateutil pydantic httpx aiohttp websockets jinja2 markupsafe click typer " +
			"pytest setuptools wheel virtualenv poetry black openai anthropic langchain tiktoken huggingface-hub google-api-python-client google-cloud-storage " +
			"openpyxl python-docx python-pptx reportlab pypdf pdfplumber pymupdf seaborn plotly streamlit gradio tornado gunicorn colorama tabulate " +
			"psutil discord.py python-telegram-bot tweepy stripe twilio jsonschema packaging certifi charset-normalizer websocket-client"),
		"npm": set("react react-dom next express lodash axios typescript webpack rollup esbuild eslint prettier commander chalk inquirer dotenv " +
			"mongoose sequelize prisma puppeteer playwright cheerio moment dayjs nodemon concurrently cross-env cross-spawn socket.io jsonwebtoken bcrypt " +
			"body-parser cookie-parser multer winston vitest mocha jquery angular svelte tailwindcss postcss autoprefixer styled-components graphql " +
			"openai firebase stripe electron ethers web3.js discord.js node-fetch fs-extra semver rimraf minimist yargs debug underscore bluebird async"),
	}
	// Real packages that happen to be one letter from a well-known one.
	realNames = set("request preact scapy tslint pyaml openapi server color colors dotenvx slack args flasky panda types typed https django-redis " +
		"marko redisx pytest-x reacts clickup promise lodash-es")
)

// scanPackages compares the packages a skill installs with the names that fakes imitate.
func scanPackages(files []TextFile, c *collector) {
	for _, d := range Deps(files) {
		if d.Version == "" {
			c.add("SUP003", "Packages without a fixed version", Info, "supply-chain", d.File, d.Line, d.Evidence,
				"You get whatever version is newest on the day you install. A fixed version can't change after you've checked it.")
		}
		name := strings.NewReplacer("_", "-").Replace(strings.ToLower(d.Name))
		if real := imitates(d.Ecosystem, name); real != "" {
			c.add("SUP002", "Package name is one letter off a well-known one", Medium, "supply-chain", d.File, d.Line, d.Evidence,
				"\""+d.Name+"\" is close to \""+real+"\". Fake packages use misspelled names to get installed by mistake. Check that this is the one you want.")
		}
	}
}

func imitates(ecosystem, name string) string {
	known := popular[ecosystem]
	if len(name) < 5 || known[name] || realNames[name] {
		return ""
	}
	for _, k := range SortedKeys(known) {
		if len(k) >= 5 && oneSlip(name, k) {
			return k
		}
	}
	return ""
}

// oneSlip is true when one letter is added, missing, changed or swapped with the next.
// A different digit is usually a version: urllib2 and urllib3.
func oneSlip(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(b)-len(a) > 1 {
		return false
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	digit := func(s string) bool { return i < len(s) && s[i] >= '0' && s[i] <= '9' }
	if len(a) < len(b) {
		return a[i:] == b[i+1:] && !digit(b)
	}
	if i == len(a) || digit(a) || digit(b) {
		return false
	}
	return a[i+1:] == b[i+1:] || i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
}
