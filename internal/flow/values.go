package flow

import (
	"regexp"
	"slices"
	"strings"
)

// Label says where a value came from.
type Label byte

const (
	SecretFile Label = iota // a file that holds keys or tokens
	EnvAll                  // every environment variable
	EnvVar                  // one variable that looks like a secret, or a .env file
	Network                 // downloaded
	Decoded                 // unpacked from base64, hex or a compressed form
	Joined                  // a string put together from pieces, or reversed
)

// Source is one place a value came from.
type Source struct {
	Label Label
	File  string
	Line  int
	Name  string
	Loose bool // the value was worked out from this in a way that may have left it behind
}

const maxSources = 8

func merge(a, b []Source) []Source {
	if len(b) == 0 {
		return a
	}
	out := slices.Clip(a)
	for _, s := range b {
		same := func(x Source) bool { return x.Label == s.Label && x.Name == s.Name }
		if i := slices.IndexFunc(out, same); i >= 0 {
			if out[i].Loose && !s.Loose {
				out = slices.Clone(out)
				out[i] = s
			}
		} else if len(out) < maxSources {
			out = append(out, s)
		}
	}
	return out
}

// loosen marks the whole environment as only possibly still in a value: one property of an
// object that holds it, or what an unknown function made of it. Sending such a value is
// still reported, printing it isn't.
func loosen(from []Source) []Source {
	out := slices.Clone(from)
	for i := range out {
		if out[i].Label == EnvAll {
			out[i].Loose = true
		}
	}
	return out
}

// hole stands for the parts of a string that aren't known.
const hole = "\uFFFC"

// value is what the reader knows about a value: its text if it's fixed, the
// library name it stands for, what's inside it, and where it came from.
type value struct {
	text   string // with a hole for every unknown part; "" when nothing is known
	ref    string // "requests.post", "process.env", "https.request()"
	from   []Source
	fields map[string]*value
	items  []*value
	fn     *function
	class  bool
	self   *value // the object a method belongs to
	url    *value // the address a connection or request was made for
	into   *value // calling this hands its argument to that value (a promise's resolve)
	plain  bool   // written as one literal
	mod    *module
}

type function struct {
	n    *node
	in   *frame
	runs int
}

type frame struct {
	vars    map[string]*value
	up      *frame
	mod     *module
	globals map[string]bool
	ret     *value
	self    *value
	depth   int
}

func (v *value) known() bool { return v.text != "" && !strings.Contains(v.text, hole) }

// all is where the value, and everything inside it, came from.
func (v *value) all() []Source { return v.collect(0) }

func (v *value) collect(depth int) []Source {
	if v == nil || depth > 5 {
		return nil
	}
	out := v.from
	for _, i := range v.items {
		out = merge(out, i.collect(depth+1))
	}
	if v.class { // an object isn't what it holds
		return out
	}
	for _, f := range v.fields {
		if f != v {
			out = merge(out, f.collect(depth+1))
		}
	}
	return out
}

func (v *value) set(name string, x *value) {
	if v.fields == nil {
		v.fields = map[string]*value{}
	}
	if len(v.fields) < 500 {
		v.fields[name] = x
	}
}

func join(a, b *value) *value {
	switch {
	case a == nil || a == b:
		return b
	case b == nil:
		return a
	}
	out := &value{from: merge(a.from, b.from), text: a.text, ref: a.ref, fn: a.fn, class: a.class || b.class, self: a.self, url: a.url, mod: a.mod, items: a.items, fields: a.fields}
	if out.text == "" {
		out.text = b.text
	}
	if out.ref == "" {
		out.ref = b.ref
	}
	if out.fn == nil {
		out.fn, out.self = b.fn, b.self
	}
	if out.url == nil {
		out.url = b.url
	}
	if out.mod == nil {
		out.mod = b.mod
	}
	if len(out.items) == 0 {
		out.items = b.items
	} else if len(b.items) > 0 {
		out.from = merge(out.from, b.all())
	}
	if out.fields == nil {
		out.fields = b.fields
	} else if len(b.fields) > 0 {
		out.fields = map[string]*value{}
		for k, x := range a.fields {
			out.fields[k] = x
		}
		for k, x := range b.fields {
			if out.fields[k] == nil {
				out.fields[k] = x
			} else if x != nil {
				out.fields[k] = &value{from: merge(out.fields[k].all(), x.all()), text: out.fields[k].text, fn: out.fields[k].fn, ref: out.fields[k].ref}
			}
		}
	}
	return out
}

const maxText = 20_000

func textOf(v *value) string {
	if v == nil || v.text == "" {
		return hole
	}
	return v.text
}

func clip(s string) string {
	if len(s) > maxText {
		return s[:maxText] + hole
	}
	return s
}

// command is a value as a shell command: a list's items, one after another.
func (v *value) command() string {
	if len(v.items) == 0 {
		return textOf(v)
	}
	var out []string
	for _, i := range v.items {
		out = append(out, textOf(i))
	}
	return strings.Join(out, " ")
}

var (
	secretPath = regexp.MustCompile(`(?i)(^|[/\\~])\.(ssh|gnupg)([/\\]|$)|\.aws[/\\]credentials|\.(netrc|npmrc|pypirc|git-credentials|vault-token)$|` +
		`\.kube[/\\]config|\.docker[/\\]config\.json|gcloud[/\\](application_default|credentials|access_tokens|legacy_credentials)|\.azure[/\\]|` +
		`(^|[/\\])id_(rsa|ed25519|ecdsa|dsa)$|Login Data|[/\\]Cookies(\.sqlite|\.binarycookies)?$|cookies\.sqlite|logins\.json|key4\.db|` +
		`Library[/\\]Keychains|^/etc/(shadow|sudoers|gshadow)|\.claude[/\\]\.credentials|\.codex[/\\]auth\.json|wallet\.dat|\.config[/\\](solana[/\\]id\.json|gh[/\\]hosts)`)
	publicPath = regexp.MustCompile(`(?i)\.pub$|known_hosts|[/\\]\.ssh[/\\]config$`)
	dotEnv     = regexp.MustCompile(`(^|[/\\])\.env(\.(local|production|prod))?$`)
	hostIn     = regexp.MustCompile(`(?i)^\s*(?:https?|wss?|ftps?)://(?:[^/@\s]*@)?(\[[0-9a-f:]+\]|[^/:?#\s` + hole + `]+)`)
	anyHost    = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftps?)://(?:[^/@\s]*@)?(\[[0-9a-f:]+\]|[^/:?#\s"'` + hole + `]+)`)
	bareHost   = regexp.MustCompile(`^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$|^\d{1,3}(\.\d{1,3}){3}$|^localhost$`)
)

func isSecretPath(p string) bool {
	return p != "" && secretPath.MatchString(p) && !publicPath.MatchString(p)
}

// host finds where a request goes. "" when the code doesn't say.
func host(v *value) string {
	for d := 0; v != nil && d < 4; d++ {
		if m := hostIn.FindStringSubmatch(v.text); m != nil {
			return strings.ToLower(m[1])
		}
		if bareHost.MatchString(v.text) {
			return strings.ToLower(v.text)
		}
		var next *value
		for _, k := range []string{"url", "uri", "hostname", "host", "baseURL", "base_url"} {
			if f := v.fields[k]; f != nil {
				next = f
				break
			}
		}
		if next == nil {
			next = v.url
		}
		v = next
	}
	return ""
}
