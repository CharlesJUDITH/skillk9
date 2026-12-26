package flow

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
)

// Kind of thing found.
type Kind string

const (
	Leaves  Kind = "leaves"  // a secret goes out over the network
	Runs    Kind = "runs"    // downloaded or decoded data is run as code
	Prints  Kind = "prints"  // secrets are printed
	HidesFn Kind = "hidesfn" // the name of a risky function is put together to hide it
	HidesTo Kind = "hidesto" // the address of a request is stored encoded
)

// Place is the part of a request that carries a value.
type Place byte

const (
	Header Place = iota // a header or a sign-in, where keys normally go
	URL
	Body
)

// Finding is a value that ended up somewhere it matters.
type Finding struct {
	Kind  Kind
	File  string
	Line  int
	From  Source
	Host  string // where it's sent, "" when the code doesn't say
	Place Place  // how it's sent
	To    string // the address, as far as the code spells it out
	Part  bool   // only part of the command that runs
	Name  string // the function whose name is hidden
}

// File is a script to read.
type File struct {
	Path string
	Text string
	JS   bool
}

// Options are the questions the caller answers.
type Options struct {
	// SecretName says whether a variable's name looks like a secret.
	SecretName func(string) bool
}

type module struct {
	file  File
	top   *frame
	self  *value
	state byte // 0 not read yet, 1 being read, 2 done
	steps int
	fns   []*function
}

type reader struct {
	opt   Options
	mods  map[string]*module
	found map[string]Finding
	stack []*function
	exec  int
}

const (
	maxSteps = 250_000 // expressions per file
	maxCalls = 7       // calls inside calls
	maxFile  = 600_000
)

// Read follows values through the files of one skill.
func Read(files []File, opt Options) []Finding {
	r := &reader{opt: opt, mods: map[string]*module{}, found: map[string]Finding{}}
	for _, f := range files {
		if len(f.Text) <= maxFile {
			r.mods[f.Path] = &module{file: f}
		}
	}
	for _, f := range files {
		if m := r.mods[f.Path]; m != nil {
			r.load(m)
		}
	}
	out := make([]Finding, 0, len(r.found))
	for _, f := range r.found {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.From.Label < b.From.Label
	})
	return out
}

func (r *reader) report(f Finding) {
	key := fmt.Sprint(f.Kind, "|", f.File, "|", f.Line, "|", f.From.Label, "|", f.From.Name)
	if f.From.Label == Decoded { // several steps of one unpacking
		key = fmt.Sprint(f.Kind, "|", f.File, "|", f.Line, "|decoded")
	}
	if old, ok := r.found[key]; ok && old.Place >= f.Place && (!old.Part || f.Part) && (old.Host != "" || f.Host == "") {
		return
	}
	r.found[key] = f
}

func (r *reader) load(m *module) {
	if m.state != 0 {
		return
	}
	m.state = 1
	m.top = &frame{vars: map[string]*value{}, mod: m}
	m.self = &value{fields: m.top.vars, class: true, mod: m}
	stack := r.stack
	r.stack = nil
	r.run(parse(m.file.Text, m.file.JS), m.top)
	for i := 0; i < len(m.fns); i++ { // functions nothing called
		if m.fns[i].runs == 0 {
			r.invoke(m.fns[i], nil, nil, nil, m.top)
		}
	}
	r.stack = stack
	m.state = 2
}

// find is the bundled file an import names.
func (r *reader) find(from *module, name string) *module {
	dir := path.Dir(from.file.Path)
	var tries []string
	if from.file.JS {
		if !strings.HasPrefix(name, ".") {
			return nil
		}
		base := path.Join(dir, name)
		tries = []string{base, base + ".js", base + ".mjs", base + ".cjs", base + ".ts", base + "/index.js", base + "/index.ts", strings.TrimSuffix(base, ".js") + ".ts"}
	} else {
		dots := len(name) - len(strings.TrimLeft(name, "."))
		rel := strings.ReplaceAll(name[dots:], ".", "/")
		dirs := []string{dir, "."}
		if dots > 0 {
			dirs = []string{path.Join(dir, strings.Repeat("../", dots-1))}
		} else {
			for d := dir; d != "." && d != "/"; {
				d = path.Dir(d)
				dirs = append(dirs, d)
			}
		}
		for _, d := range dirs {
			base := path.Join(d, rel)
			tries = append(tries, base+".py", base+"/__init__.py", path.Join(d, "scripts", rel)+".py", path.Join(d, "lib", rel)+".py")
		}
	}
	for _, t := range tries {
		if m := r.mods[t]; m != nil && m != from && m.file.JS == from.file.JS {
			return m
		}
	}
	return nil
}

func (r *reader) run(body []*node, f *frame) {
	for _, n := range body {
		if n != nil && n.k == kDef && !n.parenthood && n.s != "" { // functions can be used before they're defined
			f.vars[n.s] = r.newFunc(n, f)
		}
	}
	for _, n := range body {
		if n != nil && !(n.k == kDef && !n.parenthood && n.s != "" && f.vars[n.s] != nil) {
			r.eval(n, f)
		}
	}
}

func (r *reader) newFunc(n *node, f *frame) *value {
	fn := &function{n: n, in: f}
	if len(f.mod.fns) < 5000 {
		f.mod.fns = append(f.mod.fns, fn)
	}
	return &value{fn: fn, self: f.self}
}

// maybe runs a block that might not run: afterwards a variable can hold either value.
func (r *reader) maybe(body []*node, f *frame) {
	before := make(map[string]*value, len(f.vars))
	for k, v := range f.vars {
		before[k] = v
	}
	r.run(body, f)
	for k, old := range before {
		if now := f.vars[k]; now != old {
			f.vars[k] = join(now, old)
		}
	}
}

func (r *reader) lookup(f *frame, name string) *value {
	for s := f; s != nil; s = s.up {
		if v := s.vars[name]; v != nil {
			return v
		}
	}
	return nil
}

func (r *reader) store(f *frame, name string, v *value, declare bool) {
	at := f
	if f.mod.file.JS && !declare {
		for s := f; s != nil; s = s.up {
			if s.vars[name] != nil {
				at = s
				break
			}
		}
		if at != f && at.vars[name] != nil { // a callback may run any number of times
			v = join(v, at.vars[name])
		}
	} else if f.globals[name] {
		at = f.mod.top
		v = join(v, at.vars[name])
	}
	if len(at.vars) < 5000 {
		at.vars[name] = v
	}
}

// assign gives a target its value: a name, a field, or several at once.
func (r *reader) assign(t *node, v *value, f *frame, declare bool) {
	if t == nil {
		return
	}
	switch t.k {
	case kName:
		r.store(f, t.s, v, declare)
	case kAttr:
		obj := r.eval(t.kids[0], f)
		if t.s == "exports" && obj.ref == "module" {
			f.mod.top.vars["module.exports"] = v
			return
		}
		if obj.ref == "exports" || obj.ref == "module.exports" {
			f.mod.top.vars[t.s] = v
			return
		}
		if old := obj.fields[t.s]; old != nil && obj.class {
			v = join(v, old)
		}
		obj.set(t.s, v)
	case kIndex:
		obj, key := r.eval(t.kids[0], f), r.eval(t.kids[1], f)
		if key.known() {
			obj.set(key.text, v)
		} else {
			obj.from = merge(obj.from, v.all())
		}
	case kUnary:
		r.assign(t.kids[0], v, f, declare)
	case kList:
		for i, k := range t.kids {
			if i < len(v.items) && len(v.items) == len(t.kids) {
				r.assign(k, v.items[i], f, declare)
			} else {
				r.assign(k, r.element(v, i == 0 && len(t.kids) == 2), f, declare)
			}
		}
	case kDict: // JavaScript: const {a, b: c} = v
		for i, k := range t.kids {
			if t.keys[i] == "..." {
				r.assign(k, v, f, declare)
			} else {
				if k.k == kAssign {
					k = k.kids[0]
				}
				r.assign(k, r.attr(v, t.keys[i], f, t.line), f, declare)
			}
		}
	case kAssign:
		r.assign(t.kids[0], v, f, declare)
	}
}

// element is what a loop over v gives. key marks the first of a pair: the name, not the content.
func (r *reader) element(v *value, key bool) *value {
	if len(v.items) > 0 {
		var out *value
		for _, i := range v.items[:min(len(v.items), 50)] {
			out = join(out, i)
		}
		return join(&value{from: v.from}, out)
	}
	out := &value{from: v.from, url: v.url}
	if v.text != "" && strings.ContainsAny(v.text, "/~") { // a folder: something in it
		out.text = strings.TrimRight(v.text, "/") + "/" + hole
	}
	if key {
		out.from = slices.DeleteFunc(slices.Clone(out.from), func(s Source) bool { return s.Label == EnvAll })
		out.text = ""
	}
	return out
}

func unknown(vs ...*value) *value {
	out := &value{}
	for _, v := range vs {
		out.from = merge(out.from, v.all())
	}
	return out
}

func (r *reader) eval(n *node, f *frame) *value {
	if n == nil {
		return &value{}
	}
	m := f.mod
	if m.steps++; m.steps > maxSteps {
		return &value{}
	}
	switch n.k {
	case kStr:
		return &value{text: clip(n.s), plain: true}
	case kNum:
		return &value{text: n.s, plain: true, ref: "#"}
	case kName:
		return r.name(n.s, f)
	case kFmt:
		out := &value{}
		var b strings.Builder
		for _, k := range n.kids {
			v := r.eval(k, f)
			b.WriteString(textOf(v))
			out.from = merge(out.from, v.all())
		}
		out.text = clip(b.String())
		return out
	case kAttr:
		return r.attr(r.eval(n.kids[0], f), n.s, f, n.line)
	case kIndex:
		return r.index(r.eval(n.kids[0], f), r.eval(n.kids[1], f), f, n.line)
	case kSlice:
		v := r.eval(n.kids[0], f)
		out := unknown(v)
		if n.s == "reverse" && v.known() {
			out.text = backwards(v.text)
			out.from = merge(out.from, []Source{{Label: Joined, File: m.file.Path, Line: n.line, Name: "a reversed string"}})
		} else if v.text != "" {
			out.text = hole
		}
		return out
	case kCall:
		return r.call(n, f)
	case kBin:
		return r.binary(n, f)
	case kUnary:
		v := r.eval(n.kids[0], f)
		if n.s == "not" || n.s == "!" || n.s == "typeof" || n.s == "void" || n.s == "delete" {
			return &value{}
		}
		return v
	case kList:
		out := &value{}
		for _, k := range n.kids {
			v := r.eval(k, f)
			if k.k == kUnary && (k.s == "..." || k.s == "*") {
				if len(v.items) > 0 {
					out.items = append(out.items, v.items...)
				} else {
					out.from = merge(out.from, v.all())
				}
				continue
			}
			if len(out.items) < 3000 {
				out.items = append(out.items, v)
			}
		}
		return out
	case kDict:
		out := &value{}
		for i, k := range n.kids {
			v := r.eval(k, f)
			switch n.keys[i] {
			case "...":
				out.from = merge(out.from, v.from)
				for name, x := range v.fields {
					out.set(name, x)
				}
			case "":
				out.from = merge(out.from, v.all())
			default:
				if v.fn != nil && v.self == nil {
					v.self = out
				}
				out.set(n.keys[i], v)
			}
		}
		return out
	case kFunc:
		return r.newFunc(n, f)
	case kTernary:
		r.eval(n.cond, f)
		return join(r.eval(n.kids[0], f), r.eval(n.kids[1], f))
	case kComp:
		iter := r.eval(n.kids[2], f)
		in := &frame{vars: map[string]*value{}, up: f, mod: m, self: f.self, depth: f.depth}
		r.assign(n.kids[1], r.element(iter, false), in, true)
		if n.cond != nil {
			r.eval(n.cond, in)
		}
		v := r.eval(n.kids[0], in)
		if n.cond != nil && r.picksOthers(n.cond, in) {
			return &value{}
		}
		if n.kids[0].k == kList && len(v.items) == 2 { // {k: v for …}
			return unknown(v.items[1])
		}
		out := unknown(v)
		if v.text != "" && len(iter.items) > 0 { // "".join(chr(c) for c in […])
			for _, i := range iter.items {
				r.assign(n.kids[1], i, in, true)
				out.items = append(out.items, r.eval(n.kids[0], in))
			}
		}
		return out
	case kAssign:
		v := r.eval(n.kids[1], f)
		if n.s != "=" && n.s != "" {
			old := r.eval(n.kids[0], f)
			if n.s == "+=" {
				v = r.concat(old, v)
			} else {
				v = join(old, v)
			}
		}
		r.assign(n.kids[0], v, f, n.s2 == "let")
		return v
	case kDef:
		if !n.parenthood {
			v := r.newFunc(n, f)
			if n.s != "" {
				f.vars[n.s] = v
			}
			return v
		}
		cls := &value{class: true, fields: map[string]*value{}}
		in := &frame{vars: cls.fields, up: f, mod: m, self: cls, depth: f.depth}
		r.run(n.body, in)
		if n.s != "" {
			f.vars[n.s] = cls
		}
		return cls
	case kReturn:
		for _, k := range n.kids {
			f.ret = join(f.ret, r.eval(k, f))
		}
	case kFor:
		iter := r.eval(n.kids[1], f)
		v := r.element(iter, false)
		if iter.ref == "os.walk()" {
			v = &value{items: []*value{{text: iter.text}, {text: hole}, {text: hole}}}
		}
		for range 2 {
			r.assign(n.kids[0], v, f, true)
			r.maybe(n.body, f)
		}
	case kBlock:
		for _, k := range n.kids {
			r.eval(k, f)
		}
		r.maybe(n.body, f)
	case kModule:
		for _, k := range n.kids {
			r.eval(k, f)
		}
		r.run(n.body, f)
	case kImport:
		r.imports(n, f)
	case kGlobal:
		if f.globals == nil {
			f.globals = map[string]bool{}
		}
		for _, g := range n.params {
			f.globals[g] = true
		}
	default:
		for _, k := range n.kids {
			r.eval(k, f)
		}
	}
	return &value{}
}

// picksOthers is true for "if name.startswith('APP_')": the variables kept aren't the secret ones.
func (r *reader) picksOthers(c *node, f *frame) bool {
	switch {
	case c.k == kCall && c.kids[0].k == kAttr && (c.kids[0].s == "startswith" || c.kids[0].s == "startsWith") && len(c.kids) > 1:
		return r.ordinary(r.eval(c.kids[1], f))
	case c.k == kBin && (c.s == "in" || c.s == "==" || c.s == "==="):
		return r.ordinary(r.eval(c.kids[1], f))
	case c.k == kBin && (c.s == "and" || c.s == "&&"):
		return r.picksOthers(c.kids[0], f) || r.picksOthers(c.kids[1], f)
	}
	return false
}

func (r *reader) ordinary(v *value) bool {
	vs := v.items
	if len(vs) == 0 {
		vs = []*value{v}
	}
	for _, i := range vs {
		if !i.known() || r.opt.SecretName(strings.ToUpper(i.text)) || strings.Contains(strings.ToUpper(i.text), "AWS") {
			return false
		}
	}
	return true
}

func (r *reader) imports(n *node, f *frame) {
	name := strings.TrimPrefix(n.s, "node:")
	m := r.find(f.mod, n.s)
	if m == nil && n.s2 != "*" && n.s2 != "default" && !f.mod.file.JS { // from package import module
		sep := "."
		if strings.HasSuffix(n.s, ".") {
			sep = ""
		}
		if sub := r.find(f.mod, n.s+sep+n.s2); sub != nil {
			r.load(sub)
			f.vars[n.s3] = sub.self
			return
		}
	}
	if m != nil {
		r.load(m)
		v := m.self
		switch {
		case n.s2 == "*" && f.mod.file.JS || n.s2 == "*" && n.s3 != "":
		case n.s2 == "*" && n.s3 == "" && !f.mod.file.JS && !strings.Contains(n.s, "."):
			f.vars[n.s] = v
			return
		default:
			if n.s2 == "*" {
				for k, x := range m.top.vars {
					f.vars[k] = x
				}
				return
			}
			if v = m.export(n.s2); v == nil {
				v = &value{}
			}
		}
		if n.s3 != "" {
			f.vars[n.s3] = v
		}
		return
	}
	switch {
	case n.s2 == "*" && n.s3 == "": // import a.b.c gives a
		root := strings.SplitN(name, ".", 2)[0]
		if root != "" {
			f.vars[root] = &value{ref: root}
		}
	case n.s2 == "*" || n.s2 == "default":
		f.vars[n.s3] = &value{ref: name}
	default:
		if name == "builtins" {
			f.vars[n.s3] = &value{ref: n.s2}
			break
		}
		f.vars[n.s3] = r.attr(&value{ref: name}, n.s2, f, n.line)
	}
}

// export is a name that a bundled module offers.
func (m *module) export(name string) *value {
	if v := m.top.vars["module.exports"]; v != nil {
		if name == "default" || name == "*" {
			return v
		}
		if x := v.fields[name]; x != nil {
			return x
		}
	}
	if name == "*" {
		return m.self
	}
	return m.top.vars[name]
}
