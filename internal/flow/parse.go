package flow

import "slices"

type kind byte

const (
	kNone    kind = iota
	kName         // s
	kStr          // s
	kNum          // s
	kFmt          // kids: the pieces in order
	kAttr         // kids[0].s
	kIndex        // kids[0][kids[1]]
	kSlice        // kids[0][a:b:c]; s is "reverse" for [::-1]
	kCall         // kids[0](kids[1:]…); keys name the arguments
	kBin          // kids[0] s kids[1]
	kUnary        // s kids[0]
	kList         // kids
	kDict         // keys and kids
	kFunc         // params, body
	kTernary      // kids: the two results (the condition is in cond)
	kComp         // kids[0] for target in iter; cond
	kAssign       // kids[0] (target) = kids[1]; s is the operator
	kDef          // a named function or class: s, params, body; class in s2
	kReturn       // kids
	kFor          // target, iter; body
	kBlock        // kids run first, then the body, which may not run
	kModule       // body always runs
	kImport       // s module, s2 name inside it ("*" for the whole module), s3 the local name
	kGlobal       // params: names that live in the module
	kSkipped      // something that wasn't understood; kids hold what was
)

type node struct {
	k          kind
	s, s2, s3  string
	kids       []*node
	keys       []string
	params     []string
	body       []*node
	cond       *node
	line       int
	parenthood bool // a class, or an arrow function with an expression body
}

type parser struct {
	t     []token
	i     int
	js    bool
	depth int
}

func parse(src string, js bool) []*node {
	toks := lex(src, js)
	if js { // fold line breaks into the next token
		out, nl := toks[:0], false
		for _, t := range toks {
			if t.k == tNewline {
				nl = true
				continue
			}
			t.nl, nl = nl, false
			out = append(out, t)
		}
		toks = out
	}
	p := &parser{t: toks, js: js}
	return p.stmts(func() bool { return p.at(tEOF, "") })
}

func (p *parser) cur() token { return p.t[min(p.i, len(p.t)-1)] }
func (p *parser) peek(n int) token {
	return p.t[min(p.i+n, len(p.t)-1)]
}
func (p *parser) at(k tokKind, s string) bool { t := p.cur(); return t.k == k && t.s == s }
func (p *parser) op(s string) bool            { return p.at(tOp, s) }
func (p *parser) word(s string) bool          { return p.at(tName, s) }
func (p *parser) take(k tokKind, s string) bool {
	if p.at(k, s) {
		p.i++
		return true
	}
	return false
}
func (p *parser) name() string {
	if t := p.cur(); t.k == tName {
		p.i++
		return t.s
	}
	return ""
}

func (p *parser) stmts(end func() bool) []*node {
	var out []*node
	for !end() && p.cur().k != tEOF {
		at := p.i
		if n := p.stmt(); n != nil {
			out = append(out, n)
		}
		if p.i == at { // never get stuck
			p.i++
		}
	}
	return out
}

func (p *parser) stmt() *node {
	if p.depth > 150 {
		p.i++
		return nil
	}
	p.depth++
	defer func() { p.depth-- }()
	if p.js {
		return p.jsStmt()
	}
	return p.pyStmt()
}

// ---- Python statements ----

func (p *parser) endLine() {
	for {
		t := p.cur()
		if t.k == tEOF || t.k == tDedent || t.k == tIndent {
			return
		}
		p.i++
		if t.k == tNewline || t.k == tOp && t.s == ";" {
			return
		}
	}
}

func (p *parser) pyBlock() []*node {
	if !p.take(tOp, ":") {
		p.endLine()
		if p.cur().k != tIndent {
			return nil
		}
	}
	if p.cur().k != tNewline { // "if x: y"
		var out []*node
		for p.cur().k != tNewline && p.cur().k != tEOF && p.cur().k != tDedent {
			line := p.i
			if n := p.pySimple(); n != nil {
				out = append(out, n)
			}
			if p.t[max(p.i-1, 0)].k == tNewline {
				return out
			}
			if p.i == line {
				p.i++
			}
		}
		p.endLine()
		return out
	}
	p.i++
	if p.cur().k != tIndent {
		return nil
	}
	p.i++
	out := p.stmts(func() bool { return p.cur().k == tDedent })
	if p.cur().k == tDedent {
		p.i++
	}
	return out
}

func (p *parser) pyStmt() *node {
	t := p.cur()
	switch t.k {
	case tNewline, tIndent, tDedent:
		p.i++
		return nil
	case tOp:
		if t.s == "@" {
			p.endLine()
			return nil
		}
	case tName:
		switch t.s {
		case "async":
			p.i++
			return p.pyStmt()
		case "def", "class":
			p.i++
			n := &node{k: kDef, s: p.name(), line: t.line, parenthood: t.s == "class"}
			if p.op("[") {
				p.brackets()
			}
			if p.op("(") {
				if t.s == "def" {
					n.params = p.params()
				} else {
					p.brackets()
				}
			}
			if p.take(tOp, "->") {
				p.expr()
			}
			n.body = p.pyBlock()
			return n
		case "if", "while", "elif":
			p.i++
			c := p.expr()
			return &node{k: kBlock, kids: []*node{c}, body: p.pyBlock(), line: t.line}
		case "else", "try", "finally":
			p.i++
			return &node{k: kBlock, body: p.pyBlock(), line: t.line}
		case "except":
			for !p.op(":") && p.cur().k != tNewline && p.cur().k != tEOF {
				p.i++
			}
			return &node{k: kBlock, body: p.pyBlock(), line: t.line}
		case "for":
			p.i++
			target := p.targets()
			p.take(tName, "in")
			iter := p.exprList()
			return &node{k: kFor, kids: []*node{target, iter}, body: p.pyBlock(), line: t.line}
		case "with":
			p.i++
			n := &node{k: kModule, line: t.line}
			paren := p.op("(") && p.withParens()
			if paren {
				p.i++
			}
			for {
				v := p.expr()
				if p.take(tName, "as") {
					v = &node{k: kAssign, s: "=", kids: []*node{p.primary(), v}, line: t.line}
				}
				n.kids = append(n.kids, v)
				if !p.take(tOp, ",") {
					break
				}
			}
			if paren {
				p.take(tOp, ")")
			}
			n.body = p.pyBlock()
			return n
		}
	}
	return p.pySimple()
}

// withParens tells "with (a() as b, c() as d):" from "with (a or b):".
func (p *parser) withParens() bool {
	d := 0
	for j := p.i; j < len(p.t); j++ {
		if t := p.t[j]; t.k == tOp {
			switch t.s {
			case "(", "[", "{":
				d++
			case ")", "]", "}":
				if d--; d == 0 {
					return false
				}
			}
		} else if d == 1 && t.k == tName && t.s == "as" {
			return true
		} else if t.k == tNewline || t.k == tEOF {
			return false
		}
	}
	return false
}

func (p *parser) dotted() string {
	s := ""
	for p.op(".") || p.op("...") {
		s += p.cur().s
		p.i++
	}
	s += p.name()
	for p.op(".") {
		p.i++
		s += "." + p.name()
	}
	return s
}

func (p *parser) pySimple() *node {
	t := p.cur()
	if t.k == tName {
		switch t.s {
		case "import":
			p.i++
			n := &node{k: kModule, line: t.line}
			for {
				mod := p.dotted()
				im := &node{k: kImport, s: mod, s2: "*", line: t.line}
				if p.take(tName, "as") {
					im.s3 = p.name()
				}
				n.body = append(n.body, im)
				if !p.take(tOp, ",") {
					break
				}
			}
			p.endLine()
			return n
		case "from":
			p.i++
			mod := p.dotted()
			p.take(tName, "import")
			p.take(tOp, "(")
			n := &node{k: kModule, line: t.line}
			for p.cur().k == tName {
				im := &node{k: kImport, s: mod, s2: p.name(), line: t.line}
				im.s3 = im.s2
				if p.take(tName, "as") {
					im.s3 = p.name()
				}
				n.body = append(n.body, im)
				if !p.take(tOp, ",") {
					break
				}
			}
			p.endLine()
			return n
		case "return", "raise", "yield":
			if t.s != "raise" {
				p.i++
				p.take(tName, "from")
				n := &node{k: kReturn, line: t.line}
				if p.cur().k != tNewline {
					n.kids = []*node{p.exprList()}
				}
				p.endLine()
				return n
			}
			p.i++
		case "global", "nonlocal":
			p.i++
			n := &node{k: kGlobal, line: t.line}
			for p.cur().k == tName {
				n.params = append(n.params, p.name())
				p.take(tOp, ",")
			}
			p.endLine()
			return n
		case "pass", "break", "continue":
			p.endLine()
			return nil
		case "assert", "del":
			p.i++
		}
	}
	n := p.exprList()
	if p.op(":") { // an annotation: "x: int = 1"
		p.i++
		p.expr()
	}
	n = p.assignTail(n)
	p.endLine()
	return n
}

// assignTail reads "= b = c" or "+= c" after a target.
func (p *parser) assignTail(left *node) *node {
	t := p.cur()
	if t.k != tOp {
		return left
	}
	switch t.s {
	case "=":
		p.i++
		right := p.assignTail(p.exprList())
		return &node{k: kAssign, s: "=", kids: []*node{left, right}, line: t.line}
	case "+=", "-=", "*=", "/=", "|=", "&=", "^=", "%=", "**=", "//=", "@=", "<<=", ">>=":
		p.i++
		return &node{k: kAssign, s: t.s, kids: []*node{left, p.exprList()}, line: t.line}
	}
	return left
}

func (p *parser) targets() *node {
	n := &node{k: kList, line: p.cur().line}
	for {
		p.take(tOp, "*")
		n.kids = append(n.kids, p.primary())
		if !p.take(tOp, ",") || p.word("in") {
			break
		}
	}
	if len(n.kids) == 1 {
		return n.kids[0]
	}
	return n
}

// ---- JavaScript statements ----

func (p *parser) jsBlock() []*node {
	if p.take(tOp, "{") {
		out := p.stmts(func() bool { return p.op("}") })
		p.take(tOp, "}")
		return out
	}
	if n := p.stmt(); n != nil {
		return []*node{n}
	}
	return nil
}

func (p *parser) jsStmt() *node {
	t := p.cur()
	if t.k == tOp {
		switch t.s {
		case ";", "}", ")", "]", ",":
			p.i++
			return nil
		case "{":
			return &node{k: kBlock, body: p.jsBlock(), line: t.line}
		case "@":
			p.i++
			p.primary()
			return nil
		}
	}
	if t.k == tName && !(p.peek(1).k == tOp && slices.Contains([]string{"=", ".", "(", ":", ","}, p.peek(1).s) && !slices.Contains([]string{"if", "for", "while", "switch", "catch", "return", "import", "with"}, t.s)) {
		switch t.s {
		case "default":
			p.i++
			def := &node{k: kAssign, s: "=", kids: []*node{{k: kName, s: "default"}, nil}, line: t.line}
			n := p.jsStmt()
			if n == nil {
				return nil
			}
			if n.k == kDef && n.s != "" {
				def.kids[1] = &node{k: kName, s: n.s, line: t.line}
				return &node{k: kModule, body: []*node{n, def}, line: t.line}
			}
			if n.k == kDef {
				n.k = kFunc
			}
			def.kids[1] = n
			return def
		case "export", "declare", "abstract":
			p.i++
			if p.op("{") { // export { a, b }: the names are already known
				p.brackets()
				return nil
			}
			return p.jsStmt()
		case "const", "let", "var":
			p.i++
			n := &node{k: kModule, line: t.line}
			for {
				target := p.primary()
				if p.op("!") {
					p.i++
				}
				if p.take(tOp, ":") {
					p.skipType()
				}
				a := &node{k: kAssign, s: "=", s2: "let", kids: []*node{target, {k: kNone}}, line: t.line}
				if p.take(tOp, "=") {
					a.kids[1] = p.expr()
				} else if p.word("of") || p.word("in") {
					p.i++
					n.k, n.kids = kFor, []*node{target, p.expr()}
					return n
				}
				n.body = append(n.body, a)
				if !p.take(tOp, ",") {
					break
				}
			}
			p.take(tOp, ";")
			return n
		case "function", "async":
			if t.s == "async" && !(p.peek(1).k == tName && p.peek(1).s == "function") {
				break
			}
			if t.s == "async" {
				p.i++
			}
			p.i++
			p.take(tOp, "*")
			n := &node{k: kDef, s: p.name(), line: t.line}
			p.skipGenerics()
			n.params = p.params()
			if p.take(tOp, ":") {
				p.skipType()
			}
			n.body = p.jsBlock()
			return n
		case "class":
			p.i++
			n := &node{k: kDef, s: p.name(), parenthood: true, line: t.line}
			for !p.op("{") && p.cur().k != tEOF {
				p.i++
			}
			n.body = p.classBody()
			return n
		case "if", "while", "switch", "with":
			p.i++
			n := &node{k: kBlock, line: t.line}
			if p.take(tOp, "(") {
				n.kids = []*node{p.exprList()}
				p.take(tOp, ")")
			}
			n.body = p.jsBlock()
			return n
		case "for":
			p.i++
			p.take(tName, "await")
			n := &node{k: kBlock, line: t.line}
			if p.take(tOp, "(") {
				if !p.op(";") {
					if first := p.stmt(); first != nil {
						n.kids = append(n.kids, first)
						if first.k == kFor {
							p.take(tOp, ")")
							first.body = p.jsBlock()
							return first
						}
					}
				}
				for !p.op(")") && p.cur().k != tEOF {
					at := p.i
					n.kids = append(n.kids, p.exprList())
					if p.i == at {
						p.i++
					}
				}
				p.take(tOp, ")")
			}
			n.body = p.jsBlock()
			return n
		case "else", "try", "finally", "do":
			p.i++
			return &node{k: kBlock, body: p.jsBlock(), line: t.line}
		case "catch":
			p.i++
			if p.op("(") {
				p.brackets()
			}
			return &node{k: kBlock, body: p.jsBlock(), line: t.line}
		case "case":
			p.i++
			p.expr()
			p.take(tOp, ":")
			return nil
		case "return", "throw":
			p.i++
			n := &node{k: kReturn, line: t.line}
			if !p.cur().nl && !p.op(";") && !p.op("}") {
				n.kids = []*node{p.exprList()}
			}
			p.take(tOp, ";")
			if t.s == "throw" {
				n.k = kSkipped
			}
			return n
		case "import":
			if p.peek(1).k == tOp && (p.peek(1).s == "(" || p.peek(1).s == ".") {
				break
			}
			return p.jsImport()
		case "interface", "type", "namespace", "enum":
			if p.peek(1).k == tName {
				for !p.op("{") && !p.op(";") && p.cur().k != tEOF && !(p.cur().nl && p.op("}")) {
					p.i++
				}
				if p.op("{") {
					p.brackets()
				}
				return nil
			}
		}
	}
	n := p.exprList()
	p.take(tOp, ";")
	return n
}

func (p *parser) classBody() []*node {
	var out []*node
	if !p.take(tOp, "{") {
		return nil
	}
	for !p.op("}") && p.cur().k != tEOF {
		at := p.i
		t := p.cur()
		switch {
		case t.k == tName && slices.Contains([]string{"static", "async", "get", "set", "public", "private", "protected", "readonly", "override"}, t.s) && !(p.peek(1).k == tOp && (p.peek(1).s == "(" || p.peek(1).s == "=")):
			p.i++
			if p.op("{") {
				out = append(out, p.jsBlock()...)
			}
		case p.op("#") || p.op("*") || p.op(";"):
			p.i++
		case t.k == tName || t.k == tStr || p.op("["):
			name := t.s
			if p.op("[") {
				p.brackets()
			} else {
				p.i++
			}
			p.skipGenerics()
			if p.op("?") || p.op("!") {
				p.i++
			}
			if p.op("(") {
				m := &node{k: kDef, s: name, line: t.line, params: p.params()}
				if p.take(tOp, ":") {
					p.skipType()
				}
				if p.op("{") {
					m.body = p.jsBlock()
				}
				out = append(out, m)
				break
			}
			if p.take(tOp, ":") {
				p.skipType()
			}
			if p.take(tOp, "=") {
				self := &node{k: kAttr, s: name, kids: []*node{{k: kName, s: "this"}}}
				out = append(out, &node{k: kAssign, s: "=", kids: []*node{self, p.expr()}, line: t.line})
			}
		}
		if p.i == at {
			p.i++
		}
	}
	p.take(tOp, "}")
	return out
}

func (p *parser) jsImport() *node {
	line := p.cur().line
	p.i++
	n := &node{k: kModule, line: line}
	var ims []*node
	for p.cur().k != tEOF && p.cur().k != tStr && !p.op(";") {
		switch {
		case p.word("from") || p.word("type") || p.op(","):
			p.i++
		case p.op("*"):
			p.i++
			p.take(tName, "as")
			ims = append(ims, &node{k: kImport, s2: "*", s3: p.name(), line: line})
		case p.op("{"):
			p.i++
			for !p.op("}") && p.cur().k != tEOF {
				a := p.cur().s
				p.i++
				b := a
				if p.take(tName, "as") {
					b = p.name()
				}
				ims = append(ims, &node{k: kImport, s2: a, s3: b, line: line})
				p.take(tOp, ",")
			}
			p.i++
		case p.cur().k == tName:
			ims = append(ims, &node{k: kImport, s2: "default", s3: p.name(), line: line})
		default:
			p.i++
		}
	}
	if p.cur().k == tStr {
		mod := p.cur().s
		p.i++
		for _, im := range ims {
			im.s = mod
		}
		if len(ims) == 0 {
			ims = []*node{{k: kImport, s: mod, s2: "*", s3: "", line: line}}
		}
	}
	if (p.word("with") || p.word("assert")) && p.peek(1).s == "{" {
		p.i++
		p.brackets()
	}
	p.take(tOp, ";")
	n.body = ims
	return n
}

// skipType passes over a TypeScript type.
func (p *parser) skipType() {
	d := 0
	for p.cur().k != tEOF {
		t := p.cur()
		if t.k == tOp {
			switch t.s {
			case "(", "[", "{", "<":
				if t.s == "{" && d == 0 {
					if prev := p.t[p.i-1]; !(prev.k == tOp && (prev.s == ":" || prev.s == "|" || prev.s == "&")) {
						return // the function's body
					}
				}
				d++
			case ")", "]", "}", ">":
				if d == 0 {
					return
				}
				d--
			case ">>":
				d = max(0, d-2)
			case "=", ",", ";":
				if d == 0 {
					return
				}
			case "=>":
				if d == 0 && !(p.t[p.i-1].k == tOp && p.t[p.i-1].s == ")") {
					return
				}
			}
		} else if d == 0 && t.nl && t.k == tName && !(p.t[p.i-1].k == tOp) {
			return
		}
		p.i++
	}
}

func (p *parser) skipGenerics() {
	if !p.js || !p.op("<") {
		return
	}
	save, d := p.i, 0
	for p.cur().k != tEOF && p.i < save+60 {
		switch {
		case p.op("<"):
			d++
		case p.op(">"):
			d--
		case p.op(";"), p.op("{") && d == 0:
			p.i = save
			return
		}
		p.i++
		if d == 0 {
			return
		}
	}
	p.i = save
}

// brackets skips a bracketed group.
func (p *parser) brackets() {
	d := 0
	for p.cur().k != tEOF {
		if t := p.cur(); t.k == tOp {
			switch t.s {
			case "(", "[", "{":
				d++
			case ")", "]", "}":
				if d--; d <= 0 {
					p.i++
					return
				}
			}
		}
		p.i++
	}
}

// params reads a parameter list, names only. A destructured one becomes "{a,b}"'s names joined with a space.
func (p *parser) params() []string {
	var out []string
	if !p.take(tOp, "(") {
		return nil
	}
	d, name, skip := 0, "", false
	for p.cur().k != tEOF {
		t := p.cur()
		if t.k == tOp {
			switch t.s {
			case "(", "[", "{":
				d++
			case ")", "]", "}":
				if d == 0 {
					p.i++
					if name != "" {
						out = append(out, name)
					}
					return out
				}
				d--
			case ",":
				if d == 0 {
					out = append(out, name)
					name, skip = "", false
				} else if !skip {
					name += " "
				}
			case "=", ":":
				skip = skip || d == 0
			}
		} else if t.k == tName && !skip && (d == 0 && name == "" || d > 0) {
			if !(p.js && slices.Contains([]string{"public", "private", "protected", "readonly"}, t.s)) {
				name += t.s
			}
		}
		p.i++
	}
	return out
}

// ---- expressions ----

func (p *parser) exprList() *node {
	first := p.expr()
	if !p.op(",") {
		return first
	}
	n := &node{k: kList, kids: []*node{first}, line: first.line}
	for p.take(tOp, ",") {
		if t := p.cur(); t.k == tNewline || t.k == tEOF || t.k == tOp && (t.s == "=" || t.s == ")" || t.s == "]" || t.s == "}" || t.s == ":") {
			break
		}
		n.kids = append(n.kids, p.expr())
	}
	return n
}

var binary = map[string]int{"||": 2, "or": 2, "??": 2, "&&": 3, "and": 3, "==": 5, "!=": 5, "===": 5, "!==": 5, "<": 5, ">": 5,
	"<=": 5, ">=": 5, "in": 5, "is": 5, "not": 5, "instanceof": 5, "|": 6, "^": 7, "&": 8, "<<": 9, ">>": 9, ">>>": 9, "+": 10, "-": 10,
	"*": 11, "/": 11, "%": 11, "//": 11, "@": 11, "**": 12}

func (p *parser) expr() *node {
	if p.depth > 150 {
		p.i++
		return &node{k: kSkipped}
	}
	p.depth++
	defer func() { p.depth-- }()
	n := p.binary(1)
	t := p.cur()
	switch {
	case !p.js && t.k == tName && t.s == "if": // a if c else b
		p.i++
		c := p.binary(1)
		if p.take(tName, "else") {
			return &node{k: kTernary, kids: []*node{n, p.expr()}, cond: c, line: n.line}
		}
		return n
	case p.js && t.k == tOp && t.s == "?":
		p.i++
		a := p.expr()
		p.take(tOp, ":")
		return &node{k: kTernary, kids: []*node{a, p.expr()}, cond: n, line: n.line}
	case t.k == tOp && t.s == ":=":
		p.i++
		return &node{k: kAssign, s: "=", kids: []*node{n, p.expr()}, line: n.line}
	case p.js && t.k == tOp && (t.s == "=" || t.s == "+=" || t.s == "-=" || t.s == "||=" || t.s == "&&=" || t.s == "??=" || t.s == "*=" || t.s == "/=" || t.s == "|=" || t.s == "^="):
		p.i++
		return &node{k: kAssign, s: t.s, kids: []*node{n, p.expr()}, line: n.line}
	}
	return n
}

func (p *parser) binary(prec int) *node {
	left := p.unary()
	for {
		t := p.cur()
		if t.k != tOp && t.k != tName || t.k == tName && p.js && t.s != "in" && t.s != "instanceof" && t.s != "as" && t.s != "satisfies" {
			return left
		}
		if p.js && t.k == tName && (t.s == "as" || t.s == "satisfies") {
			p.i++
			p.take(tName, "const")
			if p.cur().k == tName || p.op("{") || p.op("[") {
				p.primary()
			}
			continue
		}
		pr, ok := binary[t.s]
		if !ok || pr < prec || t.k == tName && !p.js && t.s == "not" && p.peek(1).s != "in" {
			return left
		}
		if p.js && t.k == tOp && (t.s == "//" || t.s == "@") {
			return left
		}
		p.i++
		if t.s == "not" || t.s == "is" && p.word("not") {
			p.i++
		}
		left = &node{k: kBin, s: t.s, kids: []*node{left, p.binary(pr + 1)}, line: left.line}
	}
}

func (p *parser) unary() *node {
	if p.depth > 150 {
		p.i++
		return &node{k: kSkipped}
	}
	p.depth++
	defer func() { p.depth-- }()
	t := p.cur()
	if t.k == tOp {
		switch t.s {
		case "-", "+", "!", "~", "*", "**", "...", "++", "--":
			p.i++
			return &node{k: kUnary, s: t.s, kids: []*node{p.unary()}, line: t.line}
		}
	}
	if t.k == tName {
		switch t.s {
		case "not", "await", "typeof", "void", "delete", "yield":
			if p.js == (t.s == "not") && t.s != "await" && t.s != "yield" {
				break
			}
			p.i++
			p.take(tOp, "*")
			if !p.js {
				p.take(tName, "from")
			}
			return &node{k: kUnary, s: t.s, kids: []*node{p.unary()}, line: t.line}
		case "lambda":
			if !p.js {
				p.i++
				f := &node{k: kFunc, line: t.line, parenthood: true}
				for !p.op(":") && p.cur().k != tEOF && p.cur().k != tNewline {
					if n := p.name(); n != "" {
						f.params = append(f.params, n)
						if p.take(tOp, "=") {
							p.expr()
						}
					} else {
						p.i++
					}
				}
				p.take(tOp, ":")
				e := p.expr()
				f.body = []*node{{k: kReturn, kids: []*node{e}, line: e.line}}
				return f
			}
		case "new":
			if p.js {
				p.i++
				n := p.primary()
				if n.k != kCall {
					n = &node{k: kCall, kids: []*node{n}, keys: []string{""}, line: t.line}
				}
				return n
			}
		}
	}
	return p.primary()
}

// arrow reads an arrow function if one starts here.
func (p *parser) arrow() *node {
	save := p.i
	line := p.cur().line
	if p.word("async") && (p.peek(1).k == tName || p.peek(1).s == "(") && !p.peek(1).nl {
		p.i++
	}
	f := &node{k: kFunc, line: line}
	switch {
	case p.cur().k == tName && p.peek(1).k == tOp && p.peek(1).s == "=>":
		f.params = []string{p.name()}
	case p.op("("):
		j, d := p.i, 0
		for ; j < len(p.t); j++ {
			if t := p.t[j]; t.k == tOp {
				if t.s == "(" || t.s == "[" || t.s == "{" {
					d++
				} else if t.s == ")" || t.s == "]" || t.s == "}" {
					if d--; d == 0 {
						break
					}
				}
			}
			if j-p.i > 400 {
				p.i = save
				return nil
			}
		}
		next := p.t[min(j+1, len(p.t)-1)]
		if next.k != tOp || next.s != "=>" && next.s != ":" {
			p.i = save
			return nil
		}
		f.params = p.params()
		if p.take(tOp, ":") {
			p.skipType()
		}
	default:
		p.i = save
		return nil
	}
	if !p.take(tOp, "=>") {
		p.i = save
		return nil
	}
	if p.op("{") {
		f.body = p.jsBlock()
	} else {
		e := p.expr()
		f.parenthood = true
		f.body = []*node{{k: kReturn, kids: []*node{e}, line: e.line}}
	}
	return f
}

func (p *parser) primary() *node {
	t := p.cur()
	n := &node{k: kSkipped, line: t.line}
	if p.js {
		if f := p.arrow(); f != nil {
			return f
		}
	}
	switch t.k {
	case tStr:
		p.i++
		n.k, n.s = kStr, t.s
		for !p.js && (p.cur().k == tStr || p.cur().k == tFmt) { // "a" "b"
			if p.cur().k == tFmt {
				n = &node{k: kBin, s: "+", kids: []*node{n, p.primary()}, line: t.line}
				break
			}
			n.s += p.cur().s
			p.i++
		}
	case tFmt:
		p.i++
		n.k = kFmt
		for _, q := range t.parts {
			if !q.code {
				n.kids = append(n.kids, &node{k: kStr, s: q.text, line: t.line})
				continue
			}
			sub := &parser{t: lex("("+q.expr+")", p.js), js: p.js, depth: p.depth}
			e := sub.expr()
			relocate(e, t.line, 0)
			n.kids = append(n.kids, e)
		}
		for !p.js && (p.cur().k == tStr || p.cur().k == tFmt) {
			n = &node{k: kBin, s: "+", kids: []*node{n, p.primary()}, line: t.line}
		}
	case tNum:
		p.i++
		n.k, n.s = kNum, t.s
	case tRegex:
		p.i++
	case tName:
		if p.js && (t.s == "function" || t.s == "async" && p.peek(1).k == tName && p.peek(1).s == "function") {
			if t.s == "async" {
				p.i++
			}
			p.i++
			p.take(tOp, "*")
			p.name()
			n.k, n.params = kFunc, p.params()
			if p.take(tOp, ":") {
				p.skipType()
			}
			n.body = p.jsBlock()
			break
		}
		if p.js && t.s == "class" {
			for !p.op("{") && p.cur().k != tEOF {
				p.i++
			}
			n.k, n.body = kBlock, p.classBody()
			break
		}
		p.i++
		n.k, n.s = kName, t.s
	case tOp:
		switch t.s {
		case "(":
			p.i++
			if p.take(tOp, ")") {
				n.k = kList
				break
			}
			n = p.comp(p.exprList(), t.line)
			p.close(")")
		case "[":
			p.i++
			n.k = kList
			for !p.op("]") && p.cur().k != tEOF {
				at := p.i
				if !p.op(",") {
					e := p.expr()
					if c := p.comp(e, t.line); c != e {
						n = c
						break
					}
					n.kids = append(n.kids, e)
				}
				p.take(tOp, ",")
				if p.i == at {
					p.i++
				}
			}
			p.close("]")
		case "{":
			n = p.dict()
		default:
			p.i++
			return n
		}
	default:
		return n
	}
	return p.postfix(n)
}

// close finds the bracket that ends a group, skipping what wasn't understood.
func (p *parser) close(s string) {
	for d := 0; p.cur().k != tEOF; p.i++ {
		if t := p.cur(); t.k == tOp {
			if d == 0 && t.s == s {
				p.i++
				return
			}
			switch t.s {
			case "(", "[", "{":
				d++
			case ")", "]", "}":
				if d == 0 {
					return
				}
				d--
			}
		}
	}
}

func relocate(n *node, line, depth int) {
	if n == nil || depth > 60 {
		return
	}
	n.line = line
	for _, k := range n.kids {
		relocate(k, line, depth+1)
	}
	for _, k := range n.body {
		relocate(k, line, depth+1)
	}
}

// comp reads "for x in xs if c" after the element of a comprehension.
func (p *parser) comp(e *node, line int) *node {
	if p.js || !(p.word("for") || p.word("async") && p.peek(1).s == "for") {
		return e
	}
	p.take(tName, "async")
	p.i++
	c := &node{k: kComp, line: line}
	target := p.targets()
	p.take(tName, "in")
	iter := p.binary(1)
	for p.take(tName, "if") {
		cond := p.binary(1)
		if c.cond != nil {
			cond = &node{k: kBin, s: "and", kids: []*node{c.cond, cond}, line: line}
		}
		c.cond = cond
	}
	c.kids = []*node{p.comp(e, line), target, iter}
	return c
}

func (p *parser) dict() *node {
	n := &node{k: kDict, line: p.cur().line}
	p.i++
	for !p.op("}") && p.cur().k != tEOF {
		at := p.i
		switch {
		case p.op(","):
			p.i++
			continue
		case p.op("**") || p.op("..."):
			p.i++
			n.keys, n.kids = append(n.keys, "..."), append(n.kids, p.expr())
		case p.js:
			key := p.cur()
			if key.k == tName && slices.Contains([]string{"async", "get", "set"}, key.s) && p.peek(1).k == tName {
				p.i++
				key = p.cur()
			}
			name := key.s
			if p.op("[") {
				p.brackets()
				name = ""
			} else {
				p.i++
			}
			switch {
			case p.take(tOp, ":"):
				n.keys, n.kids = append(n.keys, name), append(n.kids, p.expr())
			case p.op("("):
				f := &node{k: kFunc, line: key.line, params: p.params()}
				if p.take(tOp, ":") {
					p.skipType()
				}
				f.body = p.jsBlock()
				n.keys, n.kids = append(n.keys, name), append(n.kids, f)
			default:
				v := &node{k: kName, s: name, line: key.line}
				if p.take(tOp, "=") {
					p.expr()
				}
				n.keys, n.kids = append(n.keys, name), append(n.kids, v)
			}
		default:
			k := p.expr()
			if p.take(tOp, ":") {
				v := p.expr()
				if p.word("for") {
					c := p.comp(&node{k: kList, kids: []*node{k, v}, line: k.line}, k.line)
					p.close("}")
					return c
				}
				n.keys, n.kids = append(n.keys, k.s), append(n.kids, v)
			} else {
				if c := p.comp(k, k.line); c != k {
					p.close("}")
					return c
				}
				n.keys, n.kids = append(n.keys, ""), append(n.kids, k)
			}
		}
		if p.i == at {
			p.i++
		}
	}
	p.close("}")
	return n
}

func (p *parser) postfix(n *node) *node {
	for {
		t := p.cur()
		if t.k == tFmt && p.js && !t.nl { // tag`…`
			n = &node{k: kCall, kids: []*node{n, p.primary()}, keys: []string{"", ""}, line: t.line}
			continue
		}
		if t.k != tOp {
			return n
		}
		switch t.s {
		case ".", "?.":
			p.i++
			if p.op("(") || p.op("[") {
				continue
			}
			p.take(tOp, "#")
			n = &node{k: kAttr, s: p.name(), kids: []*node{n}, line: t.line}
		case "(":
			if p.js && t.nl && n.k == kSkipped {
				return n
			}
			p.i++
			c := &node{k: kCall, kids: []*node{n}, keys: []string{""}, line: n.line}
			if n.k == kAttr {
				c.line = t.line
			}
			for !p.op(")") && p.cur().k != tEOF {
				at := p.i
				key := ""
				if !p.js && p.cur().k == tName && p.peek(1).k == tOp && p.peek(1).s == "=" {
					key = p.cur().s
					p.i += 2
				} else if p.op("**") {
					key = "**"
				}
				e := p.expr()
				c.kids, c.keys = append(c.kids, p.comp(e, t.line)), append(c.keys, key)
				p.take(tOp, ",")
				if p.i == at {
					p.i++
				}
			}
			p.close(")")
			n = c
		case "[":
			if p.js && t.nl {
				return n
			}
			p.i++
			var idx []*node
			colons := 0
			for !p.op("]") && p.cur().k != tEOF {
				at := p.i
				if p.take(tOp, ":") {
					colons++
					continue
				}
				idx = append(idx, p.exprList())
				if p.i == at {
					p.i++
				}
			}
			p.close("]")
			switch {
			case colons == 2 && len(idx) == 1 && idx[0].k == kUnary && idx[0].s == "-":
				n = &node{k: kSlice, s: "reverse", kids: []*node{n}, line: n.line}
			case colons > 0 || len(idx) != 1:
				n = &node{k: kSlice, kids: []*node{n}, line: n.line}
			default:
				n = &node{k: kIndex, kids: []*node{n, idx[0]}, line: n.line}
			}
		case "!":
			if !p.js || p.peek(1).nl == false && p.peek(1).k != tOp {
				return n
			}
			p.i++
		case "++", "--":
			p.i++
		case "<":
			save := p.i
			p.skipGenerics()
			if p.i == save || !p.op("(") {
				p.i = save
				return n
			}
		default:
			return n
		}
	}
}
