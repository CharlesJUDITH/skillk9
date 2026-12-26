// Package flow follows values through Python and JavaScript without running them:
// a key file that ends up in a web request, or a download that ends up in eval,
// even when the steps are far apart, renamed, or in different files.
//
// The parser is small and forgiving. It aims to understand what scripts in
// skills do, not to accept or reject programs: what it can't read, it skips.
package flow

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

type tokKind byte

const (
	tEOF tokKind = iota
	tName
	tNum
	tStr
	tFmt // a string with expressions inside: f"…{x}" or `…${x}`
	tRegex
	tOp
	tNewline // Python: end of a logical line
	tIndent
	tDedent
)

type token struct {
	k     tokKind
	s     string // the name, the operator, or the string's value
	parts []part // for tFmt
	line  int
	nl    bool // JavaScript: a line break comes before this token
}

// part is a piece of a formatted string: text, or the source of an expression.
type part struct {
	text string
	expr string
	code bool
}

const maxTokens = 400_000

type lexer struct {
	src    string
	pos    int
	line   int
	js     bool
	out    []token
	depth  int
	indent []int
}

var ops = []string{"===", "!==", "**=", "...", "<<=", ">>=", "&&=", "||=", "??=", "//=", ">>>",
	"=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "@=",
	"**", ":=", "->", "<<", ">>", "++", "--"}

func nameStart(c byte) bool {
	return c == '_' || c == '$' || c >= 0x80 || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
func digit(c byte) bool    { return c >= '0' && c <= '9' }
func namePart(c byte) bool { return nameStart(c) || digit(c) }

func lex(src string, js bool) []token {
	l := &lexer{src: src, line: 1, js: js, indent: []int{0}}
	if !js {
		l.startLine()
	}
	for l.pos < len(l.src) && len(l.out) < maxTokens {
		l.next()
	}
	if !js {
		l.emit(tNewline, "")
		for range l.indent[1:] {
			l.emit(tDedent, "")
		}
	}
	l.emit(tEOF, "")
	return l.out
}

func (l *lexer) emit(k tokKind, s string) { l.out = append(l.out, token{k: k, s: s, line: l.line}) }

// startLine measures the indentation of a Python line and opens or closes blocks.
func (l *lexer) startLine() {
	for {
		start, col := l.pos, 0
		for l.pos < len(l.src) && (l.src[l.pos] == ' ' || l.src[l.pos] == '\t' || l.src[l.pos] == '\f') {
			if l.src[l.pos] == '\t' {
				col += 8 - col%8
			} else {
				col++
			}
			l.pos++
		}
		if l.pos >= len(l.src) {
			return
		}
		if c := l.src[l.pos]; c == '#' || c == '\n' || c == '\r' { // blank: doesn't count
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
			if l.pos < len(l.src) {
				l.pos++
				l.line++
			}
			if l.pos == start {
				return
			}
			continue
		}
		top := l.indent[len(l.indent)-1]
		if col > top {
			l.indent = append(l.indent, col)
			l.emit(tIndent, "")
		}
		for col < l.indent[len(l.indent)-1] {
			l.indent = l.indent[:len(l.indent)-1]
			l.emit(tDedent, "")
		}
		return
	}
}

func (l *lexer) next() {
	c := l.src[l.pos]
	switch {
	case c == '\n':
		l.pos++
		if l.js {
			l.line++
			l.out = append(l.out, token{k: tNewline, line: l.line}) // folded into nl by the parser
			return
		}
		if l.depth > 0 {
			l.line++
			return
		}
		l.emit(tNewline, "")
		l.line++
		l.startLine()
	case c == ' ' || c == '\t' || c == '\r' || c == '\f':
		l.pos++
	case c == '\\' && !l.js:
		l.pos++
		if l.pos < len(l.src) && l.src[l.pos] == '\r' {
			l.pos++
		}
		if l.pos < len(l.src) && l.src[l.pos] == '\n' {
			l.pos++
			l.line++
		}
	case c == '#' && (!l.js || l.pos == 0):
		l.skipLine()
	case l.js && strings.HasPrefix(l.src[l.pos:], "//"):
		l.skipLine()
	case l.js && strings.HasPrefix(l.src[l.pos:], "/*"):
		end := strings.Index(l.src[l.pos+2:], "*/")
		stop := len(l.src)
		if end >= 0 {
			stop = l.pos + 2 + end + 2
		}
		l.line += strings.Count(l.src[l.pos:stop], "\n")
		l.pos = stop
	case c == '"' || c == '\'':
		l.str("", c)
	case c == '`' && l.js:
		l.template()
	case digit(c) || c == '.' && l.pos+1 < len(l.src) && digit(l.src[l.pos+1]):
		start := l.pos
		for l.pos < len(l.src) && (namePart(l.src[l.pos]) || l.src[l.pos] == '.') {
			l.pos++
		}
		l.emit(tNum, l.src[start:l.pos])
	case nameStart(c):
		start := l.pos
		for l.pos < len(l.src) && namePart(l.src[l.pos]) {
			l.pos++
		}
		w := l.src[start:l.pos]
		if !l.js && l.pos < len(l.src) && (l.src[l.pos] == '"' || l.src[l.pos] == '\'') && len(w) <= 2 && strings.Trim(strings.ToLower(w), "rbfut") == "" {
			l.str(strings.ToLower(w), l.src[l.pos])
			return
		}
		l.emit(tName, w)
	case c == '/' && l.js && l.regexHere():
		l.regex()
	default:
		for _, o := range ops {
			if strings.HasPrefix(l.src[l.pos:], o) && !(l.js && (o == "//=" || o == ":=" || o == "->")) {
				l.pos += len(o)
				l.emit(tOp, o)
				return
			}
		}
		if !l.js && strings.HasPrefix(l.src[l.pos:], "//") {
			l.pos += 2
			l.emit(tOp, "//")
			return
		}
		switch c {
		case '(', '[', '{':
			l.depth++
		case ')', ']', '}':
			l.depth = max(0, l.depth-1)
		}
		l.pos++
		l.emit(tOp, string(c))
	}
}

func (l *lexer) skipLine() {
	for l.pos < len(l.src) && l.src[l.pos] != '\n' {
		l.pos++
	}
}

// str reads a quoted string, Python prefixes included.
func (l *lexer) str(prefix string, q byte) {
	line := l.line
	quote := string(q)
	if !l.js && strings.HasPrefix(l.src[l.pos:], strings.Repeat(quote, 3)) {
		quote = strings.Repeat(quote, 3)
	}
	l.pos += len(quote)
	raw := strings.Contains(prefix, "r")
	start := l.pos
	for l.pos < len(l.src) && !strings.HasPrefix(l.src[l.pos:], quote) {
		if l.src[l.pos] == '\n' {
			if len(quote) == 1 { // never closed: end it here
				break
			}
			l.line++
		}
		if l.src[l.pos] == '\\' && l.pos+1 < len(l.src) {
			l.pos++
			if l.src[l.pos] == '\n' {
				l.line++
			}
		}
		l.pos++
	}
	l.pos = min(l.pos, len(l.src))
	body := l.src[start:l.pos]
	if strings.HasPrefix(l.src[l.pos:], quote) {
		l.pos += len(quote)
	}
	t := token{k: tStr, line: line}
	if strings.ContainsAny(prefix, "ft") {
		t.k, t.parts = tFmt, splitFormat(body, "{", raw)
	} else if raw {
		t.s = body
	} else {
		t.s = unescape(body)
	}
	l.out = append(l.out, t)
}

func (l *lexer) template() {
	line := l.line
	l.pos++
	start, depth := l.pos, 0
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == '\\' {
			l.pos += 2
			continue
		}
		if c == '\n' {
			l.line++
		}
		if depth == 0 && c == '`' {
			break
		}
		if strings.HasPrefix(l.src[l.pos:], "${") {
			depth++
			l.pos += 2
			continue
		}
		if depth > 0 && c == '{' {
			depth++
		} else if depth > 0 && c == '}' {
			depth--
		}
		l.pos++
	}
	l.pos = min(l.pos, len(l.src))
	body := l.src[start:l.pos]
	l.pos = min(l.pos+1, len(l.src))
	l.out = append(l.out, token{k: tFmt, parts: splitFormat(body, "${", false), line: line})
}

// splitFormat separates the text of a formatted string from the expressions in it.
func splitFormat(s, open string, raw bool) []part {
	var out []part
	text := strings.Builder{}
	flush := func() {
		if text.Len() > 0 {
			t := text.String()
			if !raw {
				t = unescape(t)
			}
			out = append(out, part{text: t})
			text.Reset()
		}
	}
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+1 < len(s) && !raw {
			text.WriteString(s[i : i+2])
			i += 2
			continue
		}
		if open == "{" && (strings.HasPrefix(s[i:], "{{") || strings.HasPrefix(s[i:], "}}")) {
			text.WriteByte(s[i])
			i += 2
			continue
		}
		if !strings.HasPrefix(s[i:], open) {
			text.WriteByte(s[i])
			i++
			continue
		}
		flush()
		i += len(open)
		start, depth, quote := i, 1, byte(0)
		for ; i < len(s); i++ {
			c := s[i]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
			} else if c == '{' || c == '(' || c == '[' {
				depth++
			} else if c == '}' || c == ')' || c == ']' {
				if depth--; depth == 0 {
					break
				}
			}
		}
		expr := s[start:min(i, len(s))]
		if open == "{" { // drop "!r" and ":>10"
			d := 0
			for j := 0; j < len(expr); j++ {
				switch expr[j] {
				case '(', '[', '{':
					d++
				case ')', ']', '}':
					d--
				}
				if d == 0 && (expr[j] == ':' || expr[j] == '!' && j+1 < len(expr) && expr[j+1] != '=') {
					expr = expr[:j]
					break
				}
			}
		}
		out = append(out, part{expr: expr, code: true})
		i++
	}
	flush()
	return out
}

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		hex := func(n int) bool {
			if i+n >= len(s) {
				return false
			}
			v, err := strconv.ParseUint(s[i+1:i+1+n], 16, 32)
			if err != nil {
				return false
			}
			b.WriteRune(rune(v))
			i += n
			return true
		}
		switch c := s[i]; {
		case c == 'n':
			b.WriteByte('\n')
		case c == 't':
			b.WriteByte('\t')
		case c == 'r':
			b.WriteByte('\r')
		case c == '\n':
		case c == 'x' && hex(2), c == 'u' && hex(4):
		case c >= '0' && c <= '7':
			j := i
			for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			v, _ := strconv.ParseUint(s[i:j], 8, 32)
			b.WriteRune(rune(v))
			i = j - 1
		case c == '\\' || c == '"' || c == '\'' || c == '`' || c == '$' || c == '/':
			b.WriteByte(c)
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	if s := b.String(); utf8.ValidString(s) {
		return s
	}
	return s
}

// regexHere tells a regular expression from a division by what comes before it.
func (l *lexer) regexHere() bool {
	for i := len(l.out) - 1; i >= 0; i-- {
		t := l.out[i]
		switch t.k {
		case tNewline:
			continue
		case tName:
			return t.s == "return" || t.s == "typeof" || t.s == "case" || t.s == "in" || t.s == "of"
		case tOp:
			return t.s != ")" && t.s != "]" && t.s != "}"
		}
		return false
	}
	return true
}

func (l *lexer) regex() {
	start, class := l.pos, false
	for l.pos++; l.pos < len(l.src) && l.src[l.pos] != '\n'; l.pos++ {
		c := l.src[l.pos]
		if c == '\\' {
			l.pos++
		} else if c == '[' {
			class = true
		} else if c == ']' {
			class = false
		} else if c == '/' && !class {
			l.pos++
			for l.pos < len(l.src) && namePart(l.src[l.pos]) {
				l.pos++
			}
			break
		}
	}
	l.pos = min(l.pos, len(l.src))
	l.emit(tRegex, l.src[start:l.pos])
}
