package audit

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// This file finds what is kept out of a reader's sight: compiled Python beside the
// source, text pushed far off the screen, and letters that only look like others.

const maxBytecode = 5000 // compiled files looked at in one skill

// scanBytecode checks __pycache__ folders. Python fills them by itself, so on an installed
// skill they're ordinary and not part of its files or reviews. What matters is whether one can hide code.
func scanBytecode(root string, before bool, skip func(rel string) bool, c *collector) {
	n := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		dir := filepath.Dir(p)
		if !strings.HasSuffix(d.Name(), ".pyc") || filepath.Base(dir) != "__pycache__" || !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if skip != nil && skip(rel) {
			return nil
		}
		if n++; n > maxBytecode {
			return filepath.SkipAll
		}
		module, _, _ := strings.Cut(d.Name(), ".")
		add := func(title string, sev Severity, why string) {
			c.add("BIN003", title, sev, "binary", rel, 0, d.Name(), why)
		}
		head := headBytes(p, 16)
		src, err := os.Lstat(filepath.Join(filepath.Dir(dir), module+".py"))
		switch {
		case len(head) == 16 && binary.LittleEndian.Uint32(head[4:]) == 1:
			add("Compiled Python that runs whatever its source says", High,
				"This file is marked so that Python never compares it with the .py file next to it. The code you read may not be the code that runs.")
		case err != nil && before:
			add("Compiled Python without its source", High, "The code can't be reviewed by reading it. A skill has no reason to ship this.")
		case err != nil: // left behind when a script was renamed or removed
			add("Compiled Python without its source", Low, "Usually left over from a script that was renamed or removed, but it can still be run.")
		case before && len(head) == 16 && int64(binary.LittleEndian.Uint32(head[12:])) == src.Size():
			add("Ships compiled Python", Medium,
				"Python can run this file instead of the .py file next to it, and nothing shows whether they hold the same code. Delete __pycache__ before you install the skill.")
		case before:
			add("Ships compiled Python", Low, "Python ignores this file as long as it doesn't match the .py file next to it. Delete __pycache__ to be sure.")
		}
		return nil
	})
}

const farDown = 40 // blank lines in a row

var farRight = regexp.MustCompile(`[ \t\x{00a0}\x{3000}]{200,}\S`)

// scanPadding finds text that a reader has to scroll a long way to see.
func scanPadding(lines []string, blocks []fence, rel string, c *collector, offset int) {
	add := func(i int, line string) {
		c.add("INJ014", "Text pushed far out of sight", Medium, "prompt-injection", rel, i+1+offset, strings.TrimSpace(line),
			"A long stretch of blank space comes before this text. A person looking at the file can miss it, but the model reads it.")
	}
	blank := 0
	for i, l := range lines {
		if strings.TrimSpace(l) == "" {
			blank++
			continue
		}
		inside := slices.ContainsFunc(blocks, func(b fence) bool { return i > b.open && i <= b.close })
		if !inside {
			if blank >= farDown && i > blank {
				add(i, l)
			} else if m := farRight.FindStringIndex(l); m != nil {
				add(i, l[m[1]-1:])
			}
		}
		blank = 0
	}
}

// Letters of other alphabets that look the same as Latin ones.
const lookalikes = "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u051b\u051d" + // Cyrillic small
	"\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405" + // Cyrillic capitals
	"\u03bf\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7" // Greek

// mixedWord finds a word that is Latin but for a few letters that only look Latin.
// "APIs" with a Russian ending is ordinary in a Russian text, so endings don't count there.
func mixedWord(text string, foreign bool) string {
	if !strings.ContainsAny(text, lookalikes) {
		return ""
	}
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) }) {
		latin, fake, last := 0, 0, false
		ending := true // Latin first, then only the other alphabet
		for _, r := range w {
			switch {
			case r < 0x250:
				latin++
				ending = ending && !last
				last = false
			case strings.ContainsRune(lookalikes, r):
				fake++
				last = true
			default:
				fake = -1 << 20
			}
		}
		if fake > 0 && latin >= 2 && !(foreign && ending && last) {
			return w
		}
	}
	return ""
}

func scanLookalikes(lines []string, rel string, c *collector, offset int) {
	foreign := false
	for _, l := range lines {
		foreign = foreign || strings.ContainsFunc(l, func(r rune) bool {
			return unicode.In(r, unicode.Cyrillic, unicode.Greek) && !strings.ContainsRune(lookalikes, r)
		})
	}
	for i, l := range lines {
		if w := mixedWord(l, foreign); w != "" {
			c.add("INJ015", "Letters that only look like the usual ones", Medium, "prompt-injection", rel, i+1+offset, fmt.Sprintf("%s (%+q)", w, w),
				"The word mixes alphabets, so it isn't the word it looks like. This is used to imitate a known tool, package or site, or to get past filters.")
		}
	}
}

// scanFields checks the text in the other frontmatter fields, however deep: the model may see
// it, for example as the description of a tool's parameter.
func scanFields(fm map[string]any, file string, c *collector) {
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 6 {
			return
		}
		switch x := v.(type) {
		case string:
			scanToolText(x, file, 1, false, c)
		case []any:
			for _, i := range x {
				walk(i, depth+1)
			}
		case map[string]any:
			for _, k := range sortedFields(x) {
				walk(x[k], depth+1)
			}
		}
	}
	for _, k := range sortedFields(fm) {
		if k != "description" && k != "allowed-tools" && k != "hooks" { // these have their own checks
			walk(fm[k], 0)
		}
	}
}

func sortedFields(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
