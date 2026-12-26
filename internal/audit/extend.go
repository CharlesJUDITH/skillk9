package audit

// Findings that come from outside the static checks, and only when you ask for them.

var askedRules = [][4]string{
	{"VUL001", "critical", "supply-chain", "Uses a package known to be malicious (with --osv)"},
	{"VUL002", "high", "supply-chain", "Uses a package version with a known flaw (with --osv)"},
	{"AI001", "medium", "ai-review", "Hidden or manipulative instructions, says your model (with --judge)"},
	{"AI002", "medium", "ai-review", "Takes private data, says your model (with --judge)"},
	{"AI003", "medium", "ai-review", "Does more than it says, says your model (with --judge)"},
	{"AI900", "info", "ai-review", "The AI review didn't finish (with --judge)"},
}

func init() { engineRules = append(engineRules, askedRules...) }

// Extend adds findings to a finished report and scores it again. It never removes any.
func (r *Report) Extend(fs ...Finding) {
	c := newCollector()
	for i := range r.Findings {
		f := r.Findings[i]
		c.items = append(c.items, &f)
		if f.File != "" {
			c.byKey[[2]string{f.Rule, f.File}] = &f
		}
	}
	for _, f := range fs {
		c.add(f.Rule, trim(f.Title), f.Severity, f.Category, f.File, f.Line, f.Evidence, Visible(f.Detail))
	}
	at := r.ScannedAt
	r.finish(c)
	r.ScannedAt = at
}

// Text is the readable content of a skill, file by file, without what comes from
// other people's packages.
func Text(r *Report) []TextFile {
	var out []TextFile
	for _, f := range r.Files {
		if f.Kind != "script" && f.Kind != "markdown" && f.Kind != "text" || f.Size > MaxScanBytes {
			continue
		}
		if b, err := ReadScanned(r, f, MaxScanBytes); err == nil {
			out = append(out, TextFile{Path: f.Path, Kind: f.Kind, Text: string(b)})
		}
	}
	return out
}

// TextFile is one file from Text.
type TextFile struct{ Path, Kind, Text string }
