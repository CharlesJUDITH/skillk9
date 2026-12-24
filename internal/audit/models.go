// Package audit is the skillk9 audit engine. Everything here is static
// analysis: nothing inside a skill is executed, imported or sourced, and
// symlinks are never followed.
package audit

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Severity of a finding.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var sevNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string { return sevNames[s] }

// ParseSeverity accepts info, low, medium, high or critical.
func ParseSeverity(v string) (Severity, bool) {
	for i, n := range sevNames {
		if strings.EqualFold(strings.TrimSpace(v), n) {
			return Severity(i), true
		}
	}
	return Info, false
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// band is the range of scores for a skill whose worst finding has this severity.
// Bands don't overlap, so a higher level always means a higher score.
func (s Severity) band() (lo, hi int) {
	return [...]int{0, 1, 20, 50, 80}[s], [...]int{0, 19, 49, 79, 100}[s]
}

// pull is how much of the distance left to the top of the band another rule at this severity covers.
func (s Severity) pull() float64 { return [...]float64{0, .05, .12, .25, .4}[s] }

// Levels from safest to worst.
var Levels = []string{"clean", "low", "medium", "high", "critical"}

// LevelRank orders risk levels, clean = 0 … critical = 4.
func LevelRank(level string) int {
	for i, l := range Levels {
		if l == level {
			return i
		}
	}
	return 0
}

// Finding is one issue in one file of a skill.
type Finding struct {
	Rule        string   `json:"rule"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Lines       []int    `json:"lines"` // every matching line, up to maxLines
	Evidence    string   `json:"evidence"`
	Detail      string   `json:"detail"`
	Occurrences int      `json:"occurrences"`
	New         bool     `json:"new"` // not covered by the review in Report.Review
}

const maxLines = 200

func (f *Finding) addLine(n int) {
	if n > 0 && len(f.Lines) < maxLines && !slices.Contains(f.Lines, n) {
		f.Lines = append(f.Lines, n)
	}
}

// FileEntry describes one file in a skill.
type FileEntry struct {
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	Kind       string `json:"kind"` // markdown | script | binary | text | archive | symlink | other | rest
	Executable bool   `json:"executable"`
	SHA256     string `json:"sha256"`
	LinkTarget string `json:"link_target"`
}

// Report is the audit of one skill, or of a plugin apart from its skills.
type Report struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind,omitempty"`       // "plugin", or empty for a skill
	Components  []Component       `json:"components,omitempty"` // what a plugin adds to Claude Code
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Root        string            `json:"root"`
	Source      string            `json:"source"` // personal | synced | project | nested | enterprise | plugin:<x> | extra | pre-install
	Origin      string            `json:"origin"`
	Frontmatter map[string]any    `json:"frontmatter"`
	Files       []FileEntry       `json:"files"`
	Findings    []Finding         `json:"findings"`
	TotalSize   int64             `json:"total_size"`
	Score       int               `json:"score"`
	Level       string            `json:"level"`
	ScannedAt   string            `json:"scanned_at"`
	Counts      map[string]int    `json:"counts"`
	Content     map[string]string `json:"content,omitempty"`
	Fingerprint string            `json:"fingerprint"`      // "" when a file couldn't be hashed
	Review      *Review           `json:"review,omitempty"` // nil when nobody has reviewed it
}

// Review states.
const (
	Reviewed = "reviewed"
	Changed  = "changed"
)

// Review says whether a person has read this skill, and what is different since.
type Review struct {
	State   string   `json:"state"`
	At      string   `json:"at"`
	Note    string   `json:"note"`
	Level   string   `json:"level"` // the level when it was reviewed
	Changes []Change `json:"changes"`
	New     int      `json:"new"` // findings the review doesn't cover
}

// Change is one file that differs from the reviewed version.
type Change struct {
	Path string `json:"path"`
	Kind string `json:"kind"` // added | changed | removed
}

// FileHashes maps each file to what identifies its content. "" means it couldn't be hashed.
func FileHashes(r *Report) map[string]string {
	m := map[string]string{}
	for _, f := range r.Files {
		h := f.SHA256
		if f.Kind == "symlink" {
			h = "link:" + f.LinkTarget
		}
		if h != "" && f.Executable {
			h += "+x"
		}
		m[f.Path] = h
	}
	return m
}

// Fingerprint identifies the exact content of a skill. It fails if any file is unaccounted for.
func Fingerprint(r *Report) (string, error) {
	if len(r.Files) >= MaxFiles {
		return "", fmt.Errorf("this skill has too many files to review (the scan stops at %d)", MaxFiles)
	}
	hashes := FileHashes(r)
	paths := make([]string, 0, len(hashes))
	for p, h := range hashes {
		if h == "" {
			return "", fmt.Errorf("%s is too large or unreadable, so skillk9 can't tell if it changes later", p)
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	sum := sha256.New()
	if r.Kind != "" {
		fmt.Fprintf(sum, "%s\n", r.Kind) // a review of a plugin never covers a skill
	}
	for _, p := range paths {
		fmt.Fprintf(sum, "%q %q\n", p, hashes[p])
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// NeedsLook reports whether a person should read this skill: it's medium or worse
// and unreviewed, or it changed after a review.
func NeedsLook(r *Report) bool {
	if r.Review != nil {
		return r.Review.State == Changed
	}
	return LevelRank(r.Level) >= LevelRank("medium")
}

// UnreviewedLevel is the level of what a review doesn't cover: everything for an
// unreviewed skill, nothing for a reviewed one.
func UnreviewedLevel(r *Report) string {
	if r.Review == nil {
		return r.Level
	}
	level := "clean"
	for _, f := range r.Findings {
		if s := f.Severity.String(); f.New && LevelRank(s) > LevelRank(level) {
			level = s
		}
	}
	return level
}

// SkillID is a stable short id for a skill at a path from a source.
func SkillID(root, source string) string {
	h := sha1.Sum([]byte(source + "|" + root))
	return hex.EncodeToString(h[:])[:12]
}

func (r *Report) countSeverities() {
	r.Counts = map[string]int{}
	for _, n := range sevNames {
		r.Counts[n] = 0
	}
	for _, f := range r.Findings {
		r.Counts[f.Severity.String()]++
	}
}

// SortFindings puts the worst first, then by file and line.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Severity != fs[j].Severity {
			return fs[i].Severity > fs[j].Severity
		}
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		return fs[i].Line < fs[j].Line
	})
}

// SortReports puts the riskiest skills first.
func SortReports(rs []*Report) {
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := LevelRank(rs[i].Level), LevelRank(rs[j].Level)
		if a != b {
			return a > b
		}
		if rs[i].Score != rs[j].Score {
			return rs[i].Score > rs[j].Score
		}
		return rs[i].Name < rs[j].Name
	})
}

// Summary counts skills per level.
type Summary struct {
	Skills   int            `json:"skills"`
	Plugins  int            `json:"plugins"`
	Levels   map[string]int `json:"levels"`
	Findings int            `json:"findings"`
	Look     int            `json:"look"` // skills that need a look
}

// Summarize builds a Summary.
func Summarize(rs []*Report) Summary {
	s := Summary{Levels: map[string]int{}}
	for _, l := range Levels {
		s.Levels[l] = 0
	}
	for _, r := range rs {
		if r.Kind == KindPlugin {
			s.Plugins++
		} else {
			s.Skills++
		}
		s.Levels[r.Level]++
		s.Findings += len(r.Findings)
		if NeedsLook(r) {
			s.Look++
		}
	}
	return s
}

// Export is the JSON document the CLI and the web UI share.
type Export struct {
	Summary Summary   `json:"summary"`
	Skills  []*Report `json:"skills"`
}

// NewExport wraps reports for JSON output.
func NewExport(rs []*Report) Export {
	if rs == nil {
		rs = []*Report{}
	}
	return Export{Summary: Summarize(rs), Skills: rs}
}
