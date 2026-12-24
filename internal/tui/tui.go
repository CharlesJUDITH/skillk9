// Package tui is the k9s-style terminal UI, built on Bubble Tea.
//
// Views stack like k9s: skills -> findings -> file at the flagged line.
// Keys: enter drill in, esc back, / filter, : command, ? help, f files,
// d describe, a audit a source, r rescan, s sort, q quit.
package tui

import (
	"fmt"
	"os"
	"os/user"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"gopkg.in/yaml.v3"

	"github.com/CharlesJUDITH/skillk9/internal/app"
	"github.com/CharlesJUDITH/skillk9/internal/audit"
	"github.com/CharlesJUDITH/skillk9/internal/discover"
	"github.com/CharlesJUDITH/skillk9/internal/review"
)

// Version is set by main.
var Version = "dev"

// ---------------------------------------------------------------- styles ---

var (
	cBg     = lipgloss.Color("#0b0d14")
	cText   = lipgloss.Color("#c0c4d6")
	cDim    = lipgloss.Color("#6b7089")
	cCyan   = lipgloss.Color("#4cc9f0")
	cAmber  = lipgloss.Color("#ffb000")
	cOrange = lipgloss.Color("#ff8c42")
	cCursor = lipgloss.Color("#2a3eb1")

	levelColor = map[string]lipgloss.Color{"critical": "#ff3b5c", "high": "#ff8c42", "medium": "#ffd23f", "low": "#4cc9f0", "clean": "#3ddc97", "info": "#8a8fa3"}

	sText  = lipgloss.NewStyle().Foreground(cText)
	sDim   = lipgloss.NewStyle().Foreground(cDim)
	sKey   = lipgloss.NewStyle().Foreground(cCyan)
	sLabel = lipgloss.NewStyle().Foreground(cAmber)
	sBold  = lipgloss.NewStyle().Foreground(lipgloss.Color("#ffffff")).Bold(true)
	sBord  = lipgloss.NewStyle().Foreground(cCyan)
)

func lv(level string) lipgloss.Style {
	s := lipgloss.NewStyle().Foreground(levelColor[level])
	if level == "critical" {
		s = s.Bold(true)
	}
	return s
}

const logo = "     _   _ _ _ _    ___\n __| |_(_) | | |__/ _ \\\n(_-< / / | | | / /\\_, /\n/__/_\\_\\_|_|_|_\\_\\ /_/"

const helpText = `GENERAL
  ?          help                 :    command prompt
  /          filter rows          esc  back / clear filter
  q, ctrl-c  quit                 r    rescan installed skills
  j / k      down / up            g/G  top / bottom

SKILLS
  enter      findings for skill   f    files of skill
  d          describe skill       a    audit a folder, zip or git URL
  s          cycle sort column    S    reverse sort
  v          mark as reviewed     c    what changed since

FINDINGS / FILES
  enter      open file at line    d    describe finding
  n / p      next / previous flagged line in a file

COMMANDS
  :skills                         back to the installed list
  :findings                       every finding across all skills
  :audit <path|zip|url>           audit something before installing
  :sev <critical|high|medium|low> hide findings below a severity
  :review <note>                  mark as reviewed, with a note
  :unreview                       forget the review
  :q                              quit

Nothing is ever run from a skill: every check is static.`

// --------------------------------------------------------------- table ---

type cell struct {
	text  string
	style lipgloss.Style
}

type column struct {
	title string
	min   int
	flex  bool
}

func cl(text string, st lipgloss.Style) cell { return cell{audit.Visible(text), st} }

// renderTable draws a k9s-style table: bold header, a highlighted cursor row.
func renderTable(cols []column, rows [][]cell, cursor, offset, width, height int) []string {
	w := make([]int, len(cols))
	for i, c := range cols {
		w[i] = max(len(c.title), c.min)
	}
	for _, r := range rows {
		for i, c := range r {
			if !cols[i].flex {
				w[i] = max(w[i], ansi.StringWidth(c.text))
			}
		}
	}
	used := len(cols) // one space between columns
	for i, c := range cols {
		if !c.flex {
			used += w[i]
		}
	}
	for i, c := range cols {
		if c.flex {
			w[i] = max(c.min, width-used-1)
		}
	}
	pad := func(s string, n int) string {
		s = ansi.Truncate(s, n, "…")
		return s + strings.Repeat(" ", max(0, n-ansi.StringWidth(s)))
	}
	var out []string
	var hdr strings.Builder
	hdr.WriteString(" ")
	for i, c := range cols {
		hdr.WriteString(sBold.Render(pad(c.title, w[i])) + " ")
	}
	out = append(out, hdr.String())
	for ri := offset; ri < len(rows) && len(out) < height; ri++ {
		var b strings.Builder
		b.WriteString(" ")
		for i, c := range rows[ri] {
			txt := pad(c.text, w[i])
			if ri == cursor {
				b.WriteString(lipgloss.NewStyle().Background(cCursor).Foreground(lipgloss.Color("#ffffff")).Bold(true).Render(txt + " "))
			} else {
				b.WriteString(c.style.Render(txt) + " ")
			}
		}
		out = append(out, b.String())
	}
	return out
}

// frame draws a rounded border with a centred title, like k9s.
func frame(title string, body []string, width, height int) string {
	inner := width - 2
	t := " " + title + " "
	tw := ansi.StringWidth(t)
	left := max(1, (inner-tw)/2)
	right := max(0, inner-tw-left)
	var b strings.Builder
	b.WriteString(sBord.Render("╭"+strings.Repeat("─", left)) + t + sBord.Render(strings.Repeat("─", right)+"╮") + "\n")
	for i := 0; i < height-2; i++ {
		line := ""
		if i < len(body) {
			line = ansi.Truncate(body[i], inner, "")
		}
		b.WriteString(sBord.Render("│") + line + strings.Repeat(" ", max(0, inner-ansi.StringWidth(line))) + sBord.Render("│") + "\n")
	}
	b.WriteString(sBord.Render("╰" + strings.Repeat("─", inner) + "╯"))
	return b.String()
}

// ---------------------------------------------------------------- views ---

type viewKind int

const (
	vSkills viewKind = iota
	vFindings
	vFiles
	vFile
	vDescribe
	vChanges
)

type view struct {
	kind   viewKind
	report *audit.Report // nil for all-skill findings
	path   string        // file view
	line   int           // file view: line to show
	cursor int
	offset int
	filter string
	keys   []string // row keys of the last render
	lines  []string // changes view: worked out once
}

func (v *view) crumb() string {
	switch v.kind {
	case vSkills:
		return "skills"
	case vFindings:
		if v.report != nil {
			return v.report.Name
		}
		return "findings"
	case vFiles:
		return "files"
	case vFile:
		return path.Base(v.path)
	case vChanges:
		return "changes"
	default:
		return "describe"
	}
}

var sorts = []string{"risk", "name", "source", "score", "size"}

// Model is the Bubble Tea model.
type Model struct {
	reports  []*audit.Report
	opts     app.Options
	pre      []string
	stack    []*view
	width    int
	height   int
	mode     string // "", "filter", "command"
	input    textinput.Model
	flash    string
	flashErr bool
	minSev   audit.Severity
	sortIdx  int
	sortRev  bool
	help     bool
	detail   *audit.Finding
	detailR  *audit.Report
	context  string
	loading  bool
	reviews  review.Store
}

type scanMsg []*audit.Report
type auditMsg struct {
	src string
	rs  []*audit.Report
	err error
}
type clearFlashMsg struct{ at time.Time }

// New builds the model. With preloaded reports it doesn't scan.
func New(opts app.Options, pre []string, preloaded []*audit.Report, context string) Model {
	ti := textinput.New()
	ti.Prompt = "> "
	ti.CharLimit = 500
	if context == "" {
		u := "local"
		if cu, err := user.Current(); err == nil {
			u = cu.Username
		}
		h, _ := os.Hostname()
		context = u + "@" + h
	}
	m := Model{reports: preloaded, opts: opts, pre: pre, stack: []*view{{kind: vSkills}}, width: 120, height: 36,
		input: ti, context: context, loading: preloaded == nil, reviews: review.Default()}
	_ = m.applyReviews()
	return m
}

// Init starts the scan and any pre-install audits.
func (m Model) Init() tea.Cmd {
	var cmds []tea.Cmd
	if m.loading {
		opts := m.opts
		cmds = append(cmds, func() tea.Msg { return scanMsg(app.ScanInstalled(opts)) })
	}
	for _, p := range m.pre {
		cmds = append(cmds, auditCmd(p))
	}
	return tea.Batch(cmds...)
}

func auditCmd(src string) tea.Cmd {
	return func() tea.Msg {
		rs, err := app.AuditSource(src, true, false)
		return auditMsg{src, rs, err}
	}
}

// applyReviews refreshes every report's review state, including those open in a view.
func (m *Model) applyReviews() error {
	rs, err := app.WithReviews(m.reports, m.reviews)
	for i, old := range m.reports {
		for _, v := range m.stack {
			if v.report == old {
				v.report = rs[i]
			}
		}
	}
	if m.reports != nil {
		m.reports = rs
	}
	return err
}

// current is the skill under the cursor, or the one a view is about.
func (m *Model) current() *audit.Report {
	v := m.top()
	if v.kind != vSkills {
		return v.report
	}
	if rs := m.visibleSkills(v); v.cursor < len(rs) {
		return rs[v.cursor]
	}
	return nil
}

func (m *Model) review(note string, undo bool) tea.Cmd {
	r := m.current()
	if r == nil {
		return m.setFlash("open or select a skill first", true)
	}
	var err error
	msg := r.Name + " marked as reviewed; it comes back if it changes"
	if undo {
		err, msg = m.reviews.Unmark(r), "forgot the review of "+r.Name
	} else {
		err = m.reviews.Mark(r, r.Fingerprint, note)
	}
	if err == nil {
		err = m.applyReviews()
	}
	if err != nil {
		return m.setFlash(err.Error(), true)
	}
	return m.setFlash(msg, false)
}

func (m *Model) top() *view { return m.stack[len(m.stack)-1] }

func (m *Model) setFlash(s string, isErr bool) tea.Cmd {
	m.flash, m.flashErr = s, isErr
	at := time.Now()
	return tea.Tick(6*time.Second, func(time.Time) tea.Msg { return clearFlashMsg{at} })
}

func (m *Model) push(v *view) { m.stack = append(m.stack, v) }

func (m *Model) pop() {
	if len(m.stack) > 1 {
		m.stack = m.stack[:len(m.stack)-1]
	}
}

func match(filter string, fields ...string) bool {
	if filter == "" {
		return true
	}
	f := strings.ToLower(filter)
	for _, s := range fields {
		if strings.Contains(strings.ToLower(s), f) {
			return true
		}
	}
	return false
}

func (m *Model) visibleSkills(v *view) []*audit.Report {
	var out []*audit.Report
	for _, r := range m.reports {
		if match(v.filter, r.Name, r.Source, r.Level, r.Root, r.Origin, r.Description) {
			out = append(out, r)
		}
	}
	key := sorts[m.sortIdx]
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		var less bool
		switch key {
		case "name":
			less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
		case "source":
			less = a.Source < b.Source || (a.Source == b.Source && a.Name < b.Name)
		case "score":
			less = a.Score > b.Score
		case "size":
			less = a.TotalSize > b.TotalSize
		default:
			ra, rb := audit.LevelRank(a.Level), audit.LevelRank(b.Level)
			less = ra > rb || (ra == rb && (a.Score > b.Score || (a.Score == b.Score && a.Name < b.Name)))
		}
		if m.sortRev {
			return !less
		}
		return less
	})
	return out
}

type fItem struct {
	r *audit.Report
	f *audit.Finding
}

func (m *Model) visibleFindings(v *view) []fItem {
	src := m.reports
	if v.report != nil {
		src = []*audit.Report{v.report}
	}
	var out []fItem
	for _, r := range src {
		for i := range r.Findings {
			f := &r.Findings[i]
			if f.Severity < m.minSev {
				continue
			}
			if match(v.filter, f.Rule, f.Title, f.Category, f.File, f.Evidence, f.Severity.String(), r.Name) {
				out = append(out, fItem{r, f})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.f.Severity != b.f.Severity {
			return a.f.Severity > b.f.Severity
		}
		if a.r.Name != b.r.Name {
			return a.r.Name < b.r.Name
		}
		if a.f.File != b.f.File {
			return a.f.File < b.f.File
		}
		return a.f.Line < b.f.Line
	})
	return out
}

func (m *Model) visibleFiles(v *view) []audit.FileEntry {
	var out []audit.FileEntry
	for _, f := range v.report.Files {
		if match(v.filter, f.Path, f.Kind) {
			out = append(out, f)
		}
	}
	return out
}

func (m *Model) rowCount(v *view) int {
	switch v.kind {
	case vSkills:
		return len(m.visibleSkills(v))
	case vFindings:
		return len(m.visibleFindings(v))
	case vFiles:
		return len(m.visibleFiles(v))
	case vFile:
		return len(m.fileLines(v))
	case vDescribe:
		return len(m.describeLines(v))
	case vChanges:
		return len(v.lines)
	}
	return 0
}

// ---------------------------------------------------------------- update ---

// Update handles messages.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case clearFlashMsg:
		m.flash = ""
		return m, nil
	case scanMsg:
		var keep []*audit.Report
		for _, r := range m.reports {
			if r.Source == "pre-install" {
				keep = append(keep, r)
			}
		}
		m.reports = append([]*audit.Report(msg), keep...)
		m.loading = false
		if err := m.applyReviews(); err != nil {
			return m, m.setFlash(err.Error(), true)
		}
		return m, m.setFlash(fmt.Sprintf("scanned %d installed skills", len(msg)), false)
	case auditMsg:
		if msg.err != nil {
			return m, m.setFlash("audit failed: "+msg.err.Error(), true)
		}
		ids := map[string]bool{}
		for _, r := range msg.rs {
			ids[r.ID] = true
		}
		var rest []*audit.Report
		for _, r := range m.reports {
			if !ids[r.ID] {
				rest = append(rest, r)
			}
		}
		m.reports = append(rest, msg.rs...)
		worst := msg.rs[0]
		cmd := m.setFlash(fmt.Sprintf("%s: %d skill(s), worst %s, marked 'pre-install'", msg.src, len(msg.rs), strings.ToUpper(worst.Level)), false)
		if len(msg.rs) == 1 {
			m.push(&view{kind: vFindings, report: msg.rs[0]})
		}
		if err := m.applyReviews(); err != nil {
			return m, m.setFlash(err.Error(), true)
		}
		return m, cmd
	case tea.KeyMsg:
		return m.key(msg)
	}
	return m, nil
}

func (m Model) key(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	s := k.String()
	if s == "ctrl+c" {
		return m, tea.Quit
	}
	if m.help {
		if s == "esc" || s == "q" || s == "?" {
			m.help = false
		}
		return m, nil
	}
	if m.detail != nil {
		switch s {
		case "esc", "q":
			m.detail = nil
		case "enter":
			f, r := m.detail, m.detailR
			m.detail = nil
			if f.File != "" && hasFile(r, f.File) {
				m.push(&view{kind: vFile, report: r, path: f.File, line: f.Line})
			}
		}
		return m, nil
	}
	v := m.top()
	if m.mode != "" {
		switch s {
		case "esc":
			if m.mode == "filter" {
				v.filter = ""
			}
			m.mode = ""
			m.input.Blur()
			return m, nil
		case "enter":
			mode, val := m.mode, strings.TrimSpace(m.input.Value())
			m.mode = ""
			m.input.Blur()
			if mode == "command" && val != "" {
				return m.command(val)
			}
			return m, nil
		}
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(k)
		if m.mode == "filter" {
			v.filter = strings.TrimSpace(m.input.Value())
			v.cursor, v.offset = 0, 0
		}
		return m, cmd
	}

	rows := m.rowCount(v)
	page := max(1, m.bodyHeight()-2)
	switch s {
	case "q":
		return m, tea.Quit
	case "?":
		m.help = true
		return m, nil
	case "/":
		m.mode = "filter"
		m.input.SetValue(v.filter)
		m.input.Placeholder = "type to filter, enter to keep, esc to clear"
		m.input.CursorEnd()
		return m, m.input.Focus()
	case ":":
		m.mode = "command"
		m.input.SetValue("")
		m.input.Placeholder = "skills | findings | audit <path|zip|git-url> | sev <level> | q"
		return m, m.input.Focus()
	case "a":
		m.mode = "command"
		m.input.SetValue("audit ")
		m.input.Placeholder = "folder, .zip/.skill, or git URL to audit before installing"
		m.input.CursorEnd()
		return m, m.input.Focus()
	case "r":
		opts := m.opts
		return m, tea.Batch(m.setFlash("rescanning…", false), func() tea.Msg { return scanMsg(app.ScanInstalled(opts)) })
	case "esc":
		if v.filter != "" {
			v.filter = ""
			return m, nil
		}
		m.pop()
		return m, nil
	case "j", "down":
		v.cursor = min(v.cursor+1, max(0, rows-1))
	case "k", "up":
		v.cursor = max(0, v.cursor-1)
	case "g", "home":
		v.cursor = 0
	case "G", "end":
		v.cursor = max(0, rows-1)
	case "pgdown", "ctrl+f", " ":
		v.cursor = min(v.cursor+page, max(0, rows-1))
	case "pgup", "ctrl+b":
		v.cursor = max(0, v.cursor-page)
	case "c":
		r := m.current()
		if v.kind == vChanges || r == nil {
			return m, nil
		}
		if r.Review == nil || len(r.Review.Changes) == 0 {
			return m, m.setFlash("no file changed since a review", false)
		}
		m.push(&view{kind: vChanges, report: r, lines: m.changeLines(r)})
		return m, nil
	case "v":
		return m, m.review("", false)
	default:
		return m.viewKey(v, s)
	}
	return m, nil
}

func hasFile(r *audit.Report, p string) bool {
	for _, f := range r.Files {
		if f.Path == p {
			return true
		}
	}
	return false
}

func (m Model) viewKey(v *view, s string) (tea.Model, tea.Cmd) {
	switch v.kind {
	case vSkills:
		rs := m.visibleSkills(v)
		var cur *audit.Report
		if v.cursor < len(rs) {
			cur = rs[v.cursor]
		}
		switch s {
		case "enter":
			if cur != nil {
				m.push(&view{kind: vFindings, report: cur})
			}
		case "f":
			if cur != nil {
				m.push(&view{kind: vFiles, report: cur})
			}
		case "d":
			if cur != nil {
				m.push(&view{kind: vDescribe, report: cur})
			}
		case "s":
			m.sortIdx = (m.sortIdx + 1) % len(sorts)
		case "S":
			m.sortRev = !m.sortRev
		}
	case vFindings:
		items := m.visibleFindings(v)
		if v.cursor >= len(items) {
			if s == "f" && v.report != nil {
				m.push(&view{kind: vFiles, report: v.report})
			}
			return m, nil
		}
		it := items[v.cursor]
		switch s {
		case "enter":
			if it.f.File != "" && hasFile(it.r, it.f.File) {
				m.push(&view{kind: vFile, report: it.r, path: it.f.File, line: it.f.Line})
			} else {
				m.detail, m.detailR = it.f, it.r
			}
		case "d":
			m.detail, m.detailR = it.f, it.r
		case "f":
			m.push(&view{kind: vFiles, report: it.r})
		}
	case vFiles:
		fs := m.visibleFiles(v)
		if s == "enter" && v.cursor < len(fs) {
			m.push(&view{kind: vFile, report: v.report, path: fs[v.cursor].Path})
		}
	case vFile:
		marks := m.marks(v)
		if len(marks) == 0 || (s != "n" && s != "p") {
			return m, nil
		}
		cur := v.line
		next := marks[0]
		if s == "p" {
			next = marks[len(marks)-1]
		}
		for i := range marks {
			mk := marks[i]
			if s == "n" && mk > cur {
				next = mk
				break
			}
			if s == "p" && mk < cur {
				next = mk
			}
		}
		v.line = next
		v.cursor = max(0, next-1)
		return m, m.setFlash(fmt.Sprintf("line %d", next), false)
	case vDescribe:
		if s == "enter" {
			m.push(&view{kind: vFindings, report: v.report})
		}
	}
	return m, nil
}

func (m Model) command(cmd string) (tea.Model, tea.Cmd) {
	verb, arg, _ := strings.Cut(strings.TrimPrefix(cmd, ":"), " ")
	arg = strings.TrimSpace(arg)
	switch strings.ToLower(verb) {
	case "q", "q!", "quit", "exit":
		return m, tea.Quit
	case "skills", "skill", "sk", "home":
		m.stack = m.stack[:1]
	case "findings", "fi", "f":
		m.push(&view{kind: vFindings})
	case "audit", "check", "a":
		if arg == "" {
			return m, m.setFlash("give a folder, .zip/.skill or git URL", true)
		}
		return m, tea.Batch(m.setFlash("auditing "+arg+" …", false), auditCmd(arg))
	case "sev", "severity":
		s, ok := audit.ParseSeverity(arg)
		if !ok {
			return m, m.setFlash("severity is one of critical, high, medium, low, info", true)
		}
		m.minSev = s
		return m, m.setFlash("showing "+s.String()+" and above", false)
	case "review":
		return m, m.review(arg, false)
	case "unreview":
		return m, m.review("", true)
	case "help", "h":
		m.help = true
	default:
		return m, m.setFlash("unknown command: "+cmd, true)
	}
	return m, nil
}

// ------------------------------------------------------------------ view ---

func human(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "K", "M", "G"} {
		if f < 1024 {
			if u == "B" {
				return fmt.Sprintf("%.0f%s", f, u)
			}
			return fmt.Sprintf("%.1f%s", f, u)
		}
		f /= 1024
	}
	return fmt.Sprintf("%.1fT", f)
}

func (m *Model) bodyHeight() int {
	h := m.height - 6 /*header*/ - 1 /*crumbs*/ - 1 /*flash*/
	if m.mode != "" {
		h -= 3
	}
	return max(5, h)
}

func (m *Model) header() string {
	s := audit.Summarize(m.reports)
	var info strings.Builder
	row := func(k, v string) { info.WriteString(sLabel.Render(fmt.Sprintf("%-13s", k)) + v + "\n") }
	row("Context:", sBold.Render(m.context))
	row("Claude home:", sBold.Render(app.Home(discover.ClaudeHome())))
	sk := fmt.Sprintf("%d  (%d need a look)", s.Skills, s.Look)
	if m.loading {
		sk = "scanning…"
	}
	row("Skills:", sBold.Render(sk))
	var risk strings.Builder
	for _, p := range [][2]string{{"critical", "crit"}, {"high", "high"}, {"medium", "med"}, {"low", "low"}, {"clean", "clean"}} {
		risk.WriteString(lv(p[0]).Render(fmt.Sprintf("%s %d", p[1], s.Levels[p[0]])) + "  ")
	}
	row("Risk:", risk.String())
	row("Version:", sBold.Render("skillk9 "+Version))

	hints := m.hints()
	var keys strings.Builder
	for i := 0; i < len(hints); i += 2 {
		for j := i; j < i+2 && j < len(hints); j++ {
			keys.WriteString(sKey.Render("<"+hints[j][0]+">") + sText.Render(fmt.Sprintf(" %-16s", hints[j][1])))
		}
		keys.WriteString("\n")
	}
	lg := lipgloss.NewStyle().Foreground(cOrange).Bold(true).Render(logo)
	left := lipgloss.NewStyle().Width(max(30, m.width/3)).Render(strings.TrimRight(info.String(), "\n"))
	mid := lipgloss.NewStyle().Width(max(30, m.width-ansi.StringWidth(strings.Split(logo, "\n")[3])-m.width/3-4)).Render(strings.TrimRight(keys.String(), "\n"))
	return lipgloss.JoinHorizontal(lipgloss.Top, " ", left, mid, lg)
}

func (m *Model) hints() [][2]string {
	switch m.top().kind {
	case vSkills:
		return [][2]string{{"enter", "findings"}, {"f", "files"}, {"d", "describe"}, {"a", "audit new"}, {"/", "filter"},
			{"s", "sort"}, {"v", "reviewed"}, {"r", "rescan"}, {"?", "help"}, {"q", "quit"}}
	case vFindings:
		return [][2]string{{"enter", "open file"}, {"d", "describe"}, {"f", "files"}, {"/", "filter"}, {"esc", "back"},
			{"v", "reviewed"}, {":sev", "min severity"}, {"?", "help"}, {"q", "quit"}}
	case vFile:
		return [][2]string{{"esc", "back"}, {"j/k", "scroll"}, {"n", "next finding"}, {"p", "prev finding"}, {"?", "help"}, {"q", "quit"}}
	case vChanges:
		return [][2]string{{"esc", "back"}, {"j/k", "scroll"}, {"v", "reviewed"}, {"?", "help"}, {"q", "quit"}}
	case vDescribe:
		return [][2]string{{"esc", "back"}, {"enter", "findings"}, {"c", "changes"}, {"j/k", "scroll"}, {"?", "help"}, {"q", "quit"}}
	default:
		return [][2]string{{"enter", "view file"}, {"/", "filter"}, {"esc", "back"}, {"?", "help"}, {"q", "quit"}}
	}
}

func (m *Model) title(v *view) string {
	b := func(s string) string { return sBold.Render(s) }
	n := func(i int) string { return sText.Render("[") + sLabel.Render(fmt.Sprint(i)) + sText.Render("]") }
	var t string
	switch v.kind {
	case vSkills:
		arrow := ""
		if m.sortRev {
			arrow = "↑"
		}
		t = sKey.Render("skills") + sText.Render("(") + b("all") + sText.Render(")") + n(len(m.visibleSkills(v))) + sText.Render(" sort:"+sorts[m.sortIdx]+arrow)
	case vFindings:
		if v.report != nil {
			r := v.report
			t = sKey.Render("findings") + sText.Render("(") + b(audit.Visible(r.Name)) + sText.Render(") ") +
				lv(r.Level).Render(fmt.Sprintf("%s %d/100", strings.ToUpper(r.Level), r.Score)) + " " + n(len(m.visibleFindings(v)))
		} else {
			t = sKey.Render("findings") + sText.Render("(") + b("all skills") + sText.Render(")") + n(len(m.visibleFindings(v)))
		}
	case vFiles:
		t = sKey.Render("files") + sText.Render("(") + b(audit.Visible(v.report.Name)) + sText.Render(")") + n(len(v.report.Files)) + sText.Render(" "+human(v.report.TotalSize))
	case vFile:
		t = sKey.Render("file") + sText.Render("(") + b(audit.Visible(v.report.Name+"/"+v.path)) + sText.Render(") ") + sLabel.Render(fmt.Sprintf("%d flagged lines", len(m.marks(v))))
	case vChanges:
		t = sKey.Render("changes since review") + sText.Render("(") + b(audit.Visible(v.report.Name)) + sText.Render(")")
	case vDescribe:
		t = sKey.Render("describe") + sText.Render("(") + b(audit.Visible(v.report.Name)) + sText.Render(")")
	}
	if v.filter != "" {
		t += sLabel.Render(" (/" + audit.Visible(v.filter) + ")")
	}
	return t
}

func newMark(f *audit.Finding) string {
	if f.New {
		return "NEW "
	}
	return ""
}

func reviewCell(r *audit.Report) cell {
	switch {
	case r.Review == nil:
		return cl("", sDim)
	case r.Review.State == audit.Changed:
		return cl("CHANGED", sLabel)
	}
	return cl("reviewed", sDim)
}

func (m *Model) bodyRows(v *view, width, height int) []string {
	switch v.kind {
	case vSkills:
		cols := []column{{"NAME", 4, false}, {"SOURCE", 6, false}, {"RISK", 4, false}, {"REVIEW", 8, false}, {"SCORE", 5, false}, {"CRIT", 4, false},
			{"HIGH", 4, false}, {"MED", 3, false}, {"LOW", 3, false}, {"FILES", 5, false}, {"SIZE", 4, false}, {"PATH", 10, true}}
		var rows [][]cell
		for _, r := range m.visibleSkills(v) {
			st := lv(r.Level)
			c := r.Counts
			num := func(k string) cell {
				if c[k] == 0 {
					return cl("0", sDim)
				}
				return cl(fmt.Sprint(c[k]), lv(k))
			}
			p := app.Home(r.Root)
			if r.Source == "pre-install" {
				p = r.Origin
			}
			name := r.Name
			if r.Kind == audit.KindPlugin {
				name += " (plugin)"
			}
			rows = append(rows, []cell{cl(name, st), cl(r.Source, sText), cl(strings.ToUpper(r.Level), st), reviewCell(r), cl(fmt.Sprint(r.Score), st),
				num("critical"), num("high"), num("medium"), num("low"), cl(fmt.Sprint(len(r.Files)), sText), cl(human(r.TotalSize), sText), cl(p, sDim)})
		}
		return m.table(v, cols, rows, width, height)
	case vFindings:
		cols := []column{{"SEVERITY", 8, false}, {"RULE", 6, false}, {"CATEGORY", 8, false}, {"LOCATION", 8, false}, {"TITLE", 10, false}, {"×", 1, false}, {"EVIDENCE", 10, true}}
		var rows [][]cell
		for _, it := range m.visibleFindings(v) {
			f := it.f
			loc := f.File
			if loc == "" {
				loc = "—"
			}
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			if v.report == nil {
				loc = it.r.Name + "/" + loc
			}
			ts := sText
			if f.Severity >= audit.High {
				ts = lv(f.Severity.String())
			}
			occ := ""
			if f.Occurrences > 1 {
				occ = fmt.Sprint(f.Occurrences)
			}
			rows = append(rows, []cell{cl(strings.ToUpper(f.Severity.String()), lv(f.Severity.String())), cl(f.Rule, sKey), cl(f.Category, sText),
				cl(loc, sText), cl(newMark(f)+f.Title, ts), cl(occ, sText), cl(f.Evidence, sDim)})
		}
		return m.table(v, cols, rows, width, height)
	case vFiles:
		cols := []column{{"PATH", 10, false}, {"KIND", 4, false}, {"SIZE", 4, false}, {"EXEC", 4, false}, {"FINDINGS", 8, false}, {"WORST", 5, false}, {"SHA256", 12, true}}
		var rows [][]cell
		for _, fe := range m.visibleFiles(v) {
			n, worst := 0, audit.Severity(-1)
			for _, f := range v.report.Findings {
				if f.File == fe.Path {
					n++
					if f.Severity > worst {
						worst = f.Severity
					}
				}
			}
			ps := sText
			if worst >= audit.Medium {
				ps = lv(worst.String())
			}
			ks := sText
			switch fe.Kind {
			case "binary", "symlink":
				ks = lv("high")
			case "archive":
				ks = lv("medium")
			case "script":
				ks = lipgloss.NewStyle().Foreground(lipgloss.Color("#c792ea"))
			}
			p := fe.Path
			if fe.LinkTarget != "" {
				p += " -> " + fe.LinkTarget
			}
			exe, nf, ws := "", "", cl("", sText)
			if fe.Executable {
				exe = "x"
			}
			if n > 0 {
				nf = fmt.Sprint(n)
				ws = cl(strings.ToUpper(worst.String()), lv(worst.String()))
			}
			sha := fe.SHA256
			if len(sha) > 12 {
				sha = sha[:12]
			}
			rows = append(rows, []cell{cl(p, ps), cl(fe.Kind, ks), cl(human(fe.Size), sText), cl(exe, sText), cl(nf, sText), ws, cl(sha, sDim)})
		}
		return m.table(v, cols, rows, width, height)
	case vFile:
		lines := m.fileLines(v)
		return m.scroll(v, lines, height, v.line)
	case vChanges:
		return m.scroll(v, v.lines, height, 0)
	default:
		return m.scroll(v, m.describeLines(v), height, 0)
	}
}

func (m *Model) table(v *view, cols []column, rows [][]cell, width, height int) []string {
	v.cursor = min(v.cursor, max(0, len(rows)-1))
	visible := height - 1
	if v.cursor < v.offset {
		v.offset = v.cursor
	}
	if v.cursor >= v.offset+visible {
		v.offset = v.cursor - visible + 1
	}
	return renderTable(cols, rows, v.cursor, v.offset, width, height)
}

// scroll shows lines with the cursor as the top-of-view anchor.
func (m *Model) scroll(v *view, lines []string, height, jump int) []string {
	if jump > 0 && v.cursor == 0 {
		v.cursor = max(0, jump-1)
	}
	v.cursor = min(v.cursor, max(0, len(lines)-1))
	start := max(0, min(v.cursor-5, len(lines)-height))
	if v.kind == vDescribe || v.kind == vChanges {
		start = max(0, min(v.cursor, len(lines)-height))
	}
	end := min(len(lines), start+height)
	return lines[start:end]
}

func (m *Model) marks(v *view) []int {
	seen := map[int]bool{}
	var out []int
	for _, f := range v.report.Findings {
		if f.File != v.path {
			continue
		}
		for _, n := range append([]int{f.Line}, f.Lines...) {
			if n > 0 && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Ints(out)
	return out
}

func (m *Model) fileLines(v *view) []string {
	text, err := audit.ReadFile(v.report, v.path, 400_000)
	if err != nil {
		text = "[can't read: " + err.Error() + "]"
	}
	marks := map[int]string{}
	for _, f := range v.report.Findings {
		if f.File != v.path {
			continue
		}
		for _, n := range append([]int{f.Line}, f.Lines...) {
			if cur, ok := marks[n]; n > 0 && (!ok || audit.LevelRank(f.Severity.String()) > audit.LevelRank(cur)) {
				marks[n] = f.Severity.String()
			}
		}
	}
	src := strings.Split(text, "\n")
	for i := range src {
		src[i] = audit.Visible(src[i])
	}
	out := make([]string, 0, len(src))
	for i, l := range src {
		n := i + 1
		num := sDim.Render(fmt.Sprintf("%4d ", n))
		if sev, ok := marks[n]; ok {
			col := levelColor[sev]
			if sev == "info" {
				col = levelColor["low"]
			}
			out = append(out, lipgloss.NewStyle().Foreground(col).Render("▌")+lipgloss.NewStyle().Foreground(col).Bold(true).Render(fmt.Sprintf("%4d ", n))+
				lipgloss.NewStyle().Foreground(lipgloss.Color("#ffffff")).Background(lipgloss.Color("#2b1d12")).Render(l))
		} else {
			out = append(out, " "+num+sText.Render(l))
		}
	}
	return out
}

// changeLines shows every file that differs from its reviewed version.
func (m *Model) changeLines(r *audit.Report) []string {
	var out []string
	for _, c := range r.Review.Changes {
		out = append(out, " "+sLabel.Render(c.Kind+" ")+sBold.Render(audit.Visible(c.Path)))
		d, err := m.reviews.Diff(r, c.Path)
		if err != nil {
			out = append(out, "   "+sText.Render(audit.Visible(err.Error())), "")
			continue
		}
		if d.Note != "" {
			out = append(out, "   "+sText.Render(d.Note))
		}
		for i, h := range d.Hunks {
			if i > 0 {
				out = append(out, sDim.Render("      ⋯"))
			}
			for _, l := range h {
				st, n := sDim, l.New
				switch l.Op {
				case "+":
					st = sBold
				case "-":
					st, n = sText, l.Old
				}
				out = append(out, sDim.Render(fmt.Sprintf(" %5d ", n))+st.Render(l.Op+" "+audit.Visible(l.Text)))
			}
		}
		out = append(out, "")
	}
	return out
}

func (m *Model) describeLines(v *view) []string {
	r := v.report
	var out []string
	kv := func(k, val string, st lipgloss.Style) {
		out = append(out, " "+sLabel.Render(fmt.Sprintf("%-14s", k))+st.Render(audit.Visible(val)))
	}
	kv("Name:", r.Name, sBold)
	kv("Risk:", fmt.Sprintf("%s  score %d/100", strings.ToUpper(r.Level), r.Score), lv(r.Level))
	if rv := r.Review; rv != nil {
		at, _, _ := strings.Cut(rv.At, "T")
		kv("Review:", rv.State+", last reviewed "+at, sText)
		if rv.Note != "" {
			kv("Note:", rv.Note, sText)
		}
		for i, c := range rv.Changes {
			if i == 10 {
				kv("", fmt.Sprintf("and %d more files", len(rv.Changes)-i), sText)
				break
			}
			kv("", c.Kind+" "+c.Path, sLabel)
		}
	}
	kv("Source:", r.Source, sText)
	kv("Origin:", app.Home(r.Origin), sText)
	kv("Path:", app.Home(r.Root), sText)
	kv("Files:", fmt.Sprintf("%d  (%s)", len(r.Files), human(r.TotalSize)), sText)
	kv("Scanned:", r.ScannedAt, sText)
	var cs []string
	for _, k := range []string{"critical", "high", "medium", "low", "info"} {
		cs = append(cs, fmt.Sprintf("%s %d", k, r.Counts[k]))
	}
	kv("Findings:", strings.Join(cs, "  "), sText)
	out = append(out, "", " "+sLabel.Render("Description"))
	desc := r.Description
	if desc == "" {
		desc = "—"
	}
	for _, l := range wrap(audit.Visible(desc), max(20, m.width-6)) {
		out = append(out, " "+sText.Render(l))
	}
	if r.Kind == audit.KindPlugin {
		out = append(out, "", " "+sLabel.Render("What it adds"))
		if len(r.Components) == 0 {
			out = append(out, " Nothing besides skills")
		}
		for _, c := range r.Components {
			out = append(out, " "+sBold.Render(fmt.Sprintf("%-9s", c.Kind))+sText.Render(audit.Visible(c.Name+", "+c.When)))
			if c.Runs != "" && c.Kind != "agent" && c.Kind != "command" && c.Kind != "style" {
				for _, l := range wrap(audit.Visible(c.Runs), max(20, m.width-16)) {
					out = append(out, "          "+sDim.Render(l))
				}
			}
		}
	}
	title := "Frontmatter"
	if r.Kind == audit.KindPlugin {
		title = "Manifest"
	}
	out = append(out, "", " "+sLabel.Render(title))
	if len(r.Frontmatter) == 0 {
		out = append(out, " —")
	} else {
		y, _ := yaml.Marshal(r.Frontmatter)
		for _, l := range strings.Split(strings.TrimRight(string(y), "\n"), "\n") {
			out = append(out, " "+sDim.Render(audit.Visible(l)))
		}
	}
	out = append(out, "", " "+sLabel.Render("Top findings"))
	for i, f := range r.Findings {
		if i >= 12 {
			break
		}
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		out = append(out, "   "+lv(f.Severity.String()).Render(fmt.Sprintf("%-9s", strings.ToUpper(f.Severity.String())))+sText.Render(f.Title+"  ")+sDim.Render(audit.Visible(loc)))
	}
	return out
}

func wrap(s string, w int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		line := ""
		for _, word := range strings.Fields(para) {
			if ansi.StringWidth(line)+ansi.StringWidth(word)+1 > w && line != "" {
				out = append(out, line)
				line = ""
			}
			if line != "" {
				line += " "
			}
			line += word
		}
		out = append(out, line)
	}
	return out
}

func (m *Model) modal(title, body string) string {
	w := min(92, m.width-4)
	lines := []string{}
	for _, l := range strings.Split(body, "\n") {
		if ansi.StringWidth(l) > w-4 {
			lines = append(lines, wrap(l, w-4)...)
		} else {
			lines = append(lines, l)
		}
	}
	box := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(cAmber).Padding(1, 2).Width(w).
		Foreground(cText).Render(strings.Join(lines, "\n"))
	parts := strings.SplitN(box, "\n", 2)
	t := " " + title + " "
	top := lipgloss.NewStyle().Foreground(cAmber).Render("╭─" + t + strings.Repeat("─", max(0, ansi.StringWidth(parts[0])-ansi.StringWidth(t)-3)) + "╮")
	return top + "\n" + parts[1]
}

func (m *Model) detailText() string {
	f, r := m.detail, m.detailR
	var b strings.Builder
	b.WriteString(lv(f.Severity.String()).Render(strings.ToUpper(f.Severity.String())) + "  " + sBold.Render(f.Rule+"  "+f.Title) + "\n\n")
	loc := f.File
	if f.Line > 0 {
		loc = fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	if loc == "" {
		loc = "—"
	}
	for _, p := range [][2]string{{"Skill", audit.Visible(r.Name)}, {"Category", f.Category}, {"Location", audit.Visible(loc)}, {"Occurrences", fmt.Sprint(f.Occurrences)}} {
		b.WriteString(sLabel.Render(fmt.Sprintf("%-13s", p[0])) + p[1] + "\n")
	}
	if f.Evidence != "" {
		b.WriteString("\n" + sLabel.Render("Evidence") + "\n" + lipgloss.NewStyle().Foreground(cOrange).Render(audit.Visible(f.Evidence)) + "\n")
	}
	if f.Detail != "" {
		b.WriteString("\n" + sLabel.Render("Why it matters") + "\n" + f.Detail + "\n")
	}
	b.WriteString("\n" + sDim.Render("<enter> open file   <esc> close"))
	return b.String()
}

func colorHelp() string {
	var b strings.Builder
	for _, l := range strings.Split(helpText, "\n") {
		switch {
		case l != "" && l == strings.ToUpper(l) && !strings.HasPrefix(l, " "):
			b.WriteString(lipgloss.NewStyle().Foreground(cAmber).Bold(true).Render(l))
		case strings.HasPrefix(l, "  "):
			fields := strings.SplitN(strings.TrimLeft(l, " "), " ", 2)
			rest := ""
			if len(fields) > 1 {
				rest = " " + fields[1]
			}
			b.WriteString("  " + sKey.Render(fields[0]) + sText.Render(rest))
		default:
			b.WriteString(sText.Render(l))
		}
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// View renders the screen.
func (m Model) View() string {
	v := m.top()
	head := m.header()
	bh := m.bodyHeight()
	body := frame(m.title(v), m.bodyRows(v, m.width-2, bh-2), m.width, bh)
	if m.help {
		body = overlay(body, m.modal("help", colorHelp()))
	} else if m.detail != nil {
		body = overlay(body, m.modal("finding", m.detailText()))
	}
	var crumbs strings.Builder
	crumbs.WriteString(" ")
	for i, s := range m.stack {
		bg := lipgloss.Color("#4b5bd6")
		if i == len(m.stack)-1 {
			bg = cAmber
		}
		crumbs.WriteString(lipgloss.NewStyle().Background(bg).Foreground(lipgloss.Color("#000000")).Render(" <"+audit.Visible(s.crumb())+"> ") + " ")
	}
	flash := ""
	if m.flash != "" {
		col := lipgloss.Color("#3ddc97")
		if m.flashErr {
			col = levelColor["critical"]
		}
		flash = " " + lipgloss.NewStyle().Foreground(col).Render(audit.Visible(m.flash))
	}
	parts := []string{head}
	if m.mode != "" {
		label := "filter"
		if m.mode == "command" {
			label = "command"
		}
		box := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(cCyan).Width(m.width - 2).Render(m.input.View())
		bp := strings.SplitN(box, "\n", 2)
		t := " " + label + " "
		top := sBord.Render("╭─") + sKey.Render(t) + sBord.Render(strings.Repeat("─", max(0, m.width-4-ansi.StringWidth(t)))+"╮")
		parts = append(parts, top+"\n"+bp[1])
	}
	parts = append(parts, body, crumbs.String(), flash)
	return strings.Join(parts, "\n")
}

// overlay centres box over base.
func overlay(base, box string) string {
	bl := strings.Split(base, "\n")
	ol := strings.Split(box, "\n")
	bw := ansi.StringWidth(bl[0])
	ow := 0
	for _, l := range ol {
		ow = max(ow, ansi.StringWidth(l))
	}
	top := max(1, (len(bl)-len(ol))/2)
	left := max(0, (bw-ow)/2)
	for i, l := range ol {
		y := top + i
		if y >= len(bl) {
			break
		}
		row := bl[y]
		pre := ansi.Truncate(row, left, "")
		pre += strings.Repeat(" ", max(0, left-ansi.StringWidth(pre)))
		post := ansi.TruncateLeft(row, left+ansi.StringWidth(l), "")
		bl[y] = pre + l + post
	}
	return strings.Join(bl, "\n")
}

// Run starts the TUI.
func Run(opts app.Options, pre []string) error {
	_, err := tea.NewProgram(New(opts, pre, nil, ""), tea.WithAltScreen()).Run()
	return err
}

// Snapshot renders the UI after a series of keys, for docs and tests.
func Snapshot(reports []*audit.Report, context string, keys []string, width, height int) string {
	var mod tea.Model = New(app.Options{}, nil, reports, context)
	mod, _ = mod.Update(tea.WindowSizeMsg{Width: width, Height: height})
	for _, k := range keys {
		mod, _ = mod.Update(keyMsg(k))
	}
	return mod.View()
}

func keyMsg(k string) tea.KeyMsg {
	switch k {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "space":
		return tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
}
