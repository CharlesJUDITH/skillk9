// Command skillk9 audits Claude skills before and after you install them.
package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/CharlesJUDITH/skillk9/internal/app"
	"github.com/CharlesJUDITH/skillk9/internal/audit"
	"github.com/CharlesJUDITH/skillk9/internal/discover"
	"github.com/CharlesJUDITH/skillk9/internal/hook"
	"github.com/CharlesJUDITH/skillk9/internal/judge"
	"github.com/CharlesJUDITH/skillk9/internal/osv"
	"github.com/CharlesJUDITH/skillk9/internal/review"
	"github.com/CharlesJUDITH/skillk9/internal/tui"
	"github.com/CharlesJUDITH/skillk9/internal/web"
)

// Set by the release build: -ldflags "-X main.version=v1.2.3".
var version = "dev"

// buildVersion falls back to what Go recorded, so "go install ...@v1.2.3" reports 1.2.3.
func buildVersion(set string, info *debug.BuildInfo) string {
	if set != "dev" || info == nil || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return set
	}
	return strings.TrimPrefix(info.Main.Version, "v")
}

const usage = `skillk9: audit Claude skills before and after you install them.

Usage:
  skillk9 [tui] [--path DIR] [--deep] [--no-plugins] [--check SOURCE]
  skillk9 web   [--host 127.0.0.1] [--port 8765] [--no-open] [--path DIR]
  skillk9 scan  [--json] [--sarif FILE] [--fail-on LEVEL] [--new-only] [-v] [--path DIR]
  skillk9 check SOURCE... [--json] [--sarif FILE] [--fail-on LEVEL] [--new-only]
  skillk9 review SOURCE... [--note TEXT] [--undo] [--reviews FILE]
  skillk9 hook --settings
  skillk9 locations | rules | version

SOURCE is a skill folder, a .zip or .skill file, or a git URL
(https://github.com/owner/repo/tree/main/skills/name or gh:owner/repo/path).
check exits 2 when a skill is at or above --fail-on (default high).
review records that you've read a skill. With --new-only, --fail-on then ignores
what you reviewed until the skill changes. scan and check take --reviews FILE too.

Two more checks for scan and check, off unless you ask:
  --osv     look up the packages a skill installs on OSV.dev. Sends their names and versions.
  --judge   have a language model on this machine read each skill (Ollama, LM Studio,
            llama.cpp, vLLM, oMLX...). [--judge-url http://127.0.0.1:11434/v1] [--judge-model NAME]
            An address on another machine also needs --judge-remote. SKILLK9_JUDGE_URL,
            SKILLK9_JUDGE_MODEL and SKILLK9_JUDGE_KEY work too.
hook checks new and changed skills from inside Claude Code; --settings prints how to
turn it on.

Nothing in a skill is ever run: every check is static.
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type common struct {
	paths     multi
	deep      bool
	noPlugins bool
}

func (c *common) register(fs *flag.FlagSet) {
	fs.Var(&c.paths, "path", "extra folder of skills to treat as installed (repeatable)")
	fs.BoolVar(&c.deep, "deep", false, "also find nested .claude/skills folders below the current folder")
	fs.BoolVar(&c.noPlugins, "no-plugins", false, "skip skills that come from plugins")
}

func (c *common) opts() app.Options {
	return app.Options{Extra: c.paths, Deep: c.deep, Plugins: !c.noPlugins}
}

// parse allows flags before and after positional arguments.
func parse(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			os.Exit(1)
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func main() {
	info, _ := debug.ReadBuildInfo()
	version = buildVersion(version, info)
	tui.Version = version
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	defer app.Cleanup()
	cmd := "tui"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	} else if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "-help") {
		fmt.Print(usage)
		return 0
	} else if len(args) > 0 && (args[0] == "--version" || args[0] == "-version") {
		cmd = "version"
	}
	fs := flag.NewFlagSet("skillk9 "+cmd, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	var c common
	switch cmd {
	case "tui":
		c.register(fs)
		var checks multi
		fs.Var(&checks, "check", "also audit this folder, zip or git URL before installing (repeatable)")
		parse(fs, args)
		if err := tui.Run(c.opts(), checks); err != nil {
			fmt.Fprintln(os.Stderr, "skillk9:", err)
			return 1
		}
		return 0
	case "web":
		c.register(fs)
		host := fs.String("host", "127.0.0.1", "address to listen on")
		port := fs.Int("port", 8765, "port (0 picks a free one)")
		noOpen := fs.Bool("no-open", false, "don't open a browser")
		parse(fs, args)
		return serve(c.opts(), *host, *port, !*noOpen)
	case "scan", "check":
		var asJSON, verbose, content bool
		var sarif, failOn, reviews string
		var newOnly bool
		if cmd == "scan" {
			c.register(fs)
		}
		fs.BoolVar(&asJSON, "json", false, "print JSON")
		fs.BoolVar(&content, "content", false, "with --json, include the text of small files (used to build the demo page)")
		fs.StringVar(&sarif, "sarif", "", "also write SARIF 2.1.0 to this file (for GitHub code scanning)")
		def := ""
		if cmd == "check" {
			def = "high"
		}
		fs.StringVar(&failOn, "fail-on", def, "exit 2 if any skill is at or above this level: low, medium, high, critical")
		fs.BoolVar(&verbose, "v", cmd == "check", "list every finding")
		fs.BoolVar(&newOnly, "new-only", false, "with --fail-on, ignore findings already covered by a review")
		fs.StringVar(&reviews, "reviews", review.DefaultPath(), "reviews file")
		useOSV := fs.Bool("osv", false, "look up the packages a skill installs on OSV.dev")
		useJudge := fs.Bool("judge", false, "have a language model read each skill")
		judgeURL := fs.String("judge-url", cmp.Or(os.Getenv("SKILLK9_JUDGE_URL"), judge.DefaultURL), "address of an OpenAI-compatible model server")
		judgeModel := fs.String("judge-model", os.Getenv("SKILLK9_JUDGE_MODEL"), "model to use, when the server has several")
		judgeRemote := fs.Bool("judge-remote", false, "allow a model server on another machine, which then gets the skill's text")
		pos := parse(fs, args)
		var model *judge.Client
		if *useJudge {
			var err error
			if model, err = judge.New(*judgeURL, *judgeModel, os.Getenv("SKILLK9_JUDGE_KEY"), *judgeRemote); err != nil {
				fmt.Fprintln(os.Stderr, "skillk9: --judge:", err)
				return 1
			}
		}
		if failOn != "" && failOn != "none" && audit.LevelRank(failOn) == 0 {
			fmt.Fprintln(os.Stderr, "skillk9: --fail-on is one of low, medium, high, critical, none")
			return 1
		}
		var rs []*audit.Report
		if cmd == "scan" {
			rs = app.ScanInstalled(c.opts())
		} else {
			if len(pos) == 0 {
				fmt.Fprint(os.Stderr, usage)
				return 1
			}
			for _, s := range pos {
				got, err := app.AuditSource(s, true, false)
				if err != nil {
					fmt.Fprintf(os.Stderr, "skillk9: %s: %v\n", s, err)
					return 1
				}
				rs = append(rs, got...)
			}
			audit.SortReports(rs)
		}
		incomplete := false // a check you asked for that didn't finish must not look like a pass
		if *useOSV {
			if err := osv.New().Check(rs); err != nil {
				fmt.Fprintln(os.Stderr, "skillk9: --osv:", err)
				incomplete = true
			}
		}
		if model != nil {
			for i, r := range rs {
				fmt.Fprintf(os.Stderr, "%s is reading %s (%d of %d)\n", audit.Visible(model.Model()), audit.Visible(r.Name), i+1, len(rs))
				if err := model.Review(r); err != nil {
					fmt.Fprintf(os.Stderr, "skillk9: --judge: %s: %v\n", audit.Visible(r.Name), err)
					incomplete = true
				}
			}
		}
		audit.SortReports(rs)
		rs, err := app.WithReviews(rs, review.At(reviews))
		if err != nil {
			fmt.Fprintln(os.Stderr, "skillk9:", err)
			if newOnly { // don't guess what was reviewed
				return 1
			}
		}
		if asJSON {
			if content {
				audit.WithContent(rs)
			}
			b, _ := json.MarshalIndent(audit.NewExport(rs), "", "  ")
			fmt.Println(string(b))
		} else {
			printTable(rs, verbose)
		}
		if sarif != "" {
			b, _ := json.MarshalIndent(audit.SARIF(rs, version), "", "  ")
			if err := os.WriteFile(sarif, b, 0o644); err != nil {
				fmt.Fprintln(os.Stderr, "skillk9:", err)
				return 1
			}
		}
		if failOn != "" && failOn != "none" {
			for _, r := range rs {
				level := r.Level
				if newOnly {
					level = audit.UnreviewedLevel(r)
				}
				if audit.LevelRank(level) >= audit.LevelRank(failOn) {
					return 2
				}
			}
		}
		if incomplete {
			return 1
		}
		return 0
	case "review":
		note := fs.String("note", "", "why this is fine")
		undo := fs.Bool("undo", false, "forget the review")
		reviews := fs.String("reviews", review.DefaultPath(), "reviews file")
		pos := parse(fs, args)
		if len(pos) == 0 {
			fmt.Fprint(os.Stderr, usage)
			return 1
		}
		st := review.At(*reviews)
		for _, src := range pos {
			rs, err := app.AuditSource(src, true, false)
			for _, r := range rs {
				if err != nil {
					break
				}
				if *undo {
					err = st.Unmark(r)
				} else {
					err = st.Mark(r, r.Fingerprint, *note)
				}
				if err == nil {
					verb := map[bool]string{false: "reviewed", true: "no longer reviewed"}[*undo]
					fmt.Printf("%s %s: %s, %d findings\n", audit.Visible(r.Name), verb, color(r.Level, strings.ToUpper(r.Level)), len(r.Findings))
				}
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "skillk9: %s: %v\n", src, err)
				return 1
			}
		}
		fmt.Println("saved in", app.Home(st.Path))
		return 0
	case "hook":
		settings := fs.Bool("settings", false, "print what to add to Claude Code's settings.json")
		parse(fs, args)
		if *settings {
			exe, err := os.Executable()
			if err != nil {
				fmt.Fprintln(os.Stderr, "skillk9:", err)
				return 1
			}
			fmt.Println(hook.Settings(hook.StablePath(exe)))
			return 0
		}
		if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			fmt.Fprintln(os.Stderr, "skillk9: Claude Code runs this command. To turn it on, see: skillk9 hook --settings")
			return 1
		}
		hook.Default().Run(os.Stdin, os.Stdout)
		return 0
	case "locations":
		c.register(fs)
		parse(fs, args)
		for _, l := range discover.Locations("", c.paths, c.deep, !c.noPlugins) {
			mark := "·"
			if st, err := os.Stat(l.Path); err == nil && st.IsDir() {
				mark = "✓"
			}
			fmt.Printf("%s %-20s %s\n", mark, l.Source, l.Path)
		}
		return 0
	case "rules":
		rows := audit.AllRuleIDs()
		sort.Slice(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
		for _, r := range rows {
			fmt.Printf("%-7s %-9s %-17s %s\n", r[0], r[1], r[2], r[3])
		}
		return 0
	case "version":
		fmt.Printf("skillk9 %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return 0
	case "snapshot": // undocumented: renders the TUI to ANSI text, for docs and tests
		c.register(fs)
		keys := fs.String("keys", "", "comma-separated keys")
		width := fs.Int("width", 150, "")
		height := fs.Int("height", 38, "")
		context := fs.String("context", "demo@laptop", "")
		pos := parse(fs, args)
		lipgloss.SetColorProfile(termenv.TrueColor)
		rs := app.ScanInstalled(c.opts())
		for _, s := range pos {
			got, err := app.AuditSource(s, true, false)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			rs = append(rs, got...)
		}
		audit.SortReports(rs)
		var ks []string
		if *keys != "" {
			ks = strings.Split(*keys, ",")
		}
		fmt.Println(tui.Snapshot(rs, *context, ks, *width, *height))
		return 0
	case "help":
		fmt.Print(usage)
		return 0
	}
	fmt.Fprintf(os.Stderr, "skillk9: unknown command %q\n\n%s", cmd, usage)
	return 1
}

var levelColor = map[string]string{"critical": "#ff3b5c", "high": "#ff8c42", "medium": "#ffd23f", "low": "#4cc9f0", "clean": "#3ddc97", "info": "#8a8fa3"}

func color(level, s string) string {
	st := lipgloss.NewStyle().Foreground(lipgloss.Color(levelColor[level]))
	if level == "critical" {
		st = st.Bold(true)
	}
	return st.Render(s)
}

func reviewState(r *audit.Report) string {
	if r.Review == nil {
		return "-"
	}
	return r.Review.State
}

func printTable(rs []*audit.Report, verbose bool) {
	bold := lipgloss.NewStyle().Bold(true)
	dim := lipgloss.NewStyle().Faint(true)
	nameW := 4
	for _, r := range rs {
		nameW = max(nameW, len([]rune(r.Name)))
		if r.Kind == audit.KindPlugin {
			nameW = max(nameW, len([]rune(r.Name))+9)
		}
	}
	nameW = min(nameW, 32)
	fmt.Println(bold.Render(fmt.Sprintf("%-*s  %-18s %-8s %-8s %5s %4s %4s %4s %4s  %s", nameW, "NAME", "SOURCE", "RISK", "REVIEW", "SCORE", "CRIT", "HIGH", "MED", "LOW", "PATH")))
	for _, r := range rs {
		p := app.Home(r.Root)
		if r.Source == "pre-install" {
			p = r.Origin
		}
		name := audit.Visible(r.Name)
		if r.Kind == audit.KindPlugin {
			name += " (plugin)"
		}
		if len([]rune(name)) > nameW {
			name = string([]rune(name)[:nameW-1]) + "…"
		}
		fmt.Printf("%s  %-18s %s %-8s %5d %4d %4d %4d %4d  %s\n", color(r.Level, fmt.Sprintf("%-*s", nameW, name)), r.Source,
			color(r.Level, fmt.Sprintf("%-8s", strings.ToUpper(r.Level))), reviewState(r), r.Score,
			r.Counts["critical"], r.Counts["high"], r.Counts["medium"], r.Counts["low"], dim.Render(audit.Visible(p)))
	}
	if verbose {
		for _, r := range rs {
			if r.Kind == audit.KindPlugin && len(r.Components) > 0 {
				printComponents(r)
			}
			if len(r.Findings) == 0 {
				continue
			}
			fmt.Printf("\n%s %s\n", bold.Render(audit.Visible(r.Name)), color(r.Level, fmt.Sprintf("%s %d/100", strings.ToUpper(r.Level), r.Score)))
			for _, f := range r.Findings {
				loc := f.File
				if f.Line > 0 {
					loc = fmt.Sprintf("%s:%d", f.File, f.Line)
				}
				mark := ""
				if f.New {
					mark = " (new since review)"
				}
				fmt.Printf("  %s %s %s%s %s\n", color(f.Severity.String(), fmt.Sprintf("%-9s", strings.ToUpper(f.Severity.String()))),
					f.Rule, f.Title, mark, dim.Render(audit.Visible(loc)))
			}
		}
	}
	s := audit.Summarize(rs)
	var parts []string
	for _, l := range []string{"critical", "high", "medium", "low", "clean"} {
		parts = append(parts, fmt.Sprintf("%s %d", l, s.Levels[l]))
	}
	what := fmt.Sprintf("%d skills", s.Skills)
	if s.Plugins > 0 {
		what += fmt.Sprintf(", %d plugins", s.Plugins)
	}
	fmt.Printf("\n%s, %d findings · %s · %d need a look\n", what, s.Findings, strings.Join(parts, " "), s.Look)
}

// printComponents lists what a plugin adds. Prompts are only counted: there can be many.
func printComponents(r *audit.Report) {
	fmt.Printf("\n%s\n", lipgloss.NewStyle().Bold(true).Render("What "+audit.Visible(r.Name)+" adds"))
	count := map[string]int{}
	for _, c := range r.Components {
		switch c.Kind {
		case "agent", "command", "style":
			count[c.Kind]++
			continue
		}
		runs := []rune(strings.Join(strings.Fields(c.Runs), " "))
		if len(runs) > 110 {
			runs = append([]rune("…"), runs[len(runs)-109:]...) // the end of a long command says what it starts
		}
		fmt.Printf("  %-8s %s: %s\n", c.Kind, c.When, string(runs))
	}
	for _, k := range []string{"agent", "command", "style"} {
		if count[k] > 0 {
			fmt.Printf("  %-8s %d\n", k, count[k])
		}
	}
}

func serve(o app.Options, host string, port int, open bool) int {
	state := web.NewState(o)
	ln, allowed, err := web.Listen(host, port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "skillk9:", err)
		return 1
	}
	shown := host
	if host == "0.0.0.0" || host == "" || host == "::" {
		shown = "127.0.0.1"
	}
	url := "http://" + net.JoinHostPort(shown, fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)) + "/"
	fmt.Printf("skillk9 web UI on %s  (%d installed skills)  Ctrl-C to stop\n", url, len(state.All()))
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		fmt.Println("warning: listening beyond this computer; anyone who can reach it can read your skills")
	}
	if open {
		go func() { time.Sleep(400 * time.Millisecond); openBrowser(url) }()
	}
	srv := &http.Server{Handler: web.Handler(state, allowed), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt)
		<-ch
		_ = srv.Close()
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "skillk9:", err)
		return 1
	}
	return 0
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
