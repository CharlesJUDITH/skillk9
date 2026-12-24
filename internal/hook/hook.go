// Package hook answers Claude Code hook events, so a skill that is new or has
// changed is audited before Claude uses it.
//
// Its messages hold only skill names and skillk9's own wording, never text from
// a skill's files: a hook's output can end up in front of the model.
package hook

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/CharlesJUDITH/skillk9/internal/app"
	"github.com/CharlesJUDITH/skillk9/internal/audit"
	"github.com/CharlesJUDITH/skillk9/internal/discover"
	"github.com/CharlesJUDITH/skillk9/internal/review"
)

type event struct {
	Event     string `json:"hook_event_name"`
	Cwd       string `json:"cwd"`
	ToolName  string `json:"tool_name"`
	ToolInput struct {
		Skill string `json:"skill"`
	} `json:"tool_input"`
	Command string `json:"command_name"`
}

type decision struct {
	Event    string `json:"hookEventName"`
	Decision string `json:"permissionDecision"`
	Reason   string `json:"permissionDecisionReason"`
}

type output struct {
	Message  string    `json:"systemMessage,omitempty"`
	Decision string    `json:"decision,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Specific *decision `json:"hookSpecificOutput,omitempty"`
}

// Hook holds where reviews and the list of known skills are kept.
type Hook struct {
	Reviews review.Store
	Known   string // file of fingerprints that have been looked at
}

// Default keeps both next to the user's reviews.
func Default() Hook {
	s := review.Default()
	return Hook{Reviews: s, Known: filepath.Join(filepath.Dir(s.Path), "known-skills.json")}
}

// Run reads one event and writes the answer. A problem in skillk9 is shown to the
// user and never stops their work.
func (h Hook) Run(in io.Reader, out io.Writer) {
	var ev event
	var o *output
	err := json.NewDecoder(io.LimitReader(in, 10_000_000)).Decode(&ev)
	if err == nil {
		switch {
		case ev.Event == "SessionStart":
			o, err = h.start(ev)
		case ev.Event == "PreToolUse" && ev.ToolName == "Skill":
			o, err = h.use(ev, ev.ToolInput.Skill)
		case ev.Event == "UserPromptExpansion":
			o, err = h.use(ev, ev.Command)
		}
	}
	if err != nil {
		o = &output{Message: "skillk9 couldn't check your skills: " + audit.Visible(err.Error())}
	}
	if o != nil {
		_ = json.NewEncoder(out).Encode(o)
	}
}

func installed(cwd string) []discover.Found { return discover.Discover(cwd, nil, false, true) }

// start looks at every installed skill that isn't known yet. The first run only
// takes note of what is there.
func (h Hook) start(ev event) (*output, error) {
	known, first, err := h.load()
	if err != nil {
		return nil, err
	}
	var fresh []*audit.Report
	added := false
	for _, f := range installed(ev.Cwd) {
		fp := audit.Identify(f.Dir)
		switch {
		case fp != "" && known[fp]:
		case first && fp != "":
			known[fp], added = true, true
		case !first:
			fresh = append(fresh, audit.AuditSkill(f.Dir, f.Source, ""))
		}
	}
	fresh, rerr := app.WithReviews(fresh, h.Reviews)
	var bad []string
	for _, r := range fresh {
		if serious(r) {
			bad = append(bad, label(r))
		} else if r.Fingerprint != "" {
			known[r.Fingerprint], added = true, true
		}
	}
	if added || first {
		if err := h.save(known); err != nil {
			return nil, err
		}
	}
	switch {
	case first:
		return &output{Message: fmt.Sprintf("skillk9 is now watching your installed skills (%d). It checks new and changed ones before they're used. It hasn't judged the ones you already have: run skillk9 web for that.", len(known))}, nil
	case len(bad) > 0:
		n, more := len(bad), ""
		if n > 5 {
			bad, more = bad[:5], fmt.Sprintf(" and %d more", n-5)
		}
		return &output{Message: fmt.Sprintf("skillk9: %d new or changed skill%s to read before use: %s%s. Run skillk9 web.", n, map[bool]string{true: "", false: "s"}[n == 1], strings.Join(bad, ", "), more)}, nil
	case rerr != nil:
		return nil, rerr
	}
	return nil, nil
}

// use checks one skill right before it loads.
func (h Hook) use(ev event, name string) (*output, error) {
	if name == "" {
		return nil, nil
	}
	known, _, err := h.load()
	if err != nil {
		known = map[string]bool{} // check it anyway
	}
	var rs []*audit.Report
	for _, f := range find(installed(ev.Cwd), name) {
		if fp := audit.Identify(f.Dir); fp == "" || !known[fp] {
			rs = append(rs, audit.AuditSkill(f.Dir, f.Source, ""))
		}
	}
	rs, _ = app.WithReviews(rs, h.Reviews) // unreadable reviews count as none
	audit.SortReports(rs)
	for _, r := range rs {
		if !serious(r) {
			continue
		}
		why := fmt.Sprintf("skillk9: %s is new or changed. Worst finding: %s. To read it, run skillk9 web. Once you mark it as reviewed, this stops until it changes.", label(r), worst(r))
		if ev.Event == "PreToolUse" {
			return &output{Specific: &decision{ev.Event, "ask", why}}, nil
		}
		return &output{Decision: "block", Reason: why}, nil
	}
	return nil, nil
}

func serious(r *audit.Report) bool {
	return audit.LevelRank(audit.UnreviewedLevel(r)) >= audit.LevelRank("high")
}

func worst(r *audit.Report) string {
	for _, f := range r.Findings { // most serious first
		if r.Review == nil || f.New {
			return strings.ToLower(f.Title[:1]) + f.Title[1:]
		}
	}
	return "unknown"
}

// label names a skill. The name is the skill author's text, so it is kept short and on one line.
func label(r *audit.Report) string {
	n := []rune(audit.Visible(strings.Join(strings.Fields(r.Name), " ")))
	if len(n) > 64 {
		n = append(n[:63], '…')
	}
	return fmt.Sprintf("%q (%s)", string(n), strings.ToUpper(audit.UnreviewedLevel(r)))
}

// find lists the installed skills that "name" or "plugin:name" can mean.
func find(all []discover.Found, name string) []discover.Found {
	plugin, base := "", strings.TrimPrefix(name, "/")
	if i := strings.LastIndex(base, ":"); i >= 0 {
		plugin, base = base[:i], base[i+1:]
	}
	var out, exact []discover.Found
	for _, f := range all {
		if filepath.Base(f.Dir) != base && audit.SkillName(f.Dir) != base {
			continue
		}
		out = append(out, f)
		if plugin != "" && f.Source == "plugin:"+plugin {
			exact = append(exact, f)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return out
}

type knownFile struct {
	Version      int      `json:"version"`
	Fingerprints []string `json:"fingerprints"`
}

func (h Hook) load() (known map[string]bool, first bool, err error) {
	known = map[string]bool{}
	b, err := os.ReadFile(h.Known)
	if errors.Is(err, os.ErrNotExist) {
		return known, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	var k knownFile
	if err := json.Unmarshal(b, &k); err != nil || k.Version != 1 {
		return nil, false, fmt.Errorf("%s is damaged; delete it to start again", h.Known)
	}
	for _, f := range k.Fingerprints {
		known[f] = true
	}
	return known, false, nil
}

func (h Hook) save(known map[string]bool) error {
	k := knownFile{Version: 1, Fingerprints: audit.SortedKeys(known)}
	b, err := json.MarshalIndent(k, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(h.Known), 0o700); err != nil {
		return err
	}
	return review.WriteFile(h.Known, b)
}

// Settings is what to add to Claude Code's settings.json.
func Settings(exe string) string {
	run := func(matcher string) []any {
		g := map[string]any{"hooks": []any{map[string]any{"type": "command", "command": exe, "args": []string{"hook"}, "timeout": 60}}}
		if matcher != "" {
			g["matcher"] = matcher
		}
		return []any{g}
	}
	b, _ := json.MarshalIndent(map[string]any{"hooks": map[string]any{
		"SessionStart": run(""), "PreToolUse": run("Skill"), "UserPromptExpansion": run("")}}, "", "  ")
	return string(b)
}
