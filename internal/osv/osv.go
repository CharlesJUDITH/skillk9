// Package osv looks up the packages that a skill installs in OSV.dev, a public list
// of known flaws and malicious packages. It only runs when you ask for it, and sends
// nothing but package names and versions.
package osv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/CharlesJUDITH/skillk9/internal/audit"
)

type Dep = audit.Dep

// Deps lists the packages that a skill's own files install.
func Deps(files []audit.TextFile) []Dep { return audit.Deps(files) }

// Client talks to OSV.dev.
type Client struct {
	Base string // "https://api.osv.dev"
	HTTP *http.Client
	seen map[string]*vuln
}

// New is a client for the public service.
func New() *Client {
	return &Client{Base: "https://api.osv.dev", HTTP: &http.Client{Timeout: 20 * time.Second}}
}

type vuln struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Severity  []struct{ Type, Score string }
	Database  struct{ Severity string } `json:"database_specific"`
	Affected  []struct {
		Package struct{ Name, Ecosystem string }
		Ranges  []struct{ Events []map[string]string }
	}
}

const (
	perBatch = 100
	maxBody  = 20 << 20
	maxVulns = 400 // after this many, only malicious packages are looked up in detail
)

func (c *Client) do(req *http.Request, into any) error {
	req.Header.Set("User-Agent", "skillk9")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("OSV.dev answered %s", res.Status)
	}
	return json.NewDecoder(io.LimitReader(res.Body, maxBody)).Decode(into)
}

// Check looks up the packages of every report and adds what it finds.
func (c *Client) Check(rs []*audit.Report) error {
	type use struct {
		r *audit.Report
		d Dep
	}
	var uses []use
	for _, r := range rs {
		for _, d := range Deps(audit.Text(r)) {
			uses = append(uses, use{r, d})
		}
	}
	found := map[*audit.Report][]audit.Finding{}
	for part := range slices.Chunk(uses, perBatch) {
		type pkg struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		}
		type query struct {
			Package pkg    `json:"package"`
			Version string `json:"version,omitempty"`
		}
		var qs []query
		for _, u := range part {
			qs = append(qs, query{pkg{u.d.Name, u.d.Ecosystem}, u.d.Version})
		}
		body, _ := json.Marshal(map[string]any{"queries": qs})
		req, err := http.NewRequest("POST", c.Base+"/v1/querybatch", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		var got struct {
			Results []struct{ Vulns []struct{ ID string } }
		}
		if err := c.do(req, &got); err != nil {
			return err
		}
		if len(got.Results) != len(part) {
			return fmt.Errorf("OSV.dev answered %d of %d questions", len(got.Results), len(part))
		}
		for i, res := range got.Results {
			d := part[i].d
			for _, v := range res.Vulns {
				bad := strings.HasPrefix(v.ID, "MAL-")
				if d.Version == "" && !bad { // without a version, every old flaw would match
					continue
				}
				full, err := c.vuln(v.ID)
				if err != nil {
					return err
				}
				if full.Withdrawn != "" || d.Version == "" && !full.always(d) {
					continue
				}
				found[part[i].r] = append(found[part[i].r], finding(d, full, bad))
			}
		}
	}
	for r, fs := range found {
		r.Extend(fs...)
	}
	return nil
}

func (c *Client) vuln(id string) (*vuln, error) {
	if v := c.seen[id]; v != nil {
		return v, nil
	}
	if c.seen == nil {
		c.seen = map[string]*vuln{}
	}
	if len(c.seen) >= maxVulns && !strings.HasPrefix(id, "MAL-") {
		return &vuln{ID: id}, nil // still reported, without its details
	}
	req, err := http.NewRequest("GET", c.Base+"/v1/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	v := &vuln{}
	if err := c.do(req, v); err != nil {
		return nil, err
	}
	v.ID = id
	c.seen[id] = v
	return v, nil
}

// always is true when every version of the package is affected: it was malicious from
// the start, not a good package that someone broke into for a day.
func (v *vuln) always(d Dep) bool {
	for _, a := range v.Affected {
		if !strings.EqualFold(a.Package.Name, d.Name) || !strings.EqualFold(a.Package.Ecosystem, d.Ecosystem) {
			continue
		}
		for _, r := range a.Ranges {
			fromStart, ends := false, false
			for _, e := range r.Events {
				fromStart = fromStart || e["introduced"] == "0"
				ends = ends || e["fixed"] != "" || e["last_affected"] != ""
			}
			if fromStart && !ends {
				return true
			}
		}
	}
	return false
}

func finding(d Dep, v *vuln, bad bool) audit.Finding {
	what := d.Name
	if d.Version != "" {
		what += " " + d.Version
	}
	f := audit.Finding{File: d.File, Line: d.Line, Category: "supply-chain", Evidence: what + ": " + v.ID}
	if bad {
		f.Rule, f.Title, f.Severity = "VUL001", "Uses a package known to be malicious", audit.Critical
		f.Detail = what + " is on OSV.dev's list of malicious packages (" + v.ID + "). Don't install it."
		return f
	}
	f.Rule, f.Title = "VUL002", "Uses a package version with a known flaw"
	// A flaw in a package is a mistake, not an attack, so it rates a step below its own severity.
	switch strings.ToUpper(v.Database.Severity) {
	case "CRITICAL":
		f.Severity = audit.High
	case "HIGH", "":
		f.Severity = audit.Medium
	default:
		f.Severity = audit.Low
	}
	f.Detail = strings.TrimSuffix(fmt.Sprintf("%s has a known flaw (%s). %s", what, v.ID, v.Summary), " ")
	return f
}
