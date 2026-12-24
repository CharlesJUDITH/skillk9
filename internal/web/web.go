// Package web serves the local web UI over the same engine.
//
// Security: binds to 127.0.0.1 by default, rejects requests whose Host header
// isn't this server (blocks DNS rebinding), refuses cross-origin requests and
// requires a custom header on every API call, so other websites can't drive it.
package web

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/CharlesJUDITH/skillk9/internal/app"
	"github.com/CharlesJUDITH/skillk9/internal/audit"
	"github.com/CharlesJUDITH/skillk9/internal/review"
	"github.com/CharlesJUDITH/skillk9/internal/source"
)

//go:embed index.html
var IndexHTML []byte

const maxUpload = 100_000_000

// State holds the reports the page shows.
type State struct {
	opts      app.Options
	mu        sync.Mutex
	installed []*audit.Report
	pre       []*audit.Report
	reviews   review.Store
	view      []*audit.Report // installed and pre with review state; replaced, never modified
	reviewErr string
}

// NewState scans installed skills.
func NewState(o app.Options) *State {
	s := &State{opts: o, reviews: review.Default()}
	s.Rescan()
	return s
}

// Rescan audits installed skills again.
func (s *State) Rescan() {
	rs := app.ScanInstalled(s.opts)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.installed = rs
	s.refresh()
}

// refresh rebuilds the view. The caller holds the lock.
func (s *State) refresh() {
	rs, err := app.WithReviews(append(append([]*audit.Report{}, s.installed...), s.pre...), s.reviews)
	audit.SortReports(rs)
	s.view, s.reviewErr = rs, ""
	if err != nil {
		s.reviewErr = err.Error()
	}
}

// Review marks a skill as reviewed, or forgets its review.
func (s *State) Review(id, fingerprint, note string, undo bool) error {
	r := s.get(id)
	if r == nil {
		return errors.New("unknown skill")
	}
	var err error
	if undo {
		err = s.reviews.Unmark(r)
	} else {
		err = s.reviews.Mark(r, fingerprint, note)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	return err
}

type export struct {
	audit.Export
	ReviewError string `json:"review_error,omitempty"`
}

func (s *State) export() export {
	s.mu.Lock()
	defer s.mu.Unlock()
	return export{audit.NewExport(s.view), s.reviewErr}
}

// All returns installed and pre-install reports, riskiest first.
func (s *State) All() []*audit.Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view
}

func (s *State) addPre(rs []*audit.Report) {
	ids := map[string]bool{}
	for _, r := range rs {
		ids[r.ID] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var keep []*audit.Report
	for _, r := range s.pre {
		if !ids[r.ID] {
			keep = append(keep, r)
		}
	}
	s.pre = append(keep, rs...)
	s.refresh()
}

func (s *State) get(id string) *audit.Report {
	for _, r := range s.All() {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// Handler builds the HTTP handler. allowed is the set of Host values accepted.
func Handler(s *State, allowed map[string]bool) http.Handler {
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		b, _ := json.Marshal(v)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write(b)
	}
	fail := func(w http.ResponseWriter, code int, msg string) { writeJSON(w, code, map[string]string{"error": msg}) }

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "+
			"frame-ancestors 'none'")
		if !allowed[r.Host] {
			fail(w, http.StatusForbidden, "unexpected Host header")
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			if u, err := url.Parse(o); err != nil || !allowed[u.Host] {
				fail(w, http.StatusForbidden, "cross-origin request refused")
				return
			}
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(IndexHTML)
			return
		}
		if r.Header.Get("X-Skillk9") != "1" {
			fail(w, http.StatusForbidden, "missing X-Skillk9 header")
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/skills":
			writeJSON(w, 200, s.export())
		case r.Method == http.MethodGet && r.URL.Path == "/api/file":
			rep := s.get(r.URL.Query().Get("id"))
			if rep == nil {
				fail(w, 404, "unknown skill")
				return
			}
			text, err := audit.ReadFile(rep, r.URL.Query().Get("path"), 400_000)
			switch {
			case errors.Is(err, audit.ErrOutside):
				fail(w, 403, err.Error())
			case err != nil:
				fail(w, 404, err.Error())
			default:
				writeJSON(w, 200, map[string]string{"text": text})
			}
		case r.Method == http.MethodGet && r.URL.Path == "/api/diff":
			rep := s.get(r.URL.Query().Get("id"))
			if rep == nil {
				fail(w, 404, "unknown skill")
				return
			}
			d, err := s.reviews.Diff(rep, r.URL.Query().Get("path"))
			if err != nil {
				fail(w, 409, err.Error())
				return
			}
			writeJSON(w, 200, d)
		case r.Method == http.MethodPost && r.URL.Path == "/api/rescan":
			s.Rescan()
			writeJSON(w, 200, s.export())
		case r.Method == http.MethodPost && r.URL.Path == "/api/review":
			var body struct {
				ID, Fingerprint, Note string
				Undo                  bool
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
				fail(w, 400, "bad request")
				return
			}
			if err := s.Review(body.ID, body.Fingerprint, body.Note, body.Undo); err != nil {
				fail(w, 409, err.Error())
				return
			}
			writeJSON(w, 200, s.export())
		case r.Method == http.MethodPost && r.URL.Path == "/api/audit":
			var body struct{ Source string }
			_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
			src := strings.TrimSpace(body.Source)
			if src == "" {
				fail(w, 400, "source is required")
				return
			}
			rs, err := app.AuditSource(src, true, false)
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			s.addPre(rs)
			writeJSON(w, 200, map[string]any{"new": rs, "all": s.export()})
		case r.Method == http.MethodPost && r.URL.Path == "/api/upload":
			name, _ := url.QueryUnescape(r.Header.Get("X-Filename"))
			if name == "" {
				name = "upload.zip"
			}
			f, err := os.CreateTemp("", "skillk9-upload-*.zip")
			if err != nil {
				fail(w, 500, err.Error())
				return
			}
			tmp := f.Name()
			defer os.Remove(tmp)
			n, err := io.Copy(f, io.LimitReader(r.Body, maxUpload+1))
			f.Close()
			if err != nil || n > maxUpload {
				fail(w, 400, "upload larger than 100 MB")
				return
			}
			rs, err := app.AuditSource(tmp, true, false)
			if err != nil {
				var se *source.Error
				if errors.As(err, &se) {
					fail(w, 400, err.Error())
				} else {
					fail(w, 500, err.Error())
				}
				return
			}
			for _, rep := range rs {
				rep.Origin = strings.Replace(rep.Origin, tmp, "upload:"+filepath.Base(name), 1)
			}
			s.addPre(rs)
			writeJSON(w, 200, map[string]any{"new": rs, "all": s.export()})
		default:
			fail(w, 404, "not found")
		}
	})
}

// Listen opens the listener and returns it with the hosts the server accepts.
func Listen(host string, port int) (net.Listener, map[string]bool, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, nil, err
	}
	p := ln.Addr().(*net.TCPAddr).Port
	allowed := map[string]bool{}
	for _, h := range []string{"127.0.0.1", "localhost", "[::1]", host} {
		allowed[fmt.Sprintf("%s:%d", h, p)] = true
	}
	return ln, allowed, nil
}
