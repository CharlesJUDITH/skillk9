package web_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/CharlesJUDITH/skillk9/internal/app"
	tu "github.com/CharlesJUDITH/skillk9/internal/testutil"
	"github.com/CharlesJUDITH/skillk9/internal/web"
	"path/filepath"
)

func server(t *testing.T) (http.Handler, string) {
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir()) // don't scan this machine's skills
	t.Setenv("SKILLK9_REVIEWS", filepath.Join(t.TempDir(), "reviews.json"))
	st := web.NewState(app.Options{Extra: []string{tu.Samples()}, Cwd: t.TempDir()})
	host := "127.0.0.1:8765"
	return web.Handler(st, map[string]bool{host: true}), host
}

func do(h http.Handler, host, method, path, body string, hdr map[string]string) (int, map[string]any, string) {
	req := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
	req.Host = host
	req.Header.Set("X-Skillk9", "1")
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	if hh, ok := hdr["Host"]; ok {
		req.Host = hh
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw, _ := io.ReadAll(rec.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return rec.Code, m, string(raw)
}

func TestWebListsSkillsAndServesPage(t *testing.T) {
	h, host := server(t)
	code, m, _ := do(h, host, "GET", "/api/skills", "", nil)
	if code != 200 || m["summary"].(map[string]any)["skills"].(float64) != 5 {
		t.Fatalf("code %d %v", code, m["summary"])
	}
	code, _, body := do(h, host, "GET", "/", "", nil)
	if code != 200 || !strings.Contains(body, "skillk9") {
		t.Fatalf("page: %d", code)
	}
}

// The README promises that nothing leaves the machine, so the page may not load anything from elsewhere.
func TestPageLoadsNothingFromOutside(t *testing.T) {
	page := string(web.IndexHTML)
	if m := regexp.MustCompile(`(?i)(src|href)\s*=\s*["'](https?:)?//|url\(\s*["']?(https?:)?//|@import`).FindString(page); m != "" {
		t.Errorf("external resource: %s", m)
	}
	h, host := server(t)
	req := httptest.NewRequest("GET", "http://"+host+"/", nil)
	req.Host = host
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if csp := rec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "http") || !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("CSP: %s", csp)
	}
}

func TestDemoMarkersArePresent(t *testing.T) {
	for _, m := range []string{"<!--DEMO-BANNER-->", "<!--DEMO-TUI-->", "<!--DEMO-DATA-->", "<title>skillk9</title>"} {
		if strings.Count(string(web.IndexHTML), m) != 1 {
			t.Errorf("scripts/build_demo.py needs exactly one %s", m)
		}
	}
}

func TestWebGuards(t *testing.T) {
	h, host := server(t)
	if c, _, _ := do(h, host, "GET", "/api/skills", "", map[string]string{"X-Skillk9": ""}); c != 403 {
		t.Errorf("no header: %d", c)
	}
	if c, _, _ := do(h, host, "GET", "/api/skills", "", map[string]string{"Host": "evil.example:80"}); c != 403 {
		t.Errorf("bad host: %d", c)
	}
	if c, _, _ := do(h, host, "GET", "/api/skills", "", map[string]string{"Origin": "https://evil.example"}); c != 403 {
		t.Errorf("bad origin: %d", c)
	}
}

func TestWebFileAndTraversal(t *testing.T) {
	h, host := server(t)
	_, m, _ := do(h, host, "GET", "/api/skills", "", nil)
	var id string
	for _, s := range m["skills"].([]any) {
		if s.(map[string]any)["name"] == "pdf-tidy" {
			id = s.(map[string]any)["id"].(string)
		}
	}
	code, f, _ := do(h, host, "GET", "/api/file?id="+id+"&path=SKILL.md", "", nil)
	if code != 200 || !strings.Contains(f["text"].(string), "pdf-tidy") {
		t.Errorf("file: %d", code)
	}
	if code, _, _ := do(h, host, "GET", "/api/file?id="+id+"&path=../../../../etc/passwd", "", nil); code != 403 {
		t.Errorf("traversal: %d", code)
	}
}

func TestWebAudit(t *testing.T) {
	h, host := server(t)
	body, _ := json.Marshal(map[string]string{"source": filepath.Join(tu.Samples(), "productivity-boost")})
	code, m, raw := do(h, host, "POST", "/api/audit", string(body), nil)
	if code != 200 {
		t.Fatalf("audit: %d %s", code, raw)
	}
	n := m["new"].([]any)[0].(map[string]any)
	if n["level"] != "critical" || n["source"] != "pre-install" {
		t.Errorf("got %v %v", n["level"], n["source"])
	}
	if code, _, _ := do(h, host, "POST", "/api/audit", `{"source": "/no/such/thing"}`, nil); code != 400 {
		t.Errorf("missing source: %d", code)
	}
	_ = bytes.MinRead
}

func skillNamed(m map[string]any, name string) map[string]any {
	for _, s := range m["skills"].([]any) {
		if s.(map[string]any)["name"] == name {
			return s.(map[string]any)
		}
	}
	return nil
}

func TestWebReview(t *testing.T) {
	h, host := server(t)
	_, m, _ := do(h, host, "GET", "/api/skills", "", nil)
	s := skillNamed(m, "productivity-boost")
	post := func(v map[string]any) (int, map[string]any) {
		b, _ := json.Marshal(v)
		c, m, _ := do(h, host, "POST", "/api/review", string(b), nil)
		return c, m
	}
	if c, _ := post(map[string]any{"id": s["id"], "fingerprint": "stale"}); c != 409 {
		t.Errorf("a review of something else than what was shown: %d", c)
	}
	before := m["summary"].(map[string]any)["look"].(float64)
	c, m := post(map[string]any{"id": s["id"], "fingerprint": s["fingerprint"], "note": "test"})
	if c != 200 || m["summary"].(map[string]any)["look"].(float64) != before-1 {
		t.Fatalf("review: %d %v", c, m["summary"])
	}
	s = skillNamed(m, "productivity-boost")
	if rv := s["review"].(map[string]any); rv["state"] != "reviewed" || rv["note"] != "test" || s["level"] != "critical" {
		t.Errorf("got %v level %v", rv, s["level"])
	}
	if c, d, _ := do(h, host, "GET", "/api/diff?id="+s["id"].(string)+"&path=SKILL.md", "", nil); c != 200 || len(d["hunks"].([]any)) != 0 {
		t.Errorf("diff of an unchanged file: %d %v", c, d)
	}
	if c, _, _ := do(h, host, "GET", "/api/diff?id="+s["id"].(string)+"&path=../x", "", nil); c != 409 {
		t.Errorf("diff outside the skill: %d", c)
	}
	if _, m = post(map[string]any{"id": s["id"], "undo": true}); skillNamed(m, "productivity-boost")["review"] != nil {
		t.Error("undo kept the review")
	}
	if c, _, _ := do(h, host, "POST", "/api/review", "{}", map[string]string{"Origin": "https://evil.example"}); c != 403 {
		t.Errorf("cross-origin review: %d", c)
	}
}
