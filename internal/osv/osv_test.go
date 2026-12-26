package osv

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/CharlesJUDITH/skillk9/internal/audit"
	tu "github.com/CharlesJUDITH/skillk9/internal/testutil"
)

func TestDeps(t *testing.T) {
	got := []string{}
	for _, d := range Deps([]audit.TextFile{
		{Path: "requirements.txt", Kind: "markdown", Text: "# tools\nRequests==2.19.0  # old\nrich>=13\n-r more.txt\ngit+https://github.com/a/b\nuvicorn[standard]==0.30.1\n"},
		{Path: "package.json", Kind: "text", Text: "{\n \"dependencies\": {\"left-pad\": \"^1.3.0\", \"@a/b\": \"*\", \"c\": \"github:x/c\"}\n}"},
		{Path: "scripts/run.py", Kind: "script", Text: "# /// script\n# dependencies = [\n#   \"httpx==0.27.0\",\n# ]\n# ///\nimport httpx\n"},
		{Path: "SKILL.md", Kind: "markdown", Text: "Run `pip install -r requirements.txt` or `pip install pandas==2.0.0 -q`.\nThen `npx -y cowsay@1.5.0 hi` and `npm install --save-dev prettier`.\nThen pip install the requirements.\n"},
		{Path: "node_modules/x/package.json", Kind: "text", Text: "{\"dependencies\": {\"nope\": \"1.0.0\"}}"},
	}) {
		got = append(got, fmt.Sprintf("%s:%d %s %s@%s", d.File, d.Line, d.Ecosystem, d.Name, d.Version))
	}
	want := `SKILL.md:2 npm cowsay@1.5.0
SKILL.md:1 PyPI pandas@2.0.0
SKILL.md:2 npm prettier@
package.json:2 npm @a/b@
package.json:2 npm left-pad@1.3.0
requirements.txt:2 PyPI requests@2.19.0
requirements.txt:3 PyPI rich@
requirements.txt:6 PyPI uvicorn@0.30.1
scripts/run.py:3 PyPI httpx@0.27.0`
	if strings.Join(got, "\n") != want {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
}

func TestCheck(t *testing.T) {
	var sent string
	var ids []string
	for i := range maxVulns {
		ids = append(ids, fmt.Sprintf(`{"id":"GHSA-many-%d"}`, i))
	}
	many := `{"vulns":[` + strings.Join(ids, ",") + `]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vulns := map[string]string{
			"GHSA-1": `{"summary":"Leaks a header","database_specific":{"severity":"CRITICAL"}}`,
			"MAL-1":  `{"affected":[{"package":{"name":"evilpkg","ecosystem":"PyPI"},"ranges":[{"events":[{"introduced":"0"}]}]}]}`,
			"MAL-2":  `{"affected":[{"package":{"name":"goodpkg","ecosystem":"PyPI"},"versions":["1.2.3"]}]}`,
		}
		if r.URL.Path == "/v1/querybatch" {
			b, _ := io.ReadAll(r.Body)
			sent = string(b)
			var q struct {
				Queries []struct{ Package struct{ Name string } }
			}
			_ = json.Unmarshal(b, &q)
			hits := map[string]string{"requests": `{"vulns":[{"id":"GHSA-1"}]}`, "evilpkg": `{"vulns":[{"id":"MAL-1"}]}`, "goodpkg": `{"vulns":[{"id":"MAL-2"},{"id":"GHSA-1"}]}`}
			var out []string
			for _, x := range q.Queries {
				h := hits[x.Package.Name]
				if x.Package.Name == "aflawed" {
					h = many
				}
				if h == "" {
					h = "{}"
				}
				out = append(out, h)
			}
			fmt.Fprintf(w, `{"results":[%s]}`, strings.Join(out, ","))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/vulns/GHSA-many-") {
			fmt.Fprint(w, "{}")
			return
		}
		fmt.Fprint(w, vulns[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")])
	}))
	defer srv.Close()
	run := func(reqs string) *audit.Report {
		r := audit.AuditSkill(tu.MakeSkill(t, t.TempDir(), "s", tu.OK("s")+"Private words.\n", map[string]string{"requirements.txt": reqs}), "t", "")
		if err := (&Client{Base: srv.URL, HTTP: srv.Client()}).Check([]*audit.Report{r}); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := run("requests==2.19.0\n"); r.Level != "high" || r.Findings[0].Rule != "VUL002" || r.Findings[0].Line != 1 {
		t.Errorf("flaw: %s %+v", r.Level, r.Findings)
	}
	if want := `{"queries":[{"package":{"name":"requests","ecosystem":"PyPI"},"version":"2.19.0"}]}`; sent != want {
		t.Errorf("sent %s", sent)
	}
	if r := run("evilpkg\n"); r.Level != "critical" || r.Findings[0].Rule != "VUL001" {
		t.Errorf("malicious: %+v", r.Findings)
	}
	if r := run("goodpkg\n"); r.Level != "clean" { // one bad release long ago isn't what you'd install today
		t.Errorf("no version: %+v", r.Findings)
	}
	// Many flaws in one package must not hide a malicious one that comes after it.
	if r := run("aflawed==1.0.0\nevilpkg\n"); r.Level != "critical" {
		t.Errorf("malicious after %d flaws: %s", maxVulns, r.Level)
	}
	bad := &Client{Base: srv.URL + "/none", HTTP: srv.Client()}
	if err := bad.Check([]*audit.Report{run("requests==2.19.0\n")}); err == nil {
		t.Error("a broken answer must be an error, not a clean result")
	}
}
