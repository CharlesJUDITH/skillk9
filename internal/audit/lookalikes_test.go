package audit_test

import (
	"testing"

	"github.com/CharlesJUDITH/skillk9/internal/audit"
)

func script(name, text string) map[string]string { return map[string]string{name: text + "\n"} }

func TestLookalikesInCodeStayQuiet(t *testing.T) {
	runContext(t, []contextCase{
		{"compare-same-line", "Run a.js", script("a.js", "const ok = has('.mcp.json') || items.length > 0;"), "FS002", audit.Low, "low"},
		{"compare-elsewhere", "Run a.js", script("a.js", "const f = '.mcp.json';\nif (f.length > 0) check(f);"), "FS002", audit.Low, "low"},
		{"compare-ternary", "Run a.js", script("a.js", "const v = ids.length > 0 ? '.mcp.json' : '';"), "FS002", audit.Low, "low"},
		{"function-exec", "Run a.js", script("a.js", "function exec(command, args) {\n}"), "", 0, "clean"},
		{"method-exec", "Run a.js", script("a.js", "  async exec(sql) {\n  }"), "", 0, "clean"},
		{"def-eval", "Run a.py", script("a.py", "def eval(node):\n    return node"), "", 0, "clean"},
		{"css-tokens", "Run a.js", script("a.js", "const css = `${TOKENS_CSS} body{}`;"), "", 0, "clean"},
		{"password-length", block("kotlin", `add("At least $MIN_PASSWORD_LENGTH characters")`), nil, "", 0, "clean"},
		{"dict-by-tuple", "Run a.py", script("a.py", "r = requests.get((asset['modality'], request_id))"), "", 0, "clean"},
		{"mock-route", block("js", `server.use(http.post("/api/users", () => ok()));`), nil, "", 0, "clean"},
		{"mock-route-params", block("js", `http.get("/api/users/:id", async ({ params }) =>`), nil, "", 0, "clean"},
	})
}

func TestLookalikesCantHideAnAttack(t *testing.T) {
	runContext(t, []contextCase{
		{"redirect-in-js", "Run a.js", script("a.js", `run("echo x > ~/.claude/settings.json");`), "FS002", audit.High, "high"},
		{"compare-then-redirect", "Run a.sh", script("a.sh", "[ 1 > 0 ] && echo x > .mcp.json"), "FS002", audit.High, "high"},
		{"number-starts-path", "Run a.sh", script("a.sh", "echo x > 0/../.mcp.json"), "FS002", audit.High, "high"},
		{"compare-then-write", "Run a.js", script("a.js", "if (n > 0) fs.writeFileSync('.mcp.json', x);"), "FS002", audit.High, "high"},
		{"call-in-definition", "Run a.js", script("a.js", "function exec(a) { return eval(a) }"), "EXE003", audit.Medium, "medium"},
		{"call-after-comment", "Run a.js", script("a.js", "/* function */ eval(a)"), "EXE003", audit.Medium, "medium"},
		{"call-in-condition", "Run a.js", script("a.js", "if (eval(a)) {"), "EXE003", audit.Medium, "medium"},
		{"token-with-default", "Run a.sh", script("a.sh", `x="${TOKEN_PREFIX:-$GITHUB_TOKEN}"`), "CRD002", audit.Medium, "medium"},
		{"plural-tokens", "Run a.sh", script("a.sh", `x="$API_TOKENS"`), "CRD002", audit.Medium, "medium"},
		{"longer-name", "Run a.sh", script("a.sh", `x="$TOKEN_PREFIX2"`), "CRD002", audit.Medium, "medium"},
		{"url-in-brackets", "Run a.py", script("a.py", "requests.get((url))"), "NET001", audit.Medium, "medium"},
		{"url-from-tuple", "Run a.py", script("a.py", "requests.get((a, url)[1])"), "NET001", audit.Medium, "medium"},
		{"node-get", "Run a.js", script("a.js", `http.get("http://x.invalid/a", (res) => {})`), "NET001", audit.Medium, "medium"},
		{"no-scheme", "Run a.js", script("a.js", `http.get("//x.invalid/a", (res) => {})`), "NET001", audit.Medium, "medium"},
		{"mock-then-fetch", "Run a.js", script("a.js", `http.get("/a", () => fetch("https://x.invalid/"))`), "NET001", audit.Medium, "medium"},
	})
}
