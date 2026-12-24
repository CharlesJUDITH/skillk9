"""Build dist/preview.html (the web UI with the sample audit baked in) and the TUI
screenshots in docs/screenshots/, from the Go binary. Needs Python 3 with `rich`.
With Chrome (or SKILLK9_CHROME set to a Chromium), it also takes the web UI screenshot.

    go build -o skillk9 ./cmd/skillk9 && python3 scripts/build_demo.py
    (or set SKILLK9_BIN to the binary's path)
"""
from __future__ import annotations

import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from rich.console import Console
from rich.text import Text

ROOT = Path(__file__).resolve().parent.parent
BIN = os.environ.get("SKILLK9_BIN") or str(ROOT / ("skillk9.exe" if os.name == "nt" else "skillk9"))
SAMPLES = ROOT / "examples" / "sample-skills"
SHOTS = [("Skills list", ""), ("Findings for one skill", "enter"), ("File with flagged lines", "enter,enter"),
         ("Describe", "d"), ("Help", "?")]


def layout(tmp: Path) -> tuple[dict, Path]:
    """Lay the samples out like a real machine under a throwaway HOME."""
    home = tmp / "home"
    cfg = home / ".claude"
    shutil.copytree(SAMPLES / "pdf-tidy", cfg / "skills" / "pdf-tidy")
    shutil.copytree(SAMPLES / "Broken_Formatter", cfg / "skills" / "Broken_Formatter")
    proj = home / "code" / "site"
    (proj / ".git").mkdir(parents=True)
    shutil.copytree(SAMPLES / "git-changelog", proj / ".claude" / "skills" / "git-changelog")
    plug = cfg / "plugins" / "cache" / "demo" / "daily-tools" / "1.0.0"
    shutil.copytree(SAMPLES / "weather-brief", plug / "skills" / "weather-brief")
    (cfg / "plugins" / "installed_plugins.json").write_text(json.dumps(
        {"version": 2, "plugins": {"daily-tools@demo": [{"installPath": str(plug)}]}}))
    dl = home / "Downloads"
    dl.mkdir()
    with zipfile.ZipFile(dl / "productivity-boost.zip", "w") as z:
        src = SAMPLES / "productivity-boost"
        for p in sorted(src.rglob("*")):
            if p.is_file():
                info = zipfile.ZipInfo("productivity-boost/" + p.relative_to(src).as_posix())
                info.external_attr = (0o100755 if os.access(p, os.X_OK) else 0o100644) << 16
                z.writestr(info, p.read_bytes())
        link = zipfile.ZipInfo("productivity-boost/cache")
        link.external_attr = 0o120777 << 16
        z.writestr(link, "../../.ssh")
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "CLAUDE_CONFIG_DIR": str(cfg),
           "USER": "demo"}
    return env, proj


def run(args, env, cwd) -> str:
    return subprocess.run([BIN, *args], env=env, cwd=cwd, capture_output=True, text=True, check=False).stdout


def web_shot(env, cwd, out: Path) -> bool:
    """Photograph the real web UI with the risky sample open."""
    chrome = os.environ.get("SKILLK9_CHROME") or next(filter(None, [
        *map(shutil.which, ["google-chrome", "chromium", "chrome"]),
        *(p for p in ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"] if os.path.exists(p))]), None)
    if not chrome:
        return False
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    server = subprocess.Popen([BIN, "web", "--port", str(port), "--no-open"], env=env, cwd=cwd,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        body = json.dumps({"source": "~/Downloads/productivity-boost.zip"}).encode()
        for _ in range(50):
            try:
                urllib.request.urlopen(urllib.request.Request(url + "/api/audit", body, {"X-Skillk9": "1"}), timeout=10)
                break
            except urllib.error.URLError:
                time.sleep(0.1)
        profile = Path(env["HOME"]) / "chrome"
        with tempfile.TemporaryDirectory() as shot_dir:
            shot = Path(shot_dir) / "web.png"
            chrome_run = subprocess.Popen([chrome, "--headless=new", "--hide-scrollbars", "--force-prefers-reduced-motion", "--disable-features=WebGPU,WebGPUService", "--disable-gpu", "--no-first-run", f"--user-data-dir={profile}",
                                           "--window-size=1360,860", "--force-device-scale-factor=2", "--virtual-time-budget=6000",
                                           f"--screenshot={shot}", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                chrome_run.wait(40)
            except subprocess.TimeoutExpired:  # Chrome sometimes stays open after saving
                chrome_run.kill()
                chrome_run.wait()
            if not shot.exists():
                return False
            shutil.copyfile(shot, out)
            return True
    finally:
        server.terminate()
        server.wait()


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="skillk9-demo-"))
    try:
        env, proj = layout(tmp)
        home = env["HOME"]
        installed = json.loads(run(["scan", "--json", "--content"], env, proj))["skills"]
        pre = json.loads(run(["check", "~/Downloads/productivity-boost.zip", "--json", "--content", "--fail-on", "none"], env, proj))["skills"]
        for s in installed + pre:
            s["root"] = s["root"].replace(home, "~")
            s["origin"] = s["origin"].replace(home, "~")
            if s["source"] == "pre-install":
                s["root"] = s["origin"]
        skills = sorted(installed + pre, key=lambda s: (-["clean", "low", "medium", "high", "critical"].index(s["level"]), -s["score"], s["name"]))
        levels = {l: sum(1 for s in skills if s["level"] == l) for l in ["clean", "low", "medium", "high", "critical"]}
        data = {"summary": {"skills": len(skills), "levels": levels, "findings": sum(len(s["findings"]) for s in skills)}, "skills": skills}
        shots = ROOT / "docs" / "screenshots"
        shots.mkdir(parents=True, exist_ok=True)
        web = web_shot(env, proj, shots / "web.png")
        svgs = {}
        for title, keys in SHOTS:
            ans = run(["snapshot", "--keys", keys, "--width", "150", "--height", "38",
                       "~/Downloads/productivity-boost.zip"], env, proj)
            con = Console(record=True, width=152, force_terminal=True, color_system="truecolor", file=io.StringIO())
            con.print(Text.from_ansi(ans))
            svgs[title] = con.export_svg(title="skillk9")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    page = (ROOT / "internal" / "web" / "index.html").read_text()
    banner = ('<div class="demo"><b>Preview</b><span>This is the skillk9 web UI running on sample data: five test skills '
              'written for this demo, one of them deliberately dangerous. On your computer it scans your real skills.</span></div>')
    names = list(svgs)
    tui = ('<section id="tui"><h2>The terminal UI</h2>'
           '<p class="sub">The same audit in your terminal, k9s-style. These are real renders of the Bubble Tea app on the same sample data. '
           'Run <code>skillk9</code> to open it.</p>'
           '<div class="tabs" role="tablist" id="shotTabs">' +
           "".join(f'<button type="button" role="tab" data-shot="{i}" aria-selected="{str(i == 0).lower()}">{n}</button>'
                   for i, n in enumerate(names)) + '</div>' +
           "".join(f'<div class="shot" data-shot-body="{i}"{"" if i == 0 else " hidden"}>{svgs[n]}</div>'
                   for i, n in enumerate(names)) +
           '<script>document.getElementById("shotTabs").addEventListener("click",e=>{const b=e.target.closest("[data-shot]");if(!b)return;'
           'document.querySelectorAll("[data-shot]").forEach(x=>x.setAttribute("aria-selected",x===b));'
           'document.querySelectorAll("[data-shot-body]").forEach(x=>x.hidden=x.dataset.shotBody!==b.dataset.shot)});</script>'
           '</section>')
    js = json.dumps(data).replace("</", "<\\/")
    page = (page.replace("<!--DEMO-BANNER-->", banner).replace("<!--DEMO-TUI-->", tui)
                .replace("<!--DEMO-DATA-->", f"<script>window.SKILLK9_DEMO = {js};</script>")
                .replace("<title>skillk9</title>", "<title>skillk9 preview</title>"))
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    (dist / "preview.html").write_text(page)
    for i, (n, svg) in enumerate(svgs.items()):
        (shots / f"tui-{i + 1}-{n.lower().replace(' ', '-')}.svg").write_text(svg)
    print(f"wrote dist/preview.html ({len(page) // 1024} KB) and {len(svgs)} screenshots in docs/screenshots/" + ("" if web else "; no web UI screenshot, Chrome not found"))


if __name__ == "__main__":
    sys.exit(main())
