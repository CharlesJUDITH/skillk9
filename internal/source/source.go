// Package source fetches a skill you haven't installed yet into a private temp folder.
//
// It accepts a local folder, a .zip / .skill archive, or a git URL
// (https://github.com/owner/repo, .../tree/<ref>/<subpath>, git@host:repo.git,
// or the shorthand gh:owner/repo[/subpath]).
//
// Nothing fetched is executed: zips are extracted with path checks and size
// limits, and git clones run with hooks, submodules and the file:// protocol disabled.
package source

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	MaxUnzipped = 200_000_000
	MaxEntries  = 10_000
)

// Error is a problem with the source the user gave.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func errf(format string, a ...any) error { return &Error{fmt.Sprintf(format, a...)} }

// Fetched is a source made available on disk.
type Fetched struct {
	Origin  string
	Root    string
	TempDir string
}

// Cleanup removes any temporary copy.
func (f *Fetched) Cleanup() {
	if f.TempDir != "" {
		os.RemoveAll(f.TempDir)
		f.TempDir = ""
	}
}

var ghTree = regexp.MustCompile(`^https://(github\.com|gitlab\.com)/([^/]+)/([^/#?]+?)(?:\.git)?(?:/(?:-/)?(?:tree|blob)/([^/]+)(?:/(.*))?)?/?$`)
var gitLike = regexp.MustCompile(`^(https://|ssh://|git@[\w.-]+:)`)

// ParseGit returns (clone URL, ref, subpath, ok) for something that looks like a git source.
func ParseGit(s string) (string, string, string, bool, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "gh:") {
		parts := strings.Split(strings.Trim(s[3:], "/"), "/")
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return "", "", "", false, errf("use gh:owner/repo or gh:owner/repo/path")
		}
		return fmt.Sprintf("https://github.com/%s/%s.git", parts[0], parts[1]), "", strings.Join(parts[2:], "/"), true, nil
	}
	if m := ghTree.FindStringSubmatch(s); m != nil {
		return fmt.Sprintf("https://%s/%s/%s.git", m[1], m[2], m[3]), m[4], m[5], true, nil
	}
	if gitLike.MatchString(s) && (strings.HasSuffix(s, ".git") || strings.HasPrefix(s, "git@")) {
		return s, "", "", true, nil
	}
	return "", "", "", false, nil
}

func safeMember(name string) (string, error) {
	p := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(p, "/") || regexp.MustCompile(`^[A-Za-z]:`).MatchString(p) {
		return "", errf("archive entry escapes the folder: %s", name)
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return "", errf("archive entry escapes the folder: %s", name)
		}
	}
	return path.Clean(p), nil
}

func within(root, p string) bool {
	return p == root || strings.HasPrefix(p, root+string(os.PathSeparator))
}

// realParent resolves symlinks in the deepest existing parent of p.
func realParent(p string) string {
	dir := filepath.Dir(p)
	for {
		if r, err := filepath.EvalSymlinks(dir); err == nil {
			rest, _ := filepath.Rel(dir, filepath.Dir(p))
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return filepath.Dir(p)
		}
		dir = parent
	}
}

// ExtractZip unpacks a zip into dest with zip-slip, link and size checks.
func ExtractZip(zipPath, dest string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return errf("can't open archive: %v", err)
	}
	defer zr.Close()
	if len(zr.File) > MaxEntries {
		return errf("archive has %d entries (limit %d)", len(zr.File), MaxEntries)
	}
	var total uint64
	for _, f := range zr.File {
		total += f.UncompressedSize64
	}
	if total > MaxUnzipped {
		return errf("archive unpacks to more than 200 MB")
	}
	destReal, err := filepath.EvalSymlinks(dest)
	if err != nil {
		destReal = dest
	}
	var written int64
	for _, f := range zr.File {
		rel, err := safeMember(f.Name)
		if err != nil {
			return err
		}
		target := filepath.Join(destReal, filepath.FromSlash(rel))
		if !within(destReal, realParent(target)) {
			return errf("archive entry goes through a link out of the folder: %s", f.Name)
		}
		mode := f.Mode()
		if mode.IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if _, err := os.Lstat(target); err == nil {
			return errf("archive has a duplicate entry: %s", f.Name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		if mode&fs.ModeSymlink != 0 {
			// Recreate the link so the audit sees it; the audit never follows links.
			b, _ := io.ReadAll(io.LimitReader(rc, 4096))
			rc.Close()
			if err := os.Symlink(string(b), target); err != nil {
				return errf("can't recreate link %s: %v", f.Name, err)
			}
			continue
		}
		perm := os.FileMode(0o644)
		if mode&0o111 != 0 {
			perm = 0o755
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if err != nil {
			rc.Close()
			return err
		}
		n, err := io.Copy(out, io.LimitReader(rc, MaxUnzipped-written+1))
		rc.Close()
		out.Close()
		if err != nil {
			return err
		}
		written += n
		if written > MaxUnzipped {
			return errf("archive unpacks to more than 200 MB")
		}
	}
	return nil
}

// Clone does a shallow, hook-free clone.
func Clone(url, ref, dest string, allowFile bool) error {
	noHooks, err := os.MkdirTemp("", "skillk9-nohooks-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(noHooks)
	fileAllow := "never"
	if allowFile {
		fileAllow = "always"
	}
	args := []string{"-c", "core.hooksPath=" + noHooks, "-c", "core.symlinks=true",
		"-c", "protocol.file.allow=" + fileAllow, "-c", "protocol.ext.allow=never",
		"clone", "--depth", "1", "--no-tags", "--single-branch", "--no-recurse-submodules"}
	if ref != "" {
		args = append(args, "--branch", ref)
	}
	args = append(args, "--", url, dest)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		var ee *exec.Error
		if errors.As(err, &ee) {
			return errf("git isn't installed, so git URLs can't be audited")
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		return errf("git clone failed: %s", lines[len(lines)-1])
	}
	return nil
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[1:])
		}
	}
	return p
}

func isZip(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 4)
	n, _ := io.ReadFull(f, b)
	return n == 4 && string(b) == "PK\x03\x04"
}

// Fetch makes a source available on disk. Call Cleanup on the result when done.
func Fetch(src string, allowFileGit bool) (*Fetched, error) {
	s := strings.TrimSpace(src)
	p := expandHome(s)
	if info, err := os.Stat(p); err == nil {
		switch {
		case info.IsDir():
			abs, _ := filepath.Abs(p)
			return &Fetched{Origin: s, Root: abs}, nil
		case isZip(p):
			tmp, err := os.MkdirTemp("", "skillk9-")
			if err != nil {
				return nil, err
			}
			if err := ExtractZip(p, tmp); err != nil {
				os.RemoveAll(tmp)
				return nil, err
			}
			return &Fetched{Origin: s, Root: tmp, TempDir: tmp}, nil
		case strings.EqualFold(filepath.Base(p), "SKILL.md"):
			abs, _ := filepath.Abs(filepath.Dir(p))
			return &Fetched{Origin: s, Root: abs}, nil
		default:
			return nil, errf("not a folder, zip or .skill file")
		}
	}
	var url, ref, sub string
	var ok bool
	var err error
	if strings.HasPrefix(s, "file://") {
		if !allowFileGit {
			return nil, errf("can't find %q. Give a folder, a .zip/.skill file or a git URL.", s)
		}
		url, ok = s, true
	} else if url, ref, sub, ok, err = ParseGit(s); err != nil {
		return nil, err
	}
	if !ok {
		return nil, errf("can't find %q. Give a folder, a .zip/.skill file or a git URL.", s)
	}
	tmp, err := os.MkdirTemp("", "skillk9-")
	if err != nil {
		return nil, err
	}
	repo := filepath.Join(tmp, "repo")
	if err := Clone(url, ref, repo, allowFileGit); err != nil {
		os.RemoveAll(tmp)
		return nil, err
	}
	root := repo
	if sub != "" {
		root = filepath.Clean(filepath.Join(repo, filepath.FromSlash(sub)))
		if _, err := os.Stat(root); err != nil || !within(repo, root) {
			os.RemoveAll(tmp)
			return nil, errf("path %q isn't in the repository", sub)
		}
	}
	return &Fetched{Origin: s, Root: root, TempDir: tmp}, nil
}

// FindSkills lists skill folders under root: one skill, a folder of skills, a plugin or a repo.
func FindSkills(root string) []string {
	if hasSkillMD(root) {
		return []string{root}
	}
	var out []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		switch d.Name() {
		case ".git", "node_modules", "__pycache__":
			return filepath.SkipDir
		}
		if p != root && hasSkillMD(p) {
			out = append(out, p)
			return filepath.SkipDir // a skill's own sub-folders are part of it
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func hasSkillMD(dir string) bool {
	for _, n := range []string{"SKILL.md", "skill.md"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			return true
		}
	}
	return false
}
