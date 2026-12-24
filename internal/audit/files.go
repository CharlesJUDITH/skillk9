package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ErrOutside is returned when a path would leave the skill folder.
var ErrOutside = errors.New("path is outside the skill")

// ReadScanned returns a file's exact content, or an error if it isn't what the scan saw.
func ReadScanned(r *Report, fe FileEntry, limit int64) ([]byte, error) {
	if fe.SHA256 == "" || fe.Size > limit {
		return nil, fmt.Errorf("%s is too large to compare", fe.Path)
	}
	f, err := openInside(r, fe.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != fe.SHA256 {
		return nil, fmt.Errorf("%s changed since the last scan; rescan first", fe.Path)
	}
	return b, nil
}

// ReadFile reads a file of a scanned skill for display. It refuses links and paths outside the skill.
func ReadFile(r *Report, rel string, limit int64) (string, error) {
	if r.Kind == KindPlugin && (rel == OtherFiles || rel == entryPath) {
		return "[not a single file: this entry only tells skillk9 when something in it changes]", nil
	}
	root, err := filepath.EvalSymlinks(r.Root)
	if err != nil {
		root = r.Root
	}
	target := filepath.Join(root, filepath.FromSlash(rel))
	if target != root && !strings.HasPrefix(target, root+string(os.PathSeparator)) {
		return "", ErrOutside
	}
	if info, err := os.Lstat(target); err == nil && info.Mode()&os.ModeSymlink != 0 {
		t, _ := os.Readlink(target)
		return fmt.Sprintf("[symlink -> %s — not followed]", t), nil
	}
	f, err := openInside(r, rel)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, limit+1))
	head := data
	if len(head) > 8192 {
		head = head[:8192]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		info, _ := f.Stat()
		return fmt.Sprintf("[binary file, %d bytes — not shown]", info.Size()), nil
	}
	text := strings.ToValidUTF8(string(data), "\uFFFD")
	if int64(len(data)) > limit {
		text = text[:limit] + "\n… [truncated]"
	}
	return text, nil
}

// openInside opens a file, following links only while they stay in the skill.
func openInside(r *Report, rel string) (*os.File, error) {
	root, err := filepath.EvalSymlinks(r.Root)
	if err != nil {
		return nil, err
	}
	real, err := filepath.EvalSymlinks(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return nil, err
	}
	if real != root && !strings.HasPrefix(real, root+string(os.PathSeparator)) {
		return nil, ErrOutside
	}
	return os.Open(real)
}

// WithContent adds the text of small files to each report (for the demo page).
func WithContent(rs []*Report) {
	for _, r := range rs {
		r.Content = map[string]string{}
		for _, f := range r.Files {
			if (f.Kind == "markdown" || f.Kind == "script" || f.Kind == "text") && f.Size <= 64_000 {
				if t, err := ReadFile(r, f.Path, 400_000); err == nil {
					r.Content[f.Path] = t
				}
			}
		}
	}
}

// Visible makes text from a skill safe to print in a terminal or page: control
// characters (including escape sequences) and invisible or direction-changing
// characters are shown as <U+XXXX> instead of acting on the display.
func Visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteString("    ")
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || hiddenChars.MatchString(string(r)):
			fmt.Fprintf(&b, "<U+%04X>", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
