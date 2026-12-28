package hook

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStablePath(t *testing.T) {
	prefix := t.TempDir()
	keg := filepath.Join(prefix, "Cellar", "skillk9", "1.0.0", "bin")
	for _, d := range []string{keg, filepath.Join(prefix, "bin")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	exe, link := filepath.Join(keg, "skillk9"), filepath.Join(prefix, "bin", "skillk9")
	if err := os.WriteFile(exe, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := StablePath(exe); got != exe {
		t.Errorf("without a link: got %s", got)
	}
	if err := os.WriteFile(link, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := StablePath(exe); got != exe {
		t.Errorf("another program has that name: got %s", got)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	for in, want := range map[string]string{exe: link, link: link, "/opt/tools/bin/skillk9": "/opt/tools/bin/skillk9", "skillk9": "skillk9"} {
		if got := StablePath(in); got != want {
			t.Errorf("StablePath(%s) = %s, want %s", in, got, want)
		}
	}
}
