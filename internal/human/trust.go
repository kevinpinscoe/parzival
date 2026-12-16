//go:build darwin || linux

package human

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// trust is the rule every trusted file must pass: it and each directory above it
// are owned by owner, not writable by group or other, and not a symlink.
//
// This is stricter than consumer.VerifyTrustRoot, which follows symlinks and
// checks what they lead to. Here a symlink anywhere is a refusal, so the path
// shown in the banner is the file that runs.
type trust struct {
	owner uint32 // root in production
	top   string // where the walk up ends: "/" in production
}

// checkFile verifies path and the directories above it.
func (t trust) checkFile(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("%q is not a clean absolute path", path)
	}
	for p := path; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case !ok:
			return fmt.Errorf("%s: no ownership information", p)
		case fi.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("%s is a symlink", p)
		case p == path && !fi.Mode().IsRegular():
			return fmt.Errorf("%s is not a regular file", p)
		case st.Uid != t.owner:
			return fmt.Errorf("%s is owned by uid %d, not %d", p, st.Uid, t.owner)
		case fi.Mode().Perm()&0o022 != 0:
			return fmt.Errorf("%s (mode %04o) is writable by group or other", p, fi.Mode().Perm())
		}
		if p == t.top {
			return nil
		}
		if p == filepath.Dir(p) {
			return fmt.Errorf("%s is not under %s", path, t.top)
		}
	}
}

// checkExecutable is checkFile plus an execute bit and, unless sum is empty, the
// file's SHA-256.
func (t trust) checkExecutable(path, sum string) error {
	if err := t.checkFile(path); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not executable", path)
	}
	if sum == "" {
		return nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		return fmt.Errorf("%s has SHA-256 %s, not the pinned %s", path, got, sum)
	}
	return nil
}
