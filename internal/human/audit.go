//go:build darwin || linux

package human

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// auditLog appends to parzival's own audit log, in its format: decisions and
// references, never values. Like parzival's, it is best effort and the user can
// edit it. OpenBao's audit log is the one a user process cannot.
type auditLog struct{ home string }

func (a auditLog) write(decision string, cfg *config, ref, reason string) {
	dir := filepath.Join(a.home, ".local", "state", "parzival")
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, "audit.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s\t%s\tidentity=human\tmode=exec\tref=%s\treason=%s\tcaller=parzival-human/%s\n",
		time.Now().Format(time.RFC3339), decision, ref, reason, cfg.Profile)
}
