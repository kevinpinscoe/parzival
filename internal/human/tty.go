//go:build darwin || linux

package human

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// terminal is the controlling terminal. In production both ends are one open of
// /dev/tty, never stdin or stdout, so redirecting those changes nothing here.
type terminal struct {
	in, out *os.File
}

func openControllingTTY() (*terminal, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return &terminal{in: f, out: f}, nil
}

func (t *terminal) close() {
	t.in.Close()
	if t.out != t.in {
		t.out.Close()
	}
}

// saveState returns a function that puts the terminal's settings back.
func (t *terminal) saveState() (restore func()) {
	fd := int(t.in.Fd())
	st, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return func() {}
	}
	return func() { unix.IoctlSetTermios(fd, ioctlSetTermios, st) }
}

// readLine reads one line a byte at a time, so nothing typed after it is taken
// from the sign-in prompt that follows.
func (t *terminal) readLine(ctx context.Context) (string, error) {
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		var line []byte
		b := make([]byte, 1)
		for len(line) < 256 {
			if _, err := t.in.Read(b); err != nil {
				ch <- result{"", err}
				return
			}
			if b[0] == '\n' {
				break
			}
			line = append(line, b[0])
		}
		ch <- result{strings.TrimSuffix(string(line), "\r"), nil}
	}()
	select {
	case r := <-ch:
		return r.line, r.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// confirm shows exactly what will run and what it will be given, and requires
// the profile's name to be typed. Nothing has been authenticated yet.
func confirm(ctx context.Context, tty *terminal, cfg *config, cmd command, args []string) *failure {
	line := displayArg(cmd.Path)
	for _, a := range args {
		line += " " + displayArg(a)
	}
	var refs strings.Builder
	for _, name := range cfg.secretNames() {
		fmt.Fprintf(&refs, "  reads:      %s\n", cfg.Secrets[name])
	}
	_, err := fmt.Fprintf(tty.out, "\nparzival-human: this releases a human-only credential to one command.\n"+
		"  profile:    %s\n  credential: %s\n%s  command:    %s\n  sha256:     %s\n\n"+
		"Continue only if you started this yourself. Next comes a 1Password sign-in.\n"+
		"Type the profile name to continue: ",
		cfg.Profile, displayArg(cfg.Credential), refs.String(), line, cmd.SHA256)
	if err != nil {
		return failf(ExTTY, "writing to the terminal failed: %v", err)
	}
	typed, err := tty.readLine(ctx)
	if err != nil || typed != cfg.Profile {
		return failf(ExConfirm, "not confirmed; nothing was authenticated or read")
	}
	return nil
}

var plainArg = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// displayArg renders an argument for the terminal. Anything but plain text is
// quoted and escaped, so an argument cannot hide itself with control sequences
// or pass for two arguments.
func displayArg(s string) string {
	if plainArg.MatchString(s) {
		return s
	}
	return strconv.QuoteToASCII(s)
}
