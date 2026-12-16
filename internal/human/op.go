//go:build darwin || linux

package human

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"syscall"
	"time"

	"github.com/kevinpinscoe/parzival/internal/secret"
)

// What `op signin --raw` may print, newline aside: one token.
var opSessionPattern = regexp.MustCompile(`^[A-Za-z0-9_+/=.-]{16,1000}$`)

const (
	// maxOpOutput bounds a captured session or SecretID.
	maxOpOutput = 4096
	opTimeout   = 30 * time.Second
	// pipeGrace is how long to wait for a child's output after the child has
	// exited. op may leave a background process holding the pipe open.
	pipeGrace = 2 * time.Second
)

// opEnv is the whole environment of `op signin`. With desktop-app integration
// off, a sign-in can only be completed by typing the password.
func opEnv(cfg *config) []string {
	return []string{"PATH=/usr/bin:/bin", "HOME=" + cfg.Home, "OP_BIOMETRIC_UNLOCK_ENABLED=false"}
}

// opSessionEnv is opEnv plus the session. Only `op read` and `op signout` get it:
// op takes a session in no other way. It is a Go string and cannot be zeroed; the
// sign-out is what makes it useless. The name carries the pinned user's UUID, so
// a session for any other user is not one op will find.
func opSessionEnv(cfg *config, session []byte) []string {
	return append(opEnv(cfg), "OP_SESSION_"+cfg.OnePassword.UserUUID+"="+string(session))
}

func failSignout(opBin string, err error) *failure {
	return failf(ExSignout, "the 1Password sign-out could not be confirmed, so nothing was delivered: %v\n"+
		"  The session may stay valid until it times out. Lock 1Password, or run: %s signout --all", err, opBin)
}

// readSecretID performs one 1Password sign-in, reads the AppRole SecretID, and
// signs out. It returns the SecretID only if the sign-out was confirmed. The
// caller zeroes it.
func (p *platform) readSecretID(sigs *signalRouter, tty *terminal, cfg *config) ([]byte, *failure) {
	session, f := p.opSignin(sigs.ctx, tty, cfg)
	defer secret.Zero(session)
	if f != nil {
		if f.code == ExAuth { // an unconfirmed sign-out is reported as itself
			f = sigs.orInterrupted(f)
		}
		return nil, f
	}

	env := opSessionEnv(cfg, session)
	var secretID []byte
	var readErr error
	if sigs.ctx.Err() == nil {
		secretID, readErr = p.opRead(sigs.ctx, cfg, env)
	}
	if err := p.opSignout(cfg, env); err != nil {
		secret.Zero(secretID)
		return nil, failSignout(p.opBin, err)
	}
	if f := sigs.interrupted(); f != nil {
		secret.Zero(secretID)
		return nil, f
	}
	if readErr != nil {
		secret.Zero(secretID)
		return nil, failf(ExSecretID, "the SecretID could not be read from 1Password: %v", readErr)
	}
	if !uuidPattern.Match(secretID) {
		secret.Zero(secretID)
		return nil, failf(ExSecretID, "the value read from 1Password is not a SecretID; it was not used or shown")
	}
	return secretID, nil
}

// opSignin runs the interactive sign-in on the terminal and captures the session.
func (p *platform) opSignin(ctx context.Context, tty *terminal, cfg *config) ([]byte, *failure) {
	cmd := exec.CommandContext(ctx, p.opBin, "signin", "--account", cfg.OnePassword.Account, "--raw", "-f")
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = pipeGrace
	cmd.Dir, cmd.Env = "/", opEnv(cfg)
	cmd.Stdin, cmd.Stderr = tty.in, tty.out

	// A sign-in that is killed at its password prompt leaves echo off.
	restore := tty.saveState()
	out, err := capture(cmd)
	restore()
	out = trimNewline(out)
	if !opSessionPattern.Match(out) {
		secret.Zero(out)
		return nil, failf(ExAuth, "the 1Password sign-in failed or was cancelled; nothing was read")
	}
	if err != nil && ctx.Err() == nil {
		// A session came with an error status. Keep it only to end it.
		defer secret.Zero(out)
		if err := p.opSignout(cfg, opSessionEnv(cfg, out)); err != nil {
			return nil, failSignout(p.opBin, err)
		}
		return nil, failf(ExAuth, "the 1Password sign-in failed; nothing was read")
	}
	// If a signal arrived as the sign-in finished, the session is real. The
	// caller reads nothing with it, and signs it out.
	return out, nil
}

func (p *platform) opRead(ctx context.Context, cfg *config, env []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.opBin, "read", "--account", cfg.OnePassword.Account, "--no-newline", cfg.OnePassword.SecretIDRef)
	cmd.WaitDelay = pipeGrace
	cmd.Dir, cmd.Env, cmd.Stderr = "/", env, p.stderr
	return capture(cmd)
}

// opSignout ends the session. It ignores signals already received, and runs in
// its own process group so that a Ctrl-C at the terminal does not reach it.
func (p *platform) opSignout(cfg *config, env []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.opBin, "signout", "--account", cfg.OnePassword.Account)
	cmd.WaitDelay = pipeGrace
	cmd.Dir, cmd.Env, cmd.Stderr = "/", env, p.stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Run(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return err
	}
	return nil
}

// capture runs cmd and returns its stdout in one fixed buffer, so that zeroing
// the result leaves no other copy in this process. Output that does not fit is
// an error. If the child failed, what it printed is returned with the error; the
// caller zeroes it either way.
func capture(cmd *exec.Cmd) ([]byte, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	cmd.Stdout = w
	err = cmd.Start()
	w.Close()
	if err != nil {
		return nil, err
	}

	buf := make([]byte, maxOpOutput)
	type result struct {
		n   int
		err error
	}
	read := make(chan result, 1)
	go func() {
		n, err := io.ReadFull(r, buf)
		read <- result{n, err}
	}()
	waitErr := cmd.Wait()
	if errors.Is(waitErr, exec.ErrWaitDelay) {
		waitErr = nil
	}
	r.SetReadDeadline(time.Now().Add(pipeGrace))
	got := <-read
	switch {
	case got.err == nil:
		secret.Zero(buf)
		return nil, fmt.Errorf("more than %d bytes of output", maxOpOutput-1)
	case !errors.Is(got.err, io.EOF) && !errors.Is(got.err, io.ErrUnexpectedEOF) && !errors.Is(got.err, os.ErrDeadlineExceeded):
		secret.Zero(buf)
		return nil, got.err
	}
	return buf[:got.n], waitErr
}

// trimNewline drops one trailing line ending.
func trimNewline(b []byte) []byte {
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
	}
	if n := len(b); n > 0 && b[n-1] == '\r' {
		b = b[:n-1]
	}
	return b
}
