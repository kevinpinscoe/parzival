//go:build darwin || linux

// Package human implements parzival-human: the macOS entry point that releases a
// human-only credential to one trusted command, after a fresh interactive
// 1Password sign-in for that run.
//
// It shares no configuration with parzival. Every setting comes from one
// root-owned file (config.go). Nothing security-relevant is read from the
// environment, PATH, or ~/.config/parzival, and there is no --as and no
// fallback of any kind. What this is and is not a boundary against is stated
// in THREAT-MODEL.md, "parzival-human".
//
// The order in run is the design, not an implementation detail:
//
//	environment, user, host -> trusted config -> trusted command and op ->
//	terminal, banner, typed confirmation -> op signin -> op read -> op signout ->
//	AppRole login -> fetch -> revoke the token -> RAM disk -> command -> wipe
//
// No credential is delivered unless the sign-out and the revocation were both
// confirmed.
//
// The package builds on every unix so that its tests run in CI. Only macOS has a
// command that uses it.
package human

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/kevinpinscoe/parzival/internal/secret"
	"github.com/kevinpinscoe/parzival/internal/store"
)

// ramDir is the part of *ephemeral.Dir this package uses.
type ramDir interface {
	Path() string
	WriteFile(name string, b []byte) (string, error)
	Close() error
}

// platform is everything outside this package that a run depends on. It is
// unexported, and production() is its only constructor outside tests, so no flag,
// variable or caller can change where the trusted files are or who must own
// them.
type platform struct {
	environ   []string // the caller's environment: checked by gate 0, then dropped
	ruid      int
	euid      int
	hostname  func() (string, error)
	configDir string
	opBin     string
	trust     trust
	openTTY   func() (*terminal, error)
	newDir    func() (ramDir, error)
	signals   <-chan os.Signal
	stdin     *os.File
	stdout    *os.File
	stderr    io.Writer
}

// failure is a refusal or an error, with the exit code it ends the run with.
type failure struct {
	code int
	msg  string
}

func (f *failure) Error() string { return f.msg }

func failf(code int, format string, args ...any) *failure {
	return &failure{code: code, msg: fmt.Sprintf(format, args...)}
}

// refusedEnvNames and refusedEnvPrefixes are what gate 0 refuses to inherit: the
// variables that change how the Go runtime, dyld, op, or an OpenBao client
// behaves. The run uses none of them, so one being set means the caller expects
// something this program will not do.
var (
	refusedEnvNames    = []string{"GODEBUG", "GOTRACEBACK"}
	refusedEnvPrefixes = []string{"DYLD_", "OP_", "BAO_", "VAULT_", "PARZIVAL_"}
)

// checkEnvironment is gate 0. It names the variables and never their values.
func checkEnvironment(environ []string) *failure {
	var bad []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(refusedEnvNames, name) ||
			slices.ContainsFunc(refusedEnvPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
			bad = append(bad, name)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	slices.Sort(bad)
	bad = slices.Compact(bad)
	quoted := make([]string, len(bad))
	for i, name := range bad {
		quoted[i] = displayArg(name)
	}
	return failf(ExEnv, "refusing to run with these variables set: %s\n"+
		"  Run it again without them, for example:  env -u %s /usr/local/bin/parzival-human ...",
		strings.Join(quoted, ", "), strings.Join(quoted, " -u "))
}

// checkIdentity is gate 1: the pinned user, with no setuid in play, on the
// pinned host.
func (p *platform) checkIdentity(cfg *config) *failure {
	if p.ruid != p.euid || p.euid != cfg.UID {
		return failf(ExUser, "profile %q is for uid %d; this is uid %d (effective %d)", cfg.Profile, cfg.UID, p.ruid, p.euid)
	}
	name, err := p.hostname()
	if err != nil || name == "" {
		return failf(ExHost, "cannot determine this host's name")
	}
	if shortHost(name) != shortHost(cfg.Host) {
		return failf(ExHost, "profile %q is for host %q; this host is %q", cfg.Profile, cfg.Host, name)
	}
	return nil
}

// shortHost is the label before the first dot, lower-cased.
func shortHost(name string) string {
	label, _, _ := strings.Cut(name, ".")
	return strings.ToLower(label)
}

// exec runs `parzival-human exec <profile> -- <command> [args]` and returns the
// exit status: the command's own once it has started, otherwise one from the
// registry in exit.go.
func (p *platform) exec(profileName string, argv []string) int {
	status, f := p.run(profileName, argv)
	if f != nil {
		fmt.Fprintln(p.stderr, "parzival-human: "+f.msg)
		return f.code
	}
	return status
}

func (p *platform) run(profileName string, argv []string) (status int, fail *failure) {
	if f := checkEnvironment(p.environ); f != nil {
		return 0, f
	}
	if p.euid == 0 || p.ruid != p.euid {
		return 0, failf(ExUser, "refusing to run as root or with a changed effective uid")
	}
	cfg, f := p.loadConfig(profileName)
	if f != nil {
		return 0, f
	}
	if f := p.checkIdentity(cfg); f != nil {
		return 0, f
	}

	// From here every refusal is also recorded in the audit log.
	audit := auditLog{home: cfg.Home}
	defer func() {
		if fail != nil {
			audit.write("DENY", cfg, "-", exitName(fail.code))
		}
	}()

	cmd, ok := cfg.Commands[argv[0]]
	if !ok {
		return 0, failf(ExCommand, "command %s is not one profile %q may run (allowed: %s)",
			displayArg(argv[0]), cfg.Profile, strings.Join(cfg.commandNames(), ", "))
	}
	if err := p.trust.checkExecutable(cmd.Path, cmd.SHA256); err != nil {
		return 0, failf(ExCommand, "the trusted command for %s is not trusted: %v", displayArg(argv[0]), err)
	}
	if err := p.trust.checkExecutable(p.opBin, ""); err != nil {
		return 0, failf(ExOp, "the 1Password CLI is not trusted: %v", err)
	}

	tty, err := p.openTTY()
	if err != nil {
		return 0, failf(ExTTY, "no controlling terminal: a human must run this at a real terminal (%v)", err)
	}
	defer tty.close()

	sigs := newSignalRouter(p.signals)
	defer sigs.stop()

	if f := confirm(sigs.ctx, tty, cfg, cmd, argv[1:]); f != nil {
		return 0, sigs.orInterrupted(f)
	}

	secrets, f := p.obtain(sigs, tty, cfg, audit)
	defer func() {
		for _, v := range secrets {
			secret.Zero(v)
		}
	}()
	if f != nil {
		return 0, f
	}
	return p.deliver(sigs, cfg, cmd, argv[1:], secrets)
}

// obtain signs in to 1Password, reads the SecretID, signs out, logs in to
// OpenBao, fetches every secret, and revokes the token. It returns secrets only
// if the sign-out and the revocation were both confirmed and no signal arrived.
func (p *platform) obtain(sigs *signalRouter, tty *terminal, cfg *config, audit auditLog) (map[string][]byte, *failure) {
	secretID, f := p.readSecretID(sigs, tty, cfg)
	defer secret.Zero(secretID)
	if f != nil {
		return nil, f
	}

	bao := newBaoClient(cfg.OpenBao)
	for _, name := range cfg.secretNames() {
		audit.write("ALLOW", cfg, cfg.Secrets[name], "interactive 1Password sign-in")
	}
	// login is not cancelled by a signal: a request abandoned half way could
	// leave a token nobody holds and nobody revokes.
	token, err := bao.login(secretID)
	if err != nil {
		return nil, failf(ExLogin, "OpenBao AppRole login failed: %v", err)
	}
	defer secret.Zero(token)

	secrets, fetchErr := bao.fetch(sigs.ctx, token, cfg.refs())
	if err := bao.revokeSelf(token); err != nil {
		zeroAll(secrets)
		return nil, failf(ExRevoke, "the OpenBao token could not be confirmed revoked, so nothing was delivered: %v\n"+
			"  The token expires by itself at the end of its TTL.", err)
	}
	if f := sigs.interrupted(); f != nil {
		zeroAll(secrets)
		return nil, f
	}
	if fetchErr != nil {
		zeroAll(secrets)
		return nil, failf(ExFetch, "fetching the credential failed: %v", fetchErr)
	}
	return secrets, nil
}

func zeroAll(m map[string][]byte) {
	for _, v := range m {
		secret.Zero(v)
	}
}

// deliver renders the credential into a RAM disk, re-checks the trusted command,
// runs it with a constructed environment, and wipes the RAM disk.
func (p *platform) deliver(sigs *signalRouter, cfg *config, cmd command, args []string, secrets map[string][]byte) (status int, fail *failure) {
	rendered, err := cfg.profile().Render(secrets)
	if err != nil {
		// The template engine's own error can quote the data it was given.
		return 0, failf(ExDeliver, "rendering the credential failed; check the profile's template")
	}
	defer secret.Zero(rendered)

	dir, err := p.newDir()
	if err != nil {
		return 0, failf(ExDeliver, "creating the RAM disk failed: %v", err)
	}
	defer func() {
		if err := dir.Close(); err != nil {
			fail = failf(ExCleanup, "the credential was wiped, but its empty RAM disk is still attached: %v\n"+
				"  Detach it by hand, or run: /usr/local/bin/parzival-human cleanup", err)
		}
	}()

	env, err := populate(dir, cfg, rendered)
	if err != nil {
		return 0, failf(ExDeliver, "writing to the RAM disk failed: %v", err)
	}
	if err := p.trust.checkExecutable(cmd.Path, cmd.SHA256); err != nil {
		return 0, failf(ExChildChanged, "the trusted command changed after it was confirmed, so nothing was delivered: %v", err)
	}
	return p.runChild(sigs, cmd, args, env)
}

// refs returns the parsed reference of every secret. validate has already
// parsed each one.
func (c *config) refs() map[string]store.SecretRef {
	out := make(map[string]store.SecretRef, len(c.Secrets))
	for name, raw := range c.Secrets {
		out[name], _ = store.ParseRef(raw)
	}
	return out
}

// signalRouter owns the process's signals. Before the command starts a signal
// cancels the run; afterwards it is forwarded to the command.
type signalRouter struct {
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	got    syscall.Signal
	child  *os.Process
	done   chan struct{}
}

func newSignalRouter(in <-chan os.Signal) *signalRouter {
	ctx, cancel := context.WithCancel(context.Background())
	r := &signalRouter{ctx: ctx, cancel: cancel, done: make(chan struct{})}
	go func() {
		for {
			select {
			case s := <-in:
				if sig, ok := s.(syscall.Signal); ok {
					r.handle(sig)
				}
			case <-r.done:
				return
			}
		}
	}()
	return r
}

func (r *signalRouter) with(fn func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fn()
}

func (r *signalRouter) handle(s syscall.Signal) {
	r.with(func() {
		if r.child != nil {
			r.child.Signal(s)
			return
		}
		if r.got == 0 {
			r.got = s
		}
		r.cancel()
	})
}

func (r *signalRouter) stop() {
	close(r.done)
	r.cancel()
}

// interrupted returns the failure for a signal that arrived before the command
// started, or nil.
func (r *signalRouter) interrupted() (f *failure) {
	r.with(func() {
		if r.got != 0 {
			f = failf(128+int(r.got), "interrupted (%v); nothing was delivered", r.got)
		}
	})
	return f
}

func (r *signalRouter) orInterrupted(f *failure) *failure {
	if i := r.interrupted(); i != nil {
		return i
	}
	return f
}

// start starts the command unless a signal already arrived. Holding the lock
// across the start leaves no moment in which a signal is neither a refusal nor
// forwarded.
func (r *signalRouter) start(fn func() (*os.Process, error)) *failure {
	var f *failure
	r.with(func() {
		if r.got != 0 {
			f = failf(128+int(r.got), "interrupted (%v); nothing was delivered", r.got)
			return
		}
		proc, err := fn()
		if err != nil {
			f = failf(ExStart, "the command could not be started: %v", err)
			return
		}
		r.child = proc
	})
	return f
}
