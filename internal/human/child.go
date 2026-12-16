//go:build darwin || linux

package human

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
)

// populate writes the credential and the profile's fixed files into the RAM
// disk, and returns the command's whole environment.
func populate(dir ramDir, cfg *config, rendered []byte) ([]string, error) {
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + cfg.Home}
	credPath, err := dir.WriteFile(cfg.Inject.FileName(), rendered)
	if err != nil {
		return nil, err
	}
	for name, content := range cfg.Files {
		if _, err := dir.WriteFile(name, []byte(content)); err != nil {
			return nil, err
		}
	}
	if cfg.Inject.Env != "" {
		env = append(env, cfg.Inject.Env+"="+credPath)
	}
	if cfg.Inject.EnvDir != "" {
		env = append(env, cfg.Inject.EnvDir+"="+dir.Path())
	}
	for name, sub := range cfg.EnvDirs {
		p := filepath.Join(dir.Path(), sub)
		if err := os.MkdirAll(p, 0o700); err != nil {
			return nil, err
		}
		env = append(env, name+"="+p)
	}
	slices.Sort(env)
	return env, nil
}

// runChild runs the trusted command by absolute path, never through a shell or
// PATH, and returns its exit status.
func (p *platform) runChild(sigs *signalRouter, c command, args, env []string) (int, *failure) {
	child := exec.Command(c.Path, args...)
	child.Env = env
	child.Stdin, child.Stdout, child.Stderr = p.stdin, p.stdout, p.stderr
	if f := sigs.start(func() (*os.Process, error) {
		err := child.Start()
		return child.Process, err
	}); f != nil {
		return 0, f
	}
	err := child.Wait()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case !errors.As(err, &ee):
		return 0, failf(ExStart, "waiting for the command failed: %v", err)
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return ee.ExitCode(), nil
}
