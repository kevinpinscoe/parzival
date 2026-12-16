//go:build darwin || linux

package human

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/kevinpinscoe/parzival/internal/profile"
	"github.com/kevinpinscoe/parzival/internal/store"
)

// config is a profile's trusted configuration: every setting a run uses. It
// holds locations and pins, never a secret value.
type config struct {
	Profile     string            `json:"profile"`    // must equal the file's name
	Credential  string            `json:"credential"` // what is released, for the banner
	UID         int               `json:"uid"`
	Host        string            `json:"host"`
	Home        string            `json:"home"`
	OpenBao     openBaoConfig     `json:"openbao"`
	OnePassword onePasswordConfig `json:"onepassword"`
	// Secrets, Template and Inject mean what they mean in a parzival profile,
	// except that every secret is a bao: reference.
	Secrets  map[string]string `json:"secrets"`
	Template string            `json:"template"`
	Inject   profile.Inject    `json:"inject"`
	// Files are fixed, non-secret files written beside the credential, such as a
	// tool's own config file. EnvDirs are variables set to a directory in the RAM
	// disk. Together they keep the command from reading its settings, aliases or
	// extensions from anywhere a user process can write.
	Files   map[string]string `json:"files,omitempty"`
	EnvDirs map[string]string `json:"env_dirs,omitempty"`
	// Commands are the only commands this profile may run.
	Commands map[string]command `json:"commands"`
}

type openBaoConfig struct {
	Addr         string `json:"addr"`
	RoleID       string `json:"role_id"`
	AppRoleMount string `json:"approle_mount,omitempty"` // default "approle"
}

type onePasswordConfig struct {
	Account     string `json:"account"`
	UserUUID    string `json:"user_uuid"`
	SecretIDRef string `json:"secret_id_ref"`
}

type command struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

var (
	profileNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	uuidPattern        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	mountPattern       = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	kvPathPattern      = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+$`)
	accountPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,252}$`)
	opUserPattern      = regexp.MustCompile(`^[A-Z0-9]{26}$`)
	// Vault and item by ID, never by name: a name can be reused to point at
	// something else.
	opRefPattern   = regexp.MustCompile(`^op://[a-z0-9]{26}/[a-z0-9]{26}/[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	sha256Pattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	envNamePattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
)

// maxConfig is far above any real file; it only bounds the read.
const maxConfig = 1 << 20

// loadConfig is gate 2. The file is checked before it is read.
func (p *platform) loadConfig(name string) (*config, *failure) {
	if !profileNamePattern.MatchString(name) {
		return nil, failf(ExConfig, "invalid profile name %s", displayArg(name))
	}
	path := filepath.Join(p.configDir, name+".json")
	if err := p.trust.checkFile(path); err != nil {
		return nil, failf(ExConfig, "the trusted config for %q is not trusted: %v", name, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, failf(ExConfig, "the trusted config for %q: %v", name, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfig))
	if err != nil {
		return nil, failf(ExConfig, "the trusted config for %q: %v", name, err)
	}
	cfg, err := parseConfig(data)
	if err == nil && cfg.Profile != name {
		err = fmt.Errorf("it is for profile %q", cfg.Profile)
	}
	if err != nil {
		return nil, failf(ExConfig, "the trusted config %s is invalid: %v", path, err)
	}
	return cfg, nil
}

func parseConfig(data []byte) (*config, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c config
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the JSON object")
	}
	if c.OpenBao.AppRoleMount == "" {
		c.OpenBao.AppRoleMount = "approle"
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *config) validate() error {
	for _, v := range []struct {
		name, value string
		pattern     *regexp.Regexp
	}{
		{"profile", c.Profile, profileNamePattern},
		{"openbao.role_id", c.OpenBao.RoleID, uuidPattern},
		{"openbao.approle_mount", c.OpenBao.AppRoleMount, mountPattern},
		{"onepassword.account", c.OnePassword.Account, accountPattern},
		{"onepassword.user_uuid", c.OnePassword.UserUUID, opUserPattern},
		{"onepassword.secret_id_ref", c.OnePassword.SecretIDRef, opRefPattern},
	} {
		if !v.pattern.MatchString(v.value) {
			return fmt.Errorf("%s is missing or malformed", v.name)
		}
	}
	switch {
	case strings.TrimSpace(c.Credential) == "":
		return errors.New("credential is missing")
	case c.UID <= 0:
		return errors.New("uid is missing, or is root")
	case c.Host == "":
		return errors.New("host is missing")
	case !filepath.IsAbs(c.Home) || filepath.Clean(c.Home) != c.Home:
		return errors.New("home is not a clean absolute path")
	}
	if err := checkLoopback(c.OpenBao.Addr); err != nil {
		return fmt.Errorf("openbao.addr: %w", err)
	}
	if err := c.profile().Validate(); err != nil {
		return err
	}
	for name, raw := range c.Secrets {
		ref, err := store.ParseRef(raw)
		if err != nil {
			return fmt.Errorf("secrets.%s: %w", name, err)
		}
		if ref.Backend != "openbao" || !kvPathPattern.MatchString(ref.Path) || slices.Contains(strings.Split(ref.Path, "/"), "..") {
			return fmt.Errorf("secrets.%s is not a bao:<mount>/<path>#<field> reference", name)
		}
	}
	return c.validateDelivery()
}

// validateDelivery checks what is written to the RAM disk, what the command's
// environment gets, and which commands may run.
func (c *config) validateDelivery() error {
	taken := map[string]bool{"PATH": true, "HOME": true}
	useEnv := func(name string) error {
		if !envNamePattern.MatchString(name) || strings.HasPrefix(name, "DYLD_") {
			return fmt.Errorf("%q is not an allowed variable name", name)
		}
		if taken[name] {
			return fmt.Errorf("variable %s is set twice, or is fixed", name)
		}
		taken[name] = true
		return nil
	}
	for _, name := range []string{c.Inject.Env, c.Inject.EnvDir} {
		if name == "" {
			continue
		}
		if err := useEnv(name); err != nil {
			return fmt.Errorf("inject: %w", err)
		}
	}
	for name, dir := range c.EnvDirs {
		if err := useEnv(name); err != nil {
			return fmt.Errorf("env_dirs: %w", err)
		}
		if !filepath.IsLocal(dir) {
			return fmt.Errorf("env_dirs.%s: %q is not inside the RAM disk", name, dir)
		}
	}
	for name := range c.Files {
		if !filepath.IsLocal(name) || filepath.Clean(name) != name || name == "." {
			return fmt.Errorf("files: %q is not a clean path inside the RAM disk", name)
		}
		if name == c.Inject.FileName() {
			return fmt.Errorf("files: %q is the credential file", name)
		}
	}
	if len(c.Commands) == 0 {
		return errors.New("no commands are allowed")
	}
	for name, cmd := range c.Commands {
		if name == "" || !filepath.IsAbs(cmd.Path) || filepath.Clean(cmd.Path) != cmd.Path || !sha256Pattern.MatchString(cmd.SHA256) {
			return fmt.Errorf("commands.%s needs a clean absolute path and a lower-case sha256", name)
		}
	}
	return nil
}

// checkLoopback accepts only http://<loopback address>:<port>. Plain HTTP is
// safe there, and no other instance is in scope.
func checkLoopback(addr string) error {
	u, err := url.Parse(addr)
	if err != nil {
		return errors.New("not a URL")
	}
	ap, err := netip.ParseAddrPort(u.Host)
	if err != nil || !ap.Addr().IsLoopback() || "http://"+ap.String() != addr {
		return fmt.Errorf("%q is not http://<loopback address>:<port>", addr)
	}
	return nil
}

// profile is the part of c the shared profile code renders.
func (c *config) profile() *profile.Profile {
	return &profile.Profile{Secrets: c.Secrets, Template: c.Template, Inject: c.Inject}
}

func (c *config) secretNames() []string  { return slices.Sorted(maps.Keys(c.Secrets)) }
func (c *config) commandNames() []string { return slices.Sorted(maps.Keys(c.Commands)) }
