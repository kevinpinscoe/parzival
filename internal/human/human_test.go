//go:build darwin || linux

package human

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The tests use a whole fake platform: a trusted tree under a temporary
// directory owned by this user, a fake op, a fake OpenBao, and a fake command.
// No real credential, 1Password account or OpenBao is involved. Everything that
// happens outside the process is appended to one event log, so a test can assert
// on order.

const (
	fakeSession  = "synthetic-session-0123456789"
	fakeSecretID = "11111111-2222-3333-4444-555555555555"
	fakeToken    = "s.synthetictoken0123456789"
	fakeValue    = "synthetic-credential-value"
	fakeUser     = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	fakeRef      = "op://aaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbb/password"
)

// fakeOp says how the fake op behaves. It is read from op.json beside it,
// because its environment is exactly what the code under test gives it.
type fakeOp struct {
	SigninExit, ReadExit, SignoutExit int
	Session, SecretID                 string
	SigninSleep, ReadSleep            bool
	SigninDaemon                      bool // leave a process holding stdout open
	SigninNoEcho                      bool // turn the terminal's echo off, as a password prompt does
}

// TestMain also plays the fake op and the fake command, chosen by name.
func TestMain(m *testing.M) {
	self := os.Args[0]
	dir := filepath.Dir(self)
	switch filepath.Base(self) {
	case "op":
		var f fakeOp
		data, _ := os.ReadFile(filepath.Join(dir, "op.json"))
		json.Unmarshal(data, &f)
		sub := os.Args[1]
		event(dir, "op "+strings.Join(os.Args[1:], " ")+" | "+strings.Join(sorted(os.Environ()), " "))
		switch sub {
		case "signin":
			if f.SigninNoEcho {
				st, err := unix.IoctlGetTermios(0, ioctlGetTermios)
				if err != nil {
					os.Exit(98)
				}
				st.Lflag &^= unix.ECHO
				unix.IoctlSetTermios(0, ioctlSetTermios, st)
				fmt.Fprint(os.Stderr, "PASSWORD PROMPT")
			}
			if f.SigninSleep {
				time.Sleep(time.Minute)
			}
			if f.SigninDaemon {
				syscall.ForkExec("/bin/sleep", []string{"sleep", "20"}, &syscall.ProcAttr{Files: []uintptr{0, 1, 2}})
			}
			fmt.Println(f.Session)
			os.Exit(f.SigninExit)
		case "read":
			if f.ReadSleep {
				time.Sleep(time.Minute)
			}
			fmt.Print(f.SecretID)
			os.Exit(f.ReadExit)
		case "signout":
			os.Exit(f.SignoutExit)
		}
		os.Exit(99)
	case "child":
		event(dir, "child "+strings.Join(os.Args[1:], " ")+" | "+strings.Join(sorted(os.Environ()), " "))
		if p := os.Getenv("CRED"); p != "" {
			b, _ := os.ReadFile(p)
			event(dir, "child-read "+string(b))
		}
		switch {
		case slices.Contains(os.Args, "fail"):
			os.Exit(7)
		case slices.Contains(os.Args, "kill"):
			syscall.Kill(os.Getpid(), syscall.SIGKILL)
		case slices.Contains(os.Args, "wait"):
			time.Sleep(30 * time.Second)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func sorted(s []string) []string { slices.Sort(s); return s }

func event(dir, line string) {
	f, err := os.OpenFile(filepath.Join(dir, "events.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	fmt.Fprintln(f, line)
}

// plainDir is a ramDir on ordinary storage.
type plainDir struct {
	path     string
	closeErr error
	onWrite  func()
	closed   *bool
}

func (d plainDir) Path() string { return d.path }
func (d plainDir) WriteFile(name string, b []byte) (string, error) {
	p := filepath.Join(d.path, name)
	os.MkdirAll(filepath.Dir(p), 0o700)
	if d.onWrite != nil {
		d.onWrite()
	}
	return p, os.WriteFile(p, b, 0o600)
}
func (d plainDir) Close() error { *d.closed = true; os.RemoveAll(d.path); return d.closeErr }

type rig struct {
	t       *testing.T
	root    string // the trusted tree: bin/op, bin/child, etc/<profile>.json
	bin     string
	home    string
	cfg     map[string]any
	op      fakeOp
	typed   string
	p       *platform
	signals chan os.Signal
	stderr  bytes.Buffer
	ttyOut  string
	ram     plainDir
	closed  bool

	loginStatus, kvStatus, revokeStatus int
	onRequest                           func(path string)
}

func newRig(t *testing.T) *rig {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, root: root, bin: filepath.Join(root, "bin"), home: filepath.Join(root, "home"),
		typed: "demo\n", signals: make(chan os.Signal, 4), loginStatus: 200, kvStatus: 200, revokeStatus: 204,
		op: fakeOp{Session: fakeSession, SecretID: fakeSecretID}}
	for _, d := range []string{"bin", "etc", "home", "ram"} {
		must(t, os.Mkdir(filepath.Join(root, d), 0o755))
	}
	must(t, os.Chmod(root, 0o755))
	for _, name := range []string{"op", "child"} {
		copyFile(t, os.Args[0], filepath.Join(r.bin, name))
	}
	srv := httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(srv.Close)

	r.cfg = map[string]any{
		"profile": "demo", "credential": "a synthetic credential", "uid": os.Getuid(), "host": "testhost", "home": r.home,
		"openbao":     map[string]any{"addr": srv.URL, "role_id": "99999999-8888-7777-6666-555555555555"},
		"onepassword": map[string]any{"account": "my.example.com", "user_uuid": fakeUser, "secret_id_ref": fakeRef},
		"secrets":     map[string]any{"token": "bao:app/demo#token", "user": "bao:app/demo#user"},
		"template":    "{{.user}}={{.token}}",
		"inject":      map[string]any{"env": "CRED", "filename": "tool/credential"},
		"files":       map[string]any{"tool/config.yml": "fixed: true\n"},
		"env_dirs":    map[string]any{"TOOL_CONFIG_DIR": "tool", "XDG_DATA_HOME": "data"},
		"commands":    map[string]any{"child": map[string]any{"path": filepath.Join(r.bin, "child"), "sha256": sum(t, filepath.Join(r.bin, "child"))}},
	}
	r.ram = plainDir{path: filepath.Join(root, "ram"), closed: &r.closed}
	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	must(t, err)
	t.Cleanup(func() { devnull.Close() })
	r.p = &platform{
		environ: []string{"PATH=/evil", "HOME=/evil", "GH_TOKEN=caller", "CLAUDECODE=1"},
		ruid:    os.Getuid(), euid: os.Getuid(),
		hostname:  func() (string, error) { return "TestHost.local", nil },
		configDir: filepath.Join(root, "etc"), opBin: filepath.Join(r.bin, "op"),
		trust:   trust{owner: uint32(os.Getuid()), top: root},
		newDir:  func() (ramDir, error) { return r.ram, nil },
		signals: r.signals, stdin: devnull, stdout: devnull, stderr: &r.stderr,
	}
	r.p.openTTY = func() (*terminal, error) {
		ir, iw, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		io.WriteString(iw, r.typed)
		if r.typed != "" {
			iw.Close()
		} else {
			t.Cleanup(func() { iw.Close() })
		}
		out, err := os.Create(filepath.Join(root, "tty.out"))
		return &terminal{in: ir, out: out}, err
	}
	return r
}

// serve is the fake OpenBao.
func (r *rig) serve(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	event(r.bin, "bao "+req.Method+" "+req.URL.Path+" token="+req.Header.Get("X-Vault-Token")+" "+string(body))
	if r.onRequest != nil {
		r.onRequest(req.URL.Path)
	}
	switch req.URL.Path {
	case "/v1/auth/approle/login":
		w.WriteHeader(r.loginStatus)
		fmt.Fprintf(w, `{"auth":{"client_token":%q}}`, fakeToken)
	case "/v1/app/data/demo":
		w.WriteHeader(r.kvStatus)
		fmt.Fprintf(w, `{"data":{"data":{"token":%q,"user":"someone"}}}`, fakeValue)
	case "/v1/auth/token/revoke-self":
		w.WriteHeader(r.revokeStatus)
	default:
		w.WriteHeader(404)
	}
}

func (r *rig) writeConfig() string {
	r.t.Helper()
	data, err := json.Marshal(r.cfg)
	must(r.t, err)
	path := filepath.Join(r.root, "etc", "demo.json")
	must(r.t, os.WriteFile(path, data, 0o644))
	return path
}

func (r *rig) run(args ...string) int {
	r.t.Helper()
	r.writeConfig()
	return r.runAsIs(args...)
}

func (r *rig) runAsIs(args ...string) int {
	r.t.Helper()
	data, _ := json.Marshal(r.op)
	must(r.t, os.WriteFile(filepath.Join(r.bin, "op.json"), data, 0o600))
	if len(args) == 0 {
		args = []string{"child", "api", "user"}
	}
	code := r.p.exec("demo", args)
	out, _ := os.ReadFile(filepath.Join(r.root, "tty.out"))
	r.ttyOut = string(out)
	return code
}

func (r *rig) events() []string {
	data, _ := os.ReadFile(filepath.Join(r.bin, "events.log"))
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

// kinds reduces the event log to its order.
func (r *rig) kinds() string {
	var out []string
	for _, e := range r.events() {
		f := strings.Fields(e)
		switch {
		case len(f) == 0:
		case f[0] == "bao":
			out = append(out, filepath.Base(f[2]))
		case f[0] == "op":
			out = append(out, "op-"+f[1])
		default:
			out = append(out, f[0])
		}
	}
	return strings.Join(out, " ")
}

const fullRun = "op-signin op-read op-signout login demo revoke-self child child-read"

func (r *rig) want(code, wantCode int, wantKinds string) {
	r.t.Helper()
	if code != wantCode {
		r.t.Errorf("exit = %d (%s), want %d (%s)\nstderr: %s", code, exitName(code), wantCode, exitName(wantCode), r.stderr.String())
	}
	if got := r.kinds(); got != wantKinds {
		r.t.Errorf("events = %q, want %q", got, wantKinds)
	}
	for _, v := range []string{fakeSession, fakeSecretID, fakeToken, fakeValue} {
		if strings.Contains(r.stderr.String()+r.ttyOut, v) {
			r.t.Errorf("a synthetic secret was printed: %q", v)
		}
		audit, _ := os.ReadFile(filepath.Join(r.home, ".local/state/parzival/audit.log"))
		if bytes.Contains(audit, []byte(v)) {
			r.t.Errorf("a synthetic secret is in the audit log: %q", v)
		}
	}
	if _, err := os.Stat(filepath.Join(r.ram.path, "tool/credential")); err == nil {
		r.t.Error("the credential file was left behind")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	must(t, err)
	must(t, os.WriteFile(dst, b, 0o755))
}

// --- the supported path ---

func TestSuccessfulRun(t *testing.T) {
	r := newRig(t)
	r.want(r.run(), 0, fullRun)
	if !r.closed {
		t.Error("the RAM disk was not closed")
	}
	ev := r.events()

	base := "HOME=" + r.home + " OP_BIOMETRIC_UNLOCK_ENABLED=false"
	withSession := base + " OP_SESSION_" + fakeUser + "=" + fakeSession
	for i, want := range []string{
		"op signin --account my.example.com --raw -f | " + base + " PATH=/usr/bin:/bin",
		"op read --account my.example.com --no-newline " + fakeRef + " | " + withSession + " PATH=/usr/bin:/bin",
		"op signout --account my.example.com | " + withSession + " PATH=/usr/bin:/bin",
	} {
		if ev[i] != want {
			t.Errorf("op call %d:\n got %s\nwant %s", i, ev[i], want)
		}
	}

	ram := r.ram.path
	wantEnv := "child api user | CRED=" + ram + "/tool/credential HOME=" + r.home + " PATH=/usr/bin:/bin TOOL_CONFIG_DIR=" + ram + "/tool XDG_DATA_HOME=" + ram + "/data"
	if ev[6] != wantEnv {
		t.Errorf("child:\n got %s\nwant %s", ev[6], wantEnv)
	}
	if ev[7] != "child-read someone="+fakeValue {
		t.Errorf("the child read %q", ev[7])
	}
	for _, want := range []string{"bao:app/demo#token", filepath.Join(r.bin, "child") + " api user", sum(t, filepath.Join(r.bin, "child"))} {
		if !strings.Contains(r.ttyOut, want) {
			t.Errorf("the banner does not show %q:\n%s", want, r.ttyOut)
		}
	}
	audit, _ := os.ReadFile(filepath.Join(r.home, ".local/state/parzival/audit.log"))
	if n := strings.Count(string(audit), "\tALLOW\tidentity=human"); n != 2 {
		t.Errorf("audit has %d ALLOW lines, want 2:\n%s", n, audit)
	}
}

func TestChildStatusIsReturned(t *testing.T) {
	for arg, want := range map[string]int{"fail": 7, "kill": 128 + 9} {
		r := newRig(t)
		r.want(r.run("child", arg), want, fullRun)
		if !r.closed {
			t.Error("the RAM disk was not closed")
		}
	}
}

func TestSigninBackgroundProcessDoesNotHang(t *testing.T) {
	r := newRig(t)
	r.op.SigninDaemon = true
	start := time.Now()
	r.want(r.run(), 0, fullRun)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %v", d)
	}
}

// --- gates ---

func TestGate0Environment(t *testing.T) {
	for _, kv := range []string{"GODEBUG=x", "GOTRACEBACK=all", "DYLD_INSERT_LIBRARIES=/x", "OP_SESSION_A=hush",
		"OP_SERVICE_ACCOUNT_TOKEN=hush", "BAO_ADDR=http://evil", "BAO_TOKEN=hush", "VAULT_ADDR=", "PARZIVAL_CONFIG_HOME=/x"} {
		r := newRig(t)
		r.p.environ = append(r.p.environ, kv)
		r.want(r.run(), ExEnv, "")
		name, value, _ := strings.Cut(kv, "=")
		if !strings.Contains(r.stderr.String(), "env -u "+name) {
			t.Errorf("the message does not name %s: %s", name, r.stderr.String())
		}
		if value == "hush" && strings.Contains(r.stderr.String(), value) {
			t.Errorf("the value of %s was printed", name)
		}
	}
}

func TestGate1UserAndHost(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*rig)
		code   int
	}{
		"another uid in the config": {func(r *rig) { r.cfg["uid"] = os.Getuid() + 1 }, ExUser},
		"setuid":                    {func(r *rig) { r.p.ruid++ }, ExUser},
		"root":                      {func(r *rig) { r.p.ruid, r.p.euid = 0, 0 }, ExUser},
		"another host":              {func(r *rig) { r.cfg["host"] = "other" }, ExHost},
		"no hostname":               {func(r *rig) { r.p.hostname = func() (string, error) { return "", nil } }, ExHost},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			c.change(r)
			r.want(r.run(), c.code, "")
		})
	}
}

func TestGate2ConfigTrust(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *rig, string){
		"missing":         func(t *testing.T, r *rig, p string) { must(t, os.Remove(p)) },
		"group-writable":  func(t *testing.T, r *rig, p string) { must(t, os.Chmod(p, 0o664)) },
		"world-writable":  func(t *testing.T, r *rig, p string) { must(t, os.Chmod(p, 0o646)) },
		"writable parent": func(t *testing.T, r *rig, p string) { must(t, os.Chmod(filepath.Dir(p), 0o775)) },
		"writable top":    func(t *testing.T, r *rig, p string) { must(t, os.Chmod(r.root, 0o777)) },
		"wrong owner":     func(t *testing.T, r *rig, p string) { r.p.trust.owner++ },
		"symlink": func(t *testing.T, r *rig, p string) {
			must(t, os.Rename(p, p+".real"))
			must(t, os.Symlink(p+".real", p))
		},
		"symlinked parent": func(t *testing.T, r *rig, p string) {
			etc := filepath.Dir(p)
			must(t, os.Rename(etc, etc+".real"))
			must(t, os.Symlink(etc+".real", etc))
		},
		"directory": func(t *testing.T, r *rig, p string) { must(t, os.Remove(p)); must(t, os.Mkdir(p, 0o755)) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			change(t, r, r.writeConfig())
			r.want(r.runAsIs(), ExConfig, "")
		})
	}
}

func TestProfileNameCannotLeaveTheConfigDirectory(t *testing.T) {
	r := newRig(t)
	r.writeConfig()
	for _, name := range []string{"", "../etc/demo", "demo.json", "Demo", "/demo", "demo\n"} {
		if code := r.p.exec(name, []string{"child"}); code != ExConfig {
			t.Errorf("%q: exit %d, want %d", name, code, ExConfig)
		}
	}
}

func TestGate3CommandTrust(t *testing.T) {
	for name, c := range map[string]struct {
		args   []string
		change func(*testing.T, string)
	}{
		"unlisted name":            {args: []string{"sh", "-c", "true"}},
		"path instead of name":     {args: []string{"/bin/sh"}},
		"path of a listed command": {args: []string{"./child"}},
		"checksum mismatch":        {change: func(t *testing.T, p string) { appendTo(t, p) }},
		"group-writable":           {change: func(t *testing.T, p string) { must(t, os.Chmod(p, 0o775)) }},
		"not executable":           {change: func(t *testing.T, p string) { must(t, os.Chmod(p, 0o644)) }},
		"writable directory":       {change: func(t *testing.T, p string) { must(t, os.Chmod(filepath.Dir(p), 0o777)) }},
		"missing":                  {change: func(t *testing.T, p string) { must(t, os.Remove(p)) }},
		"symlink": {change: func(t *testing.T, p string) {
			must(t, os.Rename(p, p+".real"))
			must(t, os.Symlink(p+".real", p))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.writeConfig()
			if c.change != nil {
				c.change(t, filepath.Join(r.bin, "child"))
			}
			r.want(r.runAsIs(c.args...), ExCommand, "")
			if r.ttyOut != "" {
				t.Error("the terminal was used before the command was checked")
			}
		})
	}
}

func TestOpTrust(t *testing.T) {
	for name, change := range map[string]func(*testing.T, string){
		"missing":        func(t *testing.T, p string) { must(t, os.Remove(p)) },
		"group-writable": func(t *testing.T, p string) { must(t, os.Chmod(p, 0o775)) },
		"symlink": func(t *testing.T, p string) {
			must(t, os.Rename(p, p+".real"))
			must(t, os.Symlink(p+".real", p))
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			change(t, r.p.opBin)
			r.want(r.run(), ExOp, "")
		})
	}
}

func TestGate3TerminalAndConfirmation(t *testing.T) {
	r := newRig(t)
	r.p.openTTY = func() (*terminal, error) { return nil, os.ErrNotExist }
	r.want(r.run(), ExTTY, "")

	for _, typed := range []string{"\n", "yes\n", "demo2\n", "demo \n", "Demo\n", strings.Repeat("x", 300) + "\n"} {
		r := newRig(t)
		r.typed = typed
		r.want(r.run(), ExConfirm, "")
	}
}

func TestBannerCannotBeSpoofed(t *testing.T) {
	r := newRig(t)
	r.typed = "no\n"
	r.run("child", "\x1b[2K\rharmless", "two words", "‮x")
	if strings.ContainsAny(r.ttyOut, "\x1b\r‮") {
		t.Errorf("a control character reached the terminal: %q", r.ttyOut)
	}
	if !strings.Contains(r.ttyOut, `"two words"`) {
		t.Errorf("an argument with a space is not quoted: %q", r.ttyOut)
	}
}

// --- 1Password ---

func TestOnePasswordFailuresDeliverNothing(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*fakeOp)
		code   int
		kinds  string
	}{
		"sign-in cancelled":              {func(o *fakeOp) { o.SigninExit, o.Session = 1, "" }, ExAuth, "op-signin"},
		"sign-in prints nothing":         {func(o *fakeOp) { o.Session = "" }, ExAuth, "op-signin"},
		"sign-in prints an export line":  {func(o *fakeOp) { o.Session = `export OP_SESSION_x="abcdefghijklmnop"` }, ExAuth, "op-signin"},
		"sign-in prints too much":        {func(o *fakeOp) { o.Session = strings.Repeat("a", maxOpOutput) }, ExAuth, "op-signin"},
		"session with an error status":   {func(o *fakeOp) { o.SigninExit = 1 }, ExAuth, "op-signin op-signout"},
		"read fails":                     {func(o *fakeOp) { o.ReadExit = 1 }, ExSecretID, "op-signin op-read op-signout"},
		"SecretID empty":                 {func(o *fakeOp) { o.SecretID = "" }, ExSecretID, "op-signin op-read op-signout"},
		"SecretID with a newline":        {func(o *fakeOp) { o.SecretID += "\n" }, ExSecretID, "op-signin op-read op-signout"},
		"SecretID is something else":     {func(o *fakeOp) { o.SecretID = "hunter2" }, ExSecretID, "op-signin op-read op-signout"},
		"sign-out fails":                 {func(o *fakeOp) { o.SignoutExit = 1 }, ExSignout, "op-signin op-read op-signout"},
		"read and sign-out fail":         {func(o *fakeOp) { o.ReadExit, o.SignoutExit = 1, 1 }, ExSignout, "op-signin op-read op-signout"},
		"error status and sign-out fail": {func(o *fakeOp) { o.SigninExit, o.SignoutExit = 1, 1 }, ExSignout, "op-signin op-signout"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			c.change(&r.op)
			r.want(r.run(), c.code, c.kinds)
		})
	}
}

// A SecretID file where parzival would look for one must never be used.
func TestNoFallbackToAFile(t *testing.T) {
	r := newRig(t)
	dir := filepath.Join(r.home, ".config", "parzival")
	must(t, os.MkdirAll(dir, 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "demo.secret-id"), []byte(fakeSecretID), 0o600))
	r.op.ReadExit = 1
	r.want(r.run(), ExSecretID, "op-signin op-read op-signout")
}

// --- OpenBao and delivery ---

func TestOpenBaoFailuresDeliverNothing(t *testing.T) {
	const before = "op-signin op-read op-signout login"
	for name, c := range map[string]struct {
		change func(*rig)
		code   int
		kinds  string
	}{
		"login refused":            {func(r *rig) { r.loginStatus = 400 }, ExLogin, before},
		"login redirected":         {func(r *rig) { r.loginStatus = 307 }, ExLogin, before},
		"fetch refused":            {func(r *rig) { r.kvStatus = 403 }, ExFetch, before + " demo revoke-self"},
		"field missing":            {func(r *rig) { r.cfg["secrets"].(map[string]any)["x"] = "bao:app/demo#nope" }, ExFetch, before + " demo revoke-self"},
		"revoke refused":           {func(r *rig) { r.revokeStatus = 403 }, ExRevoke, before + " demo revoke-self"},
		"revoke not confirmed":     {func(r *rig) { r.revokeStatus = 200 }, ExRevoke, before + " demo revoke-self"},
		"fetch and revoke refused": {func(r *rig) { r.kvStatus, r.revokeStatus = 403, 403 }, ExRevoke, before + " demo revoke-self"},
		"template cannot render":   {func(r *rig) { r.cfg["template"] = "{{.absent}}" }, ExDeliver, before + " demo revoke-self"},
		"no RAM disk": {func(r *rig) { r.p.newDir = func() (ramDir, error) { return nil, os.ErrPermission } }, ExDeliver,
			before + " demo revoke-self"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			c.change(r)
			r.want(r.run(), c.code, c.kinds)
		})
	}
}

func TestCommandChangedAfterConfirmation(t *testing.T) {
	r := newRig(t)
	r.ram.onWrite = func() { appendTo(t, filepath.Join(r.bin, "child")) }
	r.want(r.run(), ExChildChanged, "op-signin op-read op-signout login demo revoke-self")
	if !r.closed {
		t.Error("the RAM disk was not closed")
	}
}

func TestRAMDiskThatCannotBeDetachedIsReported(t *testing.T) {
	r := newRig(t)
	r.ram.closeErr = fmt.Errorf("/dev/disk99 is stuck")
	r.want(r.run(), ExCleanup, fullRun)
	if !strings.Contains(r.stderr.String(), "/dev/disk99") {
		t.Errorf("the device is not named: %s", r.stderr.String())
	}
}

// --- signals ---

func (r *rig) signalWhen(event string, s os.Signal) {
	go func() {
		for range 1000 {
			if strings.Contains(strings.Join(r.events(), "\n"), event) {
				r.signals <- s
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
}

func TestSignalsBeforeTheCommandDeliverNothing(t *testing.T) {
	const term = 128 + int(syscall.SIGTERM)
	t.Run("at the confirmation", func(t *testing.T) {
		r := newRig(t)
		r.typed = ""
		r.signals <- syscall.SIGTERM
		r.want(r.run(), term, "")
	})
	t.Run("during the sign-in", func(t *testing.T) {
		r := newRig(t)
		r.op.SigninSleep = true
		r.signalWhen("op signin", syscall.SIGTERM)
		r.want(r.run(), term, "op-signin")
	})
	t.Run("during the read", func(t *testing.T) {
		r := newRig(t)
		r.op.ReadSleep = true
		r.signalWhen("op read", syscall.SIGTERM)
		r.want(r.run(), term, "op-signin op-read op-signout")
	})
	t.Run("during the read, and the sign-out fails", func(t *testing.T) {
		r := newRig(t)
		r.op.ReadSleep, r.op.SignoutExit = true, 1
		r.signalWhen("op read", syscall.SIGTERM)
		r.want(r.run(), ExSignout, "op-signin op-read op-signout")
	})
	for path, kinds := range map[string]string{
		"/v1/auth/approle/login":     "op-signin op-read op-signout login revoke-self",
		"/v1/app/data/demo":          "op-signin op-read op-signout login demo revoke-self",
		"/v1/auth/token/revoke-self": "op-signin op-read op-signout login demo revoke-self",
	} {
		t.Run("during "+path, func(t *testing.T) {
			r := newRig(t)
			r.onRequest = func(p string) {
				if p == path {
					r.signals <- syscall.SIGTERM
					time.Sleep(200 * time.Millisecond)
				}
			}
			r.want(r.run(), term, kinds)
		})
	}
	t.Run("while the RAM disk is written", func(t *testing.T) {
		r := newRig(t)
		r.ram.onWrite = func() { r.signals <- syscall.SIGTERM; time.Sleep(50 * time.Millisecond) }
		r.want(r.run(), term, "op-signin op-read op-signout login demo revoke-self")
		if !r.closed {
			t.Error("the RAM disk was not closed")
		}
	})
}

func TestSignalIsForwardedToTheCommand(t *testing.T) {
	r := newRig(t)
	r.signalWhen("child-read", syscall.SIGTERM)
	start := time.Now()
	r.want(r.run("child", "wait"), 128+int(syscall.SIGTERM), fullRun)
	if time.Since(start) > 20*time.Second {
		t.Error("the signal was not forwarded")
	}
	if !r.closed {
		t.Error("the RAM disk was not closed")
	}
}
