//go:build darwin || linux

package human

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func sum(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func appendTo(t *testing.T, path string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	must(t, err)
	defer f.Close()
	_, err = f.WriteString("x")
	must(t, err)
}

func TestConfigValidation(t *testing.T) {
	set := func(path string, v any) func(map[string]any) {
		return func(m map[string]any) {
			keys := strings.Split(path, "/")
			for _, k := range keys[:len(keys)-1] {
				m = m[k].(map[string]any)
			}
			m[keys[len(keys)-1]] = v
		}
	}
	good := newRig(t)
	for name, change := range map[string]func(map[string]any){
		"unknown field":            set("as", "kevin"),
		"unknown nested field":     set("openbao/token", "x"),
		"root uid":                 set("uid", 0),
		"no host":                  set("host", ""),
		"relative home":            set("home", "home"),
		"unclean home":             set("home", "/a/../b"),
		"no credential name":       set("credential", " "),
		"https address":            set("openbao/addr", "https://127.0.0.1:8200"),
		"remote address":           set("openbao/addr", "http://10.0.0.1:8200"),
		"hostname address":         set("openbao/addr", "http://localhost:8200"),
		"address with a path":      set("openbao/addr", "http://127.0.0.1:8200/x"),
		"address with credentials": set("openbao/addr", "http://127.0.0.1:1@10.0.0.1:8200"),
		"no port":                  set("openbao/addr", "http://127.0.0.1"),
		"bad role":                 set("openbao/role_id", "admin"),
		"bad mount":                set("openbao/approle_mount", "../sys"),
		"SecretID ref by name":     set("onepassword/secret_id_ref", "op://Private/item/password"),
		"bad user UUID":            set("onepassword/user_uuid", "x"),
		"bad account":              set("onepassword/account", "--help"),
		"no secrets":               set("secrets", map[string]any{}),
		"op secret":                set("secrets/token", "op://a/b/c"),
		"traversing secret":        set("secrets/token", "bao:app/../sys#x"),
		"query in a secret":        set("secrets/token", "bao:app/demo?version=1#x"),
		"empty template":           set("template", ""),
		"escaping filename":        set("inject/filename", "../x"),
		"env is PATH":              set("inject/env", "PATH"),
		"env is DYLD":              set("inject/env", "DYLD_INSERT_LIBRARIES"),
		"env set twice":            set("env_dirs/CRED", "x"),
		"env dir escapes":          set("env_dirs/OTHER", "../x"),
		"file escapes":             set("files", map[string]any{"../x": ""}),
		"file is the credential":   set("files", map[string]any{"tool/credential": ""}),
		"no commands":              set("commands", map[string]any{}),
		"relative command":         set("commands/child/path", "child"),
		"no checksum":              set("commands/child/sha256", ""),
		"upper-case checksum":      set("commands/child/sha256", strings.Repeat("A", 64)),
		"profile of another name":  set("profile", "other"),
	} {
		t.Run(name, func(t *testing.T) {
			data, _ := json.Marshal(good.cfg)
			var m map[string]any
			must(t, json.Unmarshal(data, &m))
			change(m)
			r := newRig(t)
			r.cfg = m
			r.p.trust = trust{owner: uint32(os.Getuid()), top: r.root}
			r.want(r.run(), ExConfig, "")
		})
	}
	if _, err := parseConfig([]byte(`{} {}`)); err == nil {
		t.Error("data after the object was accepted")
	}
}

func TestBuffersAreZeroed(t *testing.T) {
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b := new(bytes.Buffer)
		b.ReadFrom(req.Body)
		got = b.Bytes()
		w.Write([]byte(`{"auth":{"client_token":"` + fakeToken + `"}}`))
	}))
	defer srv.Close()
	id := []byte(fakeSecretID)
	tok, err := newBaoClient(openBaoConfig{Addr: srv.URL, RoleID: "r", AppRoleMount: "approle"}).login(id)
	must(t, err)
	if string(tok) != fakeToken || !bytes.Contains(got, []byte(fakeSecretID)) {
		t.Fatal("the login did not carry the SecretID")
	}
	if !bytes.Equal(id, make([]byte, len(id))) {
		t.Error("login did not zero the SecretID")
	}

	m := map[string][]byte{"a": []byte("secret")}
	v := m["a"]
	zeroAll(m)
	if !bytes.Equal(v, make([]byte, len(v))) {
		t.Error("zeroAll did not zero the value")
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var leaked bool
	evil := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer evil.Close()
	srv := httptest.NewServer(http.RedirectHandler(evil.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	b := newBaoClient(openBaoConfig{Addr: srv.URL, AppRoleMount: "approle"})
	if _, err := b.login([]byte(fakeSecretID)); err == nil {
		t.Error("a redirected login succeeded")
	}
	if b.revokeSelf([]byte(fakeToken)) == nil {
		t.Error("a redirected revocation was confirmed")
	}
	if _, err := b.readKV(context.Background(), []byte(fakeToken), "app/demo"); err == nil || leaked {
		t.Error("a redirect was followed")
	}
}

func TestProxyVariablesAreIgnored(t *testing.T) {
	tr := newBaoClient(openBaoConfig{}).http.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Error("the transport can use a proxy")
	}
}

func TestEveryExitCodeHasOneName(t *testing.T) {
	seen := map[string]bool{}
	for code, name := range exitNames {
		if seen[name] || code == 0 || code >= 128 {
			t.Errorf("exit code %d (%s) is a duplicate or out of range", code, name)
		}
		seen[name] = true
	}
}

// The package must not be able to reach parzival's own configuration, and only
// production() may look at the environment.
func TestNoAmbientConfiguration(t *testing.T) {
	files, err := filepath.Glob("*.go")
	must(t, err)
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		must(t, err)
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			switch call := pkg.Name + "." + sel.Sel.Name; call {
			case "os.Getenv", "os.LookupEnv", "os.UserHomeDir", "os.UserConfigDir", "os.ExpandEnv", "exec.LookPath",
				"store.Resolve", "store.NewOpenBao", "store.NewOpenBaoFromEnv", "store.NewOnePassword", "profile.Load", "profile.Dir", "http.DefaultClient":
				t.Errorf("%s uses %s", name, call)
			case "os.Environ":
				if name != "main_darwin.go" {
					t.Errorf("%s uses %s", name, call)
				}
			}
			return true
		})
	}
	if checked < 8 {
		t.Errorf("only %d files were checked", checked)
	}
}

func TestCaptureRefusesLongOutput(t *testing.T) {
	if _, err := capture(exec.Command("/bin/sh", "-c", "head -c 5000 /dev/zero")); err == nil {
		t.Error("more output than the buffer holds was accepted")
	}
}
