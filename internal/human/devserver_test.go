//go:build (darwin || linux) && devserver

package human

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Integration test against a disposable `bao server -dev`: in memory, loopback
// only, on a random port, with a root token made for this run and synthetic
// values. It never contacts any other OpenBao.
//
//	BAO_BIN=/path/to/bao go test -tags devserver -run TestDevServer ./internal/human

type devServer struct {
	t          *testing.T
	addr, root string
}

func startDevServer(t *testing.T) *devServer {
	t.Helper()
	bin := os.Getenv("BAO_BIN")
	if bin == "" {
		t.Fatal("BAO_BIN is not set")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	host := l.Addr().String()
	l.Close()
	dir := t.TempDir()
	d := &devServer{t: t, addr: "http://" + host, root: fmt.Sprintf("dev-root-%d", time.Now().UnixNano())}
	cmd := exec.Command(bin, "server", "-dev", "-dev-no-store-token", "-dev-listen-address="+host, "-dev-root-token-id="+d.root)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir}
	cmd.Dir = dir
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	must(t, cmd.Start())
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for range 100 {
		if resp, err := http.Get(d.addr + "/v1/sys/health"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return d
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	cmd.Process.Kill()
	cmd.Wait()
	t.Fatalf("the dev server did not start:\n%s", out.String())
	return nil
}

func (d *devServer) call(method, path, body string) (int, map[string]any) {
	d.t.Helper()
	req, err := http.NewRequest(method, d.addr+"/v1/"+path, strings.NewReader(body))
	must(d.t, err)
	req.Header.Set("X-Vault-Token", d.root)
	resp, err := http.DefaultClient.Do(req)
	must(d.t, err)
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var m map[string]any
	json.Unmarshal(data, &m)
	return resp.StatusCode, m
}

func (d *devServer) must(method, path, body string) map[string]any {
	d.t.Helper()
	status, m := d.call(method, path, body)
	if status >= 300 {
		d.t.Fatalf("%s %s: HTTP %d %v", method, path, status, m)
	}
	data, _ := m["data"].(map[string]any)
	return data
}

// provision makes a KV secret, its one-path policy and its AppRole, with the
// role parameters of the approved design.
func (d *devServer) provision(policy string) (roleID, secretID string) {
	d.must("POST", "sys/mounts/app", `{"type":"kv","options":{"version":"2"}}`)
	for range 50 { // the mount upgrades to v2 in the background
		if s, _ := d.call("POST", "app/data/demo", `{"data":{"token":"`+fakeValue+`","user":"someone"}}`); s < 300 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	d.must("POST", "sys/auth/approle", `{"type":"approle"}`)
	body, _ := json.Marshal(map[string]string{"policy": policy})
	d.must("PUT", "sys/policies/acl/demo", string(body))
	d.must("POST", "auth/approle/role/demo", `{"token_policies":"demo","token_ttl":"5m","token_max_ttl":"5m","bind_secret_id":true}`)
	roleID = d.must("GET", "auth/approle/role/demo/role-id", "")["role_id"].(string)
	secretID = d.must("POST", "auth/approle/role/demo/secret-id", "{}")["secret_id"].(string)
	return
}

func (d *devServer) accessors() map[string]bool {
	out := map[string]bool{}
	for _, k := range d.must("LIST", "auth/token/accessors", "")["keys"].([]any) {
		out[k.(string)] = true
	}
	return out
}

const onePath = `path "app/data/demo" { capabilities = ["read"] }`

func devRig(t *testing.T, policy string) (*rig, *devServer) {
	d := startDevServer(t)
	r := newRig(t)
	roleID, secretID := d.provision(policy)
	r.cfg["openbao"] = map[string]any{"addr": d.addr, "role_id": roleID}
	r.op.SecretID = secretID
	return r, d
}

// watch puts a proxy in front of the dev server that records the run's token
// accessor at the login, and whether it still resolved as the revocation arrived.
func (d *devServer) watch(r *rig) (accessor *string, liveBeforeRevoke *bool) {
	accessor, liveBeforeRevoke = new(string), new(bool)
	target, err := url.Parse(d.addr)
	must(d.t, err)
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ModifyResponse = func(resp *http.Response) error {
		if !strings.HasSuffix(resp.Request.URL.Path, "/login") {
			return nil
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		var m struct{ Auth struct{ Accessor string } }
		json.Unmarshal(body, &m)
		*accessor = m.Auth.Accessor
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return nil
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/revoke-self") {
			*liveBeforeRevoke = d.resolves(*accessor)
			event(r.bin, "revoke-self")
		}
		proxy.ServeHTTP(w, req)
	}))
	d.t.Cleanup(srv.Close)
	r.cfg["openbao"].(map[string]any)["addr"] = srv.URL
	return
}

func (d *devServer) resolves(accessor string) bool {
	status, _ := d.call("POST", "auth/token/lookup-accessor", `{"accessor":"`+accessor+`"}`)
	return status == http.StatusOK
}

func TestDevServerSuccess(t *testing.T) {
	r, d := devRig(t, onePath)
	accessor, live := d.watch(r)
	if code := r.run(); code != 0 {
		t.Fatalf("exit %d: %s", code, r.stderr.String())
	}
	ev := strings.Join(r.events(), "\n")
	if !strings.Contains(ev, "child-read someone="+fakeValue) {
		t.Errorf("the command did not get the value:\n%s", ev)
	}
	if i, j := strings.Index(ev, "revoke-self"), strings.Index(ev, "child "); i < 0 || i > j {
		t.Errorf("the token was not revoked before the command started:\n%s", ev)
	}
	if *accessor == "" || !*live {
		t.Fatalf("the run's token was not seen alive (accessor %q)", *accessor)
	}
	if d.resolves(*accessor) {
		t.Error("the run's token still resolves")
	}
}

// Each failure must deliver nothing and, where a token was issued and could be
// revoked, leave none.
func TestDevServerFailures(t *testing.T) {
	for name, c := range map[string]struct {
		policy    string
		change    func(*rig, *devServer)
		code      int
		leftovers int
	}{
		"wrong SecretID":    {onePath, func(r *rig, _ *devServer) { r.op.SecretID = fakeSecretID }, ExLogin, 0},
		"revoked SecretID":  {onePath, func(r *rig, d *devServer) { d.must("DELETE", "auth/approle/role/demo", "") }, ExLogin, 0},
		"policy denies":     {`path "app/data/other" { capabilities = ["read"] }`, nil, ExFetch, 0},
		"secret is missing": {onePath, func(r *rig, d *devServer) { d.must("DELETE", "app/metadata/demo", "") }, ExFetch, 0},
		"field is missing":  {onePath, func(r *rig, _ *devServer) { r.cfg["secrets"] = map[string]any{"token": "bao:app/demo#nope"} }, ExFetch, 0},
		"sealed":            {onePath, func(r *rig, d *devServer) { d.must("PUT", "sys/seal", "") }, ExLogin, -1},
		// The token is left to its 5-minute TTL; what matters is no delivery.
		"token may not revoke itself": {onePath + ` path "auth/token/revoke-self" { capabilities = ["deny"] }`, nil, ExRevoke, 1},
	} {
		t.Run(name, func(t *testing.T) {
			r, d := devRig(t, c.policy)
			before := d.accessors()
			if c.change != nil {
				c.change(r, d)
			}
			if code := r.run(); code != c.code {
				t.Errorf("exit %d (%s), want %d: %s", code, exitName(code), c.code, r.stderr.String())
			}
			if strings.Contains(r.kinds(), "child") {
				t.Error("the command ran")
			}
			if _, err := os.Stat(filepath.Join(r.ram.path, "tool/credential")); err == nil {
				t.Error("a credential file was left")
			}
			if c.leftovers < 0 {
				return
			}
			left := 0
			for a := range d.accessors() {
				if !before[a] {
					left++
				}
			}
			if left != c.leftovers {
				t.Errorf("%d tokens left, want %d", left, c.leftovers)
			}
		})
	}
}
