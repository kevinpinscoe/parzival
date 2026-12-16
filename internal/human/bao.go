//go:build darwin || linux

package human

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kevinpinscoe/parzival/internal/secret"
	"github.com/kevinpinscoe/parzival/internal/store"
)

const (
	baoTimeout  = 20 * time.Second
	maxBaoReply = 1 << 20
)

// An OpenBao token is checked before it is put in a header.
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{8,1000}$`)

// baoClient talks to the one pinned OpenBao instance. It is separate from
// store.OpenBao, which takes its settings from the environment and user files
// and never revokes its token.
type baoClient struct {
	cfg  openBaoConfig
	http *http.Client
}

func newBaoClient(cfg openBaoConfig) *baoClient {
	return &baoClient{cfg: cfg, http: &http.Client{
		Timeout: baoTimeout,
		Transport: &http.Transport{
			Proxy:             nil, // never a proxy from the environment
			DialContext:       (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			DisableKeepAlives: true,
		},
		// A redirect would take the token or the SecretID to another address.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// do sends one request and returns the status and body. The caller zeroes the
// body. An error never includes it.
func (b *baoClient) do(ctx context.Context, method, path string, token, body []byte) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.cfg.Addr+"/v1/"+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if token != nil {
		// net/http takes headers as strings, which cannot be zeroed. The token
		// is revoked before anything is delivered.
		req.Header.Set("X-Vault-Token", string(token))
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxBaoReply))
	if err != nil {
		secret.Zero(reply)
		return 0, nil, fmt.Errorf("reading the reply: %w", err)
	}
	return resp.StatusCode, reply, nil
}

// login exchanges the SecretID for a token, and zeroes the SecretID as soon as
// the request body has been built. The caller zeroes the token.
func (b *baoClient) login(secretID []byte) ([]byte, error) {
	// Both values are UUIDs, so neither needs JSON escaping.
	body := make([]byte, 0, 128)
	body = append(body, `{"role_id":"`+b.cfg.RoleID+`","secret_id":"`...)
	body = append(body, secretID...)
	body = append(body, `"}`...)
	defer secret.Zero(body)
	secret.Zero(secretID)

	status, reply, err := b.do(context.Background(), http.MethodPost, "auth/"+b.cfg.AppRoleMount+"/login", nil, body)
	defer secret.Zero(reply)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", status)
	}
	var decoded struct {
		Auth struct {
			ClientToken rawString `json:"client_token"`
		} `json:"auth"`
	}
	if json.Unmarshal(reply, &decoded) != nil || !tokenPattern.Match(decoded.Auth.ClientToken) {
		secret.Zero(decoded.Auth.ClientToken)
		return nil, errors.New("the reply holds no usable token")
	}
	return decoded.Auth.ClientToken, nil
}

// fetch reads every reference. Either all are returned or none is.
func (b *baoClient) fetch(ctx context.Context, token []byte, refs map[string]store.SecretRef) (_ map[string][]byte, err error) {
	byPath := map[string][]string{} // KV path -> secret names
	for name, ref := range refs {
		byPath[ref.Path] = append(byPath[ref.Path], name)
	}
	out := make(map[string][]byte, len(refs))
	defer func() {
		if err != nil {
			zeroAll(out)
		}
	}()
	for _, path := range slices.Sorted(maps.Keys(byPath)) {
		fields, err := b.readKV(ctx, token, path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for _, name := range byPath[path] {
			v, ok := fields[refs[name].Field]
			if !ok {
				return nil, fmt.Errorf("%s has no field %q", path, refs[name].Field)
			}
			var s string
			if json.Unmarshal(v, &s) == nil {
				out[name] = []byte(s)
			} else {
				out[name] = bytes.Clone(v)
			}
		}
		for _, v := range fields {
			secret.Zero(v)
		}
	}
	return out, nil
}

func (b *baoClient) readKV(ctx context.Context, token []byte, path string) (map[string]json.RawMessage, error) {
	mount, rest, _ := strings.Cut(path, "/")
	status, reply, err := b.do(ctx, http.MethodGet, mount+"/data/"+rest, token, nil)
	defer secret.Zero(reply)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", status)
	}
	var decoded struct {
		Data struct {
			Data map[string]json.RawMessage `json:"data"`
		} `json:"data"`
	}
	if json.Unmarshal(reply, &decoded) != nil {
		return nil, errors.New("the reply is not a KV v2 secret")
	}
	return decoded.Data.Data, nil
}

// revokeSelf revokes the run's token. Only HTTP 204 confirms it. It ignores
// signals already received.
func (b *baoClient) revokeSelf(token []byte) error {
	status, reply, err := b.do(context.Background(), http.MethodPost, "auth/token/revoke-self", token, nil)
	secret.Zero(reply)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return fmt.Errorf("HTTP %d", status)
	}
	return nil
}

// rawString is a JSON string kept as bytes, so it can be zeroed. It accepts only
// a string with no escapes, which a token never has.
type rawString []byte

func (r *rawString) UnmarshalJSON(b []byte) error {
	if len(b) < 2 || b[0] != '"' || bytes.IndexByte(b, '\\') >= 0 {
		return errors.New("not a plain string")
	}
	*r = bytes.Clone(b[1 : len(b)-1])
	return nil
}
