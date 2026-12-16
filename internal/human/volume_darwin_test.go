package human

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// These use real RAM disks, with synthetic content only.

func isMounted(t *testing.T, path string) bool {
	t.Helper()
	ms, err := staleVolumes()
	must(t, err)
	return slices.ContainsFunc(ms, func(m mounted) bool { return m.path == path })
}

func TestVolumeIsWipedAndDetached(t *testing.T) {
	v, err := newVolume()
	must(t, err)
	path := v.Path()
	defer v.Close()
	if filepath.Dir(path) != volumeParent || !isMounted(t, path) {
		t.Fatalf("%s is not a mounted volume of ours", path)
	}
	p, err := v.WriteFile("tool/credential", []byte(fakeValue))
	must(t, err)
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("credential file: %v %v", fi, err)
	}
	must(t, v.Close())
	if isMounted(t, path) {
		t.Error("the volume is still mounted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the mountpoint is still there: %v", err)
	}
	must(t, v.Close()) // idempotent
}

func TestCleanupDetachesOnlyVolumesNotInUse(t *testing.T) {
	if ms, err := staleVolumes(); err != nil || len(ms) > 0 {
		t.Skipf("volumes already present (%v, %v); not touching them", ms, err)
	}
	inUse, err := newVolume()
	must(t, err)
	defer inUse.Close()
	stale, err := newVolume()
	must(t, err)
	defer stale.Close()
	stale.(*volume).hold.Close() // as when the process holding it died

	if code := cleanup(); code != ExCleanup {
		t.Errorf("cleanup = %d, want %d while a volume is in use", code, ExCleanup)
	}
	if isMounted(t, stale.Path()) {
		t.Error("the stale volume was not detached")
	}
	if !isMounted(t, inUse.Path()) {
		t.Error("a volume in use was detached")
	}
}

func TestProductionPlatformIsFixed(t *testing.T) {
	saved := os.Environ()
	t.Cleanup(func() {
		os.Clearenv()
		for _, kv := range saved {
			k, v, _ := strings.Cut(kv, "=")
			os.Setenv(k, v)
		}
	})
	t.Setenv("PARZIVAL_CONFIG_HOME", "/evil")
	t.Setenv("HTTP_PROXY", "http://evil")
	p := production()
	if p.trust != (trust{owner: 0, top: "/"}) || p.configDir != "/usr/local/etc/parzival-human" || p.opBin != "/usr/local/bin/op" {
		t.Errorf("production platform: %+v", p)
	}
	if got := os.Environ(); len(got) != 1 || got[0] != "PATH=/usr/bin:/bin:/usr/sbin:/sbin" {
		t.Errorf("environment after production(): %q", got)
	}
	if !slices.Contains(p.environ, "PARZIVAL_CONFIG_HOME=/evil") {
		t.Error("gate 0 does not see the caller's environment")
	}
}

// The real system passes the real trust rule, and a user-owned file does not.
func TestRootTrustOnThisMac(t *testing.T) {
	root := trust{owner: 0, top: "/"}
	if err := root.checkExecutable("/bin/sh", ""); err != nil {
		t.Errorf("/bin/sh: %v", err)
	}
	self, err := exec.LookPath(os.Args[0])
	must(t, err)
	if root.checkFile(self) == nil {
		t.Errorf("%s is trusted", self)
	}
}
