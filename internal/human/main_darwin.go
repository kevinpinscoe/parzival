package human

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/kevinpinscoe/parzival/internal/ephemeral"
)

// The fixed locations. They are the same on every Mac; everything specific to
// one Mac is in the trusted config.
const (
	configDir = "/usr/local/etc/parzival-human"
	opBin     = "/usr/local/bin/op"
	// volumeParent and volumeName place and name the RAM disks, so that cleanup
	// recognises its own.
	volumeParent = "/private/tmp"
	volumeName   = "parzival-human"
)

const usage = `parzival-human releases a human-only credential to one trusted command, after a
fresh interactive 1Password sign-in. A human runs it at a real terminal.

usage: parzival-human exec <profile> -- <command> [args...]
       parzival-human cleanup    detach RAM disks a crashed run left behind
       parzival-human version

Profiles and the commands they may run are root-owned files in
/usr/local/etc/parzival-human/. There is no option, variable or other file that
changes a setting.
`

// Main runs the program and returns its exit status.
func Main(args []string, version string) int {
	switch {
	case len(args) == 1 && (args[0] == "version" || args[0] == "--version"):
		fmt.Println("parzival-human " + version)
		return 0
	case len(args) == 1 && (args[0] == "help" || args[0] == "--help" || args[0] == "-h"):
		fmt.Print(usage)
		return 0
	case len(args) == 1 && args[0] == "cleanup":
		return cleanup()
	case len(args) >= 4 && args[0] == "exec" && args[2] == "--":
		p := production()
		return p.exec(args[1], args[3:])
	}
	fmt.Fprint(os.Stderr, usage)
	return ExUsage
}

// production is the only platform a build of parzival-human can use. It also
// replaces this process's own environment, so nothing the libraries look up
// comes from the caller.
func production() *platform {
	environ := os.Environ()
	os.Clearenv()
	os.Setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")

	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	return &platform{
		environ:   environ,
		ruid:      os.Getuid(),
		euid:      os.Geteuid(),
		hostname:  os.Hostname,
		configDir: configDir,
		opBin:     opBin,
		trust:     trust{owner: 0, top: "/"},
		openTTY:   openControllingTTY,
		newDir:    newVolume,
		signals:   signals,
		stdin:     os.Stdin,
		stdout:    os.Stdout,
		stderr:    os.Stderr,
	}
}

// volume is a RAM disk held open while it is in use: an open directory makes an
// unforced eject fail, which is how cleanup leaves a running command's volume
// alone. The hold ends when this process does, however it ends.
type volume struct {
	*ephemeral.Dir
	hold *os.File
}

func newVolume() (ramDir, error) {
	d, err := ephemeral.NewNamed(volumeParent, volumeName)
	if err != nil {
		return nil, err
	}
	hold, err := os.Open(d.Path())
	if err != nil {
		d.Cleanup()
		return nil, err
	}
	return &volume{Dir: d, hold: hold}, nil
}

func (v *volume) Close() error {
	v.hold.Close()
	return v.Dir.Close()
}

// cleanup detaches RAM disks left by a run that was killed. It handles no
// credential and never forces: a volume that is in use is left alone.
func cleanup() int {
	mounts, err := staleVolumes()
	if err != nil {
		fmt.Fprintln(os.Stderr, "parzival-human: listing mounted volumes failed:", err)
		return ExCleanup
	}
	code := 0
	for _, m := range mounts {
		if err := exec.Command("/usr/sbin/diskutil", "eject", m.device).Run(); err != nil {
			fmt.Fprintf(os.Stderr, "parzival-human: %s (%s) is in use, or could not be detached; left alone\n", m.device, m.path)
			code = ExCleanup
			continue
		}
		os.Remove(m.path)
		fmt.Printf("parzival-human: detached %s (%s)\n", m.device, m.path)
	}
	if len(mounts) == 0 {
		fmt.Println("parzival-human: no RAM disk left behind")
	}
	return code
}

type mounted struct{ device, path string }

// staleVolumes lists this user's mounted volumes that carry our name.
func staleVolumes() ([]mounted, error) {
	n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil {
		return nil, err
	}
	buf := make([]unix.Statfs_t, n+8)
	if n, err = unix.Getfsstat(buf, unix.MNT_NOWAIT); err != nil {
		return nil, err
	}
	if n > len(buf) {
		return nil, errors.New("the mount table changed while it was read")
	}
	var out []mounted
	for _, st := range buf[:n] {
		m := mounted{device: cstr(st.Mntfromname[:]), path: cstr(st.Mntonname[:])}
		if filepath.Dir(m.path) == volumeParent && strings.HasPrefix(filepath.Base(m.path), volumeName+"-") &&
			strings.HasPrefix(m.device, "/dev/disk") && int(st.Owner) == os.Getuid() {
			out = append(out, m)
		}
	}
	return out, nil
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
