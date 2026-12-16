//go:build darwin

package ephemeral

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// ramSectors is the RAM-disk size in 512-byte sectors. 16384 = 8 MiB, ample for
// a rendered credential file and far below any real cost.
const ramSectors = "16384"

// The system tools are named by absolute path, never looked up on PATH: each is
// handed the device or directory that is about to hold a secret.
const (
	hdiutilBin  = "/usr/bin/hdiutil"
	diskutilBin = "/usr/sbin/diskutil"
	newfsHFSBin = "/sbin/newfs_hfs"
)

// newDir implements New for macOS.
func newDir() (*Dir, error) { return NewNamed("", "parzival") }

// NewNamed creates a fresh, per-invocation RAM disk, mounts it (hidden from
// Finder) at a private 0700 mountpoint, and returns a teardown that unmounts and
// detaches it. $TMPDIR on macOS is APFS (persistent, Time Machine-visible), so a
// RAM disk is the only way to keep the rendered secret off durable storage.
//
// newfs_hfs + a nobrowse mount is used rather than `diskutil erasevolume`, which
// is markedly slower.
//
// It is New with the mountpoint's parent directory and the volume's name
// given by the caller: the mountpoint is <parent>/<name>-<random> and the volume
// label is name. parzival-human uses it so that its volumes can be told apart
// from every other one.
func NewNamed(parent, name string) (*Dir, error) {
	// The mountpoint lives on APFS but stays empty until the RAM disk is mounted
	// over it, and is empty again after unmount — no secret ever lands on APFS.
	mp, err := os.MkdirTemp(parent, name+"-")
	if err != nil {
		return nil, fmt.Errorf("ephemeral: create mountpoint: %w", err)
	}

	// Attach an unformatted RAM-backed block device (no root required).
	out, err := exec.Command(hdiutilBin, "attach", "-nomount", "ram://"+ramSectors).Output()
	if err != nil {
		os.Remove(mp)
		return nil, fmt.Errorf("ephemeral: hdiutil attach: %w", err)
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		os.Remove(mp)
		return nil, fmt.Errorf("ephemeral: hdiutil attach returned no device")
	}
	device := fields[0]

	detach := func() error {
		if teardownCommand(diskutilBin, "eject", device).Run() == nil {
			return nil
		}
		if err := teardownCommand(hdiutilBin, "detach", "-force", device).Run(); err != nil {
			return fmt.Errorf("ephemeral: RAM disk %s could not be detached: %w", device, err)
		}
		return nil
	}

	// Lay down a filesystem, then mount it hidden from Finder at our mountpoint.
	if err := exec.Command(newfsHFSBin, "-v", name, device).Run(); err != nil {
		detach()
		os.Remove(mp)
		return nil, fmt.Errorf("ephemeral: newfs_hfs: %w", err)
	}
	if err := exec.Command(diskutilBin, "mount", "-mountPoint", mp, "-mountOptions", "nobrowse", device).Run(); err != nil {
		detach()
		os.Remove(mp)
		return nil, fmt.Errorf("ephemeral: diskutil mount: %w", err)
	}

	// Restrict the volume root to the owner (files are 0600 regardless).
	os.Chmod(mp, 0o700)

	return &Dir{
		path: mp,
		teardown: func() error {
			err := detach()
			os.Remove(mp)
			return err
		},
	}, nil
}

// teardownCommand runs a tool in its own process group, so a second Ctrl-C at
// the terminal cannot kill the detach of a RAM disk half way.
func teardownCommand(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return c
}
