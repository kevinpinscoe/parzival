package human

import (
	"bytes"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// These run the program's sequence on a real controlling terminal, which the
// other tests replace with pipes.

func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	must(t, err)
	var name [128]byte
	for _, c := range []struct{ req, arg uintptr }{
		{unix.TIOCPTYGRANT, 0}, {unix.TIOCPTYUNLK, 0}, {unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))},
	} {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), c.req, c.arg); e != 0 {
			t.Fatal(e)
		}
	}
	s, err := os.OpenFile(cstr(name[:]), os.O_RDWR|syscall.O_NOCTTY, 0)
	must(t, err)
	t.Cleanup(func() { m.Close(); s.Close() })
	return m, s
}

// TestPTYInner is the process on the terminal. It does nothing in a normal run.
func TestPTYInner(t *testing.T) {
	mode := os.Getenv("PTY_INNER")
	if mode == "" {
		t.Skip("run by TestOnARealTerminal")
	}
	r := newRig(t)
	r.p.openTTY = openControllingTTY
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGINT)
	r.p.signals = signals
	r.op.SigninNoEcho = true
	r.op.SigninSleep = mode == "interrupt"
	before, err := unix.IoctlGetTermios(0, ioctlGetTermios)
	must(t, err)
	code := r.run()
	after, err := unix.IoctlGetTermios(0, ioctlGetTermios)
	must(t, err)
	if before.Lflag&unix.ECHO == 0 || after.Lflag != before.Lflag {
		t.Errorf("the terminal was left changed: lflag %x, was %x", after.Lflag, before.Lflag)
	}
	switch mode {
	case "complete":
		r.want(code, 0, fullRun)
	case "interrupt":
		r.want(code, 128+int(syscall.SIGINT), "op-signin")
	}
}

func TestOnARealTerminal(t *testing.T) {
	for _, mode := range []string{"complete", "interrupt"} {
		t.Run(mode, func(t *testing.T) {
			master, slave := openPTY(t)
			cmd := exec.Command(os.Args[0], "-test.run=^TestPTYInner$", "-test.v")
			cmd.Env = append(os.Environ(), "PTY_INNER="+mode)
			cmd.Stdin = slave
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			must(t, cmd.Start())
			timer := time.AfterFunc(40*time.Second, func() { cmd.Process.Kill() })
			defer timer.Stop()

			// What a person does: answer each prompt when it appears.
			screen := make(chan string, 1)
			go func() {
				var seen strings.Builder
				answers := []struct{ prompt, keys string }{{"to continue: ", "demo\n"}}
				if mode == "interrupt" {
					answers = append(answers, struct{ prompt, keys string }{"PASSWORD PROMPT", "\x03"})
				}
				buf := make([]byte, 4096)
				for {
					n, err := master.Read(buf)
					seen.Write(buf[:n])
					if len(answers) > 0 && strings.Contains(seen.String(), answers[0].prompt) {
						master.WriteString(answers[0].keys)
						answers = answers[1:]
					}
					if err != nil || (len(answers) == 0 && strings.Contains(seen.String(), "PASSWORD PROMPT")) {
						screen <- seen.String()
						return
					}
				}
			}()
			if err := cmd.Wait(); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if s := <-screen; !strings.Contains(s, "a synthetic credential") {
				t.Errorf("the banner is not on the terminal: %q", s)
			}
		})
	}
}
