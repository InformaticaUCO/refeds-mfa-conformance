//go:build unix && !solaris && !aix

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
)

// The tests start this binary again as the suite, because only another process proves the lock.
func TestMain(m *testing.M) {
	if os.Getenv("RUN_AS_SUITE") != "" {
		main()
	}
	os.Exit(m.Run())
}

type process struct {
	*exec.Cmd
	base string
	log  bytes.Buffer // to read once it has ended
	done chan struct{}
}

// configured writes a configuration with its own address, and returns its path and the address.
func configured(t *testing.T, dir, name string) (path, base string) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	base, path = "http://"+addr, filepath.Join(dir, name)
	idp := fakeidp.New(fakeidp.NewClock(time.Now()), base+"/saml/metadata", base+"/saml/acs")
	for p, s := range map[string]string{
		filepath.Join(dir, "idp.xml"): string(idp.Metadata()),
		path:                          fmt.Sprintf(`{"listen":%q,"base_url":%q,"idp_metadata":"idp.xml"}`, addr, base),
	} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return path, base
}

func launch(t *testing.T, path, base string, args ...string) *process {
	t.Helper()
	p := &process{Cmd: exec.CommandContext(t.Context(), os.Args[0], append([]string{"-config", path}, args...)...), base: base, done: make(chan struct{})}
	p.Env = append(os.Environ(), "RUN_AS_SUITE=1")
	p.Stderr = &p.log
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Wait(); close(p.done) }()
	t.Cleanup(func() { p.end(t, syscall.SIGKILL) })
	return p
}

func (p *process) end(t *testing.T, s syscall.Signal) int {
	t.Helper()
	_ = p.Process.Signal(s)
	return p.wait(t)
}

func (p *process) wait(t *testing.T) int {
	t.Helper()
	select {
	case <-p.done:
	case <-time.After(20 * time.Second):
		t.Fatal("the process does not end")
	}
	return p.ProcessState.ExitCode()
}

// serves says if it gets to listen, and not if it ends before.
func (p *process) serves(t *testing.T) bool {
	t.Helper()
	for range 400 {
		select {
		case <-p.done:
			return false
		case <-time.After(50 * time.Millisecond):
		}
		if resp, err := http.Get(p.base + "/api/reports"); err == nil {
			_ = resp.Body.Close()
			return true
		}
	}
	t.Fatal("it neither listens nor ends")
	return false
}

func TestOnlyOneProcessUsesTheRuns(t *testing.T) {
	dir := t.TempDir()
	pathA, baseA := configured(t, dir, "a.json")
	pathB, baseB := configured(t, dir, "b.json")

	a := launch(t, pathA, baseA)
	if !a.serves(t) {
		t.Fatal(a.log.String())
	}
	refused := func(when string) {
		t.Helper()
		b := launch(t, pathB, baseB)
		if b.serves(t) {
			t.Fatalf("%s: two processes use the same directory", when)
		}
		if code := b.wait(t); code != exitError || !strings.Contains(b.log.String(), filepath.Join(dir, "runs")) || !strings.Contains(b.log.String(), "stop it") {
			t.Errorf("%s: %d %s", when, code, b.log.String())
		}
	}
	refused("before the first report")
	resp, err := http.Post(baseA+"/api/reports", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	refused("with a report")

	m := launch(t, pathB, baseB, "-metadata")
	if code := m.wait(t); code != exitOK {
		t.Errorf("-metadata: %d %s", code, m.log.String())
	}

	if code := a.end(t, syscall.SIGTERM); code != exitOK {
		t.Errorf("%d %s", code, a.log.String())
	}
	b := launch(t, pathB, baseB)
	if !b.serves(t) {
		t.Fatalf("after a normal stop: %s", b.log.String())
	}
	b.end(t, syscall.SIGKILL)
	if a = launch(t, pathA, baseA); !a.serves(t) {
		t.Fatalf("after a kill: %s", a.log.String())
	}
}

func TestProcessesThatStartAtOnce(t *testing.T) {
	dir := t.TempDir()
	var configs [6][2]string
	for i := range configs {
		configs[i][0], configs[i][1] = configured(t, dir, fmt.Sprintf("%d.json", i))
	}
	var ps []*process
	for _, c := range configs {
		ps = append(ps, launch(t, c[0], c[1]))
	}
	n := 0
	for _, p := range ps {
		if p.serves(t) {
			n++
		} else if code := p.wait(t); code != exitError {
			t.Errorf("%d %s", code, p.log.String())
		}
	}
	if n != 1 {
		t.Errorf("%d processes use the same directory", n)
	}
}

// Another directory can lead to the same reports, as a link or a volume does.
func TestSharedRuns(t *testing.T) {
	one, two := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(one, "runs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(one, "runs"), filepath.Join(two, "runs")); err != nil {
		t.Fatal(err)
	}
	a := launchIn(t, one)
	if !a.serves(t) {
		t.Fatal(a.log.String())
	}
	if b := launchIn(t, two); b.serves(t) || b.wait(t) != exitError {
		t.Error("two processes use the same directory")
	}
}

func launchIn(t *testing.T, dir string) *process {
	t.Helper()
	path, base := configured(t, dir, "config.json")
	return launch(t, path, base)
}

// The lock adds no condition to start: neither a directory that is missing nor one that cannot be written or read.
func TestLockNeedsNoDirectory(t *testing.T) {
	for name, mode := range map[string]fs.FileMode{"missing": 0, "read-only": 0o500, "unreadable": 0o300} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			runs := filepath.Join(dir, "runs")
			if mode != 0 {
				if err := os.Mkdir(runs, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(runs, mode); err != nil {
					t.Fatal(err)
				}
			}
			p := launchIn(t, dir)
			if !p.serves(t) {
				t.Fatal(p.log.String())
			}
			if code := p.end(t, syscall.SIGTERM); code != exitOK {
				t.Errorf("%d %s", code, p.log.String())
			}
			if _, err := os.Stat(runs); mode == 0 && !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("it was made without a report: %v", err)
			}
		})
	}
}
