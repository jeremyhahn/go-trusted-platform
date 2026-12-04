package daemon

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/socktest"
)

// stubChmodSocket replaces chmodSocket for one test.
func stubChmodSocket(t *testing.T, fn func(string, os.FileMode) error) {
	t.Helper()
	orig := chmodSocket
	chmodSocket = fn
	t.Cleanup(func() { chmodSocket = orig })
}

func TestListenUnixSocket_CreatesTheSocketAtItsMode(t *testing.T) {
	sockDir := socktest.Dir(t)
	path := filepath.Join(sockDir, "d.sock")
	chmodded := false
	stubChmodSocket(t, func(p string, mode os.FileMode) error {
		chmodded = true
		// The socket must not be published at path before it holds mode.
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("socket path exists at chmod time (stat err %v), want not exist", err)
		}
		if p == path {
			t.Errorf("chmod on the published path %q, want a private path", p)
		}
		info, err := os.Stat(filepath.Dir(p))
		if err != nil {
			t.Errorf("stat chmod parent: %v", err)
		} else if perm := info.Mode().Perm(); perm != 0o700 {
			t.Errorf("chmod parent mode = %#o, want 0700", perm)
		}
		return os.Chmod(p, mode)
	})

	ln, err := listenUnixSocket(path, 0o600)
	if err != nil {
		t.Fatalf("listenUnixSocket: %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = ln.Close()
		}
	})
	if !chmodded {
		t.Fatal("chmodSocket not called")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket mode = %#o, want 0600", perm)
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.Close()
	entries, err := os.ReadDir(sockDir)
	if err != nil {
		t.Fatalf("read socket dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "d.sock" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("socket dir holds %v, want only d.sock", names)
	}

	closed = true
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("socket path after close: stat err %v, want not exist", err)
	}
}

// A path that fits sun_path (107 bytes plus the NUL) must still listen,
// although the private directory's name is longer than the path's parent.
func TestListenUnixSocket_PathNearTheSunPathLimit(t *testing.T) {
	const pathLen = 106
	base := socktest.Dir(t)
	pad := pathLen - len("/s") - len(base) - len("/")
	if pad < 1 {
		t.Skipf("socket base %q too long for a %d-byte path", base, pathLen)
	}
	parent := filepath.Join(base, strings.Repeat("p", pad))
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	path := filepath.Join(parent, "s")
	if len(path) != pathLen {
		t.Fatalf("path is %d bytes, want %d", len(path), pathLen)
	}

	ln, err := listenUnixSocket(path, 0o600)
	if err != nil {
		t.Fatalf("listenUnixSocket: %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = ln.Close()
		}
	})

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket mode = %#o, want 0600", perm)
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.Close()
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatalf("read socket dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "s" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("socket dir holds %v, want only s", names)
	}

	closed = true
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("socket path after close: stat err %v, want not exist", err)
	}
}

// A published path longer than sun_path would rename into place but no
// client could connect to it: listenUnixSocket refuses it before creating
// anything.
func TestListenUnixSocket_PathOverTheSunPathLimitIsRefused(t *testing.T) {
	const pathLen = 120
	base := socktest.Dir(t)
	pad := pathLen - len("/s") - len(base) - len("/")
	if pad < 1 {
		t.Skipf("socket base %q too long for a %d-byte path", base, pathLen)
	}
	parent := filepath.Join(base, strings.Repeat("p", pad))
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	path := filepath.Join(parent, "s")
	if len(path) != pathLen {
		t.Fatalf("path is %d bytes, want %d", len(path), pathLen)
	}

	ln, err := listenUnixSocket(path, 0o600)
	if ln != nil {
		_ = ln.Close()
		t.Fatalf("listenUnixSocket returned a listener for a %d-byte path", pathLen)
	}
	var tooLong *ErrUnixSocketPathTooLong
	if !errors.As(err, &tooLong) {
		t.Fatalf("listenUnixSocket error = %v, want *ErrUnixSocketPathTooLong", err)
	}
	if tooLong.Path != path || tooLong.Len != pathLen || tooLong.Max != maxUnixSocketPath {
		t.Fatalf("error = %+v, want Path %q Len %d Max %d", tooLong, path, pathLen, maxUnixSocketPath)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket path after refusal: lstat err %v, want not exist", err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatalf("read socket dir: %v", err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("socket dir holds %v, want nothing", names)
	}
}

// currentUmask reads the process umask; it sets and restores it at once.
func currentUmask() int {
	u := syscall.Umask(0o022)
	syscall.Umask(u)
	return u
}

func TestListenUnixSocket_LeavesTheProcessUmaskAlone(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })

	sockDir := socktest.Dir(t)
	other := t.TempDir()
	var seen []int
	stubChmodSocket(t, func(p string, mode os.FileMode) error {
		seen = append(seen, currentUmask())
		// Unrelated file creation during the call keeps its permissions.
		dir := filepath.Join(other, "during", "chmod")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Errorf("mkdir: %v", err)
		} else if info, err := os.Stat(dir); err != nil {
			t.Errorf("stat: %v", err)
		} else if perm := info.Mode().Perm(); perm != 0o755 {
			t.Errorf("dir created during chmod has mode %#o, want 0755", perm)
		}
		return os.Chmod(p, mode)
	})

	// A concurrent goroutine creates directories while sockets are bound:
	// none may pick up a socket-specific mask.
	stop := make(chan struct{})
	done := make(chan []string)
	go func() {
		var bad []string
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- bad
				return
			default:
			}
			dir := filepath.Join(other, "concurrent", strconv.Itoa(i))
			if err := os.MkdirAll(dir, 0o755); err != nil {
				bad = append(bad, err.Error())
				continue
			}
			if info, err := os.Stat(dir); err != nil {
				bad = append(bad, err.Error())
			} else if perm := info.Mode().Perm(); perm != 0o755 {
				bad = append(bad, dir+" "+strconv.FormatUint(uint64(perm), 8))
			}
		}
	}()

	path := filepath.Join(sockDir, "d.sock")
	for i := 0; i < 300; i++ {
		ln, err := listenUnixSocket(path, 0o660)
		if err != nil {
			close(stop)
			<-done
			t.Fatalf("listenUnixSocket: %v", err)
		}
		_ = ln.Close()
	}
	close(stop)
	if bad := <-done; len(bad) > 0 {
		t.Errorf("concurrent directory creation lost its mode: %v", bad[:min(len(bad), 5)])
	}

	for _, u := range seen {
		if u != 0o022 {
			t.Errorf("umask during chmod = %#o, want 0022", u)
			break
		}
	}
	if u := currentUmask(); u != 0o022 {
		t.Errorf("umask after listen = %#o, want 0022", u)
	}
}

func TestListenUnixSocket_ChmodFailureIsFatal(t *testing.T) {
	cause := errors.New("chmod refused")
	stubChmodSocket(t, func(string, os.FileMode) error { return cause })
	path := filepath.Join(socktest.Dir(t), "d.sock")

	ln, err := listenUnixSocket(path, 0o600)
	if ln != nil {
		_ = ln.Close()
		t.Fatal("listener returned on a chmod failure, want nil")
	}
	var modeErr *ErrUnixSocketMode
	if !errors.As(err, &modeErr) {
		t.Fatalf("err = %v, want *ErrUnixSocketMode", err)
	}
	if modeErr.Path != path || !errors.Is(err, cause) {
		t.Fatalf("err = %#v, want path %q wrapping the chmod error", modeErr, path)
	}
	if conn, dialErr := net.Dial("unix", path); dialErr == nil {
		_ = conn.Close()
		t.Fatal("a listener still accepts on the socket path")
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("socket path after chmod failure: stat err %v, want not exist", statErr)
	}
}
