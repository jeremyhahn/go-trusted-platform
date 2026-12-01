package daemon

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// maxUnixSocketPath is the longest name a Linux sun_path holds with its NUL.
const maxUnixSocketPath = 107

// chmodSocket sets the socket's mode after the bind; a package variable so
// tests can stub it.
var chmodSocket = os.Chmod

// listenUnixSocket binds a Unix socket and publishes it at path with mode.
// The socket is bound inside a private 0700 directory next to path, where
// no other user can reach it, set to mode there, and only then renamed to
// path, so it is never reachable at path with a wider mode. The process
// umask is not touched. A chmod failure closes the listener and returns
// *ErrUnixSocketMode; closing the returned listener unlinks path.
func listenUnixSocket(path string, mode os.FileMode) (net.Listener, error) {
	// Rename below has no sun_path limit, but clients dial path itself:
	// refuse a path no client could connect to before creating anything.
	if len(path) > maxUnixSocketPath {
		return nil, &ErrUnixSocketPathTooLong{Path: path, Len: len(path), Max: maxUnixSocketPath}
	}
	// A short name keeps the private path short; a path that still exceeds
	// sun_path binds through the directory's fd below.
	dir, err := os.MkdirTemp(filepath.Dir(path), ".s")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	tmp := filepath.Join(dir, "s")
	// The private name is longer than path's parent, so a path that fits
	// sun_path may not fit there: bind through the directory's fd instead,
	// a short name the kernel resolves into the same 0700 directory.
	// Rename has no such limit and still moves tmp to path.
	bind := tmp
	if len(tmp) > maxUnixSocketPath {
		d, err := os.Open(dir)
		if err != nil {
			return nil, err
		}
		defer func() { _ = d.Close() }()
		bind = "/proc/self/fd/" + strconv.Itoa(int(d.Fd())) + "/s"
	}
	ln, err := net.Listen("unix", bind)
	if err != nil {
		return nil, err
	}
	ul := ln.(*net.UnixListener)
	// The bound name moves to path; Close unlinks path, not tmp.
	ul.SetUnlinkOnClose(false)
	if err := chmodSocket(bind, mode); err != nil {
		_ = ul.Close()
		return nil, &ErrUnixSocketMode{Path: path, Cause: err}
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = ul.Close()
		return nil, err
	}
	return &publishedUnixListener{UnixListener: ul, path: path}, nil
}

// publishedUnixListener is a Unix listener renamed to path after the bind;
// Close closes it and unlinks path once.
type publishedUnixListener struct {
	*net.UnixListener
	path   string
	unlink sync.Once
}

// Close closes the listener, then removes the socket at path; a second Close
// does not remove a socket published at path since.
func (l *publishedUnixListener) Close() error {
	err := l.UnixListener.Close()
	l.unlink.Do(func() {
		if rmErr := os.Remove(l.path); rmErr != nil && !os.IsNotExist(rmErr) && err == nil {
			err = rmErr
		}
	})
	return err
}
