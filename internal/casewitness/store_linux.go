// Copyright 2026 Protocol-X. See LICENSE.
package casewitness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

var errUnsafe = errors.New("unsafe local path, mode, owner or object type")

func privateDir(p string) (*os.File, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
		return nil, errUnsafe
	}
	fd, e := unix.Openat2(unix.AT_FDCWD, p, &unix.OpenHow{Flags: unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if e != nil {
		return nil, errUnsafe
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		unix.Close(fd)
		return nil, errUnsafe
	}
	return os.NewFile(uintptr(fd), "private"), nil
}

func bounded(r io.Reader, n int) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, int64(n)+1))
	if e != nil || len(b) > n || len(b) == 0 {
		return nil, errors.New("empty, unreadable or oversized input")
	}
	return b, nil
}

func readFile(dir *os.File, name string, max int) ([]byte, error) {
	fd, e := unix.Openat2(int(dir.Fd()), name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, errUnsafe
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode != unix.S_IFREG|0400 || st.Nlink != 1 || st.Size <= 0 || st.Size > int64(max) {
		return nil, errUnsafe
	}
	f, e := os.Open(fmt.Sprintf("/proc/self/fd/%d", fd))
	if e != nil {
		return nil, errUnsafe
	}
	defer f.Close()
	b, e := bounded(f, max)
	var after unix.Stat_t
	if e != nil || unix.Fstat(fd, &after) != nil || after.Ctim != st.Ctim || int64(len(b)) != st.Size {
		return nil, errUnsafe
	}
	return b, nil
}

func createOnce(dir *os.File, name string, b []byte, reuse bool) error {
	base := int(dir.Fd())
	fd, e := unix.Openat(base, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0400)
	if e != nil {
		return errors.New("unnamed staging unavailable")
	}
	f := os.NewFile(uintptr(fd), "staged")
	defer f.Close()
	if e = unix.Fchmod(fd, 0400); e != nil {
		return errors.New("staging mode refused")
	}
	if _, e = f.Write(b); e != nil {
		return errors.New("staging failed")
	}
	if e = f.Sync(); e != nil {
		return errors.New("sync failed")
	}
	e = unix.Linkat(fd, "", base, name, unix.AT_EMPTY_PATH)
	if e != nil && !(reuse && e == unix.EEXIST) {
		return errors.New("write-once publication refused")
	}
	if dir.Sync() != nil {
		return errors.New("directory sync failed")
	}
	saved, e := readFile(dir, name, len(b))
	if e != nil || !bytes.Equal(saved, b) {
		return ErrInvalid
	}
	return nil
}

func SigningKey(dir string) (ed25519.PrivateKey, error) {
	f, e := privateDir(dir)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	seed, e := readFile(f, "signing.seed", ed25519.SeedSize)
	if e != nil || len(seed) != ed25519.SeedSize {
		return nil, errUnsafe
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}

func nonce() (string, error) {
	var n [32]byte
	if _, e := rand.Read(n[:]); e != nil {
		return "", e
	}
	return hexNonce(n[:]), nil
}

func hexNonce(b []byte) string { return fmt.Sprintf("%x", b) }
