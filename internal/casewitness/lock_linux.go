// Copyright 2026 Protocol-X. See LICENSE.
package casewitness

import (
	"os"

	"golang.org/x/sys/unix"
)

func dupDir(fd int) (int, error) {
	return unix.Openat(fd, ".", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
}

func lock(d *os.File) error {
	if unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return ErrWitness
	}
	return nil
}

func unlock(d *os.File) {
	_ = unix.Flock(int(d.Fd()), unix.LOCK_UN)
}
