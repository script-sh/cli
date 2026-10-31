package config

import (
	"os"

	"golang.org/x/sys/unix"
)

type Lock struct {
	file *os.File
}

func (d Dir) LockCredentials() (*Lock, error) {
	if err := d.ensure(); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(d.file("credentials.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX); err != nil {
		file.Close()
		return nil, err
	}
	return &Lock{file: file}, nil
}

func (l *Lock) Release() {
	_ = unix.Flock(int(l.file.Fd()), unix.LOCK_UN)
	_ = l.file.Close()
}
