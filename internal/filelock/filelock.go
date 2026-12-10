// Package filelock serializes cooperating processes using persistent lock files.
package filelock

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

type ID struct {
	Device, Inode uint64
}

// Identity identifies a file independently of its path spelling or aliases.
func Identity(info os.FileInfo) ID {
	stat := info.Sys().(*syscall.Stat_t)
	return ID{uint64(stat.Dev), stat.Ino}
}

// With locks the files in filesystem identity order. Lock files must remain
// in place after use so subsequent callers contend on the same inodes.
func With(ctx context.Context, paths []string, fn func() error) error {
	type lockFile struct {
		*os.File
		id ID
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	locks := make([]lockFile, 0, len(paths))
	for _, path := range paths {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		locks = append(locks, lockFile{f, Identity(info)})
	}
	slices.SortFunc(locks, func(a, b lockFile) int {
		if a.id.Device != b.id.Device {
			return cmp.Compare(a.id.Device, b.id.Device)
		}
		return cmp.Compare(a.id.Inode, b.id.Inode)
	})
	for i := 1; i < len(locks); i++ {
		if locks[i].id == locks[i-1].id {
			return errors.New("paths use the same lock file")
		}
	}
	for _, lock := range locks {
		if err := acquire(ctx, lock.File); err != nil {
			return fmt.Errorf("locking %s: %w", lock.Name(), err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn()
}

func acquire(ctx context.Context, f *os.File) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(25 * time.Millisecond):
			}
		default:
			return err
		}
	}
}
