//go:build linux

package privatejournal

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// OpenDirectory obtains a directory file descriptor without
// following the final component. Journal operations must use this descriptor,
// not re-resolve a pathname after the privacy check.
func OpenDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || strings.IndexByte(path, 0) >= 0 {
		return nil, errors.New("private journal directory must be a trusted absolute path")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	if err := VerifyDirectory(dir, path); err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

// VerifyDirectory catches permission/owner drift, symlink replacement
// and a different inode at the configured path. Parent components remain
// trusted administrator configuration, not untrusted request-controlled input.
func VerifyDirectory(dir *os.File, path string) error {
	if dir == nil {
		return errors.New("private journal directory handle missing")
	}
	actual, err := dir.Stat()
	if err != nil || !privateOwnerDirectory(actual) {
		return errors.New("private journal directory descriptor unsafe")
	}
	named, err := os.Lstat(path)
	if err != nil || !privateOwnerDirectory(named) ||
		!os.SameFile(actual, named) {
		return errors.New("private journal directory path changed or became unsafe")
	}
	return nil
}

func privateOwnerDirectory(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.IsDir() && info.Mode().Perm()&0077 == 0 &&
		stat.Uid == uint32(os.Geteuid())
}

func privateOwnerRecord(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 &&
		stat.Nlink == 1 && stat.Uid == uint32(os.Geteuid())
}

func safeJournalFilename(name string) bool {
	return name != "" && name != "." && name != ".." &&
		!strings.ContainsAny(name, "/\\") && strings.IndexByte(name, 0) < 0
}

// CreateRecord anchors O_EXCL to the already-verified directory
// descriptor. Existing files and uncertain fsyncs fail closed. No cleanup or
// automatic retry is attempted for a failed or interrupted record.
func CreateRecord(dir *os.File, configuredPath, name string, content []byte) error {
	if !safeJournalFilename(name) || len(content) == 0 {
		return errors.New("invalid private journal record")
	}
	if err := VerifyDirectory(dir, configuredPath); err != nil {
		return err
	}
	fd, err := syscall.Openat(int(dir.Fd()), name,
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	record := os.NewFile(uintptr(fd), name)
	n, writeErr := record.Write(content)
	if writeErr == nil && n != len(content) {
		writeErr = io.ErrShortWrite
	}
	if writeErr == nil {
		writeErr = record.Sync()
	}
	closeErr := record.Close()
	if writeErr != nil || closeErr != nil {
		return errors.New("private journal record durability uncertain")
	}
	if err := dir.Sync(); err != nil {
		return errors.New("private journal directory sync uncertain")
	}
	if err := VerifyDirectory(dir, configuredPath); err != nil {
		return errors.New("private journal directory changed during commit")
	}
	return nil
}

// ReadRecord uses openat(O_NOFOLLOW) and fstat on the opened
// file. This prevents a symlink swap between Lstat and path-based ReadFile.
// A hostile writer with access to the trusted directory still requires
// broader filesystem isolation and cryptographic tamper-evidence.
func ReadRecord(dir *os.File, configuredPath, name string, maxBytes int64) ([]byte, error) {
	return readRecord(dir, configuredPath, name, maxBytes, false)
}

// ReadDurableRecord also synchronizes the checked record descriptor. The
// caller must synchronize the directory before treating recovery as durable.
func ReadDurableRecord(dir *os.File, configuredPath, name string, maxBytes int64) ([]byte, error) {
	return readRecord(dir, configuredPath, name, maxBytes, true)
}

func readRecord(dir *os.File, configuredPath, name string, maxBytes int64, synchronize bool) ([]byte, error) {
	if !safeJournalFilename(name) || maxBytes < 1 {
		return nil, errors.New("invalid private journal read")
	}
	if err := VerifyDirectory(dir, configuredPath); err != nil {
		return nil, err
	}
	fd, err := syscall.Openat(int(dir.Fd()), name,
		syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	record := os.NewFile(uintptr(fd), name)
	defer record.Close()
	info, err := record.Stat()
	if err != nil || !privateOwnerRecord(info) || info.Size() < 2 || info.Size() > maxBytes {
		return nil, errors.New("private journal record file unsafe")
	}
	content, err := io.ReadAll(io.LimitReader(record, maxBytes+1))
	if err != nil || int64(len(content)) != info.Size() {
		return nil, errors.New("private journal record incomplete or changed")
	}
	after, err := record.Stat()
	if err != nil || !os.SameFile(info, after) || after.Size() != info.Size() ||
		!privateOwnerRecord(after) {
		return nil, errors.New("private journal record changed during read")
	}
	if synchronize {
		if err := record.Sync(); err != nil {
			return nil, errors.New("private journal record recovery sync uncertain")
		}
	}
	if err := VerifyDirectory(dir, configuredPath); err != nil {
		return nil, err
	}
	return content, nil
}
