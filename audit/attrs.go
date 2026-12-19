package audit

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// ErrAttrsUnsupported reports that the filesystem does not support append-only
// attributes (tmpfs, some container overlay filesystems). Callers must take
// the best-effort path there (rename allowed, window accepted) instead of
// treating this error as fatal.
var ErrAttrsUnsupported = errors.New("audit: append-only attribute not supported on this filesystem")

// fsAppendFL is the FS_APPEND_FL bit mask used by ext4/xfs and other Linux
// filesystems (linux/fs.h). x/sys/unix does not export the constant and the
// value is architecture independent, so the raw value is used here; the SDK
// depends on this bit to switch append-only during rotation. The kernel ABI is
// stable, so the change risk is low.
const fsAppendFL = 0x20

// AppendOnlyOps is the injectable abstraction over "chattr +a". The default
// implementation xattrOps drives the FS_IOC_* ioctls; tests inject a fake to
// run without root.
type AppendOnlyOps interface {
	// HasAppend reports whether FS_APPEND_FL is set on path. A filesystem that
	// turns out not to support the flag yields (false, ErrAttrsUnsupported).
	HasAppend(path string) (bool, error)
	// ClearAppend clears FS_APPEND_FL; insufficient permission yields an error
	// wrapping os.ErrPermission.
	ClearAppend(path string) error
	// SetAppend sets FS_APPEND_FL.
	SetAppend(path string) error
}

// xattrOps is the default implementation: it drives the kernel ioctls
// FS_IOC_GETFLAGS / FS_IOC_SETFLAGS through x/sys/unix instead of shelling out
// to chattr / lsattr.
type xattrOps struct{}

func (xattrOps) HasAppend(p string) (bool, error) {
	f, err := os.Open(p)
	if err != nil {
		return false, err
	}
	defer f.Close()
	flags, err := unix.IoctlGetInt(int(f.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil {
		// ENOTTY / EOPNOTSUPP / ENOSYS are how the kernel reports "not a
		// character device" or "not supported", i.e. the filesystem has no attrs.
		if errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
			return false, ErrAttrsUnsupported
		}
		return false, err
	}
	return flags&fsAppendFL != 0, nil
}

// openForAttrs opens the file with the write access the ioctl needs.
//
// O_APPEND is mandatory: the kernel's may_open hard-checks inodes carrying
// FS_APPEND_FL and answers EPERM (regardless of euid) when MAY_WRITE is
// requested without O_APPEND. Rotation manipulates the flag of a "+a" file,
// so dropping O_APPEND would make the "clear append-only" step fail forever.
func openForAttrs(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDWR|os.O_APPEND, 0)
}

// setFlags writes the inode flags back.
//
// FS_IOC_SETFLAGS requires the third ioctl argument to be a *pointer to int*;
// unix.IoctlSetInt passes the value directly (internally uintptr(value)), so
// the kernel dereferences that "address" and returns EFAULT/bad address.
// IoctlSetPointerInt is the only call that actually passes &v.
func setFlags(f *os.File, flags int) error {
	return unix.IoctlSetPointerInt(int(f.Fd()), unix.FS_IOC_SETFLAGS, flags)
}

func (xattrOps) ClearAppend(p string) error {
	f, err := openForAttrs(p)
	if err != nil {
		return err
	}
	defer f.Close()
	flags, err := unix.IoctlGetInt(int(f.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil {
		return err
	}
	return setFlags(f, flags&^fsAppendFL)
}

func (xattrOps) SetAppend(p string) error {
	f, err := openForAttrs(p)
	if err != nil {
		return err
	}
	defer f.Close()
	flags, err := unix.IoctlGetInt(int(f.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil {
		return err
	}
	return setFlags(f, flags|fsAppendFL)
}

// appendOnlyOps is the implementation currently in effect (a package-level
// singleton) and SetAppendOnlyOps replaces it. It is not concurrency safe and
// may only be called during start-up.
var appendOnlyOps AppendOnlyOps = xattrOps{}

// SetAppendOnlyOps injects a custom implementation (for tests); nil is not
// accepted.
func SetAppendOnlyOps(ops AppendOnlyOps) { appendOnlyOps = ops }

// CurrentAppendOnlyOps returns the implementation currently in effect.
func CurrentAppendOnlyOps() AppendOnlyOps { return appendOnlyOps }
