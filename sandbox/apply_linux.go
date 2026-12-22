//go:build linux

// Kernel enforcement layer of package sandbox: build a Landlock ruleset,
// attach path-beneath rules, set no_new_privs and restrict the process.
// Invariants and the kernel-tier rationale live in doc.go and abi.go.

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Landlock UAPI constants copied from include/uapi/linux/landlock.h. The
// syscall numbers themselves live in abi.go because the ABI probe needs them.
const (
	// landlockRulePathBeneath is LANDLOCK_RULE_PATH_BENEATH, the rule type
	// accepted by landlock_add_rule.
	landlockRulePathBeneath = 1
	// landlockRestrictSelfTSYNC applies the ruleset to every thread in the
	// calling thread group; requires Landlock ABI >= 8.
	landlockRestrictSelfTSYNC = 1 << 3
)

// prSetNoNewPrivs is PR_SET_NO_NEW_PRIVS; landlock_restrict_self requires it
// unless the caller holds CAP_SYS_ADMIN.
const prSetNoNewPrivs = 38

// oPath is O_PATH. It is spelled out here instead of using unix.O_PATH
// because x/sys exposes that constant only in some architecture files.
const oPath = 0x200000

// handledAccessFS is fixed by the design: reads and writes are both
// constrained, regardless of the caller.
const handledAccessFS = AccessReadFile | AccessReadDir | AccessExecute | AccessWriteFile

// rulesetAttr is the ABI 1 layout of struct landlock_ruleset_attr: only the
// 8-byte handled_access_fs field. Newer kernels accept this shorter struct
// and zero the remaining fields.
type rulesetAttr struct {
	handledAccessFS uint64
}

// pathBeneathAttr mirrors the 16-byte packed struct
// landlock_path_beneath_attr: allowed_access at offset 0, parent_fd at 8.
type pathBeneathAttr struct {
	allowedAccess uint64
	parentFD      int32
	_             uint32
}

// applyRuleset builds a Landlock ruleset for rules, sets PR_SET_NO_NEW_PRIVS
// and applies it in the requested mode.
//
// Rules whose path does not exist are skipped and returned in skipped; any
// other failure is fatal. Regular files have READ_DIR stripped because the
// kernel returns EINVAL for READ_DIR on a non-directory.
func applyRuleset(rules []Rule, mode Mode) (applied []Rule, skipped []string, err error) {
	if len(rules) == 0 {
		return nil, nil, ErrNoRules
	}
	switch mode {
	case ModeTSync, ModeReexec:
	default:
		return nil, nil, fmt.Errorf("sandbox: unknown mode %q", string(mode))
	}

	fd, err := newRuleset(uint64(handledAccessFS))
	if err != nil {
		return nil, nil, err
	}
	defer syscall.Close(fd)

	for _, rule := range MergeRules(rules) {
		rule = stripReadDirForNonDir(rule)
		if err := addRule(fd, rule); err != nil {
			if errors.Is(err, syscall.ENOENT) {
				skipped = append(skipped, rule.Path)
				continue
			}
			return nil, nil, err
		}
		applied = append(applied, rule)
	}

	if err := setNoNewPrivs(); err != nil {
		return nil, nil, err
	}
	if err := restrictSelf(fd, mode); err != nil {
		return nil, nil, err
	}
	return applied, skipped, nil
}

// newRuleset creates a ruleset with the ABI 1 8-byte struct layout. The size
// passed to landlock_create_ruleset is deliberately 8: using the newer
// 24-byte layout would make kernels with ABI < 6 return E2BIG.
func newRuleset(handled uint64) (int, error) {
	attr := rulesetAttr{handledAccessFS: handled}
	r1, _, errno := syscall.Syscall(syscallLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr)), 8, 0)
	if errno != 0 {
		if isUnsupportedErrno(errno) {
			return -1, fmt.Errorf("%w: landlock_create_ruleset: errno=%d", ErrUnsupported, int(errno))
		}
		return -1, fmt.Errorf("sandbox: landlock_create_ruleset: errno=%d: %w", int(errno), errno)
	}
	return int(r1), nil
}

// addRule adds one path-beneath rule to fd.
func addRule(fd int, rule Rule) error {
	pfd, err := syscall.Open(rule.Path, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) {
			return fmt.Errorf("sandbox: open %q: errno=%d: %w", rule.Path, int(errno), err)
		}
		return fmt.Errorf("sandbox: open %q: %w", rule.Path, err)
	}
	defer syscall.Close(pfd)

	attr := pathBeneathAttr{
		allowedAccess: uint64(rule.Access),
		parentFD:      int32(pfd),
	}
	_, _, errno := syscall.Syscall6(syscallLandlockAddRule, uintptr(fd), landlockRulePathBeneath, uintptr(unsafe.Pointer(&attr)), 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("sandbox: landlock_add_rule(%q): errno=%d: %w", rule.Path, int(errno), errno)
	}
	return nil
}

// stripReadDirForNonDir clears READ_DIR when the rule path is a regular file
// or other non-directory. A stat failure is ignored so a missing path still
// reaches addRule and gets skipped there.
func stripReadDirForNonDir(rule Rule) Rule {
	if fi, err := os.Stat(rule.Path); err == nil && !fi.IsDir() {
		rule.Access &^= AccessReadDir
	}
	return rule
}

// setNoNewPrivs sets PR_SET_NO_NEW_PRIVS on the calling thread.
func setNoNewPrivs() error {
	_, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0)
	if errno != 0 {
		return fmt.Errorf("sandbox: prctl(PR_SET_NO_NEW_PRIVS): errno=%d: %w", int(errno), errno)
	}
	return nil
}

// restrictSelf calls landlock_restrict_self with the flags for mode.
// ModeReexec passes flags 0 and constrains only the calling thread; the
// caller is responsible for re-executing so the new image inherits the
// domain on every thread. ModeTSync passes TSYNC, which needs ABI >= 8.
func restrictSelf(fd int, mode Mode) error {
	var flags uintptr
	switch mode {
	case ModeTSync:
		flags = landlockRestrictSelfTSYNC
	case ModeReexec:
		flags = 0
	default:
		return fmt.Errorf("sandbox: unknown mode %q", string(mode))
	}

	_, _, errno := syscall.Syscall(syscallLandlockRestrictSelf, uintptr(fd), flags, 0)
	if errno != 0 {
		if mode == ModeTSync {
			hint := ""
			if errno == syscall.EINVAL {
				hint = " (LANDLOCK_RESTRICT_SELF_TSYNC requires Landlock ABI >= 8)"
			}
			return fmt.Errorf("sandbox: landlock_restrict_self(TSYNC): errno=%d%s: %w", int(errno), hint, errno)
		}
		return fmt.Errorf("sandbox: landlock_restrict_self: errno=%d: %w", int(errno), errno)
	}
	return nil
}
