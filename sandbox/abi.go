// Landlock ABI probe, kernel-tier selection and the hand-written syscall
// numbers the probe needs. Package invariants live in doc.go.

package sandbox

import (
	"fmt"
	"runtime"
	"syscall"
)

// Landlock syscall numbers. These are the asm-generic numbers from
// include/uapi/asm-generic/unistd.h; amd64 and arm64 share them, and that
// they match on arm64 is inferred, not run on arm64 hardware (design spec
// section 7 lists real arm64 behavior as an open item).
const (
	syscallLandlockCreateRuleset = 444
	syscallLandlockAddRule       = 445
	syscallLandlockRestrictSelf  = 446
)

// landlockCreateRulesetVersion is LANDLOCK_CREATE_RULESET_VERSION from
// include/uapi/linux/landlock.h: passing it as the flags argument makes
// landlock_create_ruleset report the supported ABI version instead of
// creating a ruleset.
const landlockCreateRulesetVersion = 1 << 0

// abiTSync is the first Landlock ABI that offers LANDLOCK_RESTRICT_SELF_TSYNC.
// Below it, applying a ruleset can only constrain the calling thread, so the
// package has to re-exec itself to constrain every thread.
const abiTSync = 8

// Mode selects how a rule set is applied to the process.
type Mode string

const (
	// ModeAuto lets the caller leave the choice to SelectMode: the ABI
	// decides between tsync and reexec.
	ModeAuto Mode = ""
	// ModeTSync applies the ruleset to every thread in one
	// landlock_restrict_self call (ABI >= 8 only).
	ModeTSync Mode = "tsync"
	// ModeReexec applies the ruleset on the calling thread and re-executes
	// the process so the new image inherits the constraint on all threads.
	ModeReexec Mode = "reexec"
)

// SelectMode picks the enforcement mode for a measured Landlock ABI.
// Any ABI below abiTSync, including zero or negative values, needs reexec.
func SelectMode(abi int) Mode {
	if abi >= abiTSync {
		return ModeTSync
	}
	return ModeReexec
}

// ABI returns the Landlock ABI version supported by the running kernel.
//
// A kernel without Landlock (ENOSYS or EOPNOTSUPP) wraps ErrUnsupported; any
// other errno is returned as a plain failure. Non-Linux hosts cannot have
// Landlock and report ErrUnsupported without issuing the Linux syscall.
func ABI() (int, error) {
	if runtime.GOOS != "linux" {
		return 0, fmt.Errorf("%w: GOOS=%s", ErrUnsupported, runtime.GOOS)
	}
	r1, _, errno := syscall.Syscall(syscallLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0, landlockProbeError(errno)
	}
	return int(r1), nil
}

// landlockProbeError classifies a landlock_create_ruleset errno. Keeping the
// errno number in the message is deliberate: it is the only evidence of
// which kernel refusal was hit.
func landlockProbeError(errno syscall.Errno) error {
	if isUnsupportedErrno(errno) {
		return fmt.Errorf("%w (errno=%d)", ErrUnsupported, errno)
	}
	return fmt.Errorf("sandbox: landlock_create_ruleset: %w", errno)
}

// isUnsupportedErrno reports whether errno means the kernel has no Landlock.
func isUnsupportedErrno(errno syscall.Errno) bool {
	return errno == syscall.ENOSYS || errno == syscall.EOPNOTSUPP
}
