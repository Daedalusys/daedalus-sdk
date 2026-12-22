// Enforcement marker and behavior-level self-check of package sandbox.
// The marker environment variables are SDK-internal protocol: consumers must
// not write them, because a marker alone is not trusted.

package sandbox

import (
	"errors"
	"os"
	"syscall"
)

const (
	// envApplied counts how many times a ruleset has been applied along this
	// process lineage.
	envApplied = "DAEDALUS_SANDBOX_APPLIED"
	// envProbe names the SDK-owned probe file used to check enforcement.
	envProbe = "DAEDALUS_SANDBOX_PROBE"
)

// Enforced reports whether the current process is actually constrained by
// Landlock right now.
//
// It is a behavioral check, not a trust decision on environment markers: a
// regular, owner-readable probe file owned by this uid must fail to open with
// EACCES. Only Landlock rejects a file DAC would allow. The probe path itself
// is never removed, since it came from the environment.
func Enforced() bool {
	probe := os.Getenv(envProbe)
	if probe == "" {
		return false
	}

	fi, err := os.Stat(probe)
	if err != nil {
		return false
	}
	if !fi.Mode().IsRegular() {
		return false
	}
	if fi.Mode().Perm()&0o400 == 0 {
		return false
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Getuid() {
		return false
	}

	f, err := os.Open(probe)
	if err == nil {
		f.Close()
		return false
	}
	return errors.Is(err, syscall.EACCES)
}

// createProbeFile creates the probe file used by Enforced. The file is
// created before the ruleset is applied because creating a new file after
// apply would need WRITE_FILE access on a path outside the rules.
func createProbeFile() (path string, cleanup func(), err error) {
	f, err := os.CreateTemp("", "daedalus-sandbox-probe-*")
	if err != nil {
		return "", nil, err
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", nil, err
	}
	return name, func() { _ = os.Remove(name) }, nil
}
