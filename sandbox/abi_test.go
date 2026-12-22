package sandbox

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
)

// TestSelectMode_ByABI pins the ABI tier boundary: LANDLOCK_RESTRICT_SELF_TSYNC
// first exists in ABI 8, so every lower ABI must take the re-exec path.
func TestSelectMode_ByABI(t *testing.T) {
	cases := []struct {
		abi  int
		want Mode
	}{
		{abi: 1, want: ModeReexec},
		{abi: 6, want: ModeReexec},
		{abi: 7, want: ModeReexec},
		{abi: 8, want: ModeTSync},
		{abi: 11, want: ModeTSync},
		{abi: 0, want: ModeReexec},
	}

	for _, tc := range cases {
		if got := SelectMode(tc.abi); got != tc.want {
			t.Errorf("SelectMode(%d) = %q, want %q", tc.abi, got, tc.want)
		}
	}
}

// TestIsUnsupportedErrno checks the errno classification: a kernel without
// Landlock answers ENOSYS or EOPNOTSUPP, and nothing else means "unsupported".
// It also pins that the errno number survives into the error string, because
// the errno is the only evidence of which kernel refusal was hit.
func TestIsUnsupportedErrno(t *testing.T) {
	cases := []struct {
		errno syscall.Errno
		want  bool
	}{
		{errno: syscall.ENOSYS, want: true},
		{errno: syscall.EOPNOTSUPP, want: true},
		{errno: syscall.EACCES, want: false},
		{errno: syscall.EINVAL, want: false},
	}

	for _, tc := range cases {
		if got := isUnsupportedErrno(tc.errno); got != tc.want {
			t.Errorf("isUnsupportedErrno(%v) = %t, want %t", tc.errno, got, tc.want)
		}
	}

	err := landlockProbeError(syscall.ENOSYS)
	if !errors.Is(err, ErrUnsupported) {
		t.Errorf("landlockProbeError(ENOSYS) = %v, want ErrUnsupported", err)
	}
	if want := fmt.Sprintf("errno=%d", syscall.ENOSYS); !strings.Contains(err.Error(), want) {
		t.Errorf("landlockProbeError(ENOSYS) = %q, want it to contain %q", err.Error(), want)
	}
}

// TestABI_ProbeNeverReturnsOtherError checks the probe contract: it either
// reports the kernel ABI, or it fails with ErrUnsupported. A CI runner with or
// without Landlock must both pass.
func TestABI_ProbeNeverReturnsOtherError(t *testing.T) {
	abi, err := ABI()
	if err != nil {
		if !errors.Is(err, ErrUnsupported) {
			t.Fatalf("ABI() error = %v, want ErrUnsupported", err)
		}
		return
	}
	if abi <= 0 {
		t.Fatalf("ABI() = %d, want a positive ABI version", abi)
	}
	t.Logf("kernel Landlock ABI = %d", abi)
}

// TestErrorsAreDistinct checks that the four sentinels cannot be confused
// with each other: a caller matching on one must not catch another.
func TestErrorsAreDistinct(t *testing.T) {
	sentinels := []error{ErrUnsupported, ErrInvalidRules, ErrNoRules, ErrNotEnforced}

	for i := range sentinels {
		for j := range sentinels {
			if i == j {
				continue
			}
			if errors.Is(sentinels[i], sentinels[j]) {
				t.Errorf("sentinel %v matches sentinel %v", sentinels[i], sentinels[j])
			}
			if sentinels[i].Error() == sentinels[j].Error() {
				t.Errorf("sentinel %v and sentinel %v share one message", sentinels[i], sentinels[j])
			}
		}
	}
}
