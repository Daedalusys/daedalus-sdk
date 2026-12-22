//go:build !linux

// Non-Linux stub of the kernel enforcement layer: Landlock is Linux-only, so
// applyRuleset fails closed with ErrUnsupported and the package still builds.

package sandbox

import (
	"fmt"
	"runtime"
)

func applyRuleset(rules []Rule, mode Mode) (applied []Rule, skipped []string, err error) {
	return nil, nil, fmt.Errorf("%w: GOOS=%s", ErrUnsupported, runtime.GOOS)
}
