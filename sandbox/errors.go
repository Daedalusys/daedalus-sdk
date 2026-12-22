// Error sentinels of package sandbox. Every failure a caller may want to
// branch on is one of these; the wrapping errors add context on top.

package sandbox

import "errors"

// ErrUnsupported marks a kernel or platform without Landlock. It is the
// fail-closed signal: the caller must refuse to start, never continue as if
// the process were sandboxed.
var ErrUnsupported = errors.New("sandbox: Landlock is not supported on this platform")

// ErrNoRules marks an empty rule set. An empty set would constrain nothing,
// so it is an error rather than a no-op.
var ErrNoRules = errors.New("sandbox: rule set is empty")

// ErrNotEnforced marks a case where no Landlock constraint is actually in
// effect in the current process, whatever the bookkeeping says.
var ErrNotEnforced = errors.New("sandbox: no Landlock constraint in effect")

// ErrInvalidRules, the fourth sentinel, lives in rules.go next to the parser
// that returns it.
