// Behavior tests for the policy package's output-limit keys (internal test
// package: it calls the unexported validate directly).
//
// The external policy_test package cannot reach validate (unexported), and the
// fail-closed semantic is exactly what this file pins — hence the internal test
// package. It does not import shellpolicy / pathguard, avoiding an import cycle
// with the package under test.
package policy

import "testing"

// TestPolicy_OutputLimits_Defaulted pins the factory defaults of the two
// output-limit keys.
func TestPolicy_OutputLimits_Defaulted(t *testing.T) {
	p := Default()
	if p.FS.MaxReadBytes != 1048576 {
		t.Errorf("FS.MaxReadBytes 默认值漂移: got %d, want 1048576", p.FS.MaxReadBytes)
	}
	if p.Shell.MaxOutputBytes != 1048576 {
		t.Errorf("Shell.MaxOutputBytes 默认值漂移: got %d, want 1048576", p.Shell.MaxOutputBytes)
	}
}

// TestPolicy_OutputLimits_MissingIsFailClosed pins that a missing limit key
// fails closed: without a limit, reads and command output degrade to
// "unbounded", reopening the path that blows up MCP responses.
func TestPolicy_OutputLimits_MissingIsFailClosed(t *testing.T) {
	p := Default()
	p.FS.MaxReadBytes = 0
	p.Shell.MaxOutputBytes = 0
	if err := p.validate(); err == nil {
		t.Fatal("两个上限键同时为 0 时 validate 必须报错")
	}
}
