// Shared fixtures for the policy package test suite.
//
// Behavior tests for internal/policy: policy.toml resolution priority,
// fail-closed validation, ALLOW_COMMANDS REPLACE semantics, item-by-item
// agreement between Default() and the existing hard-coded constants, and proof
// that the WithPolicy/WithAllowedDirs injection seams really take effect.
package policy_test

import (
	"path/filepath"
	"testing"
)

// testdataPath returns the absolute path of a test fixture.
func testdataPath(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}
