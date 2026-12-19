// Injection-seam tests for the policy package: they prove
// shellpolicy.WithPolicy / pathguard.WithAllowedDirs really change the
// validators' effective policy (including deep copy, nil defense and restore
// after the test).
// This is the external test package policy_test, so it can import the two
// injected packages without an import cycle.
package policy_test

import (
	"os"
	"slices"
	"testing"
	"time"

	"github.com/Daedalusys/daedalus-sdk/pathguard"
	"github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/Daedalusys/daedalus-sdk/shellpolicy"
)

// TestWithPolicy_InjectsAndRestores proves the injection seam really takes
// effect: shellpolicy's resolution functions follow the policy values after
// WithPolicy; the test restores them on exit.
func TestWithPolicy_InjectsAndRestores(t *testing.T) {
	t.Cleanup(func() {
		shellpolicy.WithPolicy(policy.Default()) // restore every package-level policy value
	})

	p, err := policy.Load(testdataPath(t, "valid.toml"))
	if err != nil {
		t.Fatal(err)
	}
	shellpolicy.WithPolicy(p)

	if got := shellpolicy.ResolveAllowCommands(""); len(got) != 2 {
		t.Errorf("注入后默认白名单大小 = %d, want 2: %v", len(got), got)
	}
	if !slices.Equal(shellpolicy.AllowedPathPrefixes, []string{"/tmp"}) {
		t.Errorf("前缀未注入: %v", shellpolicy.AllowedPathPrefixes)
	}
	if !slices.Equal(shellpolicy.BlockedPaths, []string{"/root"}) {
		t.Errorf("blocked 未注入: %v", shellpolicy.BlockedPaths)
	}
	wantCleanEnv := []string{"LANG=C", "PATH=/usr/bin:/bin"} // deterministic output with keys ascending
	if !slices.Equal(shellpolicy.CleanEnv, wantCleanEnv) {
		t.Errorf("clean_env 未注入: %v, want %v", shellpolicy.CleanEnv, wantCleanEnv)
	}
	if shellpolicy.Timeout != 5*time.Second {
		t.Errorf("timeout 未注入: %v", shellpolicy.Timeout)
	}
	if _, err := shellpolicy.ValidateCommand("echo", shellpolicy.ResolveAllowCommands("")); err != nil {
		t.Errorf("注入后的 echo 应通过命令校验: %v", err)
	}
	if _, err := shellpolicy.ValidateCommand("uname", shellpolicy.ResolveAllowCommands("")); err == nil {
		t.Error("注入后 uname 不再于策略白名单,应被拒")
	}
}

// TestWithPolicy_DeepCopiesAndNil proves the injection deep-copies (external
// mutations do not leak in) and that a nil policy is a harmless no-op.
func TestWithPolicy_DeepCopiesAndNil(t *testing.T) {
	origBlocked := slices.Clone(shellpolicy.BlockedPaths)
	origPrefixes := slices.Clone(shellpolicy.AllowedPathPrefixes)
	t.Cleanup(func() {
		shellpolicy.WithPolicy(policy.Default())
	})

	p := policy.Default()
	shellpolicy.WithPolicy(p)
	p.Shell.BlockedPaths[0] = "/mutated"
	p.Shell.AllowedPathPrefixes[0] = "/mutated"
	if !slices.Equal(shellpolicy.BlockedPaths, origBlocked) {
		t.Errorf("外部改动渗透了 BlockedPaths: %v", shellpolicy.BlockedPaths)
	}
	if !slices.Equal(shellpolicy.AllowedPathPrefixes, origPrefixes) {
		t.Errorf("外部改动渗透了 AllowedPathPrefixes: %v", shellpolicy.AllowedPathPrefixes)
	}

	shellpolicy.WithPolicy(nil) // no-op, changes no policy value
	if !slices.Equal(shellpolicy.BlockedPaths, origBlocked) {
		t.Errorf("nil 策略改动了 BlockedPaths: %v", shellpolicy.BlockedPaths)
	}
}

// TestWithAllowedDirs_InjectsAndDeepCopies proves the pathguard injection
// point works.
func TestWithAllowedDirs_InjectsAndDeepCopies(t *testing.T) {
	orig := slices.Clone(pathguard.AllowedDirs)
	t.Cleanup(func() { pathguard.WithAllowedDirs(orig) })

	dirs := []string{"/tmp"}
	pathguard.WithAllowedDirs(dirs)
	dirs[0] = "/mutated" // after the deep copy, external mutations must not leak in

	if !slices.Equal(pathguard.AllowedDirs, []string{"/tmp"}) {
		t.Fatalf("WithAllowedDirs 未生效或被渗透: %v", pathguard.AllowedDirs)
	}
	if _, err := pathguard.ValidatePath("/etc/passwd", false); err == nil {
		t.Error("注入 /tmp-only 后 /etc/passwd 应被拒")
	}
	base, err := os.MkdirTemp("/tmp", "daedalus-policy-guard-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if _, err := pathguard.ValidatePath(base, false); err != nil {
		t.Errorf("注入 /tmp-only 后 /tmp 路径应放行: %v", err)
	}
}
