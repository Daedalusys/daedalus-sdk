// Development-time path backtracking tests for the policy package: they pin
// the contract "the backtrack hits regardless of the repo directory name".
//
// Root cause: running the control plane from a repo copy in development does
// not guarantee the copy directory is called daedalus-core (~/daedalus-e2e/core
// and the like are common), so a candidate that only accepts the daedalus-core/
// prefix misses everything → ErrNotFound → the control plane fails closed and
// refuses to run, and acceptance is forced to point DAEDALUS_POLICY_PATH by
// hand — which means "verifying the hand-pointed file, not the real production
// policy".
//
// The three cases pin respectively: the new candidate works (a renamed repo
// hits), a missing file still fails closed (no degradation to the built-in
// default), and the old candidate's priority is unchanged (backward
// compatibility).
package policy_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/policy"
)

// chdir switches the working directory and restores it when the test ends
// (including on panic/Fatal).
//
// It uses t.Cleanup instead of t.Chdir: cleanups run LIFO, and t.TempDir's
// removal callback is registered first while this restore is registered later,
// so the restore runs first and never tries to delete a directory from inside
// the directory being deleted.
func chdir(t *testing.T, dir string) {
	t.Helper()
	prev, err := os.Getwd()
	if err != nil {
		t.Fatalf("读取当前工作目录失败: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("切换到 %s 失败: %v", dir, err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(prev); err != nil {
			t.Fatalf("还原工作目录到 %s 失败: %v", prev, err)
		}
	})
}

// skipIfProductionPolicyPresent skips the backtracking drill on a real machine
// (where /opt/daedalus/shared/policy.toml is installed): the production path
// outranks the development-time backtrack, so the drill would be meaningless.
func skipIfProductionPolicyPresent(t *testing.T) {
	t.Helper()
	if st, err := os.Stat(policy.ProductionPath); err == nil && !st.IsDir() {
		t.Skipf("本机存在 %s,生产路径优先,无法演练开发态回溯", policy.ProductionPath)
	}
}

// writePolicyFixture writes the production-consistent fixture to dst (creating
// the parent directories) and returns dst.
func writePolicyFixture(t *testing.T, dst string) string {
	t.Helper()
	data, err := os.ReadFile(testdataPath(t, "policy.toml"))
	if err != nil {
		t.Fatalf("读取夹具失败: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatalf("建目录 %s 失败: %v", filepath.Dir(dst), err)
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatalf("写夹具 %s 失败: %v", dst, err)
	}
	return dst
}

// TestLoad_RenameIndependentRepoLayout is the main acceptance of this fix:
// after the repo copy directory is renamed (called whatever here), the
// development-time backtrack must still hit the repo's
// files/system/opt/daedalus/shared/policy.toml.
//
// Before the fix this case was necessarily red: the only candidates were
// daedalus-core/... and testdata/policy.toml, and walking up from
// whatever/sub to the root matched neither → ErrNotFound.
func TestLoad_RenameIndependentRepoLayout(t *testing.T) {
	skipIfProductionPolicyPresent(t)
	t.Setenv(policy.EnvPolicyPath, "")

	root := t.TempDir()
	// Deliberately not called daedalus-core: the minimal reproduction of the
	// root-cause scenario.
	repo := filepath.Join(root, "whatever")
	want := writePolicyFixture(t, filepath.Join(repo, "files", "system", "opt", "daedalus", "shared", "policy.toml"))

	// Start from a subdirectory inside the repo: the control plane's real
	// starting point is some subdirectory, not the repo root.
	sub := filepath.Join(repo, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("建子目录失败: %v", err)
	}
	chdir(t, sub)

	got, err := policy.ResolvePath()
	if err != nil {
		t.Fatalf("改名仓副本竟然回溯不到策略文件(病根未除): %v", err)
	}
	if filepath.Clean(got) != want {
		t.Errorf("命中路径不对: got %s, want %s", got, want)
	}

	p, err := policy.Load("")
	if err != nil {
		t.Fatalf("Load 改名仓副本失败: %v", err)
	}
	if len(p.Shell.AllowedCommands) == 0 {
		t.Error("解析出的策略为空,未真正加载仓内 policy.toml")
	}
}

// TestLoad_NoCandidateFailClosed pins fail-closed: when no candidate exists,
// Load must return the ErrNotFound sentinel and never silently swap in the
// built-in Default() (otherwise "the production policy was not verified" would
// masquerade as "it was verified").
func TestLoad_NoCandidateFailClosed(t *testing.T) {
	skipIfProductionPolicyPresent(t)
	t.Setenv(policy.EnvPolicyPath, "")

	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatalf("建空目录失败: %v", err)
	}
	chdir(t, empty)

	// The explicit-path injection is cleared, so the backtrack runs; even
	// testdata does not exist here.
	if _, err := policy.Load(""); !errors.Is(err, policy.ErrNotFound) {
		t.Fatalf("全缺失必须返回 ErrNotFound(fail-closed), got %v", err)
	}

	// The error text must give the remedy: the caller can supply
	// DAEDALUS_POLICY_PATH.
	_, err := policy.Load("")
	if err == nil || !strings.Contains(err.Error(), policy.EnvPolicyPath) {
		t.Errorf("ErrNotFound 文案未提示解法 %s: %v", policy.EnvPolicyPath, err)
	}
}

// TestLoad_LegacyCrossRepoCandidateStillWins pins backward compatibility: the
// old layout (repo copy still called daedalus-core) must keep hitting the old
// candidate, and it takes **priority over** the repo-name-independent new
// candidate — otherwise existing multi-repo workflows would silently switch
// source.
func TestLoad_LegacyCrossRepoCandidateStillWins(t *testing.T) {
	skipIfProductionPolicyPresent(t)
	t.Setenv(policy.EnvPolicyPath, "")

	root := t.TempDir()
	legacy := writePolicyFixture(t, filepath.Join(root, "daedalus-core", "files", "system", "opt", "daedalus", "shared", "policy.toml"))
	// Also place a new-candidate-shaped copy at the repo root: if the order were
	// reversed, the assertion below would hit it instead.
	writePolicyFixture(t, filepath.Join(root, "files", "system", "opt", "daedalus", "shared", "policy.toml"))

	chdir(t, root)

	got, err := policy.ResolvePath()
	if err != nil {
		t.Fatalf("老布局竟然回溯不到策略文件: %v", err)
	}
	if filepath.Clean(got) != legacy {
		t.Errorf("老候选优先级被新候选挤掉了: got %s, want %s", got, legacy)
	}
	if _, err := policy.Load(""); err != nil {
		t.Fatalf("Load 老布局失败: %v", err)
	}
}
