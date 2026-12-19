// Policy file discovery tests: env override, dev-mode walk-up fallback, and
// cross-repo layout hits.
//
// Invariant: a resolved dev-mode path must end with one of the
// policy.DevRelPaths candidates.
package policy_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/policy"
)

// TestResolvePath_EnvOverride proves DAEDALUS_POLICY_PATH is the highest
// priority injection point.
func TestResolvePath_EnvOverride(t *testing.T) {
	t.Setenv(policy.EnvPolicyPath, testdataPath(t, "valid.toml"))
	p, err := policy.Load("")
	if err != nil {
		t.Fatalf("env 注入加载失败: %v", err)
	}
	if !slices.Contains(p.Shell.AllowedCommands, "echo") {
		t.Errorf("未按 env 指向加载: %v", p.Shell.AllowedCommands)
	}
}

// TestResolvePath_DevFallback proves the development-time walk up from cwd
// hits a policy file in the candidate list (DevRelPaths) and that the parsed
// policy values agree item by item with Default() (zero drift between the
// single source of truth and the fallback).
func TestResolvePath_DevFallback(t *testing.T) {
	t.Setenv(policy.EnvPolicyPath, "")
	st, err := os.Stat(policy.ProductionPath)
	if err == nil && !st.IsDir() {
		t.Skipf("本机存在 %s,无法演练开发态回溯", policy.ProductionPath)
	}
	got, err := policy.ResolvePath()
	if err != nil {
		t.Fatalf("开发态回溯未命中: %v", err)
	}
	matched := false
	for _, rel := range policy.DevRelPaths {
		if strings.HasSuffix(filepath.ToSlash(got), rel) {
			matched = true
			break
		}
	}
	if !matched {
		t.Fatalf("回溯路径不在候选列表内: %s", got)
	}
	p, err := policy.Load(got)
	if err != nil {
		t.Fatalf("镜像 policy.toml 未通过自身校验: %v", err)
	}
	assertPolicyEqual(t, p, policy.Default(), "policy.toml vs Default()")
}

// TestResolvePath_CrossRepoLayout covers the scenarios where both DevRelPaths
// candidates hit (acceptance: the mono-repo and post-split layouts hit at least
// one):
//  1. CWD-level testdata wins: a Go test binary's CWD is the package directory,
//     so testdata/ hits at level 1 (effectively outranking the cross-repo
//     candidates);
//  2. walk-up cross-repo sibling hit: a nested subdirectory walks up to the
//     root containing daedalus-core/files/system/opt/daedalus/shared/policy.toml.
func TestResolvePath_CrossRepoLayout(t *testing.T) {
	t.Setenv(policy.EnvPolicyPath, "")
	st, err := os.Stat(policy.ProductionPath)
	if err == nil && !st.IsDir() {
		t.Skipf("本机存在 %s,无法演练开发态回溯", policy.ProductionPath)
	}
	// The production-consistent copy (testdata/policy.toml) is the fixture
	// content source for both layouts.
	src := testdataPath(t, "policy.toml")
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("CWD 级 testdata 优先命中", func(t *testing.T) {
		root := t.TempDir()
		td := filepath.Join(root, "testdata")
		if err := os.MkdirAll(td, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(td, "policy.toml"), data, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Chdir(root)
		got, err := policy.ResolvePath()
		if err != nil {
			t.Fatalf("CWD 级 testdata 未命中: %v", err)
		}
		want := filepath.Join(root, "testdata", "policy.toml")
		if filepath.Clean(got) != want {
			t.Errorf("应命中 CWD 级 testdata: got %s, want %s", got, want)
		}
	})

	t.Run("walk-up 跨仓平级命中", func(t *testing.T) {
		root := t.TempDir()
		prod := filepath.Join(root, "daedalus-core", "files", "system", "opt", "daedalus", "shared")
		if err := os.MkdirAll(prod, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(prod, "policy.toml"), data, 0o644); err != nil {
			t.Fatal(err)
		}
		// Nest into a deep subdirectory to verify the level-by-level walk (each
		// dir level × each candidate).
		nested := filepath.Join(root, "a", "b", "c")
		if err := os.MkdirAll(nested, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Chdir(nested)
		got, err := policy.ResolvePath()
		if err != nil {
			t.Fatalf("walk-up 跨仓候选未命中: %v", err)
		}
		want := filepath.Join(prod, "policy.toml")
		if filepath.Clean(got) != want {
			t.Errorf("应命中跨仓平级候选: got %s, want %s", got, want)
		}
	})
}
