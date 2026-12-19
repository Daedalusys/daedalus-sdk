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

// TestResolvePath_EnvOverride 证明 DAEDALUS_POLICY_PATH 是最高优先级注入口。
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

// TestResolvePath_DevFallback 证明开发态自 cwd 逐级上溯命中候选列表
// (DevRelPaths)中的策略文件,且解析出的策略值与 Default() 逐项一致
// (单一事实源与兜底值零漂移)。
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

// TestResolvePath_CrossRepoLayout 覆盖 DevRelPaths 两个候选都命中的场景
// (验收:mono-repo 与 post-split 两种布局至少命中一个):
//  1. CWD 级 testdata 优先:Go test binary 的 CWD = 包目录,testdata/ 在
//     level 1 即命中(实际优先级高于跨仓候选);
//  2. walk-up 跨仓平级命中:嵌套子目录逐级上溯到含
//     daedalus-core/files/system/opt/daedalus/shared/policy.toml 的根。
func TestResolvePath_CrossRepoLayout(t *testing.T) {
	t.Setenv(policy.EnvPolicyPath, "")
	st, err := os.Stat(policy.ProductionPath)
	if err == nil && !st.IsDir() {
		t.Skipf("本机存在 %s,无法演练开发态回溯", policy.ProductionPath)
	}
	// 生产一致副本(testdata/policy.toml)作为两个布局的夹具内容来源。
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
		// 嵌套到深层子目录,验证逐级上溯(每层 dir × 每个候选)。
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
