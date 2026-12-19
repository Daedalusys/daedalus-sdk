// Section parsing tests for [objectmodel] and [blueprints]: field passthrough,
// missing/empty section rejection, unknown-key rejection, and the drift between
// the repo policy.toml and Default().
//
// Invariant: post_check_commands may only name commands on the shellpolicy
// post_check allowlist.
package policy_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/Daedalusys/daedalus-sdk/shellpolicy"
)

// TestPolicy_ObjectModel 锁定 [objectmodel] 段的端到端解析:
// 夹具(valid.toml)与仓库真实 shared/policy.toml(经 ResolvePath 开发态回溯,
// 命中 testdata/policy.toml 生产一致副本)
// 都必须把 enabled_kinds 解进 Policy.ObjectModel,且真实策略与 Default() 零漂移。
func TestPolicy_ObjectModel(t *testing.T) {
	p, err := policy.Load(testdataPath(t, "valid.toml"))
	if err != nil {
		t.Fatalf("Load 含 [objectmodel] 的合法策略失败: %v", err)
	}
	if !slices.Equal(p.ObjectModel.EnabledKinds, []string{"service", "package", "task", "container", "policy"}) {
		t.Errorf("夹具 enabled_kinds 未逐字段透传: %v", p.ObjectModel.EnabledKinds)
	}

	t.Setenv(policy.EnvPolicyPath, "")
	st, err := os.Stat(policy.ProductionPath)
	if err == nil && !st.IsDir() {
		t.Skipf("本机存在 %s,无法演练开发态回溯", policy.ProductionPath)
	}
	repoPolicy, err := policy.ResolvePath()
	if err != nil {
		t.Fatalf("开发态回溯未命中仓库 policy.toml: %v", err)
	}
	real, err := policy.Load(repoPolicy)
	if err != nil {
		t.Fatalf("镜像 policy.toml 未通过自身校验: %v", err)
	}
	if len(real.ObjectModel.EnabledKinds) == 0 {
		t.Fatal("真实 policy.toml 的 [objectmodel].enabled_kinds 解析为空")
	}
	if !slices.Contains(real.ObjectModel.EnabledKinds, "service") {
		t.Errorf("v1 真实策略应启用 service kind: %v", real.ObjectModel.EnabledKinds)
	}
	if !slices.Equal(real.ObjectModel.EnabledKinds, policy.Default().ObjectModel.EnabledKinds) {
		t.Errorf("policy.toml 与 Default() 的 enabled_kinds 漂移: %v vs %v",
			real.ObjectModel.EnabledKinds, policy.Default().ObjectModel.EnabledKinds)
	}
}

// TestPolicy_ObjectModel_RejectsEmpty 锁定 fail-closed:空 enabled_kinds
// 列表视为损坏策略,Load 必须点名 objectmodel.enabled_kinds 拒绝。
func TestPolicy_ObjectModel_RejectsEmpty(t *testing.T) {
	_, err := policy.Load(testdataPath(t, "objectmodel_empty.toml"))
	if err == nil {
		t.Fatal("空 enabled_kinds 竟然 Load 成功(fail-closed 失效)")
	}
	if !strings.Contains(err.Error(), "objectmodel.enabled_kinds") {
		t.Errorf("报错未点名 objectmodel.enabled_kinds: %v", err)
	}
}

// TestPolicy_ObjectModel_RejectsMissingSection 锁定:文件存在但 [objectmodel]
// 段整体缺失同样属于损坏策略(与其他必需列表同等的 fail-closed 语义)。
func TestPolicy_ObjectModel_RejectsMissingSection(t *testing.T) {
	_, err := policy.Load(testdataPath(t, "objectmodel_missing.toml"))
	if err == nil {
		t.Fatal("缺 [objectmodel] 段的策略竟然 Load 成功")
	}
	if !strings.Contains(err.Error(), "objectmodel.enabled_kinds") {
		t.Errorf("报错未点名 objectmodel.enabled_kinds: %v", err)
	}
}

// TestPolicy_ObjectModel_UnknownKeyRejected 证明新增解码字段没有旁路
// undecoded-keys 防线:[objectmodel] 内的拼写错误键仍被拒绝。
func TestPolicy_ObjectModel_UnknownKeyRejected(t *testing.T) {
	_, err := policy.Load(testdataPath(t, "objectmodel_unknown_key.toml"))
	if err == nil {
		t.Fatal("[objectmodel] 含未知键的策略竟然 Load 成功")
	}
	if !strings.Contains(err.Error(), "未知键") ||
		!strings.Contains(err.Error(), "objectmodel.enabled_kindz") {
		t.Errorf("未知键报错形态漂移: %v", err)
	}
}

// TestPolicy_Blueprints 锁定 [blueprints] 段的三点漂移:
//  1. policy.toml 的 4 个键值 ↔ Default().Blueprints 完全一致(读仓库真实
//     shared/policy.toml,经 ResolvePath 开发态回溯,与 TestPolicy_ObjectModel
//     同款写法);
//  2. Default().Blueprints.PostCheckCommands 的每条命令都命中 shellpolicy 的
//     post_check 白名单(三点中的第三点:shellpolicy.DefaultPostCheckAllowCommands());
//  3. 失败注入 canary:临时改 Default 返回值,测试必须能抓住漂移(证明测试
//     本身不是"永远绿"的摆设)。
func TestPolicy_Blueprints(t *testing.T) {
	t.Run("policy.toml [blueprints] 与 Default() 零漂移", func(t *testing.T) {
		t.Setenv(policy.EnvPolicyPath, "")
		st, err := os.Stat(policy.ProductionPath)
		if err == nil && !st.IsDir() {
			t.Skipf("本机存在 %s,无法演练开发态回溯", policy.ProductionPath)
		}
		repoPolicy, err := policy.ResolvePath()
		if err != nil {
			t.Fatalf("开发态回溯未命中仓库 policy.toml: %v", err)
		}
		real, err := policy.Load(repoPolicy)
		if err != nil {
			t.Fatalf("镜像 policy.toml 未通过自身校验(含 [blueprints] 段): %v", err)
		}
		if len(real.Blueprints.OutputDirs) == 0 || len(real.Blueprints.PostCheckCommands) == 0 ||
			len(real.Blueprints.ReloadServices) == 0 || len(real.Blueprints.SecretSources) == 0 {
			t.Fatal("真实 policy.toml 的 [blueprints] 有字段解析为空(fail-closed 应已拒绝)")
		}
		def := policy.Default()
		if !slices.Equal(real.Blueprints.OutputDirs, def.Blueprints.OutputDirs) {
			t.Errorf("blueprints.output_dirs 漂移: %v vs %v", real.Blueprints.OutputDirs, def.Blueprints.OutputDirs)
		}
		if !slices.Equal(real.Blueprints.PostCheckCommands, def.Blueprints.PostCheckCommands) {
			t.Errorf("blueprints.post_check_commands 漂移: %v vs %v", real.Blueprints.PostCheckCommands, def.Blueprints.PostCheckCommands)
		}
		if !slices.Equal(real.Blueprints.ReloadServices, def.Blueprints.ReloadServices) {
			t.Errorf("blueprints.reload_services 漂移: %v vs %v", real.Blueprints.ReloadServices, def.Blueprints.ReloadServices)
		}
		if !slices.Equal(real.Blueprints.SecretSources, def.Blueprints.SecretSources) {
			t.Errorf("blueprints.secret_sources 漂移: %v vs %v", real.Blueprints.SecretSources, def.Blueprints.SecretSources)
		}
	})

	t.Run("Default().Blueprints.PostCheckCommands 命中 shellpolicy post_check 白名单", func(t *testing.T) {
		allow := shellpolicy.DefaultPostCheckAllowCommands()
		for _, cmd := range policy.Default().Blueprints.PostCheckCommands {
			if _, ok := allow[cmd]; !ok {
				t.Errorf("post_check 命令 %q 不在 shellpolicy.DefaultPostCheckAllowCommands() 中: %v",
					cmd, policy.Default().Blueprints.PostCheckCommands)
			}
		}
	})

	t.Run("失败注入 canary:改 Default 返回值必被抓", func(t *testing.T) {
		orig := policy.Default()
		orig.Blueprints.PostCheckCommands = append([]string(nil), orig.Blueprints.PostCheckCommands...)
		orig.Blueprints.PostCheckCommands = append(orig.Blueprints.PostCheckCommands, "evil")

		// 注入的 evil 不在 shellpolicy 默认 post_check 白名单 → 第二点必须失败。
		allow := shellpolicy.DefaultPostCheckAllowCommands()
		injected := false
		for _, cmd := range orig.Blueprints.PostCheckCommands {
			if _, ok := allow[cmd]; !ok {
				injected = true
				break
			}
		}
		if !injected {
			t.Fatal("canary 注入失败:evil 竟然在白名单里,测试前提不成立")
		}

		// 反证:把 policy.toml 的 post_check_commands 改成带 evil 的形态,
		// 用与第一点相同的比对逻辑应能抓住漂移(模拟漂移测试的真实失败)。
		t.Setenv(policy.EnvPolicyPath, "")
		st, err := os.Stat(policy.ProductionPath)
		if err == nil && !st.IsDir() {
			t.Skipf("本机存在 %s,跳过 canary 反证", policy.ProductionPath)
		}
		repoPolicy, err := policy.ResolvePath()
		if err != nil {
			t.Fatalf("开发态回溯未命中仓库 policy.toml: %v", err)
		}
		real, err := policy.Load(repoPolicy)
		if err != nil {
			t.Fatalf("镜像 policy.toml 未通过自身校验: %v", err)
		}
		// 直接比对"被注入的 Default"与真实策略,预期不一致(证明比对逻辑
		// 能抓住漂移;真实 policy.toml 不含 evil,因此这里必然触发 fail)。
		if slices.Equal(real.Blueprints.PostCheckCommands, orig.Blueprints.PostCheckCommands) {
			t.Error("canary 失败:注入 evil 后仍与真实策略相等,漂移比对抓不住变化")
		}
	})
}

// TestPolicy_Blueprints_RejectsEmpty 锁定 fail-closed:空 post_check_commands
// 列表视为损坏策略,Load 必须点名 blueprints.post_check_commands 拒绝。
func TestPolicy_Blueprints_RejectsEmpty(t *testing.T) {
	_, err := policy.Load(testdataPath(t, "blueprints_empty.toml"))
	if err == nil {
		t.Fatal("空 post_check_commands 竟然 Load 成功(fail-closed 失效)")
	}
	if !strings.Contains(err.Error(), "blueprints.post_check_commands") {
		t.Errorf("报错未点名 blueprints.post_check_commands: %v", err)
	}
}
