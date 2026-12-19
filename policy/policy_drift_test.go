// Three-point drift tests: the repo policy.toml must match policy.Default() for
// [confirmation]/[diskclean], [ownership], the audit/state rotation thresholds
// and the output limits.
//
// Invariant: a single-sided edit to policy.toml or Default() must fail here.
package policy_test

import (
	"os"
	"slices"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/policy"
)

// TestPolicy_Confirmation_DiskClean_DriftWithRealToml 是 confirmation + diskclean
// 段的镜像 policy.toml 三点漂移测试:解析仓库真实 policy.toml,与 Default()
// 逐字段一致。任何修改 policy.toml / Default() 单边的提交必须同步另一侧,
// 否则此测试 fail-closed。
func TestPolicy_Confirmation_DiskClean_DriftWithRealToml(t *testing.T) {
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
		t.Fatalf("镜像 policy.toml 未通过自身校验(含 [confirmation]/[diskclean] 段): %v", err)
	}
	def := policy.Default()
	if real.Confirmation.TTLSeconds != def.Confirmation.TTLSeconds {
		t.Errorf("confirmation.ttl_seconds 漂移: %d vs %d", real.Confirmation.TTLSeconds, def.Confirmation.TTLSeconds)
	}
	if real.Confirmation.MaxPendingTokens != def.Confirmation.MaxPendingTokens {
		t.Errorf("confirmation.max_pending_tokens 漂移: %d vs %d", real.Confirmation.MaxPendingTokens, def.Confirmation.MaxPendingTokens)
	}
	if !slices.Equal(real.DiskClean.AllowedWriteDirs, def.DiskClean.AllowedWriteDirs) {
		t.Errorf("diskclean.allowed_write_dirs 漂移: %v vs %v", real.DiskClean.AllowedWriteDirs, def.DiskClean.AllowedWriteDirs)
	}
	if real.DiskClean.OldKernelDirPattern != def.DiskClean.OldKernelDirPattern {
		t.Errorf("diskclean.old_kernel_dir_pattern 漂移: %q vs %q", real.DiskClean.OldKernelDirPattern, def.DiskClean.OldKernelDirPattern)
	}
}

// TestPolicy_Ownership_DriftWithRealToml 是 [ownership] 段的镜像 policy.toml
// 三点漂移测试:解析仓库真实 policy.toml,与 Default() 逐字段一致。
// 任何修改 policy.toml / Default() 单边的提交必须同步另一侧,否则此测试 fail-closed。
func TestPolicy_Ownership_DriftWithRealToml(t *testing.T) {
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
		t.Fatalf("镜像 policy.toml 未通过自身校验(含 [ownership] 段): %v", err)
	}
	if err := real.ValidateOwnership(); err != nil {
		t.Fatalf("镜像 policy.toml ValidateOwnership 失败: %v", err)
	}
	def := policy.Default()
	if real.Ownership.Default != def.Ownership.Default {
		t.Errorf("ownership.default 漂移: %q vs %q", real.Ownership.Default, def.Ownership.Default)
	}
	if real.Ownership.ByKind["service"] != def.Ownership.ByKind["service"] {
		t.Errorf("ownership.by_kind[service] 漂移: %q vs %q", real.Ownership.ByKind["service"], def.Ownership.ByKind["service"])
	}
}

// TestPolicy_AuditStateThresholds_DriftWithRealToml 是 audit/state 阈值的
// 镜像 policy.toml 三点漂移测试:仓库真实 policy.toml 必须与 Default() 一致。
func TestPolicy_AuditStateThresholds_DriftWithRealToml(t *testing.T) {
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
		t.Fatalf("镜像 policy.toml 未通过自身校验(含 audit/state 阈值): %v", err)
	}
	def := policy.Default()
	if real.Audit.MaxSizeMB != def.Audit.MaxSizeMB {
		t.Errorf("audit.max_size_mb 漂移: %d vs %d", real.Audit.MaxSizeMB, def.Audit.MaxSizeMB)
	}
	if real.Audit.RetainDays != def.Audit.RetainDays {
		t.Errorf("audit.retain_days 漂移: %d vs %d", real.Audit.RetainDays, def.Audit.RetainDays)
	}
	if real.State.MaxSizeMB != def.State.MaxSizeMB {
		t.Errorf("state.max_size_mb 漂移: %d vs %d", real.State.MaxSizeMB, def.State.MaxSizeMB)
	}
}

// TestPolicy_OutputLimits_DriftWithRealToml 是两个输出上限键的三点漂移测试:
// 仓库真实 policy.toml 必须与 Default() 逐项一致。任何修改 policy.toml /
// Default() 单边的提交必须同步另一侧,否则此测试 fail-closed。
func TestPolicy_OutputLimits_DriftWithRealToml(t *testing.T) {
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
		t.Fatalf("镜像 policy.toml 未通过自身校验(含输出上限键): %v", err)
	}
	def := policy.Default()
	if real.Shell.MaxOutputBytes != def.Shell.MaxOutputBytes {
		t.Errorf("shell.max_output_bytes 漂移: %d vs %d", real.Shell.MaxOutputBytes, def.Shell.MaxOutputBytes)
	}
	if real.FS.MaxReadBytes != def.FS.MaxReadBytes {
		t.Errorf("fs.max_read_bytes 漂移: %d vs %d", real.FS.MaxReadBytes, def.FS.MaxReadBytes)
	}
}
