// Factory defaults of policy.Default(): the shipped values, the hard-coded
// shellpolicy/pathguard constants they must match, and the shared deep
// comparison helper.
//
// Invariant: Default() is the fallback single source of truth and may never
// drift from the shellpolicy/pathguard constants.
package policy_test

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Daedalusys/daedalus-sdk/pathguard"
	"github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/Daedalusys/daedalus-sdk/shellpolicy"
)

// TestDefault_MatchesExistingConstants 是防双源漂移的钉子测试:
// Default() 必须与 internal/shellpolicy、internal/pathguard 的
// 既有硬编码常量逐项一致(16 命令 / 4 bin 目录 / 9 前缀 / 5 blocked /
// CLEAN_ENV / 30s / fs 3 目录 / 审计路径)。
func TestDefault_MatchesExistingConstants(t *testing.T) {
	d := policy.Default()

	if len(d.Shell.AllowedCommands) != 16 || len(d.Shell.AllowedPathPrefixes) != 9 || len(d.Shell.BlockedPaths) != 5 {
		t.Fatalf("数量不符现状: %d/%d/%d", len(d.Shell.AllowedCommands), len(d.Shell.AllowedPathPrefixes), len(d.Shell.BlockedPaths))
	}
	if len(shellpolicy.DefaultAllowCommands) != 16 {
		t.Fatalf("shellpolicy 默认集数量异常: %d", len(shellpolicy.DefaultAllowCommands))
	}
	assertPolicyEqual(t, d, policy.Default(), "self") // 结构比较器的自反冒烟

	for cmd := range shellpolicy.DefaultAllowCommands {
		if !slices.Contains(d.Shell.AllowedCommands, cmd) {
			t.Errorf("Default 缺命令 %q", cmd)
		}
	}
	for dir := range shellpolicy.AllowedBinDirs {
		if !slices.Contains(d.Shell.BinaryDirs, dir) {
			t.Errorf("Default 缺 bin 目录 %q", dir)
		}
	}
	if len(d.Shell.BinaryDirs) != len(shellpolicy.AllowedBinDirs) {
		t.Errorf("bin 目录数量漂移")
	}
	if !slices.Equal(d.Shell.AllowedPathPrefixes, shellpolicy.AllowedPathPrefixes) {
		t.Errorf("前缀漂移: %v vs %v", d.Shell.AllowedPathPrefixes, shellpolicy.AllowedPathPrefixes)
	}
	if !slices.Equal(d.Shell.BlockedPaths, shellpolicy.BlockedPaths) {
		t.Errorf("blocked 漂移: %v vs %v", d.Shell.BlockedPaths, shellpolicy.BlockedPaths)
	}
	if d.Shell.TimeoutMs != int64(shellpolicy.Timeout/time.Millisecond) {
		t.Errorf("超时漂移: %d vs %v", d.Shell.TimeoutMs, shellpolicy.Timeout)
	}
	if !slices.Equal(d.FS.AllowedDirs, pathguard.AllowedDirs) {
		t.Errorf("fs 目录漂移: %v vs %v", d.FS.AllowedDirs, pathguard.AllowedDirs)
	}
	if d.Audit.LogPath != shellpolicy.DefaultAuditPath {
		t.Errorf("审计路径漂移: %s vs %s", d.Audit.LogPath, shellpolicy.DefaultAuditPath)
	}
}

// assertPolicyEqual 深度比对两份策略的语义集合(列表按升序比较,
// 与书写顺序无关)。
func assertPolicyEqual(t *testing.T, got, want *policy.Policy, label string) {
	t.Helper()
	sorted := func(s []string) []string { out := slices.Clone(s); slices.Sort(out); return out }
	eqList := func(a, b []string) bool { return slices.Equal(sorted(a), sorted(b)) }

	if !eqList(got.Shell.AllowedCommands, want.Shell.AllowedCommands) {
		t.Errorf("%s: allowed_commands 漂移 %v vs %v", label, got.Shell.AllowedCommands, want.Shell.AllowedCommands)
	}
	if !eqList(got.Shell.BinaryDirs, want.Shell.BinaryDirs) {
		t.Errorf("%s: binary_dirs 漂移", label)
	}
	if !eqList(got.Shell.AllowedPathPrefixes, want.Shell.AllowedPathPrefixes) {
		t.Errorf("%s: allowed_path_prefixes 漂移", label)
	}
	if !eqList(got.Shell.BlockedPaths, want.Shell.BlockedPaths) {
		t.Errorf("%s: blocked_paths 漂移", label)
	}
	if !reflect.DeepEqual(got.Shell.CleanEnv, want.Shell.CleanEnv) {
		t.Errorf("%s: clean_env 漂移 %v vs %v", label, got.Shell.CleanEnv, want.Shell.CleanEnv)
	}
	if got.Shell.TimeoutMs != want.Shell.TimeoutMs {
		t.Errorf("%s: timeout_ms 漂移", label)
	}
	if !eqList(got.FS.AllowedDirs, want.FS.AllowedDirs) {
		t.Errorf("%s: fs.allowed_dirs 漂移", label)
	}
	if got.Audit.LogPath != want.Audit.LogPath {
		t.Errorf("%s: audit.log_path 漂移", label)
	}
	if !eqList(got.ObjectModel.EnabledKinds, want.ObjectModel.EnabledKinds) {
		t.Errorf("%s: objectmodel.enabled_kinds 漂移 %v vs %v", label, got.ObjectModel.EnabledKinds, want.ObjectModel.EnabledKinds)
	}
	if !eqList(got.Blueprints.OutputDirs, want.Blueprints.OutputDirs) {
		t.Errorf("%s: blueprints.output_dirs 漂移 %v vs %v", label, got.Blueprints.OutputDirs, want.Blueprints.OutputDirs)
	}
	if !eqList(got.Blueprints.PostCheckCommands, want.Blueprints.PostCheckCommands) {
		t.Errorf("%s: blueprints.post_check_commands 漂移 %v vs %v", label, got.Blueprints.PostCheckCommands, want.Blueprints.PostCheckCommands)
	}
	if !eqList(got.Blueprints.ReloadServices, want.Blueprints.ReloadServices) {
		t.Errorf("%s: blueprints.reload_services 漂移 %v vs %v", label, got.Blueprints.ReloadServices, want.Blueprints.ReloadServices)
	}
	if !eqList(got.Blueprints.SecretSources, want.Blueprints.SecretSources) {
		t.Errorf("%s: blueprints.secret_sources 漂移 %v vs %v", label, got.Blueprints.SecretSources, want.Blueprints.SecretSources)
	}
	if !eqList(got.DiskClean.AllowedWriteDirs, want.DiskClean.AllowedWriteDirs) {
		t.Errorf("%s: diskclean.allowed_write_dirs 漂移 %v vs %v", label, got.DiskClean.AllowedWriteDirs, want.DiskClean.AllowedWriteDirs)
	}
	if got.DiskClean.OldKernelDirPattern != want.DiskClean.OldKernelDirPattern {
		t.Errorf("%s: diskclean.old_kernel_dir_pattern 漂移 %q vs %q", label, got.DiskClean.OldKernelDirPattern, want.DiskClean.OldKernelDirPattern)
	}
	if got.Confirmation.TTLSeconds != want.Confirmation.TTLSeconds {
		t.Errorf("%s: confirmation.ttl_seconds 漂移 %d vs %d", label, got.Confirmation.TTLSeconds, want.Confirmation.TTLSeconds)
	}
	if got.Confirmation.MaxPendingTokens != want.Confirmation.MaxPendingTokens {
		t.Errorf("%s: confirmation.max_pending_tokens 漂移 %d vs %d", label, got.Confirmation.MaxPendingTokens, want.Confirmation.MaxPendingTokens)
	}
}

// TestPolicy_DefaultHasConfirmationSection 锁定 Default() 的 [confirmation]
// 段值:ttl_seconds 必须 = 900(与 confirmation.ConfirmTokenTTL 默认 15 分钟对齐),
// max_pending_tokens = 1000 是单进程未消费令牌上限的文档化基线。
func TestPolicy_DefaultHasConfirmationSection(t *testing.T) {
	d := policy.Default()
	if d.Confirmation.TTLSeconds != 900 {
		t.Errorf("Default().Confirmation.TTLSeconds = %d, want 900", d.Confirmation.TTLSeconds)
	}
	if d.Confirmation.MaxPendingTokens != 1000 {
		t.Errorf("Default().Confirmation.MaxPendingTokens = %d, want 1000", d.Confirmation.MaxPendingTokens)
	}
}

// TestPolicy_DefaultHasDiskCleanSection 锁定 Default() 的 [diskclean] 段值:
// allowed_write_dirs 至少含 /var/log/journal + /var/cache/dnf + /var/lib/systemd/coredump
// (issue #1 数据源三大类);old_kernel_dir_pattern 必须 = "/boot"。
func TestPolicy_DefaultHasDiskCleanSection(t *testing.T) {
	d := policy.Default()
	required := []string{"/var/log/journal", "/var/cache/dnf", "/var/lib/systemd/coredump"}
	for _, r := range required {
		if !slices.Contains(d.DiskClean.AllowedWriteDirs, r) {
			t.Errorf("Default().DiskClean.AllowedWriteDirs 缺必需路径 %q", r)
		}
	}
	if d.DiskClean.OldKernelDirPattern != "/boot" {
		t.Errorf("Default().DiskClean.OldKernelDirPattern = %q, want /boot", d.DiskClean.OldKernelDirPattern)
	}
}

// TestPolicy_DefaultHasAuditStateThresholds 锁定 Default() 的轮转阈值:
// audit.max_size_mb=256 / audit.retain_days=30 / state.max_size_mb=64。
func TestPolicy_DefaultHasAuditStateThresholds(t *testing.T) {
	d := policy.Default()
	if d.Audit.MaxSizeMB != 256 {
		t.Errorf("Default().Audit.MaxSizeMB = %d, want 256", d.Audit.MaxSizeMB)
	}
	if d.Audit.RetainDays != 30 {
		t.Errorf("Default().Audit.RetainDays = %d, want 30", d.Audit.RetainDays)
	}
	if d.State.MaxSizeMB != 64 {
		t.Errorf("Default().State.MaxSizeMB = %d, want 64", d.State.MaxSizeMB)
	}
}

// TestPolicy_DefaultEnabledKinds_IncludesFile 钉死 file kind 进入默认启用
// 白名单:file 的回滚点是 agent 内建的单文件 copy,不经宿主 provider,
// 但 kind 本身必须在 policy 网关放行,否则该 kind 的任何资源都被 fail-closed 拒。
func TestPolicy_DefaultEnabledKinds_IncludesFile(t *testing.T) {
	p := policy.Default()
	found := false
	for _, k := range p.ObjectModel.EnabledKinds {
		if k == "file" {
			found = true
		}
	}
	if !found {
		t.Fatalf("enabled_kinds 缺 file: %v", p.ObjectModel.EnabledKinds)
	}
}
