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

// TestDefault_MatchesExistingConstants is the pin test against two-source
// drift: Default() must agree item by item with the existing hard-coded
// constants of internal/shellpolicy and internal/pathguard (16 commands / 4
// bin dirs / 9 prefixes / 5 blocked / CLEAN_ENV / 30s / 3 fs dirs / audit
// path).
func TestDefault_MatchesExistingConstants(t *testing.T) {
	d := policy.Default()

	if len(d.Shell.AllowedCommands) != 16 || len(d.Shell.AllowedPathPrefixes) != 9 || len(d.Shell.BlockedPaths) != 5 {
		t.Fatalf("数量不符现状: %d/%d/%d", len(d.Shell.AllowedCommands), len(d.Shell.AllowedPathPrefixes), len(d.Shell.BlockedPaths))
	}
	if len(shellpolicy.DefaultAllowCommands) != 16 {
		t.Fatalf("shellpolicy 默认集数量异常: %d", len(shellpolicy.DefaultAllowCommands))
	}
	assertPolicyEqual(t, d, policy.Default(), "self") // reflexive smoke test of the struct comparator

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

// assertPolicyEqual deeply compares the semantic sets of two policies (lists
// compared ascending, independent of the written order).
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

// TestPolicy_DefaultHasConfirmationSection pins the [confirmation] section
// values of Default(): ttl_seconds must be 900 (aligned with the default 15
// minutes of confirmation.ConfirmTokenTTL), and max_pending_tokens = 1000 is
// the documented baseline for the per-process cap of unconsumed tokens.
func TestPolicy_DefaultHasConfirmationSection(t *testing.T) {
	d := policy.Default()
	if d.Confirmation.TTLSeconds != 900 {
		t.Errorf("Default().Confirmation.TTLSeconds = %d, want 900", d.Confirmation.TTLSeconds)
	}
	if d.Confirmation.MaxPendingTokens != 1000 {
		t.Errorf("Default().Confirmation.MaxPendingTokens = %d, want 1000", d.Confirmation.MaxPendingTokens)
	}
}

// TestPolicy_DefaultHasDiskCleanSection pins the [diskclean] section values of
// Default(): allowed_write_dirs must contain at least /var/log/journal +
// /var/cache/dnf + /var/lib/systemd/coredump (the three data-source families);
// old_kernel_dir_pattern must be "/boot".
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

// TestPolicy_DefaultHasAuditStateThresholds pins Default()'s rotation
// thresholds: audit.max_size_mb=256 / audit.retain_days=30 /
// state.max_size_mb=64.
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

// TestPolicy_DefaultEnabledKinds_IncludesFile pins that the file kind enters
// the default enable-list: file's rollback point is the agent's built-in
// single-file copy, not a host provider, but the kind itself must be let
// through by the policy gateway, otherwise every resource of that kind is
// rejected fail-closed.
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
