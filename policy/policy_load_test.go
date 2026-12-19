// policy.toml loading tests: field-by-field passthrough, corrupted/missing/
// unknown key rejection, explicit-path errors, the disabled sentinel, and the
// fail-closed LoadOrDefault contract.
//
// Invariant: every failure must name the offending key or sentinel, so callers
// can tell "missing" (ErrNotFound) from "disabled" (ErrDisabled).
package policy_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/policy"
)

// TestLoad_Happy 证明合法策略逐字段透传(而非偷偷回退 Default)。
func TestLoad_Happy(t *testing.T) {
	p, err := policy.Load(testdataPath(t, "valid.toml"))
	if err != nil {
		t.Fatalf("Load 合法策略失败: %v", err)
	}
	if !slices.Equal(p.Shell.AllowedCommands, []string{"echo", "date"}) {
		t.Errorf("allowed_commands = %v", p.Shell.AllowedCommands)
	}
	if !slices.Equal(p.Shell.BinaryDirs, []string{"/usr/bin", "/bin"}) {
		t.Errorf("binary_dirs = %v", p.Shell.BinaryDirs)
	}
	if !slices.Equal(p.Shell.AllowedPathPrefixes, []string{"/tmp"}) {
		t.Errorf("allowed_path_prefixes = %v", p.Shell.AllowedPathPrefixes)
	}
	if !slices.Equal(p.Shell.BlockedPaths, []string{"/root"}) {
		t.Errorf("blocked_paths = %v", p.Shell.BlockedPaths)
	}
	wantEnv := map[string]string{"PATH": "/usr/bin:/bin", "LANG": "C"}
	if !reflect.DeepEqual(p.Shell.CleanEnv, wantEnv) {
		t.Errorf("clean_env = %v, want %v", p.Shell.CleanEnv, wantEnv)
	}
	if p.Shell.TimeoutMs != 5000 {
		t.Errorf("timeout_ms = %d, want 5000", p.Shell.TimeoutMs)
	}
	if !slices.Equal(p.FS.AllowedDirs, []string{"/tmp"}) {
		t.Errorf("fs.allowed_dirs = %v", p.FS.AllowedDirs)
	}
	if p.Audit.LogPath != "/tmp/daedalus-policy-test-audit.jsonl" {
		t.Errorf("audit.log_path = %q", p.Audit.LogPath)
	}
	if !slices.Equal(p.ObjectModel.EnabledKinds, []string{"service", "package", "task", "container", "policy"}) {
		t.Errorf("objectmodel.enabled_kinds = %v", p.ObjectModel.EnabledKinds)
	}
	if !slices.Equal(p.Blueprints.OutputDirs, []string{"/tmp"}) {
		t.Errorf("blueprints.output_dirs = %v", p.Blueprints.OutputDirs)
	}
	if !slices.Equal(p.Blueprints.PostCheckCommands, []string{"nginx"}) {
		t.Errorf("blueprints.post_check_commands = %v", p.Blueprints.PostCheckCommands)
	}
	if !slices.Equal(p.Blueprints.ReloadServices, []string{"nginx"}) {
		t.Errorf("blueprints.reload_services = %v", p.Blueprints.ReloadServices)
	}
	if !slices.Equal(p.Blueprints.SecretSources, []string{"kwallet"}) {
		t.Errorf("blueprints.secret_sources = %v", p.Blueprints.SecretSources)
	}
}

// TestLoad_CorruptTOML 锁定损坏语法 → 报错(服务器据此拒绝启动)。
func TestLoad_CorruptTOML(t *testing.T) {
	_, err := policy.Load(testdataPath(t, "corrupt.toml"))
	if err == nil {
		t.Fatal("损坏 TOML 竟然 Load 成功")
	}
	if !strings.Contains(err.Error(), "TOML 损坏") {
		t.Errorf("错误消息未归类为 TOML 损坏: %v", err)
	}
}

// TestLoad_MissingFields 锁定缺字段 → 报错且逐项点名。
func TestLoad_MissingFields(t *testing.T) {
	_, err := policy.Load(testdataPath(t, "missing_field.toml"))
	if err == nil {
		t.Fatal("缺字段策略竟然 Load 成功")
	}
	for _, want := range []string{"shell.blocked_paths", "shell.clean_env", "shell.timeout_ms", "fs.allowed_dirs", "audit.log_path", "objectmodel.enabled_kinds"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("错误消息未点名缺失字段 %s: %v", want, err)
		}
	}
}

// TestLoad_UnknownKey 锁定未知键 → 拒绝(拼写错误不得静默通过)。
func TestLoad_UnknownKey(t *testing.T) {
	_, err := policy.Load(testdataPath(t, "unknown_key.toml"))
	if err == nil {
		t.Fatal("含未知键的策略竟然 Load 成功")
	}
	if !strings.Contains(err.Error(), "未知键") ||
		!strings.Contains(err.Error(), "shell.allowed_commandz") ||
		!strings.Contains(err.Error(), "fs.allowed_directorys") {
		t.Errorf("未知键报错形态漂移: %v", err)
	}
}

// TestLoad_ExplicitMissingFile 证明显式路径不存在如实报 IO 错误,
// 且**不是** ErrNotFound(显式指向不得被静默降级为 Default)。
func TestLoad_ExplicitMissingFile(t *testing.T) {
	_, err := policy.Load(filepath.Join(t.TempDir(), "nope.toml"))
	if err == nil {
		t.Fatal("不存在的路径竟然 Load 成功")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("应透出 fs 层 NotExist 错误: %v", err)
	}
	if errors.Is(err, policy.ErrNotFound) {
		t.Error("显式路径缺失不得归类为 ErrNotFound(否则会被回退逻辑吞掉)")
	}
}

// TestLoadOrDefault_MissingFailClosed 锁定缺失语义:三处候选全缺失 →
// 默认 fail-closed 报错(服务器拒绝启动);仅 DAEDALUS_POLICY_MODE=development
// 显式 opt-in 才回退 Default();而 Load("") 同场景返回 ErrNotFound 哨兵。
func TestLoadOrDefault_MissingFailClosed(t *testing.T) {
	if _, err := os.Stat(policy.ProductionPath); err == nil {
		t.Skipf("本机存在 %s,跳过缺失演练", policy.ProductionPath)
	}
	t.Setenv(policy.EnvPolicyPath, "")
	t.Chdir(t.TempDir()) // 空目录上溯不可能命中仓库回溯路径。

	if _, err := policy.Load(""); !errors.Is(err, policy.ErrNotFound) {
		t.Fatalf("Load 全缺失应返回 ErrNotFound, got %v", err)
	}
	if _, err := policy.LoadOrDefault(); !errors.Is(err, policy.ErrNotFound) {
		t.Fatalf("缺省语义应 fail-closed(包装 ErrNotFound), got %v", err)
	}
	t.Setenv(policy.EnvPolicyMode, policy.PolicyModeDevelopment)
	p, err := policy.LoadOrDefault()
	if err != nil {
		t.Fatalf("development opt-in 应回退 Default: %v", err)
	}
	assertPolicyEqual(t, p, policy.Default(), "LoadOrDefault vs Default()")
}

// TestPolicy_LoadDisabledSentinel:disabled 哨兵(首行 "# daedalus:disabled\n")
// 应被 Load 检测为 ErrDisabled,与"缺失"(ErrNotFound)/"损坏"严格区分。
// 调用方 fail-closed 拒启,且不经过 DAEDALUS_POLICY_MODE=development 的回退。
func TestPolicy_LoadDisabledSentinel(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.toml")
	body := "# daedalus:disabled\n# 此后的内容在 fail-closed 路径上不会被解析\nenabled_kinds = [\"service\"]\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := policy.Load(p)
	if err == nil {
		t.Fatal("disabled 哨兵应 fail-closed,got nil")
	}
	if !errors.Is(err, policy.ErrDisabled) {
		t.Errorf("err 应为 ErrDisabled,got %v", err)
	}
	// 重要:不与 ErrNotFound 混(否则 dev opt-in 路径会回退 Default(),破坏 kill switch 语义)
	if errors.Is(err, policy.ErrNotFound) {
		t.Errorf("ErrDisabled 不应被识别为 ErrNotFound,got %v", err)
	}
}

// TestPolicy_LoadDisabledSentinel_NotFirstLine:哨兵若在非首行(前面有注释/空行)
// 不应触发 ErrDisabled——只有首行严格匹配才生效。
// 防止"包装过的哨兵"绕过 kill switch 检测。
func TestPolicy_LoadDisabledSentinel_NotFirstLine(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.toml")
	body := "# 顶层注释\n# daedalus:disabled\nenabled_kinds = []\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := policy.Load(p)
	// 期望:不识别为 disabled(走 TOML 解析);enabled_kinds=[] 会触发 fail-closed 但
	// err 不是 ErrDisabled。
	if errors.Is(err, policy.ErrDisabled) {
		t.Errorf("非首行哨兵不应触发 ErrDisabled,got %v", err)
	}
}
