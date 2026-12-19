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

// TestLoad_Happy proves a valid policy passes through field by field (and does
// not secretly fall back to Default).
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

// TestLoad_CorruptTOML pins that damaged syntax → error (the server refuses to
// start on it).
func TestLoad_CorruptTOML(t *testing.T) {
	_, err := policy.Load(testdataPath(t, "corrupt.toml"))
	if err == nil {
		t.Fatal("损坏 TOML 竟然 Load 成功")
	}
	if !strings.Contains(err.Error(), "TOML 损坏") {
		t.Errorf("错误消息未归类为 TOML 损坏: %v", err)
	}
}

// TestLoad_MissingFields pins that a missing field → error naming each one.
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

// TestLoad_UnknownKey pins that an unknown key → rejected (a typo must not
// pass silently).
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

// TestLoad_ExplicitMissingFile proves a non-existent explicit path reports the
// IO error truthfully and is **not** ErrNotFound (an explicit pointer must not
// be silently degraded to Default).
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

// TestLoadOrDefault_MissingFailClosed pins the missing semantic: all three
// candidates absent → fail-closed error by default (the server refuses to
// start); only an explicit DAEDALUS_POLICY_MODE=development opt-in falls back
// to Default(); Load("") in the same scenario returns the ErrNotFound sentinel.
func TestLoadOrDefault_MissingFailClosed(t *testing.T) {
	if _, err := os.Stat(policy.ProductionPath); err == nil {
		t.Skipf("本机存在 %s,跳过缺失演练", policy.ProductionPath)
	}
	t.Setenv(policy.EnvPolicyPath, "")
	t.Chdir(t.TempDir()) // walking up from an empty directory cannot hit the repo backtrack paths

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

// TestPolicy_LoadDisabledSentinel: the disabled sentinel (first line
// "# daedalus:disabled\n") must be detected by Load as ErrDisabled, strictly
// distinct from "missing" (ErrNotFound) and "damaged".
// Callers refuse to start fail-closed, and it does not take the
// DAEDALUS_POLICY_MODE=development fallback.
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
	// Important: never conflated with ErrNotFound (otherwise the dev opt-in path
	// would fall back to Default() and break the kill switch semantics)
	if errors.Is(err, policy.ErrNotFound) {
		t.Errorf("ErrDisabled 不应被识别为 ErrNotFound,got %v", err)
	}
}

// TestPolicy_LoadDisabledSentinel_NotFirstLine: a sentinel on a non-first line
// (preceded by a comment or blank line) must not trigger ErrDisabled — only a
// strict first-line match counts.
// Prevents a "wrapped sentinel" from bypassing the kill switch detection.
func TestPolicy_LoadDisabledSentinel_NotFirstLine(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.toml")
	body := "# 顶层注释\n# daedalus:disabled\nenabled_kinds = []\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := policy.Load(p)
	// Expected: not recognized as disabled (TOML parsing runs); enabled_kinds=[]
	// triggers fail-closed, but err is not ErrDisabled.
	if errors.Is(err, policy.ErrDisabled) {
		t.Errorf("非首行哨兵不应触发 ErrDisabled,got %v", err)
	}
}
