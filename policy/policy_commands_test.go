// ALLOWED_COMMANDS override tests: the env value replaces the policy allowlist
// instead of merging with it.
//
// Invariant: the returned set is always a copy; mutating it must not leak into
// the policy itself.
package policy_test

import (
	"testing"

	"github.com/Daedalusys/daedalus-sdk/policy"
)

// TestAllowedCommands_Replace 锁定 REPLACE 语义:env 非空时整体替换
// (逗号分隔、trim、丢空项),绝不与策略白名单取并集。
func TestAllowedCommands_Replace(t *testing.T) {
	p := policy.Default()

	got := policy.AllowedCommands(p, " df, ls ,")
	if len(got) != 2 {
		t.Fatalf("REPLACE 后集合大小 = %d, want 2(出现并集即为语义回归): %v", len(got), got)
	}
	if _, ok := got["df"]; !ok {
		t.Error("df 缺失")
	}
	if _, ok := got["ls"]; !ok {
		t.Error("ls 缺失")
	}
	if _, ok := got["cat"]; ok {
		t.Error("cat 仍在(并集回归)")
	}

	// env 全空项 → 空集合(fail-closed,与 ResolveAllowCommands 现状一致)。
	if got := policy.AllowedCommands(p, ", ,"); len(got) != 0 {
		t.Errorf("垃圾 env 应得空集合, got %v", got)
	}

	// env 空 → 策略白名单副本;改动副本不得渗透策略本体。
	got = policy.AllowedCommands(p, "")
	if len(got) != 16 {
		t.Fatalf("无 env 时应为策略 16 项, got %d", len(got))
	}
	delete(got, "df")
	got["injected"] = struct{}{}
	if again := policy.AllowedCommands(p, ""); len(again) != 16 {
		t.Error("副本改动渗透了策略本体")
	} else if _, ok := again["df"]; !ok {
		t.Error("副本改动导致 df 丢失")
	}
}

// TestAllocCommands_ReadsEnv 证明 AllocCommands = AllowedCommands ∘ env 读取。
func TestAllocCommands_ReadsEnv(t *testing.T) {
	t.Setenv(policy.EnvAllowCommands, "date")
	got := policy.AllocCommands(policy.Default())
	if len(got) != 1 {
		t.Fatalf("REPLACE 后大小 = %d, want 1: %v", len(got), got)
	}
	if _, ok := got["date"]; !ok {
		t.Error("date 缺失")
	}
}
