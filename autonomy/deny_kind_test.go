// Kind-scoped high-risk lists: the deny list gains a kind dimension without
// narrowing the flat lists that already apply to every kind.
//
// Invariant: the kind-scoped list only adds hits; it never removes or narrows
// one.
package autonomy_test

import (
	"testing"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// TestDenyNamesByKindHitsOnlyItsKind pins that a kind-scoped name denies the
// target of that kind only: the same target under another kind (or an empty
// Kind) is not covered by it.
func TestDenyNamesByKindHitsOnlyItsKind(t *testing.T) {
	cfg := autonomy.Default()
	cfg.DenyNamesByKind = map[string][]string{"task": {"backup"}}

	target := mustScope(t, "systemd:user:enable:backup.timer")
	got := cfg.Classify(target, autonomy.Attributes{Kind: "task", Domain: "user", Known: true})
	if got.Tier != autonomy.TierHuman || got.Reason != autonomy.ReasonDeny {
		t.Fatalf("kind 维度名单命中后必须落第三档/deny: %+v", got)
	}

	for _, kind := range []string{"service", "container", ""} {
		got = cfg.Classify(target, autonomy.Attributes{Kind: kind, Domain: "user", Known: true})
		if got.Tier == autonomy.TierHuman {
			t.Errorf("kind 维度名单不得牵连 kind=%q 的同一目标: %+v", kind, got)
		}
		if got.Reason != autonomy.ReasonPreset || got.Tier != autonomy.TierConfirm {
			t.Errorf("kind=%q 应回落到出厂预设 confirm: %+v", kind, got)
		}
	}

	// A name that does not prefix-match the target adds no hit for its own kind.
	other := mustScope(t, "systemd:user:enable:web.timer")
	got = cfg.Classify(other, autonomy.Attributes{Kind: "task", Domain: "user", Known: true})
	if got.Tier != autonomy.TierConfirm || got.Reason != autonomy.ReasonPreset {
		t.Fatalf("未前缀命中的 kind 维度名单不应生效: %+v", got)
	}
}

// TestFlatDenyNamesStillApplyToEveryKind pins that the kind dimension is
// additive: a flat DenyNames hit still denies any kind.
func TestFlatDenyNamesStillApplyToEveryKind(t *testing.T) {
	cfg := autonomy.Default()
	cfg.DenyNames = []string{"sshd"}
	cfg.DenyNamesByKind = map[string][]string{"task": {"backup"}}

	target := mustScope(t, "podman:restart:sshd-web")
	for _, kind := range []string{"container", "task", "service", ""} {
		got := cfg.Classify(target, autonomy.Attributes{Kind: kind, Domain: "user", Known: true})
		if got.Tier != autonomy.TierHuman || got.Reason != autonomy.ReasonDeny {
			t.Errorf("扁平 DenyNames 命中时 kind=%q 仍须落第三档/deny: %+v", kind, got)
		}
	}
}

// TestDenyNamesByKindAbsentIsNoop pins that a nil or unconfigured
// DenyNamesByKind, or an empty Kind, changes nothing: the decision matches the
// flat-only configuration exactly.
func TestDenyNamesByKindAbsentIsNoop(t *testing.T) {
	targets := []struct {
		scope string
		attrs autonomy.Attributes
	}{
		{"systemd:user:enable:backup.timer", autonomy.Attributes{Kind: "task", Domain: "user", Known: true}},
		{"systemd:user:restart:web.service", autonomy.Attributes{Domain: "user", Known: true}},
		{"podman:start:web", autonomy.Attributes{Kind: "container", Domain: "user", Known: true, Enabled: true}},
	}
	flatOnly := autonomy.Default()
	flatOnly.DenyNames = []string{"sshd"}

	configured := autonomy.Default()
	configured.DenyNames = []string{"sshd"}
	configured.DenyNamesByKind = map[string][]string{"container": {"vault"}}

	for _, tc := range targets {
		base := flatOnly.Classify(mustScope(t, tc.scope), tc.attrs)
		nilMap := autonomy.Default()
		nilMap.DenyNames = flatOnly.DenyNames
		if got := nilMap.Classify(mustScope(t, tc.scope), tc.attrs); got.Tier != base.Tier || got.Reason != base.Reason {
			t.Errorf("DenyNamesByKind 为 nil 时判定漂移 %s: %+v vs %+v", tc.scope, got, base)
		}
		if got := configured.Classify(mustScope(t, tc.scope), tc.attrs); got.Tier != base.Tier || got.Reason != base.Reason {
			t.Errorf("未配置的 kind 判定漂移 %s (kind=%q): %+v vs %+v", tc.scope, tc.attrs.Kind, got, base)
		}
		attrs := tc.attrs
		attrs.Kind = ""
		if got := configured.Classify(mustScope(t, tc.scope), attrs); got.Tier != base.Tier || got.Reason != base.Reason {
			t.Errorf("Kind 为空时判定漂移 %s: %+v vs %+v", tc.scope, got, base)
		}
	}
}
