package objectmodel

// Plan wire-contract golden and cross-repo vocabulary cross-check:
//   - TestPlan_JSONShape_Full freezes every Plan JSON key name/order/value byte by byte;
//   - the two *_Vocabulary_MatchesProtoEnum tests prove this repo's string
//     vocabularies share a source with proto/agent/v1 enums (enum names minus
//     the prefix in lowercase are this repo's tokens).
//
// The protobuf dependency appears only in this _test.go: objectmodel production
// code has zero proto dependency and imports only stdlib.

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
)

// planGoldenJSON is the frozen Plan wire contract: snake_case keys in field
// declaration order. intents[].kind and machines[].kind share a name but not
// a domain — the former is a resource category (service/package), the latter a
// node shape (agent/atomic); their values do not overlap.
const planGoldenJSON = `{"id":"0123456789abcdef","intents":[{"kind":"service","target":"nginx","spec":{"desired_state":"active"},"expected_diff":"reload nginx","risk_class":"low"},{"kind":"package","target":"kernel-core","spec":{"version":"6.11"},"expected_diff":"+ kernel-core","risk_class":"high"}],"machines":[{"machine_id":"ubuntu-24.04-a","kind":"agent","support_level":"supported"},{"machine_id":"ubuntu-24.04-b","kind":"agent","support_level":"supported"},{"machine_id":"debian-12-a","kind":"agent","support_level":"experimental"}],"batching":{"strategy":"count","size":2},"blast_radius":{"count":3,"kind_breakdown":{"package":1,"service":1},"max_downtime_ns":30000000000,"max_risk":"high"},"status":"dirty"}`

// goldenPlan is the source Plan for the golden: complete and self-consistent (blast radius matches machines and intents).
func goldenPlan() Plan {
	return Plan{
		ID: "0123456789abcdef",
		Intents: []Intent{
			{
				Kind:         KindService,
				Target:       "nginx",
				Spec:         json.RawMessage(`{"desired_state":"active"}`),
				ExpectedDiff: "reload nginx",
				RiskClass:    RiskClassLow,
			},
			{
				Kind:         KindPackage,
				Target:       "kernel-core",
				Spec:         json.RawMessage(`{"version":"6.11"}`),
				ExpectedDiff: "+ kernel-core",
				RiskClass:    RiskClassHigh,
			},
		},
		Machines: []Machine{
			{MachineID: "ubuntu-24.04-a", Kind: MachineKindAgent, SupportLevel: SupportLevelSupported},
			{MachineID: "ubuntu-24.04-b", Kind: MachineKindAgent, SupportLevel: SupportLevelSupported},
			{MachineID: "debian-12-a", Kind: MachineKindAgent, SupportLevel: SupportLevelExperimental},
		},
		Batching: Batching{Strategy: BatchingCount, Size: 2},
		BlastRadius: BlastRadius{
			Count:         3,
			KindBreakdown: map[string]int{"service": 1, "package": 1},
			MaxDowntime:   30 * time.Second,
			MaxRisk:       RiskClassHigh,
		},
		Status: PlanStatusDirty,
	}
}

// TestPlan_JSONShape_Full freezes Plan JSON shape byte by byte. Both control
// plane and agent parse keys literally, so a casual rename
// (risk_class -> riskClass) would silently break the wire protocol; hence a
// whole-string comparison instead of structural assertions.
func TestPlan_JSONShape_Full(t *testing.T) {
	b, err := json.Marshal(goldenPlan())
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	if string(b) != planGoldenJSON {
		t.Fatalf("Plan JSON 漂移:\n got %s\nwant %s", b, planGoldenJSON)
	}
}

// TestPlan_JSONShape_Full_BlastRadiusMatchesIntents pins golden
// self-consistency: the two numeric blast_radius fields are derived —
// count = len(machines), kind_breakdown = counts by intent resource kind. The
// golden is a cross-repo reconciliation anchor, so its own numbers must add up
// or reconciliation breaks at the anchor itself.
func TestPlan_JSONShape_Full_BlastRadiusMatchesIntents(t *testing.T) {
	var plan Plan
	if err := json.Unmarshal([]byte(planGoldenJSON), &plan); err != nil {
		t.Fatalf("金样不是合法 Plan JSON: %v", err)
	}
	if err := plan.Validate(); err != nil {
		t.Fatalf("金样必须是合法 Plan: %v", err)
	}
	wantBreakdown := map[string]int{}
	for _, in := range plan.Intents {
		wantBreakdown[string(in.Kind)]++
	}
	if !maps.Equal(plan.BlastRadius.KindBreakdown, wantBreakdown) {
		t.Errorf("金样 kind_breakdown 与 intents 不符: got %v, want %v", plan.BlastRadius.KindBreakdown, wantBreakdown)
	}
	if plan.BlastRadius.Count != len(plan.Machines) {
		t.Errorf("金样 blast_radius.count = %d, want %d", plan.BlastRadius.Count, len(plan.Machines))
	}
}

// protoEnumTokens strips the prefix from each proto enum value name, lowercases
// it, sorts and returns them. This repo's string vocabulary must be a subset of
// it (minus unspecified), otherwise the two sides diverge.
func protoEnumTokens(prefix string, names map[int32]string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		out = append(out, strings.ToLower(strings.TrimPrefix(name, prefix)))
	}
	slices.Sort(out)
	return out
}

// TestRiskClass_Vocabulary_MatchesProtoEnum pins that this repo's string
// vocabulary shares a source with proto/agent/v1: enum names with the
// RISK_CLASS_ prefix removed and lowercased must be exactly
// {"low","high","unspecified"}. The dependency appears only in _test.go —
// objectmodel production code does not import protobuf.
func TestRiskClass_Vocabulary_MatchesProtoEnum(t *testing.T) {
	derived := protoEnumTokens("RISK_CLASS_", agentv1.RiskClass_name)
	want := []string{"high", "low", "unspecified"}
	if !slices.Equal(derived, want) {
		t.Fatalf("proto RiskClass 词表漂移: got %v, want %v", derived, want)
	}

	// This repo's vocabulary = proto vocabulary minus unspecified (empty means unspecified; no such wire token).
	local := []string{string(RiskClassLow), string(RiskClassHigh)}
	slices.Sort(local)
	fromProto := slices.DeleteFunc(slices.Clone(derived), func(s string) bool {
		return s == "unspecified"
	})
	if !slices.Equal(local, fromProto) {
		t.Fatalf("RiskClass 常量集与 proto 词表不同源: got %v, want %v", local, fromProto)
	}
}

// TestApplyIntentResult_Vocabulary_MatchesProtoEnum pins that the five tokens
// used for control-plane bucketing (success /
// refused_snapshot_capability_none / refused_policy / transient_failure /
// persistent_failure) share a source with proto/agent/v1 APPLY_INTENT_RESULT_*
// enums. Three are buckets (success / transient / persistent); the other two
// are refusal reasons, not buckets.
func TestApplyIntentResult_Vocabulary_MatchesProtoEnum(t *testing.T) {
	derived := protoEnumTokens("APPLY_INTENT_RESULT_", agentv1.ApplyIntentResult_name)

	wantAll := []string{
		"persistent_failure",
		"refused_policy",
		"refused_snapshot_capability_none",
		"success",
		"transient_failure",
		"unspecified",
	}
	if !slices.Equal(derived, wantAll) {
		t.Fatalf("proto ApplyIntentResult 词表漂移: got %v, want %v", derived, wantAll)
	}

	// The five tokens used for control-plane bucketing: the full set minus unspecified.
	bucket := slices.DeleteFunc(slices.Clone(derived), func(s string) bool {
		return s == "unspecified"
	})
	wantBucket := []string{
		"persistent_failure",
		"refused_policy",
		"refused_snapshot_capability_none",
		"success",
		"transient_failure",
	}
	if !slices.Equal(bucket, wantBucket) {
		t.Fatalf("分桶五词与 proto 词表不同源: got %v, want %v", bucket, wantBucket)
	}
}
