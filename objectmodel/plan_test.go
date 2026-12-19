package objectmodel

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestPlan_IsNotAResourceKind pins the architecture decision: Plan is a
// dispatched action, not a managed resource. Any change inserting "plan" into
// kindRegistry must fail here — that would be a regression.
func TestPlan_IsNotAResourceKind(t *testing.T) {
	if len(AllKinds()) != 8 {
		t.Fatalf("AllKinds 数量 = %d, want 8(Plan 不得进封闭枚举)", len(AllKinds()))
	}
	if slices.Contains(AllKinds(), Kind("plan")) {
		t.Fatal(`"plan" 出现在资源 Kind 注册表里——Plan 不是资源类别`)
	}
	if validKind(Kind("plan")) {
		t.Fatal(`validKind("plan") = true——"plan" 不得进 kindRegistry`)
	}

	// End to end: a Plan valid in every field except intents[0].kind must be
	// rejected for that field alone (a bare Plan would already fail on
	// id/batching/max_risk and not prove the kind rule).
	p := validPlan()
	p.Intents[0].Kind = Kind("plan")
	err := p.Validate()
	if err == nil {
		t.Fatal(`Kind("plan") 必须被拒——Plan 不是资源类别`)
	}
	if !strings.Contains(err.Error(), "intents[0].kind") {
		t.Errorf("报错未点名 intents[0].kind, got: %s", err)
	}
}

// TestPlan_Validate_NilReceiver pins that nil fails closed instead of panicking:
// the validator is the layer fed malformed input and must not crash first.
func TestPlan_Validate_NilReceiver(t *testing.T) {
	var p *Plan
	if err := p.Validate(); err == nil {
		t.Fatal("nil Plan 必须被拒,而不是 panic")
	}
}

// TestPlan_Validate_Rejects_AddressingKeys pins addressing-key requirement and
// uniqueness: machine_id is the control plane's unique node-registry key and
// part of intent_id, so empty or duplicate values collide on audit keys; an
// intent without target has nothing to act on.
func TestPlan_Validate_Rejects_AddressingKeys(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Plan)
		wantSub string // field the error must name
	}{
		{"空 target", func(p *Plan) { p.Intents[0].Target = "" }, `intents[0].target`},
		{"空 machine_id", func(p *Plan) { p.Machines[0].MachineID = "" }, `machines[].machine_id`},
		{"重复 machine_id", func(p *Plan) { p.Machines[1].MachineID = p.Machines[0].MachineID }, `machines[].machine_id`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := validPlan()
			tc.mutate(&p)
			err := p.Validate()
			if err == nil {
				t.Fatal("应拒绝")
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("报错未点名 %q, got: %s", tc.wantSub, err)
			}
		})
	}
}

// TestPlan_Validate_Rejects_IntentSpecNotJSON pins Intent.Spec JSON validity:
// the consumer (Dispatch) passes Spec verbatim into ApplyIntentRequest.spec_json
// by contract without re-serializing — so invalid JSON must be stopped at
// Plan.Validate (mirroring Object.Validate's spec rule, which allows empty).
func TestPlan_Validate_Rejects_IntentSpecNotJSON(t *testing.T) {
	p := Plan{
		ID:          "0123456789abcdef",
		Intents:     []Intent{{Kind: KindService, Target: "nginx", Spec: json.RawMessage(`{"desired_state":`), RiskClass: RiskClassLow}},
		Machines:    []Machine{{MachineID: "ubuntu-24.04-a", Kind: MachineKindAgent, SupportLevel: SupportLevelSupported}},
		Batching:    Batching{Strategy: BatchingCount, Size: 1},
		BlastRadius: BlastRadius{Count: 1, MaxRisk: RiskClassLow},
	}
	err := p.Validate()
	if err == nil {
		t.Fatal("非法 spec JSON 必须被拒")
	}
	if !strings.Contains(err.Error(), "intents[0].spec") {
		t.Errorf("报错未点名 intents[].spec, got: %s", err)
	}
}

// TestPlan_MaxRisk_DerivedFromIntents pins MaxRisk aggregation semantics:
// Plan.max_risk is derived from actual intent risks, not an independent declaration.
func TestPlan_MaxRisk_DerivedFromIntents(t *testing.T) {
	p := Plan{Intents: []Intent{
		{Kind: KindService, Target: "nginx", RiskClass: RiskClassLow},
		{Kind: KindPackage, Target: "kernel-core", RiskClass: RiskClassHigh},
	}}
	if got := p.MaxRisk(); got != RiskClassHigh {
		t.Errorf("MaxRisk() = %q, want %q", got, RiskClassHigh)
	}
}

// TestPlan_Validate_Rejects covers equation-style rejection branches:
// decoupling blast_radius.max_risk / blast_radius.count from actual
// intents/machines makes the scheduler act on a wrong blast radius and must
// fail; also covers batch size, negative downtime, support level, node shape
// and empty intents.
func TestPlan_Validate_Rejects(t *testing.T) {
	cases := []struct {
		name    string
		plan    Plan
		wantSub string // field the error must name
	}{
		{"max_risk 低于 intents 实际最大", lowRadiusPlan(), `blast_radius.max_risk`},
		{"count 与 machines 不符", mismatchedCountPlan(), `blast_radius.count`},
		{"count 策略缺 Size", zeroSizePlan(), `batching.size`},
		{"负 max_downtime", negativeDowntimePlan(), `blast_radius.max_downtime_ns`},
		{"非法 support_level", badSupportLevelPlan(), `support_level`},
		{"machine.kind 用资源枚举值", badMachineKindPlan("service"), `machines[].kind`},
		{"machine.kind 空串", badMachineKindPlan(""), `machines[].kind`},
		{"空 intents", Plan{}, `intents`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.plan.Validate()
			if err == nil {
				t.Fatal("应拒绝")
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("报错未点名 %q, got: %s", tc.wantSub, err)
			}
		})
	}
}

// validPlan is the base case for rejection tests: a complete, self-consistent Plan that passes validation.
func validPlan() Plan {
	return Plan{
		ID: "0123456789abcdef",
		Intents: []Intent{
			{Kind: KindService, Target: "nginx", RiskClass: RiskClassLow},
			{Kind: KindPackage, Target: "kernel-core", RiskClass: RiskClassHigh},
		},
		Machines: []Machine{
			{MachineID: "ubuntu-24.04-a", Kind: MachineKindAgent, SupportLevel: SupportLevelSupported},
			{MachineID: "ubuntu-24.04-b", Kind: MachineKindAgent, SupportLevel: SupportLevelSupported},
			{MachineID: "debian-12-a", Kind: MachineKindAgent, SupportLevel: SupportLevelSupported},
		},
		Batching:    Batching{Strategy: BatchingCount, Size: 2},
		BlastRadius: BlastRadius{Count: 3, MaxRisk: RiskClassHigh, MaxDowntime: 30 * time.Second},
	}
}

// lowRadiusPlan lowers declared risk to low while intents include a high risk — the equation must reject it.
func lowRadiusPlan() Plan {
	p := validPlan()
	p.BlastRadius.MaxRisk = RiskClassLow
	return p
}

// mismatchedCountPlan makes blast-radius count smaller than the actual machine count.
func mismatchedCountPlan() Plan {
	p := validPlan()
	p.BlastRadius.Count = 2
	return p
}

// zeroSizePlan violates strategy=count's Size>0 constraint.
func zeroSizePlan() Plan {
	p := validPlan()
	p.Batching.Size = 0
	return p
}

// negativeDowntimePlan supplies negative downtime.
func negativeDowntimePlan() Plan {
	p := validPlan()
	p.BlastRadius.MaxDowntime = -1
	return p
}

// badSupportLevelPlan sets the first machine's support level outside the vocabulary.
func badSupportLevelPlan() Plan {
	p := validPlan()
	p.Machines[0].SupportLevel = "beta"
	return p
}

// badMachineKindPlan sets the first machine's node shape to kind (resource Kind values or empty string are invalid).
func badMachineKindPlan(kind MachineKind) Plan {
	p := validPlan()
	p.Machines[0].Kind = kind
	return p
}

// TestPlan_Status_Vocabulary pins the closed Plan status vocabulary: three
// states plus empty. Empty must be allowed — the scheduler uses "not yet
// finalized" for in-flight Plans, and rejecting empty would leave running Plans
// unable to express their state; out-of-vocabulary values must be rejected
// (the VISION surface shows only the three states).
func TestPlan_Status_Vocabulary(t *testing.T) {
	for _, s := range []PlanStatus{"", PlanStatusPaused, PlanStatusDirty, PlanStatusComplete} {
		p := validPlan()
		p.Status = s
		if err := p.Validate(); err != nil {
			t.Errorf("status %q 应放过, got %v", s, err)
		}
	}
	for _, s := range []PlanStatus{"queued", "running", "advanced", "succeeded", "paused_dirty"} {
		p := validPlan()
		p.Status = s
		if err := p.Validate(); err == nil {
			t.Errorf("status %q 必须拒(表外词),got nil", s)
		}
	}
}
