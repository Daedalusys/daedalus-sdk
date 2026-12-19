// Plan is the shape of an action dispatched by the control plane, not a managed
// resource — so it is not in kindRegistry's resource enum and has no Kind
// constant. Fields follow the fleet control-plane design; wire keys are a
// snake_case contract that must never be renamed once published (both control
// plane and agent parse keys literally). This file defines shape only and
// carries no scheduling or dispatch logic.
package objectmodel

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// RiskClass is the operation risk vocabulary for a single intent and a whole
// Plan (lowercase wire tokens; same source as proto/agent/v1 RiskClass, minus
// UNSPECIFIED). low lets the control plane automatically retry transient
// failures; high pauses immediately on any failure for human adjudication.
type RiskClass string

const (
	RiskClassLow  RiskClass = "low"
	RiskClassHigh RiskClass = "high"
)

// validRiskClass reports whether r is in the risk vocabulary. Closed-set linear
// scan like validKind: tokens outside the vocabulary must not be silently
// downgraded to low by MaxRisk.
func validRiskClass(r RiskClass) bool {
	return r == RiskClassLow || r == RiskClassHigh
}

// SupportLevel describes node support honesty: completing the full best-effort
// set is supported, while incomplete support is experimental.
type SupportLevel string

const (
	SupportLevelSupported    SupportLevel = "supported"
	SupportLevelExperimental SupportLevel = "experimental"
)

func validSupportLevel(l SupportLevel) bool {
	return l == SupportLevelSupported || l == SupportLevelExperimental
}

// BatchingStrategy is the vocabulary for how the control plane slices a Plan into batches.
type BatchingStrategy string

const (
	BatchingCount      BatchingStrategy = "count"
	BatchingImportance BatchingStrategy = "importance"
	BatchingCustom     BatchingStrategy = "custom"
)

func validBatchingStrategy(s BatchingStrategy) bool {
	switch s {
	case BatchingCount, BatchingImportance, BatchingCustom:
		return true
	}
	return false
}

// PlanStatus is the final state of a Plan (only these three states appear on
// the VISION surface). An empty value means not yet finalized and is a valid
// intermediate state during scheduling, not an error.
type PlanStatus string

const (
	PlanStatusPaused   PlanStatus = "paused"
	PlanStatusDirty    PlanStatus = "dirty"
	PlanStatusComplete PlanStatus = "complete"
)

func validPlanStatus(s PlanStatus) bool {
	switch s {
	case PlanStatusPaused, PlanStatusDirty, PlanStatusComplete:
		return true
	}
	return false
}

// MachineKind is the node-shape vocabulary, unrelated to the closed resource
// Kind enum: its values are the two deployment shapes, while Kind is the
// resource enum guarded by kindRegistry in objectmodel.go. Typing machine.kind
// as objectmodel.Kind would make every machine fail validKind.
type MachineKind string

const (
	MachineKindAtomic MachineKind = "atomic" // daedalus-atomic: self-managing + follows Plan
	MachineKindAgent  MachineKind = "agent"  // daedalus-agent: heterogeneous managed node
)

// Valid reports whether k is in the node-shape vocabulary.
func (k MachineKind) Valid() bool {
	return k == MachineKindAtomic || k == MachineKindAgent
}

// Intent is one dispatched intent: apply a desired state to a named target of
// a resource category. Kind reuses the closed resource category enum (validated
// by validKind), and Spec is provider-domain raw JSON.
type Intent struct {
	Kind         Kind            `json:"kind"`
	Target       string          `json:"target"`
	Spec         json.RawMessage `json:"spec,omitempty"`
	ExpectedDiff string          `json:"expected_diff,omitempty"`
	RiskClass    RiskClass       `json:"risk_class"`
}

// Machine is one target node in a Plan. Kind is the node shape (MachineKind),
// not a resource category; SupportLevel is the control plane's honesty label
// for that node.
type Machine struct {
	MachineID    string       `json:"machine_id"`
	Kind         MachineKind  `json:"kind"`
	SupportLevel SupportLevel `json:"support_level"`
}

// Batching describes how the control plane slices a Plan into batches. Size
// must be positive only when strategy=count; importance / custom let the
// scheduler choose batch size, so Size may stay zero.
type Batching struct {
	Strategy BatchingStrategy `json:"strategy"`
	Size     int              `json:"size,omitempty"`
}

// BlastRadius is the Plan's blast-radius declaration. MaxDowntime is
// non-negative nanoseconds and the key is always present (same convention as
// controller.Result.requeue_after_ns). KindBreakdown keys are intent resource
// kinds, not machine kinds: multiple machines of the same shape may change
// several resource categories, and the breakdown counts the latter.
type BlastRadius struct {
	Count         int            `json:"count"`
	KindBreakdown map[string]int `json:"kind_breakdown,omitempty"`
	MaxDowntime   time.Duration  `json:"max_downtime_ns"`
	MaxRisk       RiskClass      `json:"max_risk"`
}

// Plan is the set of actions dispatched by the control plane in one batch.
type Plan struct {
	ID          string      `json:"id"`
	Intents     []Intent    `json:"intents"`
	Machines    []Machine   `json:"machines"`
	Batching    Batching    `json:"batching"`
	BlastRadius BlastRadius `json:"blast_radius"`
	Status      PlanStatus  `json:"status,omitempty"`
}

// MaxRisk returns the actual maximum risk across intents (order: low < high),
// short-circuiting on high. Empty Intents returns "" — Validate rejects empty
// intents; MaxRisk does not substitute a default.
func (p Plan) MaxRisk() RiskClass {
	if len(p.Intents) == 0 {
		return ""
	}
	for _, in := range p.Intents {
		if in.RiskClass == RiskClassHigh {
			return RiskClassHigh
		}
	}
	return RiskClassLow
}

// Validate aggregates all Plan defects and returns them at once (fail-closed,
// same style as Resource.Validate / Object.Validate). Fixed order:
// ID -> Intents -> Machines -> Batching -> BlastRadius -> Status.
func (p *Plan) Validate() error {
	if p == nil {
		return fmt.Errorf("objectmodel: Plan 缺失:不得为 nil")
	}

	var problems []string

	if p.ID == "" {
		problems = append(problems, `字段 "id" 缺失:必填`)
	}

	if len(p.Intents) == 0 {
		problems = append(problems, `字段 "intents" 缺失:Plan 至少含一条意图`)
	}
	for i, in := range p.Intents {
		prefix := fmt.Sprintf("intents[%d]", i)
		if in.Kind == "" {
			problems = append(problems, fmt.Sprintf(`字段 "%s.kind" 缺失:必填,取值为已定义资源类别`, prefix))
		} else if !validKind(in.Kind) {
			problems = append(problems, fmt.Sprintf(`字段 "%s.kind" 非法:%q 不在资源类别枚举内`, prefix, in.Kind))
		}
		if in.Target == "" {
			problems = append(problems, fmt.Sprintf(`字段 "%s.target" 缺失:必填,取值为被施力的资源名`, prefix))
		}
		if !validRiskClass(in.RiskClass) {
			problems = append(problems, fmt.Sprintf(`字段 "%s.risk_class" 非法:%q 不在风险词表内(low|high)`, prefix, in.RiskClass))
		}
		if len(in.Spec) > 0 && !json.Valid(in.Spec) {
			problems = append(problems, fmt.Sprintf(`字段 "%s.spec" 非法:非合法 JSON`, prefix))
		}
	}

	seenMachines := make(map[string]struct{}, len(p.Machines))
	for _, m := range p.Machines {
		// machine_id is the control plane's unique key into the node registry and
		// part of intent_id: empty makes lookups miss, duplicates collide two
		// dispatches on the same audit key; both fail closed.
		switch {
		case m.MachineID == "":
			problems = append(problems, `字段 "machines[].machine_id" 缺失:必填`)
		default:
			if _, dup := seenMachines[m.MachineID]; dup {
				problems = append(problems, fmt.Sprintf(`字段 "machines[].machine_id" 非法:machine_id %q 重复`, m.MachineID))
			}
			seenMachines[m.MachineID] = struct{}{}
		}
		if !m.Kind.Valid() {
			problems = append(problems, fmt.Sprintf(`字段 "machines[].kind" 非法:%q 不在节点形态词表内(atomic|agent)`, m.Kind))
		}
		if !validSupportLevel(m.SupportLevel) {
			problems = append(problems, fmt.Sprintf(`字段 "machines[].support_level" 非法:%q 不在支持等级词表内(supported|experimental)`, m.SupportLevel))
		}
	}

	if !validBatchingStrategy(p.Batching.Strategy) {
		problems = append(problems, fmt.Sprintf(`字段 "batching.strategy" 非法:%q 不在批处理策略词表内(count|importance|custom)`, p.Batching.Strategy))
	}
	// With strategy=count, Size determines batches: zero/negative leaves the
	// scheduler no bucket to split; other strategies leave batch size to the
	// scheduler, so Size is not validated.
	if p.Batching.Strategy == BatchingCount && p.Batching.Size <= 0 {
		problems = append(problems, `字段 "batching.size" 在 strategy=count 下必须为正`)
	}

	if p.BlastRadius.MaxDowntime < 0 {
		problems = append(problems, fmt.Sprintf(`字段 "blast_radius.max_downtime_ns" 非法:%d 不得为负`, p.BlastRadius.MaxDowntime))
	}
	// max_risk is derived (Plan.max_risk = max(intents.risk_class)): allowing a
	// declared risk below the actual would let the scheduler auto-retry a
	// high-risk Plan as low.
	if want := p.MaxRisk(); p.BlastRadius.MaxRisk != want {
		problems = append(problems, fmt.Sprintf(`字段 "blast_radius.max_risk" 与 intents 实际最大风险不一致(got %q, want %q)`, p.BlastRadius.MaxRisk, want))
	}
	// count is the declared blast radius and must equal the actual machine set; decoupling them under-reports impact.
	if want := len(p.Machines); p.BlastRadius.Count != want {
		problems = append(problems, fmt.Sprintf(`字段 "blast_radius.count" 与 machines 数量不一致(got %d, want %d)`, p.BlastRadius.Count, want))
	}

	// Empty means not yet finalized, a valid intermediate state during scheduling; non-empty must be one of the three final states.
	if p.Status != "" && !validPlanStatus(p.Status) {
		problems = append(problems, fmt.Sprintf(`字段 "status" 非法:%q 不在 Plan 状态词表内(paused|dirty|complete,空值表示未收尾)`, p.Status))
	}

	if len(problems) > 0 {
		return fmt.Errorf("objectmodel: Plan 校验失败: %s", strings.Join(problems, "; "))
	}
	return nil
}
