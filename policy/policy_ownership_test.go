// Ownership schema tests: default/by_kind parsing, mode validity, fail-closed
// validation, and the drift between the repo policy.toml and Default().
//
// Invariant: an ownership mode may only be applied to a kind that is listed in
// [objectmodel].enabled_kinds.
package policy_test

import (
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/Daedalusys/daedalus-sdk/policy"
)

// === P4 ownership schema (core#2 B2-P3 issue) ===

func TestOwnership_ParseDefault(t *testing.T) {
	raw := `
[ownership]
default = "observe"
[ownership.by_kind]
service = "managed/reconcile"
`
	var p policy.Policy
	if _, err := toml.Decode(raw, &p); err != nil {
		t.Fatal(err)
	}
	if p.Ownership.Default != policy.OwnershipObserve {
		t.Errorf("default = %q, want observe", p.Ownership.Default)
	}
	if p.Ownership.ByKind["service"] != policy.OwnershipManagedReconcile {
		t.Errorf("by_kind[service] = %q, want managed/reconcile", p.Ownership.ByKind["service"])
	}
}

func TestOwnershipMode_Valid(t *testing.T) {
	for _, m := range []policy.OwnershipMode{
		policy.OwnershipUnmanaged, policy.OwnershipObserve,
		policy.OwnershipManagedManual, policy.OwnershipManagedReconcile,
	} {
		if !m.Valid() {
			t.Errorf("%q 应有效", m)
		}
	}
	if policy.OwnershipMode("managed").Valid() {
		t.Error(`"managed" 应无效`)
	}
}

func TestOwnershipDefault_ZeroValue(t *testing.T) {
	if got := policy.Default().Ownership.Default; got != policy.OwnershipUnmanaged {
		t.Errorf("Default().Ownership.Default = %q, want unmanaged", got)
	}
}

// === Task 2: fail-closed validation ===

func TestValidateOwnership_DefaultInvalid(t *testing.T) {
	p := policy.Policy{
		ObjectModel: policy.ObjectModel{EnabledKinds: []string{"service"}},
		Ownership:   policy.Ownership{Default: policy.OwnershipMode("managed")},
	}
	if err := p.ValidateOwnership(); err == nil {
		t.Fatal("应报错")
	}
}

func TestValidateOwnership_ByKindInvalidMode(t *testing.T) {
	p := policy.Policy{
		ObjectModel: policy.ObjectModel{EnabledKinds: []string{"service"}},
		Ownership: policy.Ownership{
			Default: policy.OwnershipUnmanaged,
			ByKind:  map[string]policy.OwnershipMode{"service": "managed"},
		},
	}
	if err := p.ValidateOwnership(); err == nil {
		t.Fatal("应报错")
	}
}

func TestValidateOwnership_ByKindNotEnabled(t *testing.T) {
	p := policy.Policy{
		ObjectModel: policy.ObjectModel{EnabledKinds: []string{"service"}}, // 没 package
		Ownership: policy.Ownership{
			Default: policy.OwnershipUnmanaged,
			ByKind:  map[string]policy.OwnershipMode{"package": policy.OwnershipObserve},
		},
	}
	if err := p.ValidateOwnership(); err == nil {
		t.Fatal("应报错")
	}
}

func TestValidateOwnership_DefaultEmptyFillsUnmanaged(t *testing.T) {
	p := policy.Policy{
		ObjectModel: policy.ObjectModel{EnabledKinds: []string{"service"}},
		Ownership:   policy.Ownership{}, // Default 空
	}
	if err := p.ValidateOwnership(); err != nil {
		t.Fatal(err)
	}
	if p.Ownership.Default != policy.OwnershipUnmanaged {
		t.Errorf("Default 空应填充 unmanaged, got %q", p.Ownership.Default)
	}
}
