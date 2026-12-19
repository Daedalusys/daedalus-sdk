package blueprint

import (
	"testing"
	"time"

	"github.com/Daedalusys/daedalus-sdk/confirmation"
)

// TestBlueprint_ConfirmTokenIsReExport pins byte-level compatibility between the
// blueprint wrapper and the generic confirmation package: a token issued on the
// blueprint side must verify through both the blueprint wrapper and the
// confirmation package (they share the same issuance registry), and vice versa.
//
// It is a regression guard: turning the thin wrapper into an independent
// implementation instead of forwarding immediately breaks bidirectional
// compatibility.
func TestBlueprint_ConfirmTokenIsReExport(t *testing.T) {
	// Issued via blueprint -> verified via blueprint (backward-compat main path).
	tok := GenerateConfirmToken("plan-compat")
	if err := VerifyConfirmToken("plan-compat", tok); err != nil {
		t.Fatalf("blueprint 包装双向校验失败: %v", err)
	}

	// Issued via blueprint -> verified directly by confirmation (same registry, shared consumption semantics).
	tok2 := GenerateConfirmToken("plan-shared")
	if err := confirmation.VerifyConfirmToken("plan-shared", tok2); err != nil {
		t.Fatalf("blueprint 签发 token 未通过 confirmation 校验: %v", err)
	}

	// Issued via confirmation -> verified via blueprint wrapper.
	tok3 := confirmation.GenerateConfirmToken("plan-reverse")
	if err := VerifyConfirmToken("plan-reverse", tok3); err != nil {
		t.Fatalf("confirmation 签发 token 未通过 blueprint 包装校验: %v", err)
	}
}

// TestBlueprint_ConfirmTokenTypeAlias confirms blueprint.ConfirmToken and
// confirmation.ConfirmToken are the same type (an alias, not a separate struct).
func TestBlueprint_ConfirmTokenTypeAlias(t *testing.T) {
	var a ConfirmToken = confirmation.ConfirmToken{
		Token:     "x",
		SubjectID: "s",
		Expires:   time.Now().Add(time.Hour).UnixMilli(),
	}
	// Under a type alias both sides' fields are fully interchangeable (proven at compile time).
	var b confirmation.ConfirmToken = a
	if b.SubjectID != "s" || b.Token != "x" {
		t.Fatalf("类型别名字段互通失败: %+v", b)
	}
}
