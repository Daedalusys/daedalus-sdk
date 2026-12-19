package confirmation

import (
	"strings"
	"testing"
	"time"
)

// TestToken_SingleUse is a gate test: confirmation tokens are single-use — a successful
// Verify consumes it and the second call must fail.
// This contract was the early landing of the framework's "inter-step dependency" extension.
func TestToken_SingleUse(t *testing.T) {
	tok := GenerateConfirmToken("plan-1")

	// First Verify: paired and unconsumed → success.
	if err := VerifyConfirmToken("plan-1", tok); err != nil {
		t.Fatalf("第一次 Verify 返回错误,期望成功: %v", err)
	}
	// Second Verify: already consumed → must fail.
	if err := VerifyConfirmToken("plan-1", tok); err == nil {
		t.Fatal("第二次 Verify 返回 nil 错误,期望令牌已消费而失败")
	}
}

// TestToken_SubjectMismatch is a gate test: a mismatched subject and the token's
// SubjectID must fail (pairing check).
func TestToken_SubjectMismatch(t *testing.T) {
	tok := GenerateConfirmToken("plan-1")

	if err := VerifyConfirmToken("plan-2", tok); err == nil {
		t.Fatal("VerifyConfirmToken 返回 nil 错误,期望 subject 不匹配而失败")
	}
}

// TestToken_CrossSubject is the added cross-subject mutual-trust test: tokens issued
// for a different subject must never be consumed cross-domain (plan-1 token verified as
// plan-2, apply-1 token verified as remove-1, all "similar-looking but different"
// misuse must be rejected).
func TestToken_CrossSubject(t *testing.T) {
	cases := []struct{ name, got string }{
		{"plan", "plan-other"},
		{"apply", "remove"},
		{"scan", "plan"},
		{"organize-move", "disk-clean"},
	}
	for _, c := range cases {
		tok := GenerateConfirmToken(c.name)
		if err := VerifyConfirmToken(c.got, tok); err == nil {
			t.Errorf("跨 subject 误用未拒绝: %s token 用 %s 校验通过", c.name, c.got)
		}
	}
}

// TestToken_Expired verifies an expired token is unusable even when unconsumed.
func TestToken_Expired(t *testing.T) {
	tok := GenerateConfirmToken("plan-1")
	// Set the expiry time to the past (expired) while unconsumed.
	tok.Expires = time.Now().Add(-time.Minute).UnixMilli()

	if err := VerifyConfirmToken("plan-1", tok); err == nil {
		t.Fatal("VerifyConfirmToken 返回 nil 错误,期望过期令牌失败")
	}
}

// TestToken_Empty verifies an empty token is rejected.
func TestToken_Empty(t *testing.T) {
	tok := ConfirmToken{Token: "", SubjectID: "plan-1", Expires: time.Now().Add(time.Hour).UnixMilli()}
	if err := VerifyConfirmToken("plan-1", tok); err == nil {
		t.Fatal("VerifyConfirmToken 返回 nil 错误,期望空令牌失败")
	}
}

// TestToken_UnissuedRejected is a gate test: tokens not issued by GenerateConfirmToken
// (a fabricated string, including Expires==0 "never expires" shapes) must be rejected —
// verification trusts only the issuance registry, not self-reported fields.
func TestToken_UnissuedRejected(t *testing.T) {
	forged := ConfirmToken{Token: "deadbeef", SubjectID: "x", Expires: 0}
	if err := VerifyConfirmToken("x", forged); err == nil {
		t.Fatal("伪造的未签发令牌通过了校验")
	}
}

// TestToken_SelfReportedCannotExtend verifies self-reported Expires cannot widen validity:
// for an unexpired issuance record, a self-reported past Expires must be judged expired
// and rejected; a self-reported 0 falls back to the issuance record expiry, with no
// "no expiry" privilege.
func TestToken_SelfReportedCannotExtend(t *testing.T) {
	tok := GenerateConfirmToken("plan-zero")

	early := tok
	early.Expires = time.Now().Add(-time.Minute).UnixMilli()
	if err := VerifyConfirmToken("plan-zero", early); err == nil {
		t.Fatal("自报已过期时刻的令牌通过了校验")
	}

	zero := tok
	zero.Expires = 0 // self-reported 0 is neither never-expiring nor an exemption: judged by the issuance record.
	if err := VerifyConfirmToken("plan-zero", zero); err != nil {
		t.Fatalf("签发记录未过期的令牌应通过(自报 0 回落记录值): %v", err)
	}
}

// TestToken_ErrorPrefix verifies all error messages use the "confirmation: " prefix
// (not "blueprint: "), for upstream log aggregation and contract-seam checks.
func TestToken_ErrorPrefix(t *testing.T) {
	const prefix = "confirmation: "

	// Empty token.
	if err := VerifyConfirmToken("x", ConfirmToken{Token: ""}); err == nil ||
		!strings.HasPrefix(err.Error(), prefix) {
		t.Errorf("空 token 错误前缀应为 %q,实得: %v", prefix, err)
	}

	// Unissued token.
	if err := VerifyConfirmToken("x", ConfirmToken{Token: "deadbeef", SubjectID: "x"}); err == nil ||
		!strings.HasPrefix(err.Error(), prefix) {
		t.Errorf("未签发 token 错误前缀应为 %q,实得: %v", prefix, err)
	}

	// Expired token.
	expired := GenerateConfirmToken("exp")
	expired.Expires = time.Now().Add(-time.Minute).UnixMilli()
	if err := VerifyConfirmToken("exp", expired); err == nil ||
		!strings.HasPrefix(err.Error(), prefix) {
		t.Errorf("过期 token 错误前缀应为 %q,实得: %v", prefix, err)
	}

	// Subject mismatch.
	wrong := GenerateConfirmToken("alpha")
	if err := VerifyConfirmToken("beta", wrong); err == nil ||
		!strings.HasPrefix(err.Error(), prefix) {
		t.Errorf("subject 不匹配错误前缀应为 %q,实得: %v", prefix, err)
	}
}
