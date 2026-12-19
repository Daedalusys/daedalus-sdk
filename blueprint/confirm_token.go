package blueprint

// confirm_token.go is the thin blueprint-side wrapper around the generic
// confirmation contract.
//
// It keeps the blueprint entry point so existing callers
// (daedalus-plugins/blueprint) need no migration. The confirmation package owns
// the state; this file only holds a type alias and function wrappers.
//
// The confirmation contract is shared by other scan/preview -> explicit
// confirm -> execute plugins such as disk-clean and organize; here the
// confirmed subject is the plan id.

import (
	"github.com/Daedalusys/daedalus-sdk/confirmation"
)

// ConfirmToken is a type alias for confirmation.ConfirmToken, preserving the
// existing blueprint field access semantics (SubjectID is the former PlanID).
// New code should import the confirmation package directly.
type ConfirmToken = confirmation.ConfirmToken

// GenerateConfirmToken wraps confirmation.GenerateConfirmToken, accepting a
// planID and forwarding it as subjectID.
func GenerateConfirmToken(planID string) confirmation.ConfirmToken {
	return confirmation.GenerateConfirmToken(planID)
}

// VerifyConfirmToken wraps confirmation.VerifyConfirmToken.
func VerifyConfirmToken(planID string, tok ConfirmToken) error {
	return confirmation.VerifyConfirmToken(planID, tok)
}
