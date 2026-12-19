// Package confirmation is the generic contract for Daedalus one-shot confirmation
// tokens (confirm_token).
//
// Contract semantics: issuance (GenerateConfirmToken) and consumption
// (VerifyConfirmToken) must happen in the same process session; a token is paired with
// a subject (the authorized operation target, e.g. a blueprint plan_id, disk-clean
// plan_id, or organize plan_id), and a successful verification consumes it atomically,
// valid once.
//
// Extracted from the blueprint plugin while keeping behavior byte-for-byte identical
// (only the error prefix changed from "blueprint:" to "confirmation:", and the planID
// concept generalized to subjectID), shared by all plugins with a
// "scan/preview → explicit confirmation → execute" shape: blueprint / disk-clean /
// organize. The blueprint package keeps a thin wrapper (confirm_token.go) for backward
// compatibility.
package confirmation
