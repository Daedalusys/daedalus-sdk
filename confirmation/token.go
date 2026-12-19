package confirmation

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// ConfirmTokenTTL is the confirmation token lifetime; after expiry it is unusable even
// if unconsumed. Exported so callers (blueprint thin wrapper, policy.toml drift check) can reference it.
const ConfirmTokenTTL = 15 * time.Minute

// ConfirmToken is the external credential shape of a confirmation token.
//
// Token is single-use and invalidated once verified; SubjectID/Expires are display
// fields; authoritative state is this package's issuance registry, and self-reported
// fields can neither forge pairing nor extend validity.
type ConfirmToken struct {
	// Token is the hex encoding of 32 bytes from crypto/rand (unpredictable).
	Token string
	// SubjectID is the operation target authorized by this token (blueprint plan_id,
	// disk-clean plan_id, organize plan_id, etc.).
	SubjectID string
	// Expires is the Unix millisecond expiry time.
	Expires int64
}

// tokenRecord is the authoritative fact frozen at issuance: subject pairing, expiry
// instant, and whether consumed. Verification trusts only the issuance record, never
// the self-reported SubjectID/Expires carried by the token — the ConfirmToken argument
// to VerifyConfirmToken is constructed by the caller (or a client), and all self-reported
// fields are forgeable.
type tokenRecord struct {
	subject  string
	expires  int64
	consumed bool
}

// tokens is the issuance registry: GenerateConfirmToken writes it, VerifyConfirmToken
// looks it up. In-process suffices for the contract — issuance (render/scan/plan) and
// consumption (apply/clean) already happen in the same MCP server session; after a
// process restart old tokens are unknown and rejected, which is fail-closed rather than
// a defect (users regenerate to get a new token).
//
// Concurrency safety: mu protects the atomic "check unconsumed → mark consumed" sequence.
// sync.Map's two-step Load→Store is not atomic, and concurrent double consumption could
// break one-shot semantics — two goroutines both miss on Load, then both Store, and the
// token is consumed twice. A mutex keeps check and consume in one critical section, so
// consumption happens at most once under any concurrency.
var tokens = struct {
	sync.Mutex
	m map[string]*tokenRecord
}{m: make(map[string]*tokenRecord)}

// GenerateConfirmToken creates a single-use confirmation token for subjectID and
// records the issuance fact.
//
// Token is the hex encoding of 32 bytes from crypto/rand (unpredictable);
// Expires is a Unix millisecond timestamp. The returned ConfirmToken is the external
// credential shape; authoritative state is this package's issuance registry.
func GenerateConfirmToken(subjectID string) ConfirmToken {
	secret := newTokenSecret()
	now := time.Now().UnixMilli()
	expires := now + ConfirmTokenTTL.Milliseconds()
	tokens.Lock()
	defer tokens.Unlock()
	purgeExpiredTokensLocked(now)
	tokens.m[secret] = &tokenRecord{subject: subjectID, expires: expires}
	return ConfirmToken{Token: secret, SubjectID: subjectID, Expires: expires}
}

// VerifyConfirmToken verifies that token was issued by this package, matches subjectID,
// is unexpired, and is unconsumed; success consumes it, valid once.
//
// Unregistered tokens (forged strings, old tokens from another process) are always
// rejected; the ConfirmToken argument's SubjectID/Expires are not grounds for passing —
// SubjectID is compared with the issuance record, and Expires can only shorten validity
// (a self-reported earlier expiry is honored), never relax it with claims like "never
// expires". Only when everything passes is it marked consumed, ensuring atomic
// "success == consumed, valid once" semantics.
//
// Note: plaintext secrets never entering audit logs is a framework-level constraint;
// this function handles only the token itself (a random string), not any secret value.
func VerifyConfirmToken(subjectID string, tok ConfirmToken) error {
	if tok.Token == "" {
		return errors.New("confirmation: token 不能为空")
	}
	tokens.Lock()
	defer tokens.Unlock()
	rec, issued := tokens.m[tok.Token]
	if !issued {
		return errors.New("confirmation: token 未经本进程签发(伪造或已失效)")
	}
	now := time.Now().UnixMilli()
	// Expiry is judged from the issuance record; a non-zero self-reported Expires can
	// only shorten, never exempt from expiry. Delete the entry only when the record
	// itself is expired; if only the self-reported time is earlier but the record is
	// unexpired, keep it and reject this comparison.
	if rec.expires < now {
		delete(tokens.m, tok.Token)
		return errors.New("confirmation: token 已过期")
	}
	effective := rec.expires
	if tok.Expires != 0 && tok.Expires < effective {
		effective = tok.Expires
	}
	if effective < now {
		return errors.New("confirmation: token 已过期")
	}
	if rec.subject != subjectID {
		return errors.New("confirmation: token 的 subject_id 不匹配")
	}
	if rec.consumed {
		return errors.New("confirmation: token 已被消费")
	}
	rec.consumed = true
	return nil
}

// purgeExpiredTokensLocked removes expired entries (including consumed ones) from the
// issuance registry to prevent unbounded growth in long-running server processes. Must be called with tokens.mu held.
func purgeExpiredTokensLocked(now int64) {
	for secret, rec := range tokens.m {
		if rec.expires < now {
			delete(tokens.m, secret)
		}
	}
}

// newTokenSecret generates the hex encoding of 32 bytes from crypto/rand.
//
// Uses crypto/rand rather than math/rand to keep tokens unpredictable
// (confirmation tokens are security-sensitive credentials; predictable PRNGs are unusable).
func newTokenSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure means the system entropy source is broken: panic (fail-closed).
		panic("confirmation: crypto/rand 读取失败: " + err.Error())
	}
	return hex.EncodeToString(b)
}
