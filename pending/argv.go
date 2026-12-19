package pending

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// ArgvSHA256 is the canonical fingerprint of "which argv was approved": sha256 over
// elements joined with NUL.
//
// The separator must be a byte that cannot appear in argv: joining with spaces would
// collide ["a b"] and ["a","b"], binding the approval to a different command. NUL
// cannot enter argv elements (rejected at parse time), so this join is injective.
func ArgvSHA256(argv []string) string {
	sum := sha256.Sum256([]byte(strings.Join(argv, "\x00")))
	return hex.EncodeToString(sum[:])
}
