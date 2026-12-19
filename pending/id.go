package pending

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// idPattern is the pending id shape gate. id comes from the command line and gets
// joined into file paths, so only safe filename characters are allowed and the first
// character cannot be a dot (blocks . / .. style relative path markers).
var idPattern = regexp.MustCompile(`^p-[A-Za-z0-9][A-Za-z0-9._-]*$`)

// DeriveID derives a pending id from the intent + executor uid.
//
// Determinism is what closes the loop: the AI calling again for the same intent does
// not need to remember the previous id to find the one a human approved; changing any
// parameter yields a new id, with no usable approval.
//
// The executor must be part of the derivation input: two users' assistants would collide
// on the same intent and one root approval would work for both agents; including the
// executor makes an approval valid for one person only.
//
// Join order and taking the first 8 bytes are a cross-repo contract — consumers have
// already issued ids with it; changing it breaks all historical approvals, so only
// parts outside the derivation algorithm can change.
func DeriveID(kind, unit, desiredState, scope string, executorUID uint32) string {
	intent := strings.Join([]string{
		kind, unit, desiredState, scope, strconv.FormatUint(uint64(executorUID), 10),
	}, "\x00")
	sum := sha256.Sum256([]byte(intent))
	return "p-" + hex.EncodeToString(sum[:8])
}

// ValidateID is the pending id shape gate: every command-line argument passes this before touching any path.
func ValidateID(id string) error {
	if id == "" {
		return fmt.Errorf("待办 id 为空")
	}
	if !idPattern.MatchString(id) {
		return fmt.Errorf("待办 id %q 非法(需匹配 %s)", id, idPattern)
	}
	return nil
}
