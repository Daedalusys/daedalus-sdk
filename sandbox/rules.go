// Rule text layer of package sandbox: the access vocabulary, the rule parser
// and the same-path merge. Package doc and invariants live in doc.go.

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// Access is a set of Landlock filesystem access rights.
//
// The bit positions are the kernel's LANDLOCK_ACCESS_FS_* bits, so a set can
// be handed to the ruleset constructor unchanged.
type Access uint64

// Fine-grained access rights.
const (
	AccessExecute   Access = 1 << 0
	AccessWriteFile Access = 1 << 1
	AccessReadFile  Access = 1 << 2
	AccessReadDir   Access = 1 << 3
)

// Permission tokens, one per word a rule line may use. A rule grants exactly
// what its token names: `read` grants no write right, so a path listed only as
// `read` cannot be written.
const (
	AccessRead      = AccessReadFile | AccessReadDir
	AccessReadExec  = AccessReadFile | AccessReadDir | AccessExecute
	AccessWrite     = AccessWriteFile
	AccessReadWrite = AccessReadFile | AccessReadDir | AccessWriteFile
)

// permissionTokens maps a rule word to its access set. The vocabulary is
// closed: an unknown word is an error, never a silent default.
var permissionTokens = map[string]Access{
	"read":       AccessRead,
	"read+exec":  AccessReadExec,
	"write":      AccessWrite,
	"read+write": AccessReadWrite,
}

// ErrInvalidRules marks every rule failure: malformed text, an unreadable
// rule file, or an empty rule set. Callers fail closed on it.
var ErrInvalidRules = errors.New("sandbox: invalid rules")

// Rule grants access rights on one absolute path.
type Rule struct {
	Path   string
	Access Access
}

// ParseRules parses rule text.
//
// Each line is "<absolute path> | <permission>"; blank lines and lines
// starting with "#" are ignored. A path that does not exist is not an error
// here, and an empty rule set is: an empty set would constrain nothing.
func ParseRules(raw []byte) ([]Rule, error) {
	var rules []Rule

	for i, line := range strings.Split(string(raw), "\n") {
		lineNo := i + 1
		text := strings.TrimSpace(line)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}

		sep := strings.Index(text, "|")
		if sep < 0 {
			return nil, fmt.Errorf("%w: line %d: missing %q separator", ErrInvalidRules, lineNo, "|")
		}

		path := strings.TrimSpace(text[:sep])
		word := strings.TrimSpace(text[sep+1:])

		if path == "" || !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("%w: line %d: path must be absolute: %q", ErrInvalidRules, lineNo, path)
		}
		access, ok := permissionTokens[word]
		if !ok {
			return nil, fmt.Errorf("%w: line %d: unknown permission %q", ErrInvalidRules, lineNo, word)
		}

		rules = append(rules, Rule{Path: path, Access: access})
	}

	if len(rules) == 0 {
		return nil, fmt.Errorf("%w: no rules found", ErrInvalidRules)
	}

	return rules, nil
}

// ParseRulesFile reads a rule file and parses it. An unreadable file fails
// closed with ErrInvalidRules.
func ParseRulesFile(path string) ([]Rule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: read %q: %w", ErrInvalidRules, path, err)
	}
	return ParseRules(raw)
}

// MergeRules merges rule sets, collapsing repeated paths into one rule whose
// access is the union of the merged rights.
//
// First-appearance order is preserved so the applied ruleset stays stable and
// reviewable. Extra sets are merged after `in`, which lets a caller add
// rules it derived at runtime (for example the re-executed binary's own path)
// without rebuilding the slice.
func MergeRules(in []Rule, extra ...[]Rule) []Rule {
	var order []string
	merged := make(map[string]Access)

	for _, set := range append([][]Rule{in}, extra...) {
		for _, r := range set {
			if _, seen := merged[r.Path]; !seen {
				order = append(order, r.Path)
				merged[r.Path] = r.Access
				continue
			}
			merged[r.Path] |= r.Access
		}
	}

	out := make([]Rule, 0, len(order))
	for _, path := range order {
		out = append(out, Rule{Path: path, Access: merged[path]})
	}
	return out
}
