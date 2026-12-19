// Package slot defines the shared vocabulary of the Provider/Slot architecture:
// only the swappable-level enum, no registry/dispatcher/wiring logic — Core holds the
// interface, provider wiring happens at the consumer's cmd/daemon construction time
// (the mirror is the complete list).
//
// Single semantic source of truth is docs/provider-slot.md; this package and the tool
// risk tiers (L0/L1/L2 risk tiers) are two orthogonal vocabularies: token shapes are
// both Ln, but their meanings must not cross-reference.
package slot

// Level is the swappability ceiling self-declared by a provider, using native Ln tokens, frozen byte for byte.
type Level string

// The full level set (semantics see docs/provider-slot.md §1):
//   - L0: build-time selectable, chosen at build time, the mirror is the complete list;
//   - L1: restart-time replaceable, replace implementation on restart (e.g. KWallet → Vault);
//   - L2: runtime load/unload, runtime plugin load/unload (e.g. UI / MCP / Skill plugins);
//   - L3: state-preserving hot swap, hot-swap after state migration (future MemoryProvider).
const (
	LevelBuild   Level = "L0"
	LevelRestart Level = "L1"
	LevelRuntime Level = "L2"
	LevelHotSwap Level = "L3"
)

// Valid reports whether token is in the level universe (provider-declared access gate).
func (l Level) Valid() bool {
	switch l {
	case LevelBuild, LevelRestart, LevelRuntime, LevelHotSwap:
		return true
	default:
		return false
	}
}
