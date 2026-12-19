package audit

// tail.go — rotation seeding: when the active file is empty, take the previous
// segment's tail hash from <logPath>.tail.
//
// Design motivation: the hash chain's prev_hash only walks back within a single
// file. After rotation renames the old file away, the new active file is empty
// and lastEntryHash would return GenesisHash, breaking the chain. `rotate`
// atomically writes the previous segment's tail hash into <logPath>.tail before
// emptying the active file; LogAudit reads it for seeding when size==0 (see
// audit.go). The path is derivable from LogPath, so writers need not read policy.

import (
	"encoding/hex"
	"os"
	"strings"
)

// TailPath returns the .tail path for the active file: same directory as
// LogPath, with a ".tail" suffix.
func TailPath(logPath string) string { return logPath + ".tail" }

// readChainSeed reads the **first line** of <logPath>.tail and returns a valid
// 64-character lowercase hex hash; missing file / empty content / malformed →
// "" (the caller degrades to GenesisHash).
//
// Called only when the active file has size==0, so tail corruption in a
// non-empty file is never masked.
func readChainSeed(logPath string) string {
	lines := readTailLines(logPath)
	if len(lines) < 1 {
		return ""
	}
	return validHash(lines[0])
}

// readLastNonTxSeed reads the **second line** of <logPath>.tail (the
// entry_hash of the previous segment's last non-tx record); single-line old
// format / missing / malformed → "". For tx begin seeding on an empty active
// file after rotation (tx_prev_hash must continue the previous segment's last
// non-tx entry, not Genesis).
func readLastNonTxSeed(logPath string) string {
	lines := readTailLines(logPath)
	if len(lines) < 2 {
		return ""
	}
	return validHash(lines[1])
}

// readTailLines reads .tail and splits it into lines (trailing whitespace
// trimmed); read failure → nil.
func readTailLines(logPath string) []string {
	data, err := os.ReadFile(TailPath(logPath))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func validHash(s string) string {
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(s); err != nil {
		return ""
	}
	return s
}
