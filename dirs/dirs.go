// Package dirs provides the unified resolution chain for state/tx root paths.
//
// v1 execution model: daedalus-tx is the calling user's own process (no systemd unit);
// user-domain restrictions are unconditionally enforced by adapter path guards.
// Resolution chain: env override (must be an absolute path) → system probe → $HOME
// fallback → explicit error; all candidates unusable returns ErrNoUsablePath and never
// silently falls back to "/". Known limit: host-side state is isolated by DynamicUser
// under /var/lib/private/daedalus and invisible to user mode; v1 state memory is
// isolated per context, namespace-escape hacks forbidden.
package dirs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	// EnvTxDir overrides the transaction log root dir; the value must be an absolute path (relative or empty errors outright).
	EnvTxDir = "DAEDALUS_TX_DIR"
	// EnvStatePath overrides the state memory file path; the value must be an absolute path.
	EnvStatePath = "DAEDALUS_STATE_PATH"

	// TxSystemDir is the in-image transaction log root dir (unit-side writes are isolated per context by the known limit above).
	TxSystemDir = "/var/lib/daedalus/tx"
	TxHomeRel   = ".local/share/daedalus/tx"

	StateSystemFile = "/var/lib/daedalus/state.jsonl"
	StateHomeRel    = ".local/share/daedalus/state.jsonl"
)

// Sentinel errors: callers can use errors.Is to distinguish "misconfiguration" from "nowhere writable".
var (
	// ErrEnvNotAbsolute means the override variable exists but is empty or relative — reject
	// outright, never silently ignore (same fail-closed convention as policy).
	ErrEnvNotAbsolute = errors.New("dirs: 覆盖变量为空值或非绝对路径")
	// ErrNoUsablePath means all candidates are unusable — explicit error, never silent fallback to "/" or similar.
	ErrNoUsablePath = errors.New("dirs: env/系统/$HOME 候选均不可用")
)

// Dir resolves a directory-type root (tx log dir etc.): env → system probe → $HOME
// fallback → explicit error. A matched directory candidate is probed to ensure it exists
// (system/fallback candidates too).
func Dir(envVar, systemDir, homeRelDir string) (string, error) {
	return resolve(envVar, systemDir, homeRelDir, probeDir)
}

// File resolves a file-type path (state.jsonl etc.): same candidate order as Dir; the
// probe applies only to the file's parent dir (never creates the file itself; the caller writes content).
func File(envVar, systemFile, homeRelFile string) (string, error) {
	return resolve(envVar, systemFile, homeRelFile, func(p string) bool {
		return probeDir(filepath.Dir(p))
	})
}

func TxRoot() (string, error) { return Dir(EnvTxDir, TxSystemDir, TxHomeRel) }

func StateFile() (string, error) { return File(EnvStatePath, StateSystemFile, StateHomeRel) }

// resolve is the shared Dir/File chain: test each candidate with usable and return the
// first usable one; all unusable → ErrNoUsablePath.
func resolve(envVar, systemPath, homeRel string, usable func(string) bool) (string, error) {
	var candidates []string
	if v, ok := os.LookupEnv(envVar); ok {
		if !filepath.IsAbs(v) {
			return "", fmt.Errorf("%w: %s=%q", ErrEnvNotAbsolute, envVar, v)
		}
		candidates = append(candidates, v)
	}
	candidates = append(candidates, systemPath)
	if home := os.Getenv("HOME"); home != "" {
		candidates = append(candidates, filepath.Join(home, homeRel))
	}

	for _, c := range candidates {
		if usable(c) {
			return c, nil
		}
	}
	return "", fmt.Errorf("%w(候选: %v)", ErrNoUsablePath, candidates)
}

// probeDir probes directory usability: MkdirAll (including intermediate dirs), then write
// and delete a unique sentinel file — an existing but unwritable dir (e.g. mode 0500) is
// also unusable. Any failing step means unusable.
func probeDir(dir string) bool {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false
	}
	f, err := os.CreateTemp(dir, ".daedalus-dirs-probe-*")
	if err != nil {
		return false
	}
	if err := f.Close(); err != nil {
		return false
	}
	return os.Remove(f.Name()) == nil
}
