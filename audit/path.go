package audit

// path.go — effective audit log path resolution.
//
// Precedence: an explicit path (Entry.LogPath) or DAEDALUS_AUDIT_LOG_PATH wins
// verbatim — caller intent is never redirected. Otherwise a configured system
// path (policy [audit].log_path) or the built-in system path
// /var/log/daedalus/audit.jsonl is treated as a candidate: it is probed, and a
// permission-class failure falls back to $HOME/.local/share/daedalus/audit.jsonl
// (core#252) so an unprivileged client still lands its entries on a chain.
//
// Invariant: the candidate-vs-fallback decision is taken once per process per
// candidate path; a chain split across two files is not a chain. The env
// override is caller intent and is re-read per call (used verbatim, never
// cached away).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// userAuditDir is the per-user audit directory under $HOME.
const userAuditDir = ".local/share/daedalus"

// auditPathResolver resolves the effective audit log path of one process.
// The inputs are injected so the resolution can be driven without touching
// the process environment.
type auditPathResolver struct {
	// systemPath is the built-in system-wide candidate tried when no
	// configured path is handed in.
	systemPath string
	// home returns the user's home directory.
	home func() string
	// env returns the caller's path override (DAEDALUS_AUDIT_LOG_PATH).
	env func() string
	// notice receives the one-shot fallback notice.
	notice func(msg string)

	mu sync.Mutex
	// resolved caches the candidate-vs-fallback decision per candidate path,
	// so one process never splits its chain across two files.
	resolved map[string]string
	notified bool
}

// processPathResolver is the resolver used by LogAudit, ResolveLogPath and
// ResolveLogPathFrom.
var processPathResolver = newAuditPathResolver()

// newAuditPathResolver builds the production resolver: the env override wins
// verbatim, then the system path, then the per-user fallback.
func newAuditPathResolver() *auditPathResolver {
	return &auditPathResolver{
		systemPath: systemLogPath,
		home:       func() string { return os.Getenv("HOME") },
		env:        func() string { return os.Getenv(EnvLogPath) },
		notice:     func(msg string) { fmt.Fprintln(os.Stderr, msg) },
	}
}

// ResolveLogPath returns the effective audit log path for this process.
//
// Precedence: DAEDALUS_AUDIT_LOG_PATH (verbatim) → the built-in system path
// (/var/log/daedalus/audit.jsonl) → $HOME/.local/share/daedalus/audit.jsonl
// when the system path is not writable.
//
// The path is probed by opening it, so the audit directory and an empty log
// file may be created; the system-vs-fallback decision is cached for the rest
// of the process. An empty string means no writable location exists (the
// "audit unavailable" signal shared with the copilot plugin). An env override
// is re-read per call and returned verbatim without probing: relocating it
// would rewrite caller intent, so an unusable override surfaces as a write
// error instead.
func ResolveLogPath() string {
	return ResolveLogPathFrom("")
}

// ResolveLogPathFrom returns the effective audit log path for a writer whose
// configured system path is configuredPath ("" means the built-in system path).
//
// Precedence: DAEDALUS_AUDIT_LOG_PATH (env) wins verbatim and is re-read on
// every call; otherwise configuredPath (or the built-in system path when it is
// empty) is probed and, on a permission-class failure (EACCES/EPERM/EROFS/ENOENT),
// falls back to $HOME/.local/share/daedalus/audit.jsonl. Any other errno does
// not relocate the chain. "" means no writable location exists.
//
// The configured-vs-fallback decision is made once per process per configured
// path, so one process never splits its chain across two files.
func ResolveLogPathFrom(configuredPath string) string {
	path, err := processPathResolver.resolveFrom(configuredPath)
	if err != nil {
		return ""
	}
	return path
}

// resolve returns the effective audit log path for the built-in system path.
func (r *auditPathResolver) resolve() (string, error) {
	return r.resolveFrom("")
}

// resolveFrom returns the effective audit log path for a writer whose
// configured system path is configuredPath ("" means the resolver's built-in
// system path).
//
// The env override is caller intent: it is re-read on every call and used
// verbatim — never probed, rewritten or relocated. Everything else is decided
// once per candidate path and cached, so a chain never splits across two files.
func (r *auditPathResolver) resolveFrom(configuredPath string) (string, error) {
	if env := r.envPath(); env != "" {
		// Caller intent wins verbatim: no probing, no rewriting, no fallback.
		return env, nil
	}
	candidate := configuredPath
	if candidate == "" {
		candidate = r.systemPath
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.resolved == nil {
		r.resolved = make(map[string]string)
	}
	if path, ok := r.resolved[candidate]; ok {
		return path, nil
	}
	if err := probeAuditPath(candidate, 0o755); err != nil {
		if !isPermissionErrno(err) {
			return "", err
		}
		fallback, ferr := r.fallbackPath(candidate, err)
		if ferr != nil {
			return "", ferr
		}
		r.resolved[candidate] = fallback
		r.notifyFallback(candidate, fallback)
		return fallback, nil
	}
	r.resolved[candidate] = candidate
	return candidate, nil
}

// fallbackPath resolves the per-user fallback path after the candidate path
// failed with a permission-class errno. Without HOME there is no fallback and
// the original error stands; when the fallback also fails, the error names
// both attempted paths.
func (r *auditPathResolver) fallbackPath(candidate string, candErr error) (string, error) {
	home := strings.TrimSpace(r.homePath())
	if home == "" {
		return "", candErr
	}
	path := filepath.Join(home, userAuditDir, "audit.jsonl")
	if err := probeAuditPath(path, 0o700); err != nil {
		return "", fmt.Errorf("audit: no writable audit log path: system path %s failed: %v; per-user path %s failed: %w",
			candidate, candErr, path, err)
	}
	return path, nil
}

// notifyFallback tells the operator once that the chain moved to a per-user
// file.
func (r *auditPathResolver) notifyFallback(candidate, fallback string) {
	if r.notified {
		return
	}
	r.notified = true
	msg := fmt.Sprintf("audit: system audit log path %s is not writable; using per-user audit log path %s", candidate, fallback)
	if r.notice != nil {
		r.notice(msg)
		return
	}
	fmt.Fprintln(os.Stderr, msg)
}

// probeAuditPath reports whether path can be opened for appending, creating
// the file and its directory when missing. The flags mirror the writer's own
// open, so the verdict matches what LogAudit will meet.
func probeAuditPath(path string, dirMode os.FileMode) error {
	if dir := filepath.Dir(path); dir != "" {
		_ = os.MkdirAll(dir, dirMode)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return err
	}
	return f.Close()
}

// isPermissionErrno reports whether err is a permission-class errno: this
// process may not write the location (EACCES / EPERM / EROFS), or its
// directory does not exist and could not be created (ENOENT). Any other
// errno is a transient failure that must not relocate the chain into another
// file.
func isPermissionErrno(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case syscall.EACCES, syscall.EPERM, syscall.EROFS, syscall.ENOENT:
		return true
	default:
		return false
	}
}

func (r *auditPathResolver) homePath() string {
	if r.home == nil {
		return os.Getenv("HOME")
	}
	return r.home()
}

func (r *auditPathResolver) envPath() string {
	if r.env == nil {
		return os.Getenv(EnvLogPath)
	}
	return r.env()
}
