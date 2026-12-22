package audit

// fallback_test.go — effective audit log path resolution: the env override and
// an explicit Entry.LogPath win verbatim, otherwise the system path is tried
// first and falls back to $HOME when it is not writable (core#252).
//
// Every case drives the resolver through injected inputs (system path, HOME,
// env override, notice sink) so the assertions never depend on the uid
// running the test nor on /var/log/daedalus existing.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// newTestResolver builds a resolver with fully controlled inputs and a notice
// sink that records messages instead of writing them to stderr.
func newTestResolver(systemPath, home, envPath string, notices *[]string) *auditPathResolver {
	return &auditPathResolver{
		systemPath: systemPath,
		home:       func() string { return home },
		env:        func() string { return envPath },
		notice: func(msg string) {
			if notices != nil {
				*notices = append(*notices, msg)
			}
		},
	}
}

// unwritablePath returns an audit path whose parent can never be created (a
// dangling symlink), so opening it fails with ENOENT for every uid.
func unwritablePath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	link := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "absent"), link); err != nil {
		t.Fatalf("create dangling symlink: %v", err)
	}
	return filepath.Join(link, "audit.jsonl")
}

// fileAsParentPath returns an audit path whose parent is a regular file, so
// opening it fails with ENOTDIR (not a permission-class errno).
func fileAsParentPath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "regular-file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	return filepath.Join(file, "audit.jsonl")
}

func fallbackPath(home string) string {
	return filepath.Join(home, ".local", "share", "daedalus", "audit.jsonl")
}

// TestResolveLogPath_EnvOverrideWinsVerbatim: the env override is used
// exactly as given — no probing, no rewriting, no relocation.
func TestResolveLogPath_EnvOverrideWinsVerbatim(t *testing.T) {
	systemPath := unwritablePath(t)
	home := t.TempDir()
	envPath := filepath.Join(t.TempDir(), "env-audit.jsonl")
	r := newTestResolver(systemPath, home, envPath, nil)

	if _, err := logAudit(Entry{Identity: "cli", Tool: "t"}, r); err != nil {
		t.Fatalf("write via env override: %v", err)
	}
	if _, err := os.Stat(envPath); err != nil {
		t.Fatalf("entry did not land at the env path: %v", err)
	}
	if _, err := os.Stat(fallbackPath(home)); !os.IsNotExist(err) {
		t.Fatalf("env override must not trigger the fallback: %v", err)
	}
}

// TestResolveLogPath_EnvOverrideFailureKeepsPath: an env override that cannot
// be opened fails with that path named; the chain is never relocated.
func TestResolveLogPath_EnvOverrideFailureKeepsPath(t *testing.T) {
	systemPath := unwritablePath(t)
	home := t.TempDir()
	envPath := fileAsParentPath(t)
	r := newTestResolver(systemPath, home, envPath, nil)

	_, err := logAudit(Entry{Identity: "cli", Tool: "t"}, r)
	if err == nil {
		t.Fatal("expected an error for an unusable env override")
	}
	if !strings.Contains(err.Error(), envPath) {
		t.Fatalf("error does not name the env path %s: %v", envPath, err)
	}
	if _, serr := os.Stat(fallbackPath(home)); !os.IsNotExist(serr) {
		t.Fatalf("a failing env override must not relocate the chain: %v", serr)
	}
}

// TestResolveLogPath_ExplicitLogPathWinsVerbatim: an explicit Entry.LogPath is
// used exactly as given, including when it cannot be opened.
func TestResolveLogPath_ExplicitLogPathWinsVerbatim(t *testing.T) {
	systemPath := unwritablePath(t)
	home := t.TempDir()
	r := newTestResolver(systemPath, home, "", nil)

	bad := fileAsParentPath(t)
	_, err := logAudit(Entry{Identity: "cli", Tool: "t", LogPath: bad}, r)
	if err == nil {
		t.Fatal("expected an error for an unusable explicit path")
	}
	if !strings.Contains(err.Error(), bad) {
		t.Fatalf("error does not name the explicit path %s: %v", bad, err)
	}
	if _, serr := os.Stat(fallbackPath(home)); !os.IsNotExist(serr) {
		t.Fatalf("a failing explicit path must not relocate the chain: %v", serr)
	}

	good := filepath.Join(t.TempDir(), "explicit.jsonl")
	rec, err := logAudit(Entry{Identity: "cli", Tool: "t", LogPath: good}, r)
	if err != nil {
		t.Fatalf("write via explicit path: %v", err)
	}
	if rec.PrevHash != GenesisHash {
		t.Fatalf("explicit path chain start = %s, want the genesis hash", rec.PrevHash)
	}
	if _, err := os.Stat(good); err != nil {
		t.Fatalf("entry did not land at the explicit path: %v", err)
	}
}

// TestResolveLogPath_FallbackKeepsChainInHomeFile: when the system path is not
// writable the entries land in $HOME/.local/share/daedalus/audit.jsonl and the
// hash chain stays intact across entries.
func TestResolveLogPath_FallbackKeepsChainInHomeFile(t *testing.T) {
	systemPath := unwritablePath(t)
	home := t.TempDir()
	r := newTestResolver(systemPath, home, "", nil)

	first, err := logAudit(Entry{Identity: "cli", Tool: "first"}, r)
	if err != nil {
		t.Fatalf("first entry: %v", err)
	}
	second, err := logAudit(Entry{Identity: "cli", Tool: "second"}, r)
	if err != nil {
		t.Fatalf("second entry: %v", err)
	}
	if second.PrevHash != first.EntryHash {
		t.Fatalf("chain broken: second prev_hash=%s, first entry_hash=%s", second.PrevHash, first.EntryHash)
	}

	path := fallbackPath(home)
	if n, err := Verify(path); err != nil || n != 2 {
		t.Fatalf("fallback chain verify: n=%d err=%v", n, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("fallback file missing: %v", err)
	}
	if _, err := os.Stat(systemPath); !os.IsNotExist(err) {
		t.Fatalf("the system path must stay untouched: %v", err)
	}
	fi, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("stat fallback dir: %v", err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("fallback dir mode = %o, want 700", fi.Mode().Perm())
	}
}

// TestResolveLogPath_BothPathsUnavailableErrorNamesBoth: with neither the
// system path nor the per-user path usable the error names both attempts.
func TestResolveLogPath_BothPathsUnavailableErrorNamesBoth(t *testing.T) {
	systemPath := unwritablePath(t)
	home := filepath.Join(filepath.Dir(systemPath), "home")
	path := fallbackPath(home)
	r := newTestResolver(systemPath, home, "", nil)

	_, err := logAudit(Entry{Identity: "cli", Tool: "t"}, r)
	if err == nil {
		t.Fatal("expected an error when no audit location is writable")
	}
	msg := err.Error()
	if !strings.Contains(msg, systemPath) {
		t.Fatalf("error does not name the system path %s: %v", systemPath, err)
	}
	if !strings.Contains(msg, path) {
		t.Fatalf("error does not name the fallback path %s: %v", path, err)
	}
	if _, serr := os.Stat(path); !os.IsNotExist(serr) {
		t.Fatalf("fallback file must not be created: %v", serr)
	}
	if _, serr := os.Stat(systemPath); !os.IsNotExist(serr) {
		t.Fatalf("system file must not be created: %v", serr)
	}
}

// TestResolveLogPath_NoHomeNoFallback: without HOME there is no fallback, so
// the system path error is returned as is.
func TestResolveLogPath_NoHomeNoFallback(t *testing.T) {
	systemPath := unwritablePath(t)
	r := newTestResolver(systemPath, "", "", nil)

	_, err := logAudit(Entry{Identity: "cli", Tool: "t"}, r)
	if err == nil {
		t.Fatal("expected an error when HOME is unset")
	}
	if !strings.Contains(err.Error(), systemPath) {
		t.Fatalf("error does not name the system path %s: %v", systemPath, err)
	}
}

// TestResolveLogPath_NonPermissionErrnoDoesNotFallback: a transient failure
// (not a permission-class errno) keeps the chain where it is.
func TestResolveLogPath_NonPermissionErrnoDoesNotFallback(t *testing.T) {
	home := t.TempDir()
	systemPath := fileAsParentPath(t)
	r := newTestResolver(systemPath, home, "", nil)

	_, err := logAudit(Entry{Identity: "cli", Tool: "t"}, r)
	if err == nil {
		t.Fatal("expected an error for an unusable system path")
	}
	if !strings.Contains(err.Error(), systemPath) {
		t.Fatalf("error does not name the system path %s: %v", systemPath, err)
	}
	if _, serr := os.Stat(fallbackPath(home)); !os.IsNotExist(serr) {
		t.Fatalf("a non-permission failure must not relocate the chain: %v", serr)
	}
}

// TestIsPermissionErrno_ClassifiesPermissionClassOnly pins the errno
// classifier: only EACCES / EPERM / EROFS / ENOENT justify the fallback.
func TestIsPermissionErrno_ClassifiesPermissionClassOnly(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EACCES, syscall.EPERM, syscall.EROFS, syscall.ENOENT} {
		err := &os.PathError{Op: "open", Path: "/x/audit.jsonl", Err: errno}
		if !isPermissionErrno(err) {
			t.Errorf("%v must be classified as a permission errno", errno)
		}
	}
	for _, errno := range []syscall.Errno{syscall.EMFILE, syscall.EIO, syscall.ENOTDIR, syscall.EISDIR, syscall.ELOOP} {
		err := &os.PathError{Op: "open", Path: "/x/audit.jsonl", Err: errno}
		if isPermissionErrno(err) {
			t.Errorf("%v must not be classified as a permission errno", errno)
		}
	}
	if isPermissionErrno(errors.New("boom")) {
		t.Error("a non-errno error must not be classified as a permission errno")
	}
	if isPermissionErrno(nil) {
		t.Error("nil must not be classified as a permission errno")
	}
}

// TestResolveLogPath_FallbackNoticePrintedOnce: the operator sees one line
// naming the path in use, not one line per entry.
func TestResolveLogPath_FallbackNoticePrintedOnce(t *testing.T) {
	systemPath := unwritablePath(t)
	home := t.TempDir()
	var notices []string
	r := newTestResolver(systemPath, home, "", &notices)

	for i := 0; i < 3; i++ {
		if _, err := logAudit(Entry{Identity: "cli", Tool: "t"}, r); err != nil {
			t.Fatalf("entry %d: %v", i+1, err)
		}
	}
	if len(notices) != 1 {
		t.Fatalf("notice count = %d, want 1", len(notices))
	}
	msg := notices[0]
	if !strings.Contains(msg, fallbackPath(home)) {
		t.Fatalf("notice does not name the path in use: %q", msg)
	}
	if strings.Contains(msg, "\n") {
		t.Fatalf("notice must be a single line: %q", msg)
	}
}

// TestResolveLogPath_ResolutionCachedPerProcess: the path is decided once, so
// a later HOME change cannot split the chain across two files.
func TestResolveLogPath_ResolutionCachedPerProcess(t *testing.T) {
	systemPath := unwritablePath(t)
	homeA := t.TempDir()
	homeB := t.TempDir()
	calls := 0
	r := &auditPathResolver{
		systemPath: systemPath,
		home: func() string {
			calls++
			if calls == 1 {
				return homeA
			}
			return homeB
		},
		env:    func() string { return "" },
		notice: func(string) {},
	}

	first, err := logAudit(Entry{Identity: "cli", Tool: "first"}, r)
	if err != nil {
		t.Fatalf("first entry: %v", err)
	}
	second, err := logAudit(Entry{Identity: "cli", Tool: "second"}, r)
	if err != nil {
		t.Fatalf("second entry: %v", err)
	}
	if second.PrevHash != first.EntryHash {
		t.Fatalf("chain broken across entries: %s vs %s", second.PrevHash, first.EntryHash)
	}
	if _, err := os.Stat(fallbackPath(homeA)); err != nil {
		t.Fatalf("first resolved path not used: %v", err)
	}
	if _, err := os.Stat(fallbackPath(homeB)); !os.IsNotExist(err) {
		t.Fatalf("a later HOME must not relocate the chain: %v", err)
	}
}

// TestResolveLogPath_EnvOverrideIsRereadPerCall: the env override is caller
// intent, so it is honoured verbatim on every call. A process that changes the
// env (a test harness, a supervisor) must not keep writing to the path that
// was decided earlier.
func TestResolveLogPath_EnvOverrideIsRereadPerCall(t *testing.T) {
	home := t.TempDir()
	first := filepath.Join(t.TempDir(), "first.jsonl")
	second := filepath.Join(t.TempDir(), "second.jsonl")
	calls := 0
	r := &auditPathResolver{
		systemPath: unwritablePath(t),
		home:       func() string { return home },
		env: func() string {
			calls++
			if calls == 1 {
				return first
			}
			return second
		},
		notice: func(string) {},
	}

	if _, err := logAudit(Entry{Identity: "cli", Tool: "t"}, r); err != nil {
		t.Fatalf("first entry: %v", err)
	}
	if _, err := logAudit(Entry{Identity: "cli", Tool: "t"}, r); err != nil {
		t.Fatalf("second entry: %v", err)
	}
	if _, err := os.Stat(first); err != nil {
		t.Fatalf("the first env path was not used: %v", err)
	}
	if _, err := os.Stat(second); err != nil {
		t.Fatalf("the second env path was not used: %v", err)
	}
}

// TestResolveLogPath_ExportedReportsUnavailable: the exported resolver returns
// the effective path, or "" when no writable location exists.
func TestResolveLogPath_ExportedReportsUnavailable(t *testing.T) {
	orig := processPathResolver
	t.Cleanup(func() { processPathResolver = orig })

	processPathResolver = newTestResolver(unwritablePath(t), "", "", nil)
	if got := ResolveLogPath(); got != "" {
		t.Fatalf("ResolveLogPath = %q, want an empty string when nothing is writable", got)
	}

	home := t.TempDir()
	processPathResolver = newTestResolver(unwritablePath(t), home, "", nil)
	if got := ResolveLogPath(); got != fallbackPath(home) {
		t.Fatalf("ResolveLogPath = %q, want %q", got, fallbackPath(home))
	}

	envPath := filepath.Join(t.TempDir(), "env-audit.jsonl")
	processPathResolver = newTestResolver(unwritablePath(t), home, envPath, nil)
	if got := ResolveLogPath(); got != envPath {
		t.Fatalf("ResolveLogPath = %q, want the env path %q", got, envPath)
	}
}
