package audit

// path_from_test.go — ResolveLogPathFrom: a configured policy path is a
// candidate (probed, with the per-user fallback on a permission-class
// failure), not caller intent; the env override and Entry.LogPath stay
// verbatim.
//
// Every case drives the exported resolver through a swapped process resolver
// with injected HOME/env/notice, so the assertions never depend on the uid
// running the test nor on /var/log/daedalus existing.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// useProcessResolver swaps the package-level resolver for the duration of the
// test so ResolveLogPathFrom sees injected inputs. Not parallel-safe by
// design: processPathResolver is package state.
func useProcessResolver(t *testing.T, r *auditPathResolver) {
	t.Helper()
	orig := processPathResolver
	processPathResolver = r
	t.Cleanup(func() { processPathResolver = orig })
}

// TestResolveLogPathFrom_ConfiguredCandidateWritableIsUsedVerbatim: a
// configured candidate that is writable is used as is; the $HOME fallback is
// never created.
func TestResolveLogPathFrom_ConfiguredCandidateWritableIsUsedVerbatim(t *testing.T) {
	home := t.TempDir()
	configured := filepath.Join(t.TempDir(), "configured", "audit.jsonl")
	r := newTestResolver(unwritablePath(t), home, "", nil)
	useProcessResolver(t, r)

	got := ResolveLogPathFrom(configured)
	if got != configured {
		t.Fatalf("ResolveLogPathFrom(%q) = %q, want the configured path", configured, got)
	}
	rec, err := logAudit(Entry{Identity: "cli", Tool: "t", LogPath: got}, r)
	if err != nil {
		t.Fatalf("write to the configured path: %v", err)
	}
	if rec.PrevHash != GenesisHash {
		t.Fatalf("configured chain start = %s, want the genesis hash", rec.PrevHash)
	}
	if _, err := os.Stat(configured); err != nil {
		t.Fatalf("entry did not land at the configured path: %v", err)
	}
	if _, err := os.Stat(fallbackPath(home)); !os.IsNotExist(err) {
		t.Fatalf("a writable configured path must not create the $HOME fallback: %v", err)
	}
}

// TestResolveLogPathFrom_UnwritableConfiguredFallsBackToHome: a configured
// candidate that fails with a permission-class errno falls over to
// $HOME/.local/share/daedalus/audit.jsonl and the chain stays intact there.
func TestResolveLogPathFrom_UnwritableConfiguredFallsBackToHome(t *testing.T) {
	home := t.TempDir()
	configured := unwritablePath(t)
	var notices []string
	r := newTestResolver(unwritablePath(t), home, "", &notices)
	useProcessResolver(t, r)

	got := ResolveLogPathFrom(configured)
	want := fallbackPath(home)
	if got != want {
		t.Fatalf("ResolveLogPathFrom(%q) = %q, want the fallback %q", configured, got, want)
	}
	first, err := logAudit(Entry{Identity: "cli", Tool: "first", LogPath: got}, r)
	if err != nil {
		t.Fatalf("first entry: %v", err)
	}
	second, err := logAudit(Entry{Identity: "cli", Tool: "second", LogPath: got}, r)
	if err != nil {
		t.Fatalf("second entry: %v", err)
	}
	if second.PrevHash != first.EntryHash {
		t.Fatalf("chain broken: second prev_hash=%s, first entry_hash=%s", second.PrevHash, first.EntryHash)
	}
	if n, err := Verify(want); err != nil || n != 2 {
		t.Fatalf("fallback chain verify: n=%d err=%v", n, err)
	}
	if _, err := os.Stat(configured); !os.IsNotExist(err) {
		t.Fatalf("the configured path must stay untouched: %v", err)
	}
	if len(notices) != 1 {
		t.Fatalf("notice count = %d, want 1", len(notices))
	}
	wantNotice := "audit: system audit log path " + configured + " is not writable; using per-user audit log path " + want
	if notices[0] != wantNotice {
		t.Fatalf("notice = %q, want %q", notices[0], wantNotice)
	}
}

// TestResolveLogPathFrom_NonPermissionErrnoDoesNotRelocate: a transient errno
// (ENOTDIR here) is surfaced naming the configured path; the chain is not
// relocated to $HOME.
func TestResolveLogPathFrom_NonPermissionErrnoDoesNotRelocate(t *testing.T) {
	home := t.TempDir()
	configured := fileAsParentPath(t)
	r := newTestResolver(unwritablePath(t), home, "", nil)
	useProcessResolver(t, r)

	got, err := r.resolveFrom(configured)
	if err == nil {
		t.Fatal("expected an error for a configured path ending in a non-permission errno")
	}
	if got != "" {
		t.Fatalf("resolveFrom(%q) = %q, want an empty path on error", configured, got)
	}
	if !strings.Contains(err.Error(), configured) {
		t.Fatalf("error does not name the configured path %s: %v", configured, err)
	}
	if got := ResolveLogPathFrom(configured); got != "" {
		t.Fatalf("ResolveLogPathFrom(%q) = %q, want an empty string", configured, got)
	}
	if _, serr := os.Stat(fallbackPath(home)); !os.IsNotExist(serr) {
		t.Fatalf("a non-permission failure must not relocate the chain: %v", serr)
	}
}

// TestResolveLogPathFrom_EnvOverrideWinsVerbatimOverConfigured: the env
// override outranks a configured candidate and is used verbatim even when it
// is unwritable; neither the candidate nor the fallback is touched.
func TestResolveLogPathFrom_EnvOverrideWinsVerbatimOverConfigured(t *testing.T) {
	home := t.TempDir()
	configured := filepath.Join(t.TempDir(), "configured.jsonl")
	envPath := fileAsParentPath(t)
	r := newTestResolver(unwritablePath(t), home, envPath, nil)
	useProcessResolver(t, r)

	got := ResolveLogPathFrom(configured)
	if got != envPath {
		t.Fatalf("ResolveLogPathFrom(%q) = %q, want the env path %q verbatim", configured, got, envPath)
	}
	_, err := logAudit(Entry{Identity: "cli", Tool: "t", LogPath: got}, r)
	if err == nil {
		t.Fatal("expected a write error for the unwritable env override")
	}
	if !strings.Contains(err.Error(), envPath) {
		t.Fatalf("error does not name the env path %s: %v", envPath, err)
	}
	if _, serr := os.Stat(configured); !os.IsNotExist(serr) {
		t.Fatalf("the configured candidate must not be probed while the env override is set: %v", serr)
	}
	if _, serr := os.Stat(fallbackPath(home)); !os.IsNotExist(serr) {
		t.Fatalf("a failing env override must not relocate the chain: %v", serr)
	}
}

// TestResolveLogPathFrom_EmptyMatchesResolveLogPath: configuredPath == ""
// means the built-in system path and yields the same result as ResolveLogPath.
func TestResolveLogPathFrom_EmptyMatchesResolveLogPath(t *testing.T) {
	home := t.TempDir()
	sysPath := unwritablePath(t)
	r := newTestResolver(sysPath, home, "", nil)
	useProcessResolver(t, r)

	fromEmpty := ResolveLogPathFrom("")
	fromBuiltIn := ResolveLogPath()
	if fromEmpty != fromBuiltIn {
		t.Fatalf("ResolveLogPathFrom(\"\") = %q, ResolveLogPath() = %q; want the same path", fromEmpty, fromBuiltIn)
	}
	if fromEmpty != fallbackPath(home) {
		t.Fatalf("ResolveLogPathFrom(\"\") = %q, want the fallback %q", fromEmpty, fallbackPath(home))
	}
	if _, err := os.Stat(fallbackPath(home)); err != nil {
		t.Fatalf("fallback file missing: %v", err)
	}
}

// TestResolveLogPathFrom_CachedPerConfiguredPath: the decision is made once
// per configured path, so deleting the candidate afterwards does not relocate
// the chain; a different configured path resolves independently.
func TestResolveLogPathFrom_CachedPerConfiguredPath(t *testing.T) {
	home := t.TempDir()
	dirA := t.TempDir()
	configuredA := filepath.Join(dirA, "audit.jsonl")
	configuredB := unwritablePath(t)
	var notices []string
	r := newTestResolver(unwritablePath(t), home, "", &notices)
	useProcessResolver(t, r)

	if got := ResolveLogPathFrom(configuredA); got != configuredA {
		t.Fatalf("ResolveLogPathFrom(%q) = %q, want the configured path", configuredA, got)
	}
	// Replace the candidate's directory with a dangling symlink: a re-probe
	// would fail with ENOENT (permission-class) and relocate to $HOME.
	if err := os.RemoveAll(dirA); err != nil {
		t.Fatalf("remove candidate dir: %v", err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "absent"), dirA); err != nil {
		t.Fatalf("dangling symlink: %v", err)
	}
	if got := ResolveLogPathFrom(configuredA); got != configuredA {
		t.Fatalf("second call = %q, want the cached decision %q", got, configuredA)
	}
	if _, err := os.Stat(fallbackPath(home)); !os.IsNotExist(err) {
		t.Fatalf("the cached decision must not relocate to the fallback: %v", err)
	}

	if got := ResolveLogPathFrom(configuredB); got != fallbackPath(home) {
		t.Fatalf("ResolveLogPathFrom(%q) = %q, want the fallback %q", configuredB, got, fallbackPath(home))
	}
	if len(notices) != 1 {
		t.Fatalf("notice count = %d, want 1", len(notices))
	}
}

// TestResolveLogPathFrom_EnvOverrideRereadPerCall: the env override is never
// cached; setting it after a configured path was already decided must win on
// the next call.
func TestResolveLogPathFrom_EnvOverrideRereadPerCall(t *testing.T) {
	home := t.TempDir()
	configured := filepath.Join(t.TempDir(), "configured.jsonl")
	envPath := filepath.Join(t.TempDir(), "env.jsonl")
	current := ""
	r := &auditPathResolver{
		systemPath: unwritablePath(t),
		home:       func() string { return home },
		env:        func() string { return current },
		notice:     func(string) {},
	}
	useProcessResolver(t, r)

	if got := ResolveLogPathFrom(configured); got != configured {
		t.Fatalf("without env: got %q, want the configured path %q", got, configured)
	}
	current = envPath
	if got := ResolveLogPathFrom(configured); got != envPath {
		t.Fatalf("with env: got %q, want the env path %q", got, envPath)
	}
	rec, err := logAudit(Entry{Identity: "cli", Tool: "t", LogPath: ResolveLogPathFrom(configured)}, r)
	if err != nil {
		t.Fatalf("write via the env path: %v", err)
	}
	if rec.PrevHash != GenesisHash {
		t.Fatalf("env chain start = %s, want the genesis hash", rec.PrevHash)
	}
	if _, err := os.Stat(envPath); err != nil {
		t.Fatalf("entry did not land at the env path: %v", err)
	}
	// The candidate was probed before the env override appeared, so an empty
	// file may exist there; it must hold no entry.
	if n, err := Verify(configured); err != nil || n != 0 {
		t.Fatalf("configured candidate holds %d entries (err=%v), want none", n, err)
	}
}

// TestResolveLogPathFrom_NoHomeNoFallback: with HOME unset there is no
// fallback, so the error names the configured path only.
func TestResolveLogPathFrom_NoHomeNoFallback(t *testing.T) {
	configured := unwritablePath(t)
	r := newTestResolver(unwritablePath(t), "", "", nil)
	useProcessResolver(t, r)

	got, err := r.resolveFrom(configured)
	if err == nil {
		t.Fatal("expected an error when HOME is unset and the configured path is unwritable")
	}
	if got != "" {
		t.Fatalf("resolveFrom(%q) = %q, want an empty path on error", configured, got)
	}
	if !strings.Contains(err.Error(), configured) {
		t.Fatalf("error does not name the configured path %s: %v", configured, err)
	}
	if strings.Contains(err.Error(), ".local/share/daedalus") {
		t.Fatalf("no-fallback error must not name a per-user path: %v", err)
	}
	if got := ResolveLogPathFrom(configured); got != "" {
		t.Fatalf("ResolveLogPathFrom(%q) = %q, want an empty string", configured, got)
	}
}

// TestResolveLogPathFrom_BothUnavailableNamesBoth: when neither the configured
// candidate nor the per-user path is writable, the error names both attempts.
func TestResolveLogPathFrom_BothUnavailableNamesBoth(t *testing.T) {
	configured := unwritablePath(t)
	home := filepath.Join(filepath.Dir(configured), "home")
	perUser := fallbackPath(home)
	r := newTestResolver(unwritablePath(t), home, "", nil)
	useProcessResolver(t, r)

	got, err := r.resolveFrom(configured)
	if err == nil {
		t.Fatal("expected an error when no audit location is writable")
	}
	if got != "" {
		t.Fatalf("resolveFrom(%q) = %q, want an empty path on error", configured, got)
	}
	msg := err.Error()
	if !strings.Contains(msg, configured) {
		t.Fatalf("error does not name the configured path %s: %v", configured, err)
	}
	if !strings.Contains(msg, perUser) {
		t.Fatalf("error does not name the per-user path %s: %v", perUser, err)
	}
	if _, serr := os.Stat(perUser); !os.IsNotExist(serr) {
		t.Fatalf("per-user file must not be created: %v", serr)
	}
	if _, serr := os.Stat(configured); !os.IsNotExist(serr) {
		t.Fatalf("configured file must not be created: %v", serr)
	}
}

// TestResolveLogPathFrom_NoticeOncePerProcess: the fallback notice fires once
// per process even when several distinct configured paths fall over, and it
// names the configured path followed by the per-user path.
func TestResolveLogPathFrom_NoticeOncePerProcess(t *testing.T) {
	home := t.TempDir()
	var notices []string
	r := newTestResolver(unwritablePath(t), home, "", &notices)
	useProcessResolver(t, r)

	cfgA := unwritablePath(t)
	cfgB := unwritablePath(t)
	if got := ResolveLogPathFrom(cfgA); got != fallbackPath(home) {
		t.Fatalf("ResolveLogPathFrom(%q) = %q, want the fallback %q", cfgA, got, fallbackPath(home))
	}
	if got := ResolveLogPathFrom(cfgB); got != fallbackPath(home) {
		t.Fatalf("ResolveLogPathFrom(%q) = %q, want the fallback %q", cfgB, got, fallbackPath(home))
	}
	if len(notices) != 1 {
		t.Fatalf("notice count = %d, want 1 (once per process)", len(notices))
	}
	want := "audit: system audit log path " + cfgA + " is not writable; using per-user audit log path " + fallbackPath(home)
	if notices[0] != want {
		t.Fatalf("notice = %q, want %q", notices[0], want)
	}
}
