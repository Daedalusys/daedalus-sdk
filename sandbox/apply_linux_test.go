package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func requireKernelABI(t *testing.T) int {
	t.Helper()
	abi, err := ABI()
	if err != nil {
		if errors.Is(err, ErrUnsupported) {
			t.Skipf("kernel has no Landlock: %v", err)
		}
		t.Fatalf("ABI() returned error: %v", err)
	}
	return abi
}

func requireChildOK(t *testing.T, fields map[string]string) {
	t.Helper()
	if msg := fields["error"]; msg != "" {
		t.Fatalf("child failed: %s", msg)
	}
}

func writeFixtureFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write fixture %s: %v", name, err)
	}
	return path
}

// TestApplyRuleset_DeniesUnlistedPath pins that a path outside the rule set
// is rejected by open(2) after applyRuleset succeeds.
func TestApplyRuleset_DeniesUnlistedPath(t *testing.T) {
	abi := requireKernelABI(t)
	mode := SelectMode(abi)

	dir := t.TempDir()
	allowed := writeFixtureFile(t, dir, "allowed.txt", "allowed\n")
	probe := writeFixtureFile(t, dir, "probe.txt", "probe\n")

	lines := []string{allowed + " | read"}
	if mode == ModeReexec {
		self, err := os.Executable()
		if err != nil {
			t.Fatalf("resolve executable: %v", err)
		}
		lines = append(lines, self+" | read+exec")
	}
	rulesPath := writeRulesFile(t, lines)

	fields := runChild(t, map[string]string{
		testEnvMode:    string(mode),
		testEnvRules:   rulesPath,
		testEnvProbe:   probe,
		testEnvThreads: "1",
	})
	requireChildOK(t, fields)
	if fields["probe"] != "denied" {
		t.Errorf("probe = %q, want denied", fields["probe"])
	}
	if fields["denied_threads"] != "1/1" {
		t.Errorf("denied_threads = %q, want 1/1", fields["denied_threads"])
	}
}

// TestApplyRuleset_RejectsUnlistedPathFromEveryThread is the pinned evidence
// for the every-thread requirement: eight locked OS threads must all see the
// denial after the ruleset takes effect.
func TestApplyRuleset_RejectsUnlistedPathFromEveryThread(t *testing.T) {
	abi := requireKernelABI(t)
	mode := SelectMode(abi)

	dir := t.TempDir()
	allowed := writeFixtureFile(t, dir, "allowed.txt", "allowed\n")
	probe := writeFixtureFile(t, dir, "probe.txt", "probe\n")

	lines := []string{allowed + " | read"}
	if mode == ModeReexec {
		self, err := os.Executable()
		if err != nil {
			t.Fatalf("resolve executable: %v", err)
		}
		lines = append(lines, self+" | read+exec")
	}
	rulesPath := writeRulesFile(t, lines)

	fields := runChild(t, map[string]string{
		testEnvMode:    string(mode),
		testEnvRules:   rulesPath,
		testEnvProbe:   probe,
		testEnvThreads: "8",
	})
	requireChildOK(t, fields)
	if fields["probe"] != "denied" {
		t.Errorf("probe = %q, want denied", fields["probe"])
	}
	if fields["denied_threads"] != "8/8" {
		t.Errorf("denied_threads = %q, want 8/8", fields["denied_threads"])
	}
}

// TestApplyRuleset_SkipsMissingPath pins that a nonexistent rule path is
// skipped and counted, never fatal.
func TestApplyRuleset_SkipsMissingPath(t *testing.T) {
	abi := requireKernelABI(t)
	mode := SelectMode(abi)

	self, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve executable: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing-path")
	probe := writeFixtureFile(t, t.TempDir(), "probe.txt", "probe\n")

	rulesPath := writeRulesFile(t, []string{
		missing + " | read",
		self + " | read+exec",
	})
	fields := runChild(t, map[string]string{
		testEnvMode:    string(mode),
		testEnvRules:   rulesPath,
		testEnvProbe:   probe,
		testEnvThreads: "1",
	})
	requireChildOK(t, fields)
	if fields["skipped"] != "1" {
		t.Errorf("skipped = %q, want 1", fields["skipped"])
	}
	if fields["applied"] != "1" {
		t.Errorf("applied = %q, want 1", fields["applied"])
	}
}

// TestApplyRuleset_NormalizesRegularFileRule pins that a rule naming a
// regular file has READ_DIR stripped, because the kernel returns EINVAL for
// READ_DIR on a non-directory.
func TestApplyRuleset_NormalizesRegularFileRule(t *testing.T) {
	abi := requireKernelABI(t)
	mode := SelectMode(abi)

	dir := t.TempDir()
	var ruleLine string
	if mode == ModeReexec {
		// The reexec path must include its own binary with EXECUTE; it is
		// still a regular file whose READ_DIR bit must be stripped.
		self, err := os.Executable()
		if err != nil {
			t.Fatalf("resolve executable: %v", err)
		}
		ruleLine = self + " | read+exec"
	} else {
		regular := writeFixtureFile(t, dir, "regular.txt", "regular\n")
		ruleLine = regular + " | read"
	}
	probe := writeFixtureFile(t, dir, "probe.txt", "probe\n")

	rulesPath := writeRulesFile(t, []string{ruleLine})
	fields := runChild(t, map[string]string{
		testEnvMode:    string(mode),
		testEnvRules:   rulesPath,
		testEnvProbe:   probe,
		testEnvThreads: "1",
	})
	requireChildOK(t, fields)
	if fields["applied"] != "1" {
		t.Errorf("applied = %q, want 1", fields["applied"])
	}
}

// TestApplyRuleset_EmptyRules pins that an empty rule set fails closed with
// ErrNoRules.
func TestApplyRuleset_EmptyRules(t *testing.T) {
	_, _, err := applyRuleset(nil, ModeReexec)
	if !errors.Is(err, ErrNoRules) {
		t.Fatalf("applyRuleset(nil) error = %v, want ErrNoRules", err)
	}
}

// TestApplyRuleset_TsyncMatchesKernelABI pins ABI tier behavior: TSYNC works
// only on ABI >= 8 and must fail loudly with a TSYNC error on older kernels,
// never silently fall back.
func TestApplyRuleset_TsyncMatchesKernelABI(t *testing.T) {
	abi := requireKernelABI(t)

	dir := t.TempDir()
	allowed := writeFixtureFile(t, dir, "allowed.txt", "allowed\n")
	probe := writeFixtureFile(t, dir, "probe.txt", "probe\n")
	rulesPath := writeRulesFile(t, []string{allowed + " | read"})

	fields := runChild(t, map[string]string{
		testEnvMode:    string(ModeTSync),
		testEnvRules:   rulesPath,
		testEnvProbe:   probe,
		testEnvThreads: "1",
	})

	if abi >= 8 {
		requireChildOK(t, fields)
		if fields["probe"] != "denied" {
			t.Errorf("probe = %q, want denied on ABI %d", fields["probe"], abi)
		}
		if fields["mode"] != string(ModeTSync) {
			t.Errorf("mode = %q, want %q", fields["mode"], ModeTSync)
		}
		return
	}

	msg := fields["error"]
	if msg == "" {
		t.Fatalf("TSYNC succeeded on ABI %d, want a TSYNC error", abi)
	}
	if !strings.Contains(msg, "TSYNC") {
		t.Errorf("error = %q, want it to contain TSYNC", msg)
	}
}

// TestApplyRuleset_UnknownMode pins that an unrecognized mode is refused.
func TestApplyRuleset_UnknownMode(t *testing.T) {
	rules := []Rule{{Path: "/", Access: AccessRead}}
	_, _, err := applyRuleset(rules, Mode("bogus"))
	if err == nil {
		t.Fatal("applyRuleset accepted an unknown mode, want error")
	}
	if !strings.Contains(err.Error(), "unknown mode") {
		t.Errorf("error = %q, want it to contain \"unknown mode\"", err.Error())
	}
}
