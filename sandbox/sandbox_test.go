package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func init() {
	testApplyHook = func(rules []Rule, mode Mode) (applied []Rule, skipped []string, resultMode Mode, already, enforced bool, err error) {
		var logWriter io.Writer = os.Stderr
		var logFile *os.File
		if rulesPath := os.Getenv(testEnvRules); rulesPath != "" {
			candidate := filepath.Join(filepath.Dir(rulesPath), "apply.log")
			if fi, statErr := os.Stat(candidate); statErr == nil && fi.Mode().IsRegular() {
				f, openErr := os.OpenFile(candidate, os.O_WRONLY|os.O_APPEND, 0)
				if openErr == nil {
					logWriter = f
					logFile = f
					defer f.Close()
				}
			}
		}

		res, applyErr := Apply(Config{Rules: rules, Mode: mode, Log: logWriter})
		if applyErr != nil {
			return nil, nil, "", false, false, applyErr
		}
		if logFile != nil {
			for _, p := range res.Skipped {
				fmt.Fprintf(logFile, "hook-result-skipped=%s\n", p)
			}
		}
		return res.Applied, res.Skipped, res.Mode, res.AlreadyApplied, res.Enforced, nil
	}
}

// writeApplyRulesFile writes a rule file that also permits reading itself,
// so a re-executed child can parse its rules after the ruleset is applied.
func writeApplyRulesFile(t *testing.T, lines []string) string {
	t.Helper()
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.txt")
	all := append([]string{rulesPath + " | read"}, lines...)
	if err := os.WriteFile(rulesPath, []byte(strings.Join(all, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write rules file: %v", err)
	}
	return rulesPath
}

func applyChildEnv(mode Mode, rulesPath, probe, threads string, extra map[string]string) map[string]string {
	env := map[string]string{
		testEnvApply:   "1",
		testEnvMode:    string(mode),
		testEnvRules:   rulesPath,
		testEnvProbe:   probe,
		testEnvThreads: threads,
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

func TestApply_TsyncMode_Enforces(t *testing.T) {
	abi := requireKernelABI(t)

	rulesPath := writeApplyRulesFile(t, nil)
	probe := writeFixtureFile(t, t.TempDir(), "probe.txt", "probe\n")

	fields := runChild(t, applyChildEnv(ModeTSync, rulesPath, probe, "1", nil))

	if abi >= 8 {
		requireChildOK(t, fields)
		if fields["probe"] != "denied" {
			t.Errorf("probe = %q, want denied", fields["probe"])
		}
		if fields["already"] != "false" {
			t.Errorf("already = %q, want false", fields["already"])
		}
		if fields["enforced"] != "true" {
			t.Errorf("enforced = %q, want true", fields["enforced"])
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

func TestApply_Reexec_ConstrainsEveryThread(t *testing.T) {
	requireKernelABI(t)

	rulesPath := writeApplyRulesFile(t, nil)
	probe := writeFixtureFile(t, t.TempDir(), "probe.txt", "probe\n")

	fields := runChild(t, applyChildEnv(ModeReexec, rulesPath, probe, "8", nil))
	requireChildOK(t, fields)
	if fields["probe"] != "denied" {
		t.Errorf("probe = %q, want denied", fields["probe"])
	}
	if fields["denied_threads"] != "8/8" {
		t.Errorf("denied_threads = %q, want 8/8", fields["denied_threads"])
	}
}

func TestApply_Reexec_ChildSkipsSecondApply(t *testing.T) {
	requireKernelABI(t)

	rulesPath := writeApplyRulesFile(t, nil)
	probe := writeFixtureFile(t, t.TempDir(), "probe.txt", "probe\n")

	fields := runChild(t, applyChildEnv(ModeReexec, rulesPath, probe, "1", nil))
	requireChildOK(t, fields)
	if fields["already"] != "true" {
		t.Errorf("already = %q, want true", fields["already"])
	}
	if fields["applies"] != "1" {
		t.Errorf("applies = %q, want 1", fields["applies"])
	}
}

func TestApply_Reexec_AppliesAtMostTwice(t *testing.T) {
	requireKernelABI(t)

	rulesPath := writeApplyRulesFile(t, nil)
	probe := writeFixtureFile(t, t.TempDir(), "probe.txt", "probe\n")

	fields := runChild(t, applyChildEnv(ModeReexec, rulesPath, probe, "1", map[string]string{
		testEnvForge: "1",
	}))
	requireChildOK(t, fields)
	if fields["probe"] != "denied" {
		t.Errorf("probe = %q, want denied", fields["probe"])
	}
	applies, err := strconv.Atoi(fields["applies"])
	if err != nil {
		t.Fatalf("applies = %q is not an integer: %v", fields["applies"], err)
	}
	if applies > 2 {
		t.Errorf("applies = %d, want <= 2", applies)
	}

	forgedProbe := writeFixtureFile(t, t.TempDir(), "forged-probe.txt", "forged\n")
	failClosed := runChild(t, applyChildEnv(ModeReexec, rulesPath, probe, "1", map[string]string{
		"DAEDALUS_SANDBOX_APPLIED": "2",
		"DAEDALUS_SANDBOX_PROBE":   forgedProbe,
	}))
	msg := failClosed["error"]
	if msg == "" {
		t.Fatal("Apply accepted a forged marker with count 2, want ErrNotEnforced")
	}
	if !strings.Contains(msg, "no Landlock constraint in effect") {
		t.Errorf("error = %q, want ErrNotEnforced text", msg)
	}
}

func TestApply_ForgedMarker_StillEnforces(t *testing.T) {
	requireKernelABI(t)

	rulesPath := writeApplyRulesFile(t, nil)
	probe := writeFixtureFile(t, t.TempDir(), "probe.txt", "probe\n")

	fields := runChild(t, applyChildEnv(ModeReexec, rulesPath, probe, "1", map[string]string{
		testEnvForge: "1",
	}))
	requireChildOK(t, fields)
	if fields["error"] != "" {
		t.Fatalf("child reported error: %s", fields["error"])
	}
	if fields["probe"] != "denied" {
		t.Errorf("probe = %q, want denied", fields["probe"])
	}
}

func TestApply_SkipsMissingPathAndLogs(t *testing.T) {
	abi := requireKernelABI(t)

	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.txt")
	logPath := filepath.Join(dir, "apply.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatalf("create log file: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing-path")
	lines := []string{
		rulesPath + " | read",
		logPath + " | read+write",
		missing + " | read",
	}
	if err := os.WriteFile(rulesPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write rules file: %v", err)
	}
	probe := writeFixtureFile(t, t.TempDir(), "probe.txt", "probe\n")

	mode := SelectMode(abi)
	fields := runChild(t, applyChildEnv(mode, rulesPath, probe, "1", nil))
	requireChildOK(t, fields)
	if fields["probe"] != "denied" {
		t.Errorf("probe = %q, want denied", fields["probe"])
	}

	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	logText := string(logged)
	if !strings.Contains(logText, missing) {
		t.Errorf("log does not contain skipped path %q: %q", missing, logText)
	}
	if !strings.Contains(logText, "skipped=1") {
		t.Errorf("log does not report skipped=1: %q", logText)
	}

	if abi >= 8 {
		if fields["skipped"] != "1" {
			t.Errorf("skipped = %q, want 1", fields["skipped"])
		}
		if !strings.Contains(logText, "hook-result-skipped="+missing) {
			t.Errorf("Result.Skipped does not contain %q: %q", missing, logText)
		}
	}
}

func TestApply_EmptyRules(t *testing.T) {
	if _, err := Apply(Config{}); !errors.Is(err, ErrNoRules) {
		t.Errorf("Apply(Config{}) error = %v, want ErrNoRules", err)
	}
	if _, err := Apply(Config{Rules: []Rule{}}); !errors.Is(err, ErrNoRules) {
		t.Errorf("Apply(empty rules) error = %v, want ErrNoRules", err)
	}
}

func TestEnforced_FalseInUnconstrainedProcess(t *testing.T) {
	t.Setenv(envProbe, "")
	if Enforced() {
		t.Fatal("Enforced() = true without a probe, want false")
	}

	readable := writeFixtureFile(t, t.TempDir(), "readable.txt", "readable\n")
	t.Setenv(envProbe, readable)
	if Enforced() {
		t.Fatal("Enforced() = true for an openable probe, want false")
	}
}

func TestApply_UnsupportedKernelIsDistinguishable(t *testing.T) {
	msg := ErrUnsupported.Error()
	if strings.Contains(strings.ToLower(msg), "sandboxed") {
		t.Errorf("ErrUnsupported text %q must not claim the process is sandboxed", msg)
	}
	if strings.Contains(msg, "已沙箱") {
		t.Errorf("ErrUnsupported text %q must not claim the process is sandboxed", msg)
	}
	if errors.Is(ErrUnsupported, ErrNotEnforced) {
		t.Error("errors.Is(ErrUnsupported, ErrNotEnforced) = true, want false")
	}
	if errors.Is(ErrNotEnforced, ErrUnsupported) {
		t.Error("errors.Is(ErrNotEnforced, ErrUnsupported) = true, want false")
	}
}
