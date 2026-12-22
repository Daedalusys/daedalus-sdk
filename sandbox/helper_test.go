// Child-process test protocol shared by the sandbox tests. Landlock rulesets
// cannot be revoked, so every enforcement assertion runs in a re-executed copy
// of the test binary identified by DAEDALUS_SANDBOX_TEST_ROLE=child.

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

const (
	testEnvRole    = "DAEDALUS_SANDBOX_TEST_ROLE"
	testEnvMode    = "DAEDALUS_SANDBOX_TEST_MODE"
	testEnvRules   = "DAEDALUS_SANDBOX_TEST_RULES"
	testEnvProbe   = "DAEDALUS_SANDBOX_TEST_PROBE"
	testEnvThreads = "DAEDALUS_SANDBOX_TEST_THREADS"
	testEnvApply   = "DAEDALUS_SANDBOX_TEST_APPLY"
	testEnvForge   = "DAEDALUS_SANDBOX_TEST_FORGE"

	// Internal markers let the default applyRuleset path re-exec itself
	// once, mirroring the reexec mechanism without depending on Apply.
	testEnvReexeced     = "DAEDALUS_SANDBOX_TEST_REEXECED"
	testEnvAppliedCount = "DAEDALUS_SANDBOX_TEST_REEXEC_APPLIED"
	testEnvSkippedCount = "DAEDALUS_SANDBOX_TEST_REEXEC_SKIPPED"
)

// testApplyHook is wired once the public Apply entry point exists. The
// helper protocol calls it for DAEDALUS_SANDBOX_TEST_APPLY=1 children.
var testApplyHook func(rules []Rule, mode Mode) (applied []Rule, skipped []string, resultMode Mode, already, enforced bool, err error)

// TestMain intercepts child runs before the testing harness executes tests.
func TestMain(m *testing.M) {
	if os.Getenv(testEnvRole) == "child" {
		os.Exit(runChildProtocol())
	}
	os.Exit(m.Run())
}

// runChildProtocol implements the child half of the protocol and returns the
// exit code. Success prints one key=value line; failure prints
// sandbox-test error= and returns 2.
func runChildProtocol() int {
	reexeced := os.Getenv(testEnvReexeced) == "1"
	mode := Mode(os.Getenv(testEnvMode))
	probePath := os.Getenv(testEnvProbe)
	if probePath == "" {
		return childErrorf("missing %s", testEnvProbe)
	}
	threads, err := childThreads()
	if err != nil {
		return childErrorf("%v", err)
	}

	var (
		applied    []Rule
		skipped    []string
		resultMode = mode
		already    bool
		enforced   bool
	)

	if reexeced {
		// The first image applied the ruleset and exec'd this image, so the
		// domain is inherited and must not be applied again. The counts ride
		// in the environment because reading the rule file again would
		// itself be subject to the ruleset.
		a, err := strconv.Atoi(os.Getenv(testEnvAppliedCount))
		if err != nil {
			return childErrorf("bad %s: %v", testEnvAppliedCount, err)
		}
		s, err := strconv.Atoi(os.Getenv(testEnvSkippedCount))
		if err != nil {
			return childErrorf("bad %s: %v", testEnvSkippedCount, err)
		}
		applied = make([]Rule, a)
		skipped = make([]string, s)
	} else {
		rulesPath := os.Getenv(testEnvRules)
		if rulesPath == "" {
			return childErrorf("missing %s", testEnvRules)
		}
		rules, err := ParseRulesFile(rulesPath)
		if err != nil {
			return childErrorf("%v", err)
		}

		if os.Getenv(testEnvApply) == "1" {
			if os.Getenv(testEnvForge) == "1" && os.Getenv("DAEDALUS_SANDBOX_APPLIED") == "" {
				if err := os.Setenv("DAEDALUS_SANDBOX_APPLIED", "1"); err != nil {
					return childErrorf("set forged applied: %v", err)
				}
				if err := os.Setenv("DAEDALUS_SANDBOX_PROBE", probePath); err != nil {
					return childErrorf("set forged probe: %v", err)
				}
			}
			if testApplyHook == nil {
				return childErrorf("%s=1 requires the public Apply hook", testEnvApply)
			}
			applied, skipped, resultMode, already, enforced, err = testApplyHook(rules, mode)
			if err != nil {
				return childErrorf("%v", err)
			}
		} else if mode == ModeReexec {
			// applyRuleset restricts only the calling thread; exec from that
			// same thread so the new image inherits the domain on every
			// thread, mirroring Apply's reexec path.
			self, err := os.Executable()
			if err != nil {
				return childErrorf("resolve executable: %v", err)
			}
			runtime.LockOSThread()
			applied, skipped, err = applyRuleset(rules, mode)
			if err != nil {
				return childErrorf("%v", err)
			}
			env := replaceEnv(os.Environ(), map[string]string{
				testEnvReexeced:     "1",
				testEnvAppliedCount: strconv.Itoa(len(applied)),
				testEnvSkippedCount: strconv.Itoa(len(skipped)),
			})
			if err := syscall.Exec(self, os.Args, env); err != nil {
				return childErrorf("exec self: %v", err)
			}
		} else {
			applied, skipped, err = applyRuleset(rules, mode)
			if err != nil {
				return childErrorf("%v", err)
			}
		}
	}

	abi, abiErr := ABI()
	if abiErr != nil {
		abi = 0
	}

	probe := probeOnce(probePath)
	denied := runChildThreads(probePath, threads)

	applies := 0
	if raw := os.Getenv("DAEDALUS_SANDBOX_APPLIED"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			applies = n
		}
	}

	fmt.Printf("sandbox-test role=child mode=%s abi=%d applied=%d skipped=%d denied_threads=%d/%d probe=%s applies=%d already=%t enforced=%t\n",
		string(resultMode), abi, len(applied), len(skipped), denied, threads, probe, applies, already, enforced)
	return 0
}

func childThreads() (int, error) {
	raw := os.Getenv(testEnvThreads)
	if raw == "" {
		return 1, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid %s=%q", testEnvThreads, raw)
	}
	return n, nil
}

func childErrorf(format string, args ...any) int {
	msg := fmt.Sprintf(format, args...)
	msg = strings.ReplaceAll(msg, "\n", " ")
	fmt.Printf("sandbox-test error=%s\n", msg)
	return 2
}

// probeOnce checks a path with open(2), the only syscall Landlock restricts
// for file reads; stat/access would report a false allow.
func probeOnce(path string) string {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.EACCES) {
			return "denied"
		}
		var errno syscall.Errno
		if errors.As(err, &errno) {
			return fmt.Sprintf("err:%d", int(errno))
		}
		return "err"
	}
	syscall.Close(fd)
	return "ok"
}

func runChildThreads(path string, n int) int {
	results := make([]bool, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			results[idx] = probeOnce(path) == "denied"
		}(i)
	}
	wg.Wait()

	denied := 0
	for _, hit := range results {
		if hit {
			denied++
		}
	}
	return denied
}

func replaceEnv(base []string, updates map[string]string) []string {
	out := make([]string, 0, len(base)+len(updates))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok {
			if _, replace := updates[k]; replace {
				continue
			}
		}
		out = append(out, kv)
	}
	for k, v := range updates {
		out = append(out, k+"="+v)
	}
	return out
}

func buildChildEnv(extra map[string]string) []string {
	managed := map[string]string{
		testEnvRole:                "child",
		testEnvReexeced:            "",
		testEnvAppliedCount:        "",
		testEnvSkippedCount:        "",
		"DAEDALUS_SANDBOX_APPLIED": "",
		"DAEDALUS_SANDBOX_PROBE":   "",
	}
	for k := range extra {
		managed[k] = ""
	}
	var base []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if _, skip := managed[k]; skip {
			continue
		}
		base = append(base, kv)
	}
	updates := map[string]string{testEnvRole: "child"}
	for k, v := range extra {
		updates[k] = v
	}
	return replaceEnv(base, updates)
}

// runChild spawns the test binary in child mode with env and returns the
// parsed key=value fields. A child-side error is returned as fields["error"].
func runChild(t *testing.T, env map[string]string) map[string]string {
	t.Helper()
	name := strings.Split(t.Name(), "/")[0]
	cmd := exec.Command(os.Args[0], "-test.run=^"+regexp.QuoteMeta(name)+"$")
	cmd.Env = buildChildEnv(env)
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if text != "" {
		t.Logf("child output: %s", text)
	}

	fields := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "sandbox-test error=") {
			fields["error"] = strings.TrimPrefix(line, "sandbox-test error=")
			continue
		}
		if !strings.HasPrefix(line, "sandbox-test ") {
			continue
		}
		for _, tok := range strings.Fields(line) {
			k, v, ok := strings.Cut(tok, "=")
			if ok {
				fields[k] = v
			}
		}
	}
	if len(fields) == 0 {
		t.Fatalf("child produced no sandbox-test output (err=%v, output=%q)", err, text)
	}
	if fields["error"] == "" && err != nil {
		t.Fatalf("child exited with %v without reporting a sandbox-test error (output=%q)", err, text)
	}
	return fields
}

// writeRulesFile writes one rule per line to a fresh temp file and returns
// its path.
func writeRulesFile(t *testing.T, lines []string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.txt")
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write rules file: %v", err)
	}
	return path
}
