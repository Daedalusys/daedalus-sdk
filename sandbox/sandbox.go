// Public entry point of package sandbox: apply a rule set to the current
// process, self-check that enforcement is real, and re-execute once when the
// kernel ABI can only constrain the calling thread.

package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Config controls Apply.
type Config struct {
	// Rules is the path allowlist to enforce. It must not be empty.
	Rules []Rule
	// Mode selects the enforcement path; the zero value picks by kernel ABI.
	Mode Mode
	// ExecPath overrides the binary used for re-exec; empty uses
	// os.Executable.
	ExecPath string
	// Args are the arguments passed after argv[0] on re-exec; empty reuses
	// the current process arguments (os.Args[1:]).
	Args []string
	// Env is the base environment for re-exec; empty uses os.Environ.
	Env []string
	// Log receives diagnostics; empty uses os.Stderr.
	Log io.Writer
}

// Result reports what Apply did.
type Result struct {
	Mode           Mode
	ABI            int
	Applied        []Rule
	Skipped        []string
	AlreadyApplied bool
	Enforced       bool
}

// Apply constrains the current process to the given rule set.
//
// The ruleset is applied once along a process lineage. On kernels whose
// Landlock ABI lacks TSYNC, Apply restricts the calling thread and then
// re-executes the process so every thread of the new image inherits the same
// domain. A marker in the environment records the apply count, but the marker
// is not trusted: each child checks enforcement behaviorally and reapplies
// when the constraint is not actually present, failing closed at count 2.
func Apply(cfg Config) (Result, error) {
	log := cfg.Log
	if log == nil {
		log = os.Stderr
	}
	if len(cfg.Rules) == 0 {
		return Result{}, ErrNoRules
	}

	count := 0
	if raw := os.Getenv(envApplied); raw != "" {
		if Enforced() {
			res := Result{AlreadyApplied: true, Enforced: true}
			if abi, err := ABI(); err == nil {
				res.ABI = abi
				if cfg.Mode == ModeAuto {
					res.Mode = SelectMode(abi)
				} else {
					res.Mode = cfg.Mode
				}
			} else if cfg.Mode != ModeAuto {
				res.Mode = cfg.Mode
			}
			return res, nil
		}
		if n, err := strconv.Atoi(raw); err == nil {
			count = n
		}
		if count >= 2 {
			return Result{}, ErrNotEnforced
		}
	}

	abi, err := ABI()
	if err != nil {
		return Result{}, err
	}

	mode := cfg.Mode
	if mode == ModeAuto {
		mode = SelectMode(abi)
	}

	probe, cleanup, err := createProbeFile()
	if err != nil {
		fmt.Fprintf(log, "sandbox: create probe file: %v\n", err)
		probe = ""
		cleanup = func() {}
		_ = os.Unsetenv(envProbe)
	} else {
		_ = os.Setenv(envProbe, probe)
	}

	var execPath string
	rules := cfg.Rules
	if mode == ModeReexec {
		execPath = cfg.ExecPath
		if execPath == "" {
			execPath, err = os.Executable()
			if err != nil {
				cleanup()
				return Result{}, fmt.Errorf("sandbox: resolve executable: %w", err)
			}
		}
		// Without a rule for itself the re-executed binary could not be
		// executed after the domain is applied.
		rules = MergeRules(cfg.Rules, []Rule{{Path: execPath, Access: AccessReadFile | AccessExecute}})
	}

	applied, skipped, err := applyRuleset(rules, mode)
	if err != nil {
		cleanup()
		return Result{}, err
	}
	fmt.Fprintf(log, "sandbox: applied ruleset mode=%s abi=%d rules=%d skipped=%d\n", mode, abi, len(applied), len(skipped))
	for _, path := range skipped {
		fmt.Fprintf(log, "sandbox: skipped missing path %s\n", path)
	}

	if mode == ModeTSync {
		if !Enforced() {
			cleanup()
			return Result{}, ErrNotEnforced
		}
		cleanup()
		return Result{Mode: mode, ABI: abi, Applied: applied, Skipped: skipped, Enforced: true}, nil
	}

	envBase := cfg.Env
	if len(envBase) == 0 {
		envBase = os.Environ()
	}
	env := overrideEnv(envBase, map[string]string{
		envApplied: strconv.Itoa(count + 1),
		envProbe:   probe,
	})

	args := cfg.Args
	if len(args) == 0 && len(os.Args) > 1 {
		args = os.Args[1:]
	}
	argv := append([]string{execPath}, args...)
	if err := syscall.Exec(execPath, argv, env); err != nil {
		cleanup()
		var errno syscall.Errno
		if errors.As(err, &errno) {
			return Result{}, fmt.Errorf("sandbox: exec %q: errno=%d: %w", execPath, int(errno), err)
		}
		return Result{}, fmt.Errorf("sandbox: exec %q: %w", execPath, err)
	}
	return Result{}, fmt.Errorf("sandbox: exec %q returned without error", execPath)
}

// overrideEnv replaces existing entries for the given keys instead of
// appending duplicates, since os.Getenv reads the first matching entry.
func overrideEnv(base []string, updates map[string]string) []string {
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
