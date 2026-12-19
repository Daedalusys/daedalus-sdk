// Package pkgquery is a Go port of the software-package read-only query logic, with
// its spec source at daedalus/files/system/opt/daedalus/servers/pkg_server.py (Python
// reference). The package-name allowlist regex, rejection messages, dnf_query fallback
// sequence, and dnf_list_installed line handling match the Python version entry by entry
// (details in each function's doc).
//
// Testability: all external command execution is injected through ExecRunner, so
// deterministic unit tests of fallback sequence and error messages run without rpm/dnf
// on dev machines.
package pkgquery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
)

// execTimeout is a defensive timeout added on the Go side (the Python version waits
// forever on a hung process): affects only hung abnormal paths, never successful behavior.
const execTimeout = 30 * time.Second

// packagePattern is the allowed package-name pattern, preventing command-line argument
// injection. The first character class deliberately excludes `-`: later characters
// allow `-` (many real names like nss-pam-ldapd contain hyphens), but a **leading**
// `-` makes `rpm -q --info <name>` / `dnf repoquery` parse the name as an option flag
// (`--queryall`, `-qa` etc.), i.e. argv injection — leading `-` does not exist in
// package syntax, so rejecting at the source is stronger than adding a `--` separator
// at exec (fail-closed, injection strings never enter argv).
var packagePattern = regexp.MustCompile(`^[a-zA-Z0-9_*+:][a-zA-Z0-9_\-\.\*\+\:]*$`)

// IsValidPackageName reports whether name matches PACKAGE_PATTERN's allowlist (prevents
// command-line argument injection). This is the single source of truth for consumers
// such as package_set.go: any package-name validation must call this function and never
// inline a packagePattern copy. sanitizeQuery still uses packagePattern.MatchString
// internally (keeps existing behavior) instead of calling IsValidPackageName, so the
// fallback path semantics do not change.
func IsValidPackageName(name string) bool {
	return packagePattern.MatchString(name)
}

// ExecRunner is the injected signature for external command execution: runs name + args
// directly (never through a shell, matching Python's asyncio.create_subprocess_exec).
// err is non-nil iff the process cannot start/be waited on (matches exceptions caught
// in Python); code is meaningless then. On normal exit (including non-zero) err is nil
// and code is the exit code.
type ExecRunner func(ctx context.Context, name string, args []string) (stdout, stderr string, code int, err error)

func ExecCommand(ctx context.Context, name string, args []string) (string, string, int, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), stderr.String(), 0, nil
	}
	// Non-zero exit codes are not exceptions on the Python side but returncode: classify as a normal return.
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return stdout.String(), stderr.String(), exitErr.ExitCode(), nil
	}
	return stdout.String(), stderr.String(), -1, err
}

type Service struct {
	exec ExecRunner
}

func NewService(exec ExecRunner) *Service {
	if exec == nil {
		exec = ExecCommand
	}
	return &Service{exec: exec}
}

// pyStrip replicates Python str.strip()'s default whitespace set (space/\t/\n/\v/\f/\r),
// not Unicode whitespace, keeping byte-identical trimming behavior with Python.
func pyStrip(s string) string {
	return strings.Trim(s, " \t\n\v\f\r")
}

// sanitizeQuery ports pkg_server.py's _sanitize_query: strip first, reject empty names
// and names not matching the allowlist regex with an error (Python raises ValueError,
// Go returns an error with verbatim-identical message).
func sanitizeQuery(pkg string) (string, error) {
	pkg = pyStrip(pkg)
	if pkg == "" {
		return "", errors.New("Package name/pattern cannot be empty.")
	}
	if !packagePattern.MatchString(pkg) {
		return "", fmt.Errorf("Invalid package name or pattern: %s", pkg)
	}
	return pkg, nil
}

// DnfQuery ports pkg_server.py's dnf_query. The returned string matches the Python tool
// return verbatim (package info or error message); error is non-nil only when package
// name validation fails (Python ValueError).
func (s *Service) DnfQuery(ctx context.Context, name string) (string, error) {
	safeName, err := sanitizeQuery(name)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()

	stdout, _, code, execErr := s.exec(ctx, "rpm", []string{"-q", "--info", "--", safeName})
	if execErr != nil {
		return fmt.Sprintf("Error executing rpm query: %v", execErr), nil
	}
	if code == 0 && stdout != "" {
		return pyStrip(stdout), nil
	}

	var stderr string
	stdout, stderr, code, execErr = s.exec(ctx, "dnf", []string{"repoquery", "--info", "--", safeName})
	if execErr != nil {
		return fmt.Sprintf("Error executing dnf repoquery: %v", execErr), nil
	}
	if code == 0 && stdout != "" {
		return pyStrip(stdout), nil
	}
	// Strip stderr first, then strip the whole sentence (matches Python; trailing spaces in the fallback string collapse).
	notFound := fmt.Sprintf("Package '%s' not found locally or in repositories. %s", safeName, pyStrip(stderr))
	return pyStrip(notFound), nil
}

// DnfListInstalled ports pkg_server.py's dnf_list_installed. The returned string slice
// is equivalent per-item to Python (errors also return as a single-element list,
// matching Python's `[f"Error ..."]`); error is non-nil only when pattern validation fails.
// The default pattern "*" is filled by the caller (tool layer), matching Python's default arg.
func (s *Service) DnfListInstalled(ctx context.Context, pattern string) ([]string, error) {
	safePattern, err := sanitizeQuery(pattern)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()

	stdout, stderr, code, execErr := s.exec(ctx, "rpm", []string{"-qa", "--", safePattern})
	if execErr != nil {
		return []string{fmt.Sprintf("Error executing rpm -qa: %v", execErr)}, nil
	}
	if code != 0 {
		return []string{fmt.Sprintf("Error listing packages: %s", pyStrip(stderr))}, nil
	}
	// After strip, empty returns []; otherwise strip per line, drop empty lines, sort (matches Python).
	output := pyStrip(stdout)
	if output == "" {
		return []string{}, nil
	}
	lines := []string{}
	for _, line := range strings.Split(output, "\n") {
		if t := pyStrip(line); t != "" {
			lines = append(lines, t)
		}
	}
	sort.Strings(lines)
	return lines, nil
}
