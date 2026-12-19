// Package sysinfo is a Go port of the system-information read-only query logic, with
// its spec source at daedalus/files/system/opt/daedalus/servers/sysinfo_server.py
// (Python reference). The os_release / hardware_info / network_status query parsing,
// fallbacks, and error messages match the Python version entry by entry (details in
// each function's doc).
//
// Testability: external commands injected via ExecRunner; the file-read root is
// redirectable via the root field (production "/"); disk usage is injected via
// DiskUsageFunc, so all logic is deterministically unit-testable without rpm/dnf/ip
// on dev machines.
package sysinfo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// execTimeout is a defensive timeout added on the Go side (the Python version waits
// forever on a hung process): affects only hung abnormal paths, never successful behavior.
const execTimeout = 30 * time.Second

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
	exec ExecRunner // command runner (used by network_status)
	root string     // file-read root dir: production "/", tests redirect to testdata
	disk DiskUsageFunc
}

// NewService constructs the system-info service; zero exec/root/disk values use defaults.
func NewService(exec ExecRunner, root string, disk DiskUsageFunc) *Service {
	if exec == nil {
		exec = ExecCommand
	}
	if root == "" {
		root = "/"
	}
	if disk == nil {
		disk = StatfsDiskUsage
	}
	return &Service{exec: exec, root: root, disk: disk}
}

// path joins a Python-hardcoded absolute path under the injected root (read-only probes only).
// filepath.Join also cleans, so root="/" yields no double slash.
func (s *Service) path(p string) string {
	return filepath.Join(s.root, strings.TrimPrefix(p, "/"))
}

// pyStrip replicates Python str.strip()'s default whitespace set (space/\t/\n/\v/\f/\r),
// matching the Python version's byte-identical trimming behavior.
func pyStrip(s string) string {
	return strings.Trim(s, " \t\n\v\f\r")
}

// isRegularFile matches Python's os.path.isfile (follows symlinks, true only for regular files).
func isRegularFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.Mode().IsRegular()
}

// splitLines approximates Python readlines()/splitlines() line splitting:
// splits os-release and /proc text by "\n" and strips the trailing newline;
// a final line without newline does not produce a spurious empty line.
func splitLines(data string) []string {
	if data == "" {
		return nil
	}
	lines := strings.Split(data, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	return lines
}

// OSRelease ports sysinfo_server.py's os_release: takes the first existing file in
// candidate order, parses key=value per line (strip quotes, skip comments/empty lines/
// lines without '='); missing or unreadable file returns an {"error": ...} dict (keys
// and messages align verbatim with Python).
func (s *Service) OSRelease() map[string]any {
	candidates := []string{"/etc/os-release", "/usr/lib/os-release"}
	targetFile := ""
	for _, p := range candidates {
		if isRegularFile(s.path(p)) {
			targetFile = s.path(p)
			break
		}
	}
	if targetFile == "" {
		return map[string]any{"error": "Neither /etc/os-release nor /usr/lib/os-release found"}
	}

	data := map[string]any{}
	raw, err := os.ReadFile(targetFile)
	if err != nil {
		// Go equivalent of Python's OSError message on read failure
		// (body is OS-native; the format wrapper matches verbatim).
		return map[string]any{"error": fmt.Sprintf("Failed to read os-release: %v", err)}
	}
	for _, line := range splitLines(string(raw)) {
		line = pyStrip(line)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		k, v, _ := strings.Cut(line, "=") // split("=", 1)
		k, v = pyStrip(k), pyStrip(v)
		// Matching paired double or single quotes drop one char from each end;
		// Python slicing a 1-char quoted string [1:-1] yields empty; Go replicates explicitly.
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		} else if len(v) == 1 && (v[0] == '"' || v[0] == '\'') {
			v = ""
		}
		data[k] = v
	}
	return data
}
