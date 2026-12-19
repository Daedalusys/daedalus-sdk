// Package shellpolicy provides the command/argument allowlist policy for shell capabilities.
//
// A line-by-line Go port of the production Deno shell_server.ts: with Go lacking
// --allow-run, command/path allowlists, argv validation, and environment sanitization
// are all enforced in code. Single source of truth: package-level values are built-in
// defaults, injected from policy.toml at startup via policy.LoadOrDefault + WithPolicy.
package shellpolicy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-sdk/policy"
)

// Execution outcome semantics, matching shell_server.ts entry by entry: validation
// failure 126 (not a protocol error), timeout SIGKILL 124, process start failure 1,
// TIMEOUT_MS = 30000.
const (
	ValidationRejectionCode = 126
	TimeoutRejectionCode    = 124
	ExecutionFailureCode    = 1
	// TimeoutSeconds corresponds to TIMEOUT_MS / 1000.
	TimeoutSeconds   = 30
	AuditPathEnv     = "DAEDALUS_AUDIT_LOG_PATH"
	DefaultAuditPath = "/var/log/daedalus/audit.jsonl"
)

// Timeout is the execution timeout as a Duration (30000ms).
var Timeout = time.Duration(TimeoutSeconds) * time.Second

// The Outcome vocabulary is the cross-language wire contract for shell_exec results:
// Go plugins produce it, copilot (daedalus-core plugin/copilot/exec.ts) consumes it.
// Four fixed states; adding one requires syncing the TS side.
const (
	OutcomeOK           = "ok"
	OutcomeRanAndFailed = "ran_and_failed"
	OutcomeDenied       = "denied"
	OutcomeTimeout      = "timeout"
)

// DeniedArgs is a per-command denied-argument table: these arguments make commands
// hang or behave unpredictably, so even allowlisted commands must reject them.
// journalctl's -f/--follow hangs until timeout.
var DeniedArgs = map[string][]string{
	"journalctl": {"-f", "--follow"},
}

// DefaultAllowCommands is the shell read-only diagnostic command allowlist: matches
// policy.toml [shell].allowed_commands in daedalus-core, the frozen
// plugin/copilot/policy.ts copy, and DEFAULT_ALLOW_COMMANDS in shell_server.ts
// verbatim — changing one requires changing the rest. Allowing journalctl is what
// lets patrol read the journal for disk faults; without it those faults all slip by.
var DefaultAllowCommands = map[string]struct{}{
	"df": {}, "ls": {}, "cat": {}, "pwd": {}, "uname": {},
	"free": {}, "ps": {}, "uptime": {}, "whoami": {}, "ip": {},
	"arch": {}, "hostname": {}, "date": {}, "ping": {}, "systemctl": {},
	"journalctl": {},
}

var defaultPostCheckCommands = []string{"nginx", "haproxy", "psql", "redis-cli", "systemctl", "grep"}

// DefaultPostCheckAllowCommands returns a copy of the factory default set; caller mutations do not pollute the package-level default.
func DefaultPostCheckAllowCommands() map[string]struct{} {
	return stringSet(defaultPostCheckCommands)
}

// PostCheckAllowCommands is the command allowlist executable by blueprint post_check
// scripts, independent of the main DefaultAllowCommands allowlist (the main one governs
// the shell capability server's read-only/diagnostic commands; this one only governs
// the blueprint post_check sandbox). Injected via WithPolicy from
// [blueprints].post_check_commands and mirrors the runtime value (same policy.toml source).
var PostCheckAllowCommands = DefaultPostCheckAllowCommands()

func IsPostCheckAllowed(cmd string) bool {
	_, ok := PostCheckAllowCommands[cmd]
	return ok
}

var AllowedBinDirs = map[string]struct{}{
	"/usr/bin": {}, "/bin": {}, "/usr/sbin": {}, "/sbin": {},
}

// AllowedPathPrefixes is the allowed prefix allowlist for path-like arguments, matching shell_server.ts verbatim.
var AllowedPathPrefixes = []string{
	"/home",
	"/var/log",
	"/tmp",
	"/proc",
	"/sys",
	"/etc/os-release",
	"/usr/lib/os-release",
	"/etc/fedora-release",
	"/etc/almalinux-release",
}

// BlockedPaths is the explicitly forbidden sensitive path list, matching the same-named constant in shell_server.ts verbatim.
var BlockedPaths = []string{
	"/etc/shadow",
	"/etc/gshadow",
	"/etc/sudoers",
	"/etc/sudoers.d",
	"/root",
}

// CleanEnv is the sanitized execution environment (os/exec KEY=VALUE slice form),
// matching CLEAN_ENV in shell_server.ts verbatim. Child processes never inherit other env vars.
var CleanEnv = []string{
	"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
	"LANG=C.UTF-8",
}

// ResolveAllowCommands resolves the effective allowlist from the ALLOW_COMMANDS env var,
// matching shell_server.ts: when non-empty it **replaces** the whole set (REPLACE, not
// union) with comma-separated, trimmed entries, dropping empty items; when empty it
// returns a copy of the default allowlist. The default set is DefaultAllowCommands, so
// after WithPolicy injection this follows the single source of truth automatically.
func ResolveAllowCommands(envValue string) map[string]struct{} {
	if envValue == "" {
		return copySet(DefaultAllowCommands)
	}
	allow := make(map[string]struct{})
	for _, c := range strings.Split(envValue, ",") {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			allow[trimmed] = struct{}{}
		}
	}
	return allow
}

func copySet(src map[string]struct{}) map[string]struct{} {
	dst := make(map[string]struct{}, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// blueprintsPostCheckSource is the injection hook for the post_check command allowlist;
// before registration it stays at the factory default (see RegisterBlueprintsPostCheckSource).
var blueprintsPostCheckSource func(p *policy.Policy) []string

// RegisterBlueprintsPostCheckSource registers the reader for the blueprint post_check
// command allowlist, for the policy package to wire once Policy.Blueprints lands:
//
//	shellpolicy.RegisterBlueprintsPostCheckSource(func(p *policy.Policy) []string {
//		return p.Blueprints.PostCheckCommands
//	})
//
// Later registrations win; a nil reader is ignored (defensive). The effective set shares
// policy.toml as single source of truth with [shell].allowed_commands, guarded by the
// three-point drift test.
func RegisterBlueprintsPostCheckSource(src func(p *policy.Policy) []string) {
	if src == nil {
		return // nil reader treated as unregistered (defensive, semantics unchanged).
	}
	blueprintsPostCheckSource = src
}

// WithPolicy overlays package-level policy values with the parsed policy.toml result.
// Contract:
//   - called once at server startup (main injection), never changed at runtime.
//   - slices/maps passed in are deep-copied; later caller mutations cannot leak into policy.
//   - not calling it keeps shell_server.ts's original default constants.
func WithPolicy(p *policy.Policy) {
	if p == nil {
		return // nil policy means no injection; keep factory constants (defensive nil check, semantics unchanged).
	}
	DefaultAllowCommands = stringSet(p.Shell.AllowedCommands)
	AllowedBinDirs = stringSet(p.Shell.BinaryDirs)
	AllowedPathPrefixes = slices.Clone(p.Shell.AllowedPathPrefixes)
	BlockedPaths = slices.Clone(p.Shell.BlockedPaths)
	CleanEnv = cleanEnvPairs(p.Shell.CleanEnv)
	Timeout = time.Duration(p.Shell.TimeoutMs) * time.Millisecond
	if blueprintsPostCheckSource != nil {
		// Injecting an empty set is a valid fail-closed result (same injection pattern as
		// [shell].allowed_commands: policy decides, no merging with defaults).
		PostCheckAllowCommands = stringSet(blueprintsPostCheckSource(p))
	}
}

// stringSet converts a string slice into an independent set copy.
func stringSet(src []string) map[string]struct{} {
	dst := make(map[string]struct{}, len(src))
	for _, s := range src {
		dst[s] = struct{}{}
	}
	return dst
}

// cleanEnvPairs converts a key-value map into an os/exec "KEY=VALUE" slice;
// sorted by key for deterministic output (execution semantics are order-independent).
func cleanEnvPairs(env map[string]string) []string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, k+"="+env[k])
	}
	return pairs
}

func IsPathLike(arg string) bool {
	if strings.ContainsRune(arg, 0) {
		return true
	}
	if strings.HasPrefix(arg, "/") ||
		strings.Contains(arg, "/") ||
		arg == "." ||
		arg == ".." ||
		strings.HasPrefix(arg, "..") {
		return true
	}
	return false
}

// ValidatePath validates a path in a shell argument (matching shell_server.ts):
// after resolving to a canonical path, check BlockedPaths (exact or child path with
// a '/' boundary), then AllowedPathPrefixes; violations return error (caller maps to 126).
func ValidatePath(pathStr string) (string, error) {
	if pathStr == "" {
		return "", errors.New("Path must be a non-empty string.")
	}
	if strings.ContainsRune(pathStr, 0) {
		return "", errors.New("Null bytes are not allowed in path arguments.")
	}

	// Use realpath if it exists; otherwise join relative paths with cwd first, then lexical cleanup.
	absolute := pathStr
	if !strings.HasPrefix(absolute, "/") {
		if cwd, err := os.Getwd(); err == nil {
			absolute = cwd + "/" + pathStr
		}
	}
	resolved := realpathLike(absolute)

	for _, blocked := range BlockedPaths {
		cleanBlocked := strings.TrimRight(blocked, "/")
		if resolved == cleanBlocked || strings.HasPrefix(resolved, cleanBlocked+"/") {
			return "", fmt.Errorf("Access to blocked path '%s' (%s) is forbidden.", pathStr, resolved)
		}
	}

	for _, prefix := range AllowedPathPrefixes {
		cleanPrefix := strings.TrimRight(prefix, "/")
		if resolved == cleanPrefix || strings.HasPrefix(resolved, cleanPrefix+"/") {
			return resolved, nil
		}
	}

	return "", fmt.Errorf(
		"Path '%s' (resolved: %s) is outside allowed directories: %s",
		pathStr, resolved, strings.Join(AllowedPathPrefixes, ", "))
}

func ValidateArg(arg string) error {
	if strings.ContainsRune(arg, 0) {
		return errors.New("Null bytes are not allowed in arguments.")
	}

	if strings.Contains(arg, "=") && strings.HasPrefix(arg, "-") {
		eqIdx := strings.Index(arg, "=")
		val := arg[eqIdx+1:]
		if IsPathLike(val) {
			_, err := ValidatePath(val)
			return err
		}
		return nil
	}
	if IsPathLike(arg) {
		_, err := ValidatePath(arg)
		return err
	}
	return nil
}

// nonPathOptionValues is the exemption table for options whose value is text and not
// validated as a path, grouped by command. It includes only options whose value the
// command never opens as a file: journalctl's -g/--grep value is a regex used only for
// text matching, producing no filesystem access.
//
// Why needed: IsPathLike treats any argument containing '/' as a path, but text like
// "I/O error" or "/dev/vdb" is common in logs — without the exemption, journalctl
// keyword filtering would be unusable.
//
// Boundary: the exemption covers only the option's value; other path arguments in the
// same argv are still validated. Options not in this table (--file etc., real file
// arguments) still follow path rules.
//
// Entry criteria (security premise): the option must be required_argument (journalctl's
// -g must be followed by a value), and the value must never be opened as a file by the
// command. The standalone form skips the following token entirely — if an
// optional_argument option were added later, its "value" might actually be another real
// file option, turning the exemption into a file-access hole. New entries must satisfy both.
var nonPathOptionValues = map[string]map[string]struct{}{
	"journalctl": {"-g": {}, "--grep": {}},
}

// matchNonPathFlag reports whether arg is an option in the exemption table:
// standalone form ("-g") returns (true, true) — the value is the next argument;
// equals form ("--grep=PATTERN") and attached short-option form ("-gPATTERN") return (true, false).
func matchNonPathFlag(flags map[string]struct{}, arg string) (matched bool, consumesNext bool) {
	if len(flags) == 0 {
		return false, false
	}
	if _, ok := flags[arg]; ok {
		return true, true
	}
	if k, _, found := strings.Cut(arg, "="); found {
		if _, ok := flags[k]; ok {
			return true, false
		}
	}
	for flag := range flags {
		// Only single-dash short options count as attached form ("-gPATTERN"); long
		// options ("--grep") must use "=", or "--grep-file" would falsely prefix-match.
		if len(flag) == 2 && flag[0] == '-' && flag[1] != '-' &&
			strings.HasPrefix(arg, flag) && len(arg) > len(flag) {
			return true, false
		}
	}
	return false, false
}

// ValidateArgs validates a full argv: first check the DeniedArgs reject table, then
// apply ValidateArg's path rules to each argument. The command name is the basename,
// matching ValidateCommand's resolution.
func ValidateArgs(command string, args []string) error {
	base := command
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	for _, denied := range DeniedArgs[base] {
		for _, arg := range args {
			if arg == denied {
				return fmt.Errorf("Argument '%s' is not allowed for command '%s'.", denied, base)
			}
		}
	}
	flags := nonPathOptionValues[base]
	skipNext := false
	for _, arg := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if matched, consumesNext := matchNonPathFlag(flags, arg); matched {
			skipNext = consumesNext
			continue
		}
		if err := ValidateArg(arg); err != nil {
			return err
		}
	}
	return nil
}

// ValidateCommand validates the command and resolves the actual executed basename:
// the basename must be allowlisted; when the command contains '/', its directory must
// resolve via realpath into AllowedBinDirs.
func ValidateCommand(command string, allow map[string]struct{}) (string, error) {
	if command == "" {
		return "", errors.New("Command must be a non-empty string.")
	}
	if strings.ContainsRune(command, 0) {
		return "", errors.New("Null bytes are not allowed in command.")
	}

	trimmed := strings.TrimSpace(command)
	lastSlash := strings.LastIndex(trimmed, "/")
	cmdBase := trimmed
	if lastSlash >= 0 {
		cmdBase = trimmed[lastSlash+1:]
	}

	if _, ok := allow[cmdBase]; !ok {
		return "", fmt.Errorf("Command '%s' is not in ALLOW_COMMANDS allowlist.", command)
	}

	if strings.Contains(trimmed, "/") {
		cmdDir := trimmed[:lastSlash]
		// If realpath fails (directory does not exist), keep it as-is; an unresolved
		// directory will almost certainly not be in the allow set → reject.
		if resolved, err := filepath.EvalSymlinks(cmdDir); err == nil {
			cmdDir = resolved
		}
		if _, ok := AllowedBinDirs[cmdDir]; !ok {
			return "", fmt.Errorf("Command path '%s' is not in a valid system bin directory.", command)
		}
	}

	return cmdBase, nil
}

// realpathLike resolves a path with realpath(3) semantics (the last segment may not
// exist): when EvalSymlinks fails, resolve existing parent directories from the leaf
// upward and lexically normalize the rest. Same implementation as pathguard, copied
// independently to mirror the two TS servers each carrying normalizePath.
func realpathLike(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	for dir := filepath.Dir(p); ; dir = filepath.Dir(dir) {
		if resolvedDir, err := filepath.EvalSymlinks(dir); err == nil {
			return normalizePath(resolvedDir + strings.TrimPrefix(p, dir))
		}
		if dir == "/" {
			break
		}
	}
	return normalizePath(p)
}

func normalizePath(p string) string {
	var stack []string
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		stack = append(stack, part)
	}
	return "/" + strings.Join(stack, "/")
}
