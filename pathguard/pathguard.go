// Package pathguard provides strict directory-allowlist path validation for the fs
// capability server.
//
// This package is the **authoritative implementation** of path allowlist validation
// (the historical prototype was the deleted Deno fs_server.ts; behavior is specified
// by this package and its tests). The Go version has no Deno runtime permission flags
// (--allow-read/--allow-write), so allowlist checks, normalization, and symlink
// resolution are all enforced in code.
package pathguard

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// AllowedDirs is the directory allowlist accessible by the fs server. Any addition,
// removal, or change must pass spec review first (tests pin its contents).
//
// Single source of truth: this variable is only the **built-in default/fallback**;
// servers should inject shared/policy.toml at startup via policy.LoadOrDefault + WithAllowedDirs.
var AllowedDirs = []string{"/home", "/var/log", "/tmp"}

// WithAllowedDirs overlays AllowedDirs with the allowlist parsed from the policy file
// (deep copy; later caller mutations do not leak back). Call once at server startup,
// never change at runtime.
func WithAllowedDirs(dirs []string) {
	AllowedDirs = slices.Clone(dirs)
}

// ValidatePath validates a path against the allowlist and returns the canonical
// absolute path after symlink resolution.
//
// Rules:
//  1. must be a non-empty string;
//  2. reject paths containing a null byte (\0);
//  3. must be an absolute path starting with '/';
//  4. normalize with realpath(3) semantics: fully resolve symlinks when the target
//     exists; when it does not, resolve the deepest existing parent step by step and
//     manually strip ./.. from the rest;
//  5. matching an AllowedDirs prefix requires a '/' boundary (so /home2 is rejected).
//
// The write parameter participates in no decision; it is kept only for interface shape
// (reads and writes execute the same allowlist rules).
func ValidatePath(pathStr string, write bool) (string, error) {
	_ = write // the write flag does not affect validation.

	if pathStr == "" {
		return "", errors.New("Path must be a non-empty string.")
	}
	if strings.ContainsRune(pathStr, 0) {
		return "", errors.New("Invalid path: null bytes are forbidden.")
	}
	if !strings.HasPrefix(pathStr, "/") {
		return "", fmt.Errorf("Invalid path '%s': only absolute paths are permitted.", pathStr)
	}

	// Normalize to realpath where possible; when the target does not exist fall back to
	// "resolve deepest existing parent + lexically normalize the rest", closing the
	// "nonexistent leaf under an escaping symlink parent" hole.
	canonicalPath := realpathLike(pathStr)

	for _, allowed := range AllowedDirs {
		allowedCanonical := realpathLike(allowed)
		cleanAllowed := strings.TrimRight(allowedCanonical, "/")
		if canonicalPath == cleanAllowed || strings.HasPrefix(canonicalPath, cleanAllowed+"/") {
			return canonicalPath, nil
		}
	}

	return "", fmt.Errorf(
		"Access denied: path '%s' (resolved: '%s') is outside allowed directories (%s).",
		pathStr, canonicalPath, strings.Join(AllowedDirs, ", "))
}

// realpathLike resolves a path with realpath(3) semantics: the last few segments may
// not exist. Go's EvalSymlinks requires the whole path to exist, so when the target is
// missing walk upward to the first resolvable existing parent, append the remaining
// lexical segments and normalize; if even the root cannot be resolved, degrade to
// normalizePath.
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

// normalizePath only performs lexical normalization (split segments, drop '.',
// stack-resolve '..'), without symlink resolution, and is only the fallback when realpath fails.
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

// readOnlySystemDirs is the list of system read-only directories that must never be
// written even if AllowedDirs is later misconfigured. Covers composefs read-only mounts
// (/usr /boot /etc), pseudo filesystems (/proc /sys), and critical state (/var/lib/rpm).
// Writes to these paths break bootc atomicity or write to physically unreachable locations.
var readOnlySystemDirs = []string{
	"/proc",
	"/sys",
	"/boot",
	"/usr",
	"/etc",
	"/var/lib/rpm",
}

// forbiddenWritePatterns is the sensitive-file glob list that must never be written
// even when the parent dir is allowlisted. Covers critical paths where a change grants
// power: PAM / auth / sudo. Matching rule: exact match or prefix match (a directory
// ending in '/' means "all files under the directory").
var forbiddenWritePatterns = []string{
	"/etc/shadow",
	"/etc/passwd",
	"/etc/sudoers",
	"/etc/sudoers.d/",
	"/etc/gshadow",
	"/etc/pam.d/",
}

// ValidateWritePath is the second-tier, finer-grained path validation for fs writes.
//
// On top of ValidatePath's existing rules (non-empty / no null bytes / absolute path /
// realpath resolution / AllowedDirs prefix boundary), it adds three constraints:
//
//  1. reject writes to read-only system dirs (readOnlySystemDirs): even if AllowedDirs
//     is later misconfigured wider, writes to /proc /sys /boot /usr /etc /var/lib/rpm
//     stay absolutely forbidden — those writes either break bootc atomicity (composefs
//     read-only mount), land on a pseudo filesystem (/proc /sys), or directly grant power.
//
//  2. reject writes to sensitive files (forbiddenWritePatterns): PAM / shadow / sudoers
//     glob paths are rejected outright even when the parent dir is in AllowedDirs. This
//     line of defense is independent of AllowedDirs, preventing an attacker from gaining
//     system control by creating a critical filename.
//
//  3. require full realpath: disallow ValidatePath's "missing leaf falls back to lexical
//     normalization" branch — a write target must exist or its parent must resolve. Why:
//     reads can fall back to lexical checks on stat failure (zero side effects,
//     recoverable), while writes must know exactly where they land. This is the core
//     reason writes are stricter than reads.
//
// ValidateWritePath does not modify AllowedDirs; consumers extend the write allowlist
// at process startup through pathguard.WithAllowedDirs (see applyPolicy entry points
// in fs / shell / dupe / disk-clean plugins).
func ValidateWritePath(pathStr string) (string, error) {
	if pathStr == "" {
		return "", errors.New("Path must be a non-empty string.")
	}
	if strings.ContainsRune(pathStr, 0) {
		return "", errors.New("Invalid path: null bytes are forbidden.")
	}
	if !strings.HasPrefix(pathStr, "/") {
		return "", fmt.Errorf("Invalid path '%s': only absolute paths are permitted.", pathStr)
	}

	// Require full realpath: if EvalSymlinks fails, reject immediately.
	// The "resolve deepest existing parent" fallback is forbidden for writes —
	// writes must know exactly which inode they land on, never "guess the target".
	canonicalPath, err := filepath.EvalSymlinks(pathStr)
	if err != nil {
		return "", fmt.Errorf("write denied: cannot resolve realpath for %q: %w", pathStr, err)
	}

	// Read-only system dir check: after realpath, reject a prefix hit or exact match
	// against any readOnlySystemDirs entry.
	for _, ro := range readOnlySystemDirs {
		cleanRO := strings.TrimRight(ro, "/")
		if canonicalPath == cleanRO || strings.HasPrefix(canonicalPath, cleanRO+"/") {
			return "", fmt.Errorf("write denied: path resolves to read-only system dir %q", ro)
		}
	}

	// Sensitive-file glob check: after realpath, reject an exact or prefix hit in
	// forbiddenWritePatterns (directory entries ending in '/' match the subtree).
	for _, pat := range forbiddenWritePatterns {
		cleanPat := strings.TrimRight(pat, "/")
		if strings.HasSuffix(pat, "/") {
			// Directory glob: pattern = "/etc/sudoers.d/" → matches "/etc/sudoers.d"
			// and any file under it.
			if canonicalPath == cleanPat || strings.HasPrefix(canonicalPath, pat) {
				return "", fmt.Errorf("write denied: path %q falls under forbidden write pattern %q", canonicalPath, pat)
			}
		} else {
			// File glob: exact equality.
			if canonicalPath == cleanPat {
				return "", fmt.Errorf("write denied: path %q is a forbidden write target", canonicalPath)
			}
		}
	}

	// AllowedDirs prefix boundary check (same as ValidatePath).
	for _, allowed := range AllowedDirs {
		allowedCanonical := realpathLike(allowed)
		cleanAllowed := strings.TrimRight(allowedCanonical, "/")
		if canonicalPath == cleanAllowed || strings.HasPrefix(canonicalPath, cleanAllowed+"/") {
			return canonicalPath, nil
		}
	}

	return "", fmt.Errorf(
		"write denied: path '%s' (resolved: '%s') is outside allowed directories (%s).",
		pathStr, canonicalPath, strings.Join(AllowedDirs, ", "))
}
