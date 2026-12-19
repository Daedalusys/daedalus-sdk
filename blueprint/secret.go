package blueprint

import (
	"errors"
	"strings"
)

// ErrSecretSourceUnavailable is the unified error while real secret retrieval
// is not wired. D-Bus / LoadCredential retrieval for kwallet / credstore is
// future work; this version only validates references and returns an explicit
// "source unavailable" error (fail-closed: prefer refusal over silently
// skipping or falling back to plaintext).
var ErrSecretSourceUnavailable = errors.New("blueprint: secret 源不可用(真值获取未接入,kwallet/credstore 待后续接入)")

// resolveKwallet is the function seam (injection point) for kwallet retrieval.
//
// It always returns ErrSecretSourceUnavailable in this version; replace the
// implementation once D-Bus is wired. A function variable instead of an
// interface lets tests inject a fake to verify the happy path while keeping
// the package dependency-free.
var resolveKwallet func(path string) (string, error) = func(path string) (string, error) {
	return "", ErrSecretSourceUnavailable
}

// resolveCredstore is the function seam (injection point) for credstore
// retrieval; it always returns ErrSecretSourceUnavailable in this version.
var resolveCredstore func(name string) (string, error) = func(name string) (string, error) {
	return "", ErrSecretSourceUnavailable
}

// Only input starting with secretRefPrefix is a valid reference; anything else
// (plaintext, empty string) is rejected fail-closed so plaintext secrets cannot
// leak into rendered output or audit arguments.
const secretRefPrefix = "secret://"

// ValidateSecretRef validates the format and source of a secret reference
// without retrieving the value. Render uses it for plaintext detection: a valid
// prefix/source/path makes the declaration valid (value resolution is deferred
// to apply). Fail-closed: non-secret:// input (plaintext, empty string) is
// rejected directly, which callers use to classify non-secret:// password-like
// field values as plaintext warnings.
func ValidateSecretRef(ref string) error {
	if !strings.HasPrefix(ref, secretRefPrefix) {
		return errors.New("blueprint: secret 仅接受 secret:// 引用,拒绝明文: " + ref)
	}
	source, path, err := splitSecretRef(ref)
	if err != nil {
		return err
	}
	switch source {
	case "kwallet", "credstore":
		return validateSecretPath(path)
	default:
		return errors.New("blueprint: 未知 secret 源: " + source)
	}
}

// splitSecretRef splits the reference after the valid prefix into (source,
// path). A missing source/path segment returns a descriptive error, matching
// the fail-closed semantics of a malformed prefix.
func splitSecretRef(ref string) (string, string, error) {
	rest := strings.TrimPrefix(ref, secretRefPrefix)
	source, path, ok := strings.Cut(rest, "/")
	if !ok {
		return "", "", errors.New("blueprint: secret 引用缺少 source/path 段: " + ref)
	}
	return source, path, nil
}

// ResolveSecret resolves a secret reference and returns its value. It supports
// secret://kwallet/<path> and secret://credstore/<name>; fail-closed: non
// secret:// input (plaintext, empty string), paths containing ".." or NUL
// bytes, and unknown sources are all rejected. Value retrieval is a placeholder
// (D-Bus/LoadCredential not wired), so it validates the reference and returns an
// explicit "source unavailable" error.
func ResolveSecret(ref string) (string, error) {
	if err := ValidateSecretRef(ref); err != nil {
		return "", err
	}
	source, path, _ := splitSecretRef(ref)
	switch source {
	case "kwallet":
		return resolveKwallet(path)
	case "credstore":
		return resolveCredstore(path)
	default:
		// ValidateSecretRef already blocks unknown sources; defensive fallback only (unreachable).
		return "", errors.New("blueprint: 未知 secret 源: " + source)
	}
}

// validateSecretPath validates the secret reference path segment, returning a descriptive error on any violation.
func validateSecretPath(path string) error {
	if path == "" {
		return errors.New("blueprint: secret 引用 path 不能为空")
	}
	if strings.Contains(path, "..") {
		return errors.New("blueprint: secret 引用 path 不能包含 '..'")
	}
	if strings.ContainsRune(path, '\x00') {
		return errors.New("blueprint: secret 引用 path 不能包含空字节")
	}
	return nil
}
