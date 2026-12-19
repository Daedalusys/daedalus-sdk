package blueprint

import (
	"errors"
	"testing"
)

// TestResolveSecret_FailClosed_NoPlaintext is a guard test: ResolveSecret must
// reject plaintext secrets (non secret:// prefixes) directly.
//
// This is the first line of defense for the invariant that plaintext secrets
// never enter audit logs: any tool implementation (render/apply) must validate
// through ResolveSecret before building audit args, and plaintext errors here
// and never reaches rendered output or audit arguments.
func TestResolveSecret_FailClosed_NoPlaintext(t *testing.T) {
	plaintexts := []string{
		"password=foo123",
		"value: secret",
		"secret",
		"secret://", // truncated prefix (no source/path) is also rejected
	}
	for _, ref := range plaintexts {
		if _, err := ResolveSecret(ref); err == nil {
			t.Errorf("ResolveSecret(%q) 返回 nil 错误,期望拒绝明文/残缺引用", ref)
		}
	}
}

// TestResolveSecret_Happy verifies the happy path for both valid sources
// (kwallet / credstore).
//
// Value retrieval is not wired in this version, so fake implementations are
// injected to test reference validation and forwarding; they return fixed
// values and the test asserts ResolveSecret passes them through unchanged.
func TestResolveSecret_Happy(t *testing.T) {
	// Save the original function seams and restore them after the test to avoid cross-test pollution.
	origKwallet, origCredstore := resolveKwallet, resolveCredstore
	t.Cleanup(func() {
		resolveKwallet, resolveCredstore = origKwallet, origCredstore
	})

	resolveKwallet = func(path string) (string, error) {
		if path != "kde/nginx/htpasswd" {
			return "", errors.New("kwallet 假实现收到意外 path: " + path)
		}
		return "fake-kwallet-value", nil
	}
	resolveCredstore = func(name string) (string, error) {
		if name != "postgres_app" {
			return "", errors.New("credstore 假实现收到意外 name: " + name)
		}
		return "fake-credstore-value", nil
	}

	got, err := ResolveSecret("secret://kwallet/kde/nginx/htpasswd")
	if err != nil {
		t.Fatalf("ResolveSecret(kwallet) 返回错误,期望成功: %v", err)
	}
	if got != "fake-kwallet-value" {
		t.Errorf("kwallet 解析值 = %q,期望 %q", got, "fake-kwallet-value")
	}

	got, err = ResolveSecret("secret://credstore/postgres_app")
	if err != nil {
		t.Fatalf("ResolveSecret(credstore) 返回错误,期望成功: %v", err)
	}
	if got != "fake-credstore-value" {
		t.Errorf("credstore 解析值 = %q,期望 %q", got, "fake-credstore-value")
	}
}

// TestResolveSecret_UnknownSource verifies an unknown source is rejected.
func TestResolveSecret_UnknownSource(t *testing.T) {
	if _, err := ResolveSecret("secret://vault/foo"); err == nil {
		t.Fatal("ResolveSecret 返回 nil 错误,期望未知 source 失败")
	}
}

// TestResolveSecret_DotDotPath verifies a path containing ".." is rejected (directory traversal defense).
func TestResolveSecret_DotDotPath(t *testing.T) {
	for _, ref := range []string{
		"secret://kwallet/../etc/shadow",
		"secret://credstore/foo/../../bar",
	} {
		if _, err := ResolveSecret(ref); err == nil {
			t.Errorf("ResolveSecret(%q) 返回 nil 错误,期望 path 含 '..' 失败", ref)
		}
	}
}

// TestResolveSecret_NULPath verifies a path containing a NUL byte is rejected.
func TestResolveSecret_NULPath(t *testing.T) {
	if _, err := ResolveSecret("secret://kwallet/foo\x00bar"); err == nil {
		t.Fatal("ResolveSecret 返回 nil 错误,期望 path 含空字节失败")
	}
}

// TestResolveSecret_EmptyString verifies an empty string is rejected (plaintext detection branch).
func TestResolveSecret_EmptyString(t *testing.T) {
	if _, err := ResolveSecret(""); err == nil {
		t.Fatal("ResolveSecret(\"\") 返回 nil 错误,期望拒绝空串")
	}
}

// TestResolveSecret_EmptyPath verifies a source without a path after secret:// is rejected.
func TestResolveSecret_EmptyPath(t *testing.T) {
	for _, ref := range []string{
		"secret://kwallet/",
		"secret://credstore/",
	} {
		if _, err := ResolveSecret(ref); err == nil {
			t.Errorf("ResolveSecret(%q) 返回 nil 错误,期望空 path 失败", ref)
		}
	}
}

// TestResolveSecret_SourceUnavailable verifies the placeholder behavior: a
// valid reference with retrieval not wired returns ErrSecretSourceUnavailable
// (fail-closed; never silently degrades to plaintext or empty).
func TestResolveSecret_SourceUnavailable(t *testing.T) {
	// Do not inject fakes; keep the default placeholder (always returns ErrSecretSourceUnavailable).
	if _, err := ResolveSecret("secret://kwallet/kde/nginx/htpasswd"); !errors.Is(err, ErrSecretSourceUnavailable) {
		t.Errorf("kwallet 占位错误 = %v,期望 ErrSecretSourceUnavailable", err)
	}
	if _, err := ResolveSecret("secret://credstore/postgres_app"); !errors.Is(err, ErrSecretSourceUnavailable) {
		t.Errorf("credstore 占位错误 = %v,期望 ErrSecretSourceUnavailable", err)
	}
}
