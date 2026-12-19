// [audit] / [state] threshold fail-closed tests: retain_days below 30 and a
// missing state.max_size_mb must be rejected with the offending key named.
//
// Invariant: the error must name retain_days / state.max_size_mb so a
// fail-closed boot rejection stays diagnosable.
package policy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/policy"
)

const thresholdBasePolicy = `[shell]
allowed_commands = ["ls"]
binary_dirs = ["/usr/bin"]
allowed_path_prefixes = ["/home"]
blocked_paths = ["/etc/shadow"]
clean_env = { PATH = "/usr/bin" }
timeout_ms = 30000
max_output_bytes = 1048576
[fs]
allowed_dirs = ["/home"]
max_read_bytes = 1048576
[audit]
log_path = "/tmp/audit.jsonl"
max_size_mb = 256
retain_days = 30
[state]
max_size_mb = 64
[objectmodel]
enabled_kinds = ["service"]
[blueprints]
output_dirs = ["/etc"]
post_check_commands = ["systemctl"]
reload_services = ["nginx"]
secret_sources = ["kwallet"]
`

// TestPolicy_Validate_RetainDaysBelow30FailsClosed pins the acceptance hard
// floor: retain_days < 30 always fails closed and refuses to start (the error
// must name retain_days and >= 30).
func TestPolicy_Validate_RetainDaysBelow30FailsClosed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.toml")
	body := strings.Replace(thresholdBasePolicy, "retain_days = 30", "retain_days = 10", 1)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := policy.Load(p)
	if err == nil {
		t.Fatal("retain_days=10 应 fail-closed, got nil")
	}
	if !strings.Contains(err.Error(), "retain_days") || !strings.Contains(err.Error(), ">= 30") {
		t.Fatalf("错误须点名 retain_days 且含 >= 30, got: %v", err)
	}
}

// TestPolicy_Validate_StateMaxSizeMissingFailsClosed pins that a missing
// [state] section fails closed.
func TestPolicy_Validate_StateMaxSizeMissingFailsClosed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.toml")
	body := thresholdBasePolicy
	if i := strings.Index(body, "[state]"); i >= 0 {
		body = body[:i] + strings.Replace(body[i:], "max_size_mb = 64\n", "", 1)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := policy.Load(p)
	if err == nil {
		t.Fatal("[state] 段缺失应 fail-closed, got nil")
	}
	if !strings.Contains(err.Error(), "state.max_size_mb") {
		t.Fatalf("错误须点名 state.max_size_mb, got: %v", err)
	}
}
