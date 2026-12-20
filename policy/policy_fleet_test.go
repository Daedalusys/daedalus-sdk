// [fleet] section tests: the shipped defaults, a valid section, and the
// fail-closed rejections for empty lists, non-positive timeouts and unknown keys.
//
// Invariant: an empty risk list or a non-positive timeout must never load.
package policy_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/policy"
)

// fleetBasePolicy is a minimal but complete valid policy.toml body (only the
// sections validate() requires), with the tail left for the caller to append
// the [fleet] section.
const fleetBasePolicy = `[shell]
allowed_commands = ["echo", "date"]
binary_dirs = ["/usr/bin", "/bin"]
allowed_path_prefixes = ["/tmp"]
blocked_paths = ["/root"]
clean_env = { PATH = "/usr/bin:/bin", LANG = "C" }
timeout_ms = 5000
max_output_bytes = 1048576

[fs]
allowed_dirs = ["/tmp"]
max_read_bytes = 1048576

[audit]
log_path = "/tmp/daedalus-policy-test-audit.jsonl"
max_size_mb = 256
retain_days = 30

[state]
max_size_mb = 64

[objectmodel]
enabled_kinds = ["service"]

[blueprints]
output_dirs = ["/tmp"]
post_check_commands = ["grep"]
reload_services = ["nginx"]
secret_sources = ["kwallet"]

`

// writeFleetPolicy appends the [fleet] section to the minimal valid policy,
// writes it to disk and returns the file path.
func writeFleetPolicy(t *testing.T, fleetSection string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(p, []byte(fleetBasePolicy+fleetSection), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// validFleetSection is a valid [fleet] section (the positive-sample control).
const validFleetSection = `[fleet]
high_risk_packages = ["kernel"]
high_risk_path_prefixes = ["/etc"]
high_risk_services = ["sshd"]
high_risk_adapters = ["bootc.upgrade"]
transient_retry_max = 3
heartbeat_timeout_seconds = 30
`

// TestPolicy_Fleet_DefaultMatchesRealToml pins one link of the [fleet]
// three-point drift chain: Default().Fleet agrees item by item with the six
// keys of the repo's real policy.toml.
func TestPolicy_Fleet_DefaultMatchesRealToml(t *testing.T) {
	t.Setenv(policy.EnvPolicyPath, "")
	st, err := os.Stat(policy.ProductionPath)
	if err == nil && !st.IsDir() {
		t.Skipf("本机存在 %s,无法演练开发态回溯", policy.ProductionPath)
	}
	repoPolicy, err := policy.ResolvePath()
	if err != nil {
		t.Fatalf("开发态回溯未命中仓库 policy.toml: %v", err)
	}
	real, err := policy.Load(repoPolicy)
	if err != nil {
		t.Fatalf("镜像 policy.toml 未通过自身校验(含 [fleet] 段): %v", err)
	}
	def := policy.Default()
	if !slices.Equal(real.Fleet.HighRiskPackages, def.Fleet.HighRiskPackages) {
		t.Errorf("fleet.high_risk_packages 漂移: %v vs %v", real.Fleet.HighRiskPackages, def.Fleet.HighRiskPackages)
	}
	if !slices.Equal(real.Fleet.HighRiskPathPrefixes, def.Fleet.HighRiskPathPrefixes) {
		t.Errorf("fleet.high_risk_path_prefixes 漂移: %v vs %v", real.Fleet.HighRiskPathPrefixes, def.Fleet.HighRiskPathPrefixes)
	}
	if !slices.Equal(real.Fleet.HighRiskServices, def.Fleet.HighRiskServices) {
		t.Errorf("fleet.high_risk_services 漂移: %v vs %v", real.Fleet.HighRiskServices, def.Fleet.HighRiskServices)
	}
	if !slices.Equal(real.Fleet.HighRiskAdapters, def.Fleet.HighRiskAdapters) {
		t.Errorf("fleet.high_risk_adapters 漂移: %v vs %v", real.Fleet.HighRiskAdapters, def.Fleet.HighRiskAdapters)
	}
	if !slices.Equal(real.Fleet.HighRiskTasks, def.Fleet.HighRiskTasks) {
		t.Errorf("fleet.high_risk_tasks 漂移: %v vs %v", real.Fleet.HighRiskTasks, def.Fleet.HighRiskTasks)
	}
	if !slices.Equal(real.Fleet.HighRiskContainers, def.Fleet.HighRiskContainers) {
		t.Errorf("fleet.high_risk_containers 漂移: %v vs %v", real.Fleet.HighRiskContainers, def.Fleet.HighRiskContainers)
	}
	if real.Fleet.TransientRetryMax != def.Fleet.TransientRetryMax {
		t.Errorf("fleet.transient_retry_max 漂移: %d vs %d", real.Fleet.TransientRetryMax, def.Fleet.TransientRetryMax)
	}
	if real.Fleet.HeartbeatTimeoutSeconds != def.Fleet.HeartbeatTimeoutSeconds {
		t.Errorf("fleet.heartbeat_timeout_seconds 漂移: %d vs %d", real.Fleet.HeartbeatTimeoutSeconds, def.Fleet.HeartbeatTimeoutSeconds)
	}
}

// TestPolicy_Fleet_AcceptsValidSection is the positive sample: a valid
// [fleet] section must load successfully (avoiding an "reject everything"
// false green).
func TestPolicy_Fleet_AcceptsValidSection(t *testing.T) {
	if _, err := policy.Load(writeFleetPolicy(t, validFleetSection)); err != nil {
		t.Fatalf("合法 [fleet] 段被拒: %v", err)
	}
}

// TestPolicy_Fleet_RejectsEmptyList proves that any of the four lists being
// empty fails closed, and that the error names the offending key.
func TestPolicy_Fleet_RejectsEmptyList(t *testing.T) {
	cases := []struct {
		name    string
		section string
		wantSub string
	}{
		{
			"high_risk_packages 为空",
			"[fleet]\nhigh_risk_packages = []\nhigh_risk_path_prefixes = [\"/etc\"]\nhigh_risk_services = [\"sshd\"]\nhigh_risk_adapters = [\"bootc.upgrade\"]\ntransient_retry_max = 3\nheartbeat_timeout_seconds = 30\n",
			"fleet.high_risk_packages",
		},
		{
			"high_risk_path_prefixes 为空",
			"[fleet]\nhigh_risk_packages = [\"kernel\"]\nhigh_risk_path_prefixes = []\nhigh_risk_services = [\"sshd\"]\nhigh_risk_adapters = [\"bootc.upgrade\"]\ntransient_retry_max = 3\nheartbeat_timeout_seconds = 30\n",
			"fleet.high_risk_path_prefixes",
		},
		{
			"high_risk_services 为空",
			"[fleet]\nhigh_risk_packages = [\"kernel\"]\nhigh_risk_path_prefixes = [\"/etc\"]\nhigh_risk_services = []\nhigh_risk_adapters = [\"bootc.upgrade\"]\ntransient_retry_max = 3\nheartbeat_timeout_seconds = 30\n",
			"fleet.high_risk_services",
		},
		{
			"high_risk_adapters 为空",
			"[fleet]\nhigh_risk_packages = [\"kernel\"]\nhigh_risk_path_prefixes = [\"/etc\"]\nhigh_risk_services = [\"sshd\"]\nhigh_risk_adapters = []\ntransient_retry_max = 3\nheartbeat_timeout_seconds = 30\n",
			"fleet.high_risk_adapters",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := policy.Load(writeFleetPolicy(t, tc.section))
			if err == nil {
				t.Fatal("空列表必须 fail-closed 拒绝")
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("报错未点名 %s: %v", tc.wantSub, err)
			}
		})
	}
}

// TestPolicy_Fleet_RejectsNonPositiveTimeouts proves that the two timeout /
// count values must be positive, and that the error names the offending key.
func TestPolicy_Fleet_RejectsNonPositiveTimeouts(t *testing.T) {
	cases := []struct {
		name    string
		section string
		wantSub string
	}{
		{
			"transient_retry_max 为零",
			"[fleet]\nhigh_risk_packages = [\"kernel\"]\nhigh_risk_path_prefixes = [\"/etc\"]\nhigh_risk_services = [\"sshd\"]\nhigh_risk_adapters = [\"bootc.upgrade\"]\ntransient_retry_max = 0\nheartbeat_timeout_seconds = 30\n",
			"fleet.transient_retry_max",
		},
		{
			"heartbeat_timeout_seconds 为负",
			"[fleet]\nhigh_risk_packages = [\"kernel\"]\nhigh_risk_path_prefixes = [\"/etc\"]\nhigh_risk_services = [\"sshd\"]\nhigh_risk_adapters = [\"bootc.upgrade\"]\ntransient_retry_max = 3\nheartbeat_timeout_seconds = -1\n",
			"fleet.heartbeat_timeout_seconds",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := policy.Load(writeFleetPolicy(t, tc.section))
			if err == nil {
				t.Fatal("非正超时必须 fail-closed 拒绝")
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("报错未点名 %s: %v", tc.wantSub, err)
			}
		})
	}
}

// TestPolicy_Fleet_KindScopedListsLoad pins that the two optional kind-scoped
// lists are read out when a policy file declares them.
func TestPolicy_Fleet_KindScopedListsLoad(t *testing.T) {
	section := validFleetSection + "high_risk_tasks = [\"backup.timer\"]\nhigh_risk_containers = [\"vaultwarden\"]\n"
	p, err := policy.Load(writeFleetPolicy(t, section))
	if err != nil {
		t.Fatalf("含 kind 维度名单的合法 [fleet] 段被拒: %v", err)
	}
	if !slices.Equal(p.Fleet.HighRiskTasks, []string{"backup.timer"}) {
		t.Errorf("fleet.high_risk_tasks 未按文件落地: %v", p.Fleet.HighRiskTasks)
	}
	if !slices.Equal(p.Fleet.HighRiskContainers, []string{"vaultwarden"}) {
		t.Errorf("fleet.high_risk_containers 未按文件落地: %v", p.Fleet.HighRiskContainers)
	}
}

// TestPolicy_Fleet_KindScopedListsOptional pins that the two kind-scoped lists
// are optional: a policy file without them loads and leaves both empty.
func TestPolicy_Fleet_KindScopedListsOptional(t *testing.T) {
	p, err := policy.Load(writeFleetPolicy(t, validFleetSection))
	if err != nil {
		t.Fatalf("缺 kind 维度名单的合法 [fleet] 段被拒: %v", err)
	}
	if len(p.Fleet.HighRiskTasks) != 0 || len(p.Fleet.HighRiskContainers) != 0 {
		t.Errorf("可选 kind 维度名单缺省应为空: %v / %v", p.Fleet.HighRiskTasks, p.Fleet.HighRiskContainers)
	}
}

// TestPolicy_Fleet_KindScopedListsEmptyInDefault pins that Default() leaves the
// two kind-scoped lists empty: they are a capability the consumer declares in
// its own policy.toml, not a shipped production baseline.
func TestPolicy_Fleet_KindScopedListsEmptyInDefault(t *testing.T) {
	def := policy.Default()
	if len(def.Fleet.HighRiskTasks) != 0 || len(def.Fleet.HighRiskContainers) != 0 {
		t.Errorf("Default() 的 kind 维度名单应为空: %v / %v", def.Fleet.HighRiskTasks, def.Fleet.HighRiskContainers)
	}
}

// TestPolicy_Fleet_UnknownKeyRejected proves that an unknown key under
// [fleet] is caught fail-closed and named (so a typo cannot become a silent
// second source of truth).
func TestPolicy_Fleet_UnknownKeyRejected(t *testing.T) {
	section := validFleetSection + "bogus = 1\n"
	_, err := policy.Load(writeFleetPolicy(t, section))
	if err == nil {
		t.Fatal("未知键必须 fail-closed 拒绝")
	}
	if !strings.Contains(err.Error(), "fleet.bogus") {
		t.Errorf("报错未点名 fleet.bogus: %v", err)
	}
}
