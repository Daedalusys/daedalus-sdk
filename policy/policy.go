// Package policy reads the single source of truth for Daedalus capability
// policy from shared/policy.toml.
//
// The authoritative definitions of the shell/fs allowlists, path rules, clean
// environment and timeouts live in shared policy.toml (in the image,
// /opt/daedalus/shared/policy.toml); the Go capability server reads it at
// start-up and injects it via shellpolicy.WithPolicy /
// pathguard.WithAllowedDirs.
//
// Path resolution priority: the DAEDALUS_POLICY_PATH environment variable
// (explicit; a damaged or missing file always errors and is never swallowed) →
// the production path /opt/daedalus/shared/policy.toml → in development, walk
// up from cwd trying the DevRelPaths candidates (both the old daedalus-core/...
// layout and the repo-name-independent files/system/... form, so a renamed repo
// copy still hits). None of the three → ErrNotFound; LoadOrDefault also fails
// closed by default, and only an explicit DAEDALUS_POLICY_MODE=development (a
// dev/test opt-in) falls back to Default(), never guessing the environment.
//
// The ALLOW_COMMANDS environment variable keeps REPLACE semantics (matching
// shellpolicy.ResolveAllowCommands): when non-empty it replaces
// allowed_commands wholesale rather than unioning.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

const (
	// EnvPolicyPath is the explicit policy-file injection env var (tests and
	// deployments).
	EnvPolicyPath = "DAEDALUS_POLICY_PATH"
	// EnvAllowCommands is the whole-allowlist replacement env var (REPLACE
	// semantics).
	EnvAllowCommands = "ALLOW_COMMANDS"
	// EnvPolicyMode is the fallback switch when policy is missing: only the
	// value development lets LoadOrDefault fall back to Default(); unset (the
	// production semantic) fails closed and refuses to start.
	EnvPolicyMode = "DAEDALUS_POLICY_MODE"
	// PolicyModeDevelopment is the only accepted value of EnvPolicyMode.
	PolicyModeDevelopment = "development"
	ProductionPath        = "/opt/daedalus/shared/policy.toml"
)

// DevRelPaths is the candidate relative-path list for the development-time
// walk (walk up from cwd; each directory level × each candidate). The order is
// the priority:
//
//  1. daedalus-core/files/... — the hit surface for the old layout; it stays
//     first because it is the actual source of the existing workflow and must
//     not be silently displaced by a new candidate;
//  2. files/system/opt/daedalus/shared/policy.toml — the repo-name-independent
//     form. A repo copy's directory is not guaranteed to be called
//     daedalus-core (~/daedalus-e2e/core is common), so a repo-name-only
//     candidate would miss everything → ErrNotFound → the control plane fails
//     closed and refuses to run;
//  3. testdata/policy.toml — the SDK repo's own fixture, the fallback (it hits
//     at the cwd level, and wins over cross-repo candidates because the walk
//     compares candidates within a level first).
var DevRelPaths = []string{
	"daedalus-core/files/system/opt/daedalus/shared/policy.toml", // hits on sibling cross-repo clones (old layout, highest priority)
	"files/system/opt/daedalus/shared/policy.toml",               // repo-name independent: still hits after a renamed repo copy
	"testdata/policy.toml",                                       // the SDK repo's own fixture (hits at cwd level)
}

// ErrNotFound means no policy file was found by the resolution priority (the
// production semantic is fail-closed; falling back to Default() requires an
// explicit DAEDALUS_POLICY_MODE=development opt-in). It is strictly distinct
// from "file exists but is damaged / missing fields" (a real parse error),
// which must refuse to start. The text carries a remedy: callers can point
// DAEDALUS_POLICY_PATH at an explicit policy file instead of guessing layout.
var ErrNotFound = errors.New("policy: 未找到 policy.toml(生产路径与仓库回溯均未命中;可用环境变量 " +
	EnvPolicyPath + " 显式指定策略文件路径)")

// policyDisabledSentinel is the first-line marker daedalus-tx policy.set absent
// Apply writes. policy.Load returns ErrDisabled when it sees it (not
// ErrNotFound, not a parse error).
// Strict first-line match: any comment or blank line before the sentinel does
// not count as disabled (so a "wrapped sentinel" cannot bypass it).
const policyDisabledSentinel = "# daedalus:disabled\n"

// DisabledSentinel is the exported form of policyDisabledSentinel: daedalus-core's
// policy.set adapter must write a **byte-identical** sentinel, so this constant
// is shared across repos to prevent hand-written literals from drifting. The SDK
// remains the single source of truth for the sentinel bytes.
const DisabledSentinel = policyDisabledSentinel

// ErrDisabled means the policy file was explicitly disabled by daedalus-tx (a
// kill switch), strictly distinct from "missing" and "damaged": callers fail
// closed and refuse to start, and it does **not** take the
// DAEDALUS_POLICY_MODE=development Default() fallback (that is ErrNotFound's
// semantic).
var ErrDisabled = errors.New("policy: 策略被 daedalus-tx 显式停用 (kill switch)")

type Shell struct {
	AllowedCommands     []string          `toml:"allowed_commands"`
	BinaryDirs          []string          `toml:"binary_dirs"`
	AllowedPathPrefixes []string          `toml:"allowed_path_prefixes"`
	BlockedPaths        []string          `toml:"blocked_paths"`
	CleanEnv            map[string]string `toml:"clean_env"`
	TimeoutMs           int64             `toml:"timeout_ms"`
	// MaxOutputBytes is the output cap for stdout / stderr each (bytes; >0
	// valid, <=0 treated as missing, fail-closed).
	MaxOutputBytes int64 `toml:"max_output_bytes"`
}

type FS struct {
	AllowedDirs []string `toml:"allowed_dirs"`
	// MaxReadBytes is the per-call read cap of read_file (bytes; >0 valid, <=0
	// treated as missing, fail-closed).
	MaxReadBytes int64 `toml:"max_read_bytes"`
}

type Audit struct {
	LogPath string `toml:"log_path"`
	// MaxSizeMB is the audit.jsonl rotation threshold (>=0; <=0 treated as
	// missing, fail-closed).
	MaxSizeMB int64 `toml:"max_size_mb"`
	// RetainDays is the archive retention in days; the acceptance hard floor is >=30.
	RetainDays int64 `toml:"retain_days"`
}

// State corresponds to the TOML [state] table: state.jsonl cache rotation
// threshold.
type State struct {
	// MaxSizeMB is the state.jsonl rotation threshold (>0; <=0 treated as
	// missing, fail-closed).
	MaxSizeMB int64 `toml:"max_size_mb"`
}

// ObjectModel corresponds to the TOML [objectmodel] table: the positive
// enable-list of resource kinds (unlisted means disabled, fail-closed); the
// single source of truth for the kind vocabulary is the objectmodel package.
type ObjectModel struct {
	EnabledKinds []string `toml:"enabled_kinds"`
}

// Blueprints corresponds to the TOML [blueprints] table: the mandatory policy
// values for blueprint rendering / validation / reload / secret sources.
type Blueprints struct {
	// OutputDirs are the allowed directory prefixes for rendered output, wired
	// to pathguard.
	OutputDirs []string `toml:"output_dirs"`
	// PostCheckCommands are injected through the
	// shellpolicy.RegisterBlueprintsPostCheckSource hook (this package does not
	// import shellpolicy, avoiding an import cycle).
	PostCheckCommands []string `toml:"post_check_commands"`
	// ReloadServices are the service names reload may trigger, through
	// daedalus-tx's service.set channel.
	ReloadServices []string `toml:"reload_services"`
	// SecretSources are the resolution sources for secret references, limited to
	// user space.
	SecretSources []string `toml:"secret_sources"`
}

// Confirmation corresponds to the TOML [confirmation] table: global parameters
// of the generic confirm_token single-use contract. TTLSeconds aligns with
// confirmation.ConfirmTokenTTL (15 minutes) and is documentation/diagnostic
// reference only; the effective value lives in the confirmation package, so
// changing the TTL means changing that constant and running the drift test.
// MaxPendingTokens is the per-process maximum of unconsumed tokens (over-limit
// is purged by the confirmation package itself); policy only documents it.
type Confirmation struct {
	TTLSeconds       int64 `toml:"ttl_seconds"`
	MaxPendingTokens int64 `toml:"max_pending_tokens"`
}

// DiskClean corresponds to the TOML [diskclean] table: the daedalus.disk-clean
// plugin's write allowlist and old-kernel path template. AllowedWriteDirs goes
// through pathguard.ValidateWritePath's second tier; the consumer merges it
// into pathguard.AllowedDirs during the plugin's applyPolicy stage.
type DiskClean struct {
	AllowedWriteDirs    []string `toml:"allowed_write_dirs"`
	OldKernelDirPattern string   `toml:"old_kernel_dir_pattern"`
}

// Fleet corresponds to the TOML [fleet] table: cross-host Plan risk defaults
// and scheduling parameters. This table is the single source of truth for the
// control plane's risk classification (kernel/security packages, sensitive
// paths, critical systemd units, bootc adapters); an intent is classified
// low/high from it, and **anything undecidable folds to high** (fail-closed).
// Human review may explicitly promote low to high, never the reverse. The
// keys of this table and policy.Default() are pinned by the three-point drift
// test.
type Fleet struct {
	// HighRiskPackages are the package names/prefixes that make package.set
	// immediately high-risk (kernel and security packages).
	HighRiskPackages []string `toml:"high_risk_packages"`
	// HighRiskPathPrefixes are the path prefixes that make file.set immediately
	// high-risk (matched with a '/' boundary).
	HighRiskPathPrefixes []string `toml:"high_risk_path_prefixes"`
	// HighRiskServices are the systemd unit names/prefixes that make service.set
	// immediately high-risk.
	HighRiskServices []string `toml:"high_risk_services"`
	// The kind-scoped lists below are optional and therefore absent from the
	// required-key set: an empty list means "this kind has no high-risk
	// object", i.e. an absent capability rather than an existing boundary that
	// got weaker. Requiring them would force every policy.toml to invent
	// entries just to satisfy the schema.
	//
	// HighRiskTasks are the systemd timer names/prefixes that make task.set
	// immediately high-risk. Kind-scoped: a timer name never denies a service
	// or a container target.
	HighRiskTasks []string `toml:"high_risk_tasks"`
	// HighRiskContainers are the container names/prefixes that make
	// container.set immediately high-risk. Kind-scoped.
	HighRiskContainers []string `toml:"high_risk_containers"`
	// HighRiskAdapters are unconditionally high-risk adapters (bootc
	// upgrade/switch/rollback).
	HighRiskAdapters []string `toml:"high_risk_adapters"`
	// TransientRetryMax is the maximum automatic retries for a low-risk intent
	// that hits a transient failure.
	TransientRetryMax int64 `toml:"transient_retry_max"`
	// HeartbeatTimeoutSeconds is the agent heartbeat timeout in seconds, sharing
	// its source with the agent-side heartbeat interval.
	HeartbeatTimeoutSeconds int64 `toml:"heartbeat_timeout_seconds"`
}

// OwnershipMode is the closed enum of resource-management ownership modes (wire
// protocol values, aligned verbatim with docs/desired-state-projection.md §3
// and VISION.md §10 P4).
type OwnershipMode string

// The four ownership modes (the default is the most conservative).
const (
	OwnershipUnmanaged        OwnershipMode = "unmanaged"
	OwnershipObserve          OwnershipMode = "observe"
	OwnershipManagedManual    OwnershipMode = "managed/manual"
	OwnershipManagedReconcile OwnershipMode = "managed/reconcile"
)

// Valid reports whether the mode belongs to the closed enum; any value outside
// the table is rejected (fail-closed).
func (m OwnershipMode) Valid() bool {
	switch m {
	case OwnershipUnmanaged, OwnershipObserve,
		OwnershipManagedManual, OwnershipManagedReconcile:
		return true
	}
	return false
}

// Ownership corresponds to the TOML [ownership] table: the resource-management
// ownership mode policy section.
// Default is the mode for kinds not listed in ByKind; ByKind overrides per kind.
type Ownership struct {
	Default OwnershipMode            `toml:"default"`
	ByKind  map[string]OwnershipMode `toml:"by_kind"`
}

// ValidateOwnership validates the ownership policy section (fail-closed):
//   - an empty Default is filled with OwnershipUnmanaged for old-config
//     compatibility;
//   - Default outside the closed enum → "ownership default mode invalid: <m>";
//   - ByKind[k] outside the enum → "ownership.by_kind.<k> invalid mode: <m>";
//   - ByKind[k] not in enabled_kinds → "ownership.by_kind.<k> not in enabled_kinds".
func (p *Policy) ValidateOwnership() error {
	if p.Ownership.Default == "" {
		p.Ownership.Default = OwnershipUnmanaged
	}
	if !p.Ownership.Default.Valid() {
		return fmt.Errorf("ownership default mode invalid: %q", p.Ownership.Default)
	}
	enabled := make(map[string]bool, len(p.ObjectModel.EnabledKinds))
	for _, k := range p.ObjectModel.EnabledKinds {
		enabled[k] = true
	}
	for k, m := range p.Ownership.ByKind {
		if !m.Valid() {
			return fmt.Errorf("ownership.by_kind.%s invalid mode: %q", k, m)
		}
		if !enabled[k] {
			return fmt.Errorf("ownership.by_kind.%s not in enabled_kinds", k)
		}
	}
	return nil
}

// Policy is the complete parsed result of policy.toml.
type Policy struct {
	Shell        Shell        `toml:"shell"`
	FS           FS           `toml:"fs"`
	Audit        Audit        `toml:"audit"`
	State        State        `toml:"state"`
	ObjectModel  ObjectModel  `toml:"objectmodel"`
	Blueprints   Blueprints   `toml:"blueprints"`
	Confirmation Confirmation `toml:"confirmation"`
	DiskClean    DiskClean    `toml:"diskclean"`
	Ownership    Ownership    `toml:"ownership"`
	Fleet        Fleet        `toml:"fleet"`
}

// ResolvePath resolves the policy file path by the documented priority.
// When no candidate hits it returns an error wrapping ErrNotFound; a
// non-existent file at DAEDALUS_POLICY_PATH does **not** count as a miss
// (Load reports the real read error), because silently degrading an explicit
// pointer would mask deployment errors.
func ResolvePath() (string, error) {
	if p := os.Getenv(EnvPolicyPath); p != "" {
		return p, nil
	}
	if st, err := os.Stat(ProductionPath); err == nil && !st.IsDir() {
		return ProductionPath, nil
	}
	if wd, err := os.Getwd(); err == nil {
		for dir := wd; ; {
			for _, rel := range DevRelPaths {
				cand := filepath.Join(dir, rel)
				if st, err := os.Stat(cand); err == nil && !st.IsDir() {
					return cand, nil
				}
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "", ErrNotFound
}

// Load parses the policy file at path; an empty path first goes through
// ResolvePath's priority chain.
// Error conditions (fail-closed): unreadable file, damaged TOML, unknown keys
// (catching typos), required fields missing or empty.
func Load(path string) (*Policy, error) {
	if path == "" {
		var err error
		if path, err = ResolvePath(); err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: 读取 %s 失败: %w", path, err)
	}
	// Strict first-line match on the disabled sentinel (short-circuits before
	// parsing): the file was actively disabled by policy.set absent. Strictly
	// distinct from "missing" (ErrNotFound), which can fall back to Default()
	// via the dev opt-in; disabled is an explicit kill switch and always fails
	// closed.
	if bytes.HasPrefix(data, []byte(policyDisabledSentinel)) {
		return nil, ErrDisabled
	}
	var p Policy
	meta, err := toml.Decode(string(data), &p)
	if err != nil {
		return nil, fmt.Errorf("policy: 解析 %s 失败(TOML 损坏): %w", path, err)
	}
	if undecoded := meta.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		sort.Strings(keys)
		return nil, fmt.Errorf("policy: %s 含未知键(fail-closed,拒绝拼写错误/第二事实源): %s", path, strings.Join(keys, ", "))
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("policy: %s 校验失败: %w", path, err)
	}
	return &p, nil
}

// LoadOrDefault is the server start-up entry: when the policy file is wholly
// missing it errors fail-closed by default (same semantic as damaged, refusing
// to start); only an explicit DAEDALUS_POLICY_MODE=development opt-in falls
// back to Default(). A file that exists but is damaged or missing fields errors
// as-is, and callers must refuse to start.
func LoadOrDefault() (*Policy, error) {
	p, err := Load("")
	if errors.Is(err, ErrNotFound) {
		if os.Getenv(EnvPolicyMode) == PolicyModeDevelopment {
			return Default(), nil
		}
		return nil, fmt.Errorf("policy: 策略文件缺失,fail-closed 拒绝启动(开发/测试需回退内置默认请显式设置 %s=%s): %w",
			EnvPolicyMode, PolicyModeDevelopment, err)
	}
	return p, err
}

// validate checks every required field: a missing section, missing key, empty
// list, empty string or non-positive timeout all count as a damaged policy.
// Rejecting empty lists is deliberate fail-closed: a config accident must not
// silently widen the security boundary.
func (p *Policy) validate() error {
	var missing []string
	requireList := func(name string, v []string) {
		if len(v) == 0 {
			missing = append(missing, name)
		}
	}
	requireList("shell.allowed_commands", p.Shell.AllowedCommands)
	requireList("shell.binary_dirs", p.Shell.BinaryDirs)
	requireList("shell.allowed_path_prefixes", p.Shell.AllowedPathPrefixes)
	requireList("shell.blocked_paths", p.Shell.BlockedPaths)
	requireList("fs.allowed_dirs", p.FS.AllowedDirs)
	requireList("objectmodel.enabled_kinds", p.ObjectModel.EnabledKinds)
	// All four [blueprints] fields must be non-empty (fail-closed): a config
	// accident must not silently widen the blueprint output directories or
	// post-check command boundary.
	requireList("blueprints.output_dirs", p.Blueprints.OutputDirs)
	requireList("blueprints.post_check_commands", p.Blueprints.PostCheckCommands)
	requireList("blueprints.reload_services", p.Blueprints.ReloadServices)
	requireList("blueprints.secret_sources", p.Blueprints.SecretSources)
	// All four [fleet] lists must be non-empty (fail-closed): the risk table
	// must never be empty, otherwise kernel packages / sensitive paths /
	// critical units would degrade to "low-risk".
	requireList("fleet.high_risk_packages", p.Fleet.HighRiskPackages)
	requireList("fleet.high_risk_path_prefixes", p.Fleet.HighRiskPathPrefixes)
	requireList("fleet.high_risk_services", p.Fleet.HighRiskServices)
	requireList("fleet.high_risk_adapters", p.Fleet.HighRiskAdapters)

	if len(p.Shell.CleanEnv) == 0 {
		missing = append(missing, "shell.clean_env")
	} else if _, ok := p.Shell.CleanEnv["PATH"]; !ok {
		// A missing PATH would leave bare command names sent directly as argv
		// without an executable to find; that is a config accident.
		missing = append(missing, "shell.clean_env.PATH")
	}
	if p.Shell.TimeoutMs <= 0 {
		missing = append(missing, "shell.timeout_ms")
	}
	if p.Shell.MaxOutputBytes <= 0 {
		missing = append(missing, "shell.max_output_bytes")
	}
	if p.FS.MaxReadBytes <= 0 {
		missing = append(missing, "fs.max_read_bytes")
	}
	if p.Audit.LogPath == "" {
		missing = append(missing, "audit.log_path")
	}
	if p.Audit.MaxSizeMB <= 0 {
		missing = append(missing, "audit.max_size_mb")
	}
	// retain_days is a range violation: it joins the missing list so it errors
	// uniformly with the other missing fields (the same fail-closed posture);
	// the text carries the threshold for diagnostics.
	if p.Audit.RetainDays < 30 {
		missing = append(missing, "audit.retain_days (must be >= 30)")
	}
	if p.State.MaxSizeMB <= 0 {
		missing = append(missing, "state.max_size_mb")
	}
	// fleet's two scheduling/keepalive parameters must be positive (same shape
	// as shell.timeout_ms).
	if p.Fleet.TransientRetryMax <= 0 {
		missing = append(missing, "fleet.transient_retry_max")
	}
	if p.Fleet.HeartbeatTimeoutSeconds <= 0 {
		missing = append(missing, "fleet.heartbeat_timeout_seconds")
	}

	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("缺失或为空的必需字段: %s", strings.Join(missing, ", "))
	}
	return nil
}

func AllocCommands(p *Policy) map[string]struct{} {
	return AllowedCommands(p, os.Getenv(EnvAllowCommands))
}

// AllowedCommands is the pure-function form of AllocCommands (envValue is
// supplied by the caller so it is testable), semantically aligned word for
// word with shellpolicy.ResolveAllowCommands: a non-empty envValue **replaces**
// the policy allowlist wholesale (REPLACE, not union); empty returns a copy.
func AllowedCommands(p *Policy, envValue string) map[string]struct{} {
	if envValue == "" {
		return commandSet(p.Shell.AllowedCommands)
	}
	allow := make(map[string]struct{})
	for _, c := range strings.Split(envValue, ",") {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			allow[trimmed] = struct{}{}
		}
	}
	return allow
}

func commandSet(cmds []string) map[string]struct{} {
	set := make(map[string]struct{}, len(cmds))
	for _, c := range cmds {
		set[c] = struct{}{}
	}
	return set
}

// Default returns the embedded factory-default policy; its values agree item
// by item with the existing hard-coded constants in shellpolicy and pathguard,
// checked by cross-package tests to prevent two-source drift. It returns a
// freshly constructed instance, so callers may safely mutate it.
func Default() *Policy {
	return &Policy{
		Shell: Shell{
			AllowedCommands: []string{
				"df", "ls", "cat", "pwd", "uname", "free", "ps", "uptime",
				"whoami", "ip", "arch", "hostname", "date", "ping", "systemctl",
				"journalctl",
			},
			BinaryDirs: []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"},
			AllowedPathPrefixes: []string{
				"/home", "/var/log", "/tmp", "/proc", "/sys",
				"/etc/os-release", "/usr/lib/os-release", "/etc/fedora-release", "/etc/almalinux-release",
			},
			BlockedPaths: []string{
				"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/root",
			},
			CleanEnv: map[string]string{
				"PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
				"LANG": "C.UTF-8",
			},
			TimeoutMs: 30000,
			// Output cap 1 MiB: enough for the vast majority of diagnostic output
			// yet far below the MCP client's response-body limit (a single call
			// can no longer blow up the connection).
			MaxOutputBytes: 1048576,
		},
		FS: FS{
			AllowedDirs: []string{"/home", "/var/log", "/tmp"},
			// Read cap is likewise 1 MiB: pouring a whole large file into the
			// response would similarly blow up the client.
			MaxReadBytes: 1048576,
		},
		Audit: Audit{
			LogPath:    "/var/log/daedalus/audit.jsonl",
			MaxSizeMB:  256,
			RetainDays: 30,
		},
		State: State{
			MaxSizeMB: 64,
		},
		ObjectModel: ObjectModel{
			EnabledKinds: []string{"service", "package", "file", "task", "container", "policy"},
		},
		Blueprints: Blueprints{
			OutputDirs:        []string{"/etc/nginx/conf.d", "/etc/haproxy", "/etc/postgresql", "/etc/redis"},
			PostCheckCommands: []string{"nginx", "haproxy", "psql", "redis-cli", "systemctl", "grep"},
			ReloadServices:    []string{"nginx", "haproxy", "postgresql", "redis"},
			SecretSources:     []string{"kwallet", "credstore"},
		},
		// Confirmation global parameters: the TTL aligns with the
		// confirmation.ConfirmTokenTTL constant and policy.toml documents it as
		// diagnostic reference; MaxPendingTokens is the per-process cap of
		// unconsumed tokens (over-limit is purged by the confirmation package).
		Confirmation: Confirmation{
			TTLSeconds:       900, // 15 minutes, matching the confirmation.ConfirmTokenTTL default
			MaxPendingTokens: 1000,
		},
		// DiskClean write allowlist: injected through
		// pathguard.WithAllowedDirs at plugin start-up, a two-layer (global /
		// plugin) relationship with [fs].allowed_dirs.
		DiskClean: DiskClean{
			AllowedWriteDirs: []string{
				"/var/log/journal",
				"/var/cache/dnf",
				"/var/cache/PackageKit",
				"/var/lib/systemd/coredump",
				"/var/tmp",
				"/home",
			},
			OldKernelDirPattern: "/boot",
		},
		// Ownership defaults to the most conservative mode; undeclared in
		// policy.toml means zero platform expectation.
		// The default by_kind stays in sync with production policy.toml
		// (service = observe), pinned by the three-point drift test
		// (TestPolicy_Ownership_DriftWithRealToml).
		Ownership: Ownership{
			Default: OwnershipUnmanaged,
			ByKind: map[string]OwnershipMode{
				"service": OwnershipObserve,
			},
		},
		// Fleet risk defaults: verbatim identical to the [fleet] section of
		// production policy.toml (pinned by
		// TestPolicy_Fleet_DefaultMatchesRealToml). The decision table declares
		// the high-risk surface additively only; the control plane treats any
		// out-of-table kind as high (fail-closed).
		// The kind-scoped task / container lists stay empty: production
		// policy.toml does not declare them, and the consumers that do declare
		// them carry their own policy.toml.
		Fleet: Fleet{
			HighRiskPackages: []string{
				"kernel",
				// Debian / Ubuntu kernel and polkit package names: declaring only
				// the RHEL family names would let kernel upgrades on those two
				// distros be classified low-risk and retried automatically. The
				// table holds prefixes, so the bare "linux-" is not listed (it
				// would make harmless packages like linux-base / linux-tools
				// high-risk too).
				"linux-image", "linux-headers", "linux-modules", "linux-firmware", "linux-generic", "linux-signed",
				"systemd", "dbus", "NetworkManager", "selinux", "polkit", "policykit", "openssh",
			},
			HighRiskPathPrefixes:    []string{"/etc", "/boot", "/usr", "/var/lib"},
			HighRiskServices:        []string{"systemd", "dbus", "NetworkManager", "sshd"},
			HighRiskAdapters:        []string{"bootc.switch", "bootc.upgrade", "bootc.rollback"},
			TransientRetryMax:       3,
			HeartbeatTimeoutSeconds: 30,
		},
	}
}
