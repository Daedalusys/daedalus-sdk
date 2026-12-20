// Tier table configuration: factory presets, strict loading (unknown keys and invalid values are rejected), and the path resolution chain.
package autonomy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

const (
	// ProductionPath is the production path of the tier table: changing it needs root, so AI cannot write under /etc.
	ProductionPath = "/etc/daedalus/agent-autonomy.toml"
	// EnvPath overrides the tier table path; the value must be absolute (relative or empty values are rejected).
	EnvPath = "DAEDALUS_AUTONOMY_PATH"
)

// ErrNotFound means the tier table does not exist; callers decide whether to fall back (default is factory presets only).
var ErrNotFound = errors.New("autonomy: 档位表不存在")

// ErrEnvNotAbsolute means the override variable exists but is not an absolute path: reject instead of silently ignoring it.
var ErrEnvNotAbsolute = errors.New("autonomy: 覆盖变量为空值或非绝对路径")

// Rule is a tier rule: scope pattern (may contain *) -> requested tier.
// Tier is the requested tier: auto still passes Classify's downgrade condition
// and becomes confirm when it does not hold.
// Relaxed marks an explicit relaxation (human down to confirm) and is only
// allowed on confirm.
type Rule struct {
	Scope   string
	Tier    Tier
	Relaxed bool
}

// Signer is a signer and its issuance limits; grant validation (lists, scope, TTL, uses) happens on the consumer side.
type Signer struct {
	User     string
	MaxScope []string
	MaxTTL   time.Duration
	MaxUses  int
}

// Config is the complete tier table: factory presets + user rules + deny lists + signer lists.
type Config struct {
	Presets   []Rule
	Rules     []Rule
	Deny      []string
	DenyNames []string
	// DenyNamesByKind maps a resource kind to that kind's high-risk bare-name
	// prefixes. The tier table file format never carries it: consumers (the tx
	// MCP) merge the kind-scoped high-risk lists from policy.toml into it.
	// Matching is additive: the flat Deny/DenyNames above keep their own
	// semantics across every kind.
	DenyNamesByKind map[string][]string
	Signers         []Signer
	DenySigners     []string
}

// Default returns the factory configuration: built-in presets only, with empty user rules, deny lists and signer lists.
func Default() Config {
	return Config{Presets: defaultPresets()}
}

// defaultPresets is the factory preset table: conservative and fail-closed
// (no match falls to the third tier).
//
// The systemd:user start entry and the container start entry are semantically
// "confirm (auto when the downgrade condition holds)". This package implements
// auto uniformly as "active only when the downgrade condition holds, otherwise
// confirm" for presets and user rules alike, so auto is stored directly here.
func defaultPresets() []Rule {
	rules := []Rule{
		{Scope: "systemd:user:start:*", Tier: TierAuto},
		{Scope: "systemd:user:stop:*", Tier: TierConfirm},
		{Scope: "systemd:user:restart:*", Tier: TierConfirm},
		{Scope: "systemd:user:enable:*", Tier: TierConfirm},
		{Scope: "systemd:user:disable:*", Tier: TierConfirm},
	}
	// Every systemd:system action is explicitly human, derived from the vocabulary.
	for _, action := range actionVocabulary {
		rules = append(rules, Rule{Scope: "systemd:system:" + action + ":*", Tier: TierHuman})
	}
	for _, action := range []string{"start", "stop", "restart"} {
		rules = append(rules, Rule{Scope: "sysvinit:" + action + ":*", Tier: TierConfirm})
	}
	// Container start is auto: the downgrade condition (action=start + enabled
	// + not running + known attributes) is exactly "the container exists but
	// is not running", one step away from the desired state. In container
	// observations "enabled" maps to "the container exists" (a container that
	// does not exist cannot be started at all), so an existing but stopped
	// container is recognizable as the one-step-away case.
	rules = append(rules, Rule{Scope: "podman:start:*", Tier: TierAuto})
	// Container stop stays confirm: the downgrade condition requires the
	// action to be "start", and a stop request never satisfies it, so an auto
	// row here could never take effect — writing it would only look like a
	// relaxation that does not exist.
	rules = append(rules, Rule{Scope: "podman:stop:*", Tier: TierConfirm})
	rules = append(rules, Rule{Scope: "podman:restart:*", Tier: TierConfirm})
	rules = append(rules, Rule{Scope: "podman:remove:*", Tier: TierHuman})
	rules = append(rules, Rule{Scope: "podman:update:*", Tier: TierHuman})
	for _, action := range []string{"start", "stop", "restart"} {
		rules = append(rules, Rule{Scope: "docker:" + action + ":*", Tier: TierConfirm})
	}
	for _, action := range []string{"remove", "update"} {
		rules = append(rules, Rule{Scope: "docker:" + action + ":*", Tier: TierHuman})
	}
	// Version-changing flatpak/snap actions (including install/remove) are always human: changing version installs a package.
	for _, runtime := range []string{"flatpak", "snap"} {
		for _, action := range []string{"update", "install", "remove"} {
			rules = append(rules, Rule{Scope: runtime + ":" + action + ":*", Tier: TierHuman})
		}
	}
	return rules
}

// Load parses a tier table file. A missing file returns ErrNotFound (callers
// decide whether to fall back); syntax errors, unknown keys and invalid values
// return an error (never fall back to defaults: config accidents must not
// silently relax autonomy). A valid file overrides only user rules, deny lists
// and signer lists; factory presets always come from Default().
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
		}
		return nil, fmt.Errorf("autonomy: 读取 %s 失败: %w", path, err)
	}
	var file fileConfig
	meta, err := toml.Decode(string(data), &file)
	if err != nil {
		return nil, fmt.Errorf("autonomy: 解析 %s 失败: %w", path, err)
	}
	if undecoded := meta.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		sort.Strings(keys)
		return nil, fmt.Errorf("autonomy: %s 含未知键(fail-closed,拒绝拼写错误/第二事实源): %s", path, strings.Join(keys, ", "))
	}
	cfg := Default()
	if err := cfg.apply(file); err != nil {
		return nil, fmt.Errorf("autonomy: %s 校验失败: %w", path, err)
	}
	return &cfg, nil
}

// LoadConfigured resolves the tier table path: env override (must be absolute)
// then the production path. Missing files return ErrNotFound.
func LoadConfigured() (*Config, error) {
	if v, ok := os.LookupEnv(EnvPath); ok {
		if !filepath.IsAbs(v) {
			return nil, fmt.Errorf("%w: %s=%q", ErrEnvNotAbsolute, EnvPath, v)
		}
		return Load(v)
	}
	return Load(ProductionPath)
}

// fileConfig is the tier table file structure; field tags are the TOML keys, and Undecoded catches unknown keys.
type fileConfig struct {
	Deny        []string     `toml:"deny"`
	DenyNames   []string     `toml:"deny_names"`
	DenySigners []string     `toml:"deny_signers"`
	Rules       []fileRule   `toml:"rule"`
	Signers     []fileSigner `toml:"signer"`
}

// fileRule is a user rule section ([[rule]]).
type fileRule struct {
	Scope   string `toml:"scope"`
	Tier    string `toml:"tier"`
	Relaxed bool   `toml:"relaxed"`
}

// fileSigner is a signer section ([[signer]]).
type fileSigner struct {
	User     string   `toml:"user"`
	MaxScope []string `toml:"max_scope"`
	MaxTTL   string   `toml:"max_ttl"`
	MaxUses  int      `toml:"max_uses"`
}

// apply validates file contents and writes the configuration; any invalid
// value returns an error (no fallback to defaults). Each surface is assigned as
// a whole instead of appending to caller-owned slices, so reusing a Config
// cannot silently accumulate entries.
func (c *Config) apply(file fileConfig) error {
	rules := make([]Rule, 0, len(file.Rules))
	for i, rule := range file.Rules {
		scope, err := ParseScope(rule.Scope)
		if err != nil {
			return fmt.Errorf("第 %d 条 rule 的 scope 非法: %w", i+1, err)
		}
		if err := validPattern(scope.Target); err != nil {
			return fmt.Errorf("第 %d 条 rule 的 scope 非法: %w", i+1, err)
		}
		tier := Tier(rule.Tier)
		switch tier {
		case TierAuto, TierConfirm, TierHuman:
		default:
			return fmt.Errorf("第 %d 条 rule 的 tier %q 非法(只允许 auto/confirm/human)", i+1, rule.Tier)
		}
		// relaxed is an audit marker for an explicit relaxation and is only valid on confirm.
		if rule.Relaxed && tier != TierConfirm {
			return fmt.Errorf("第 %d 条 rule 的 relaxed=true 只能出现在 tier=\"confirm\" 上", i+1)
		}
		rules = append(rules, Rule{Scope: rule.Scope, Tier: tier, Relaxed: rule.Relaxed})
	}
	c.Rules = rules

	deny := make([]string, 0, len(file.Deny))
	for i, entry := range file.Deny {
		pattern, err := parsePattern(entry)
		if err != nil {
			return fmt.Errorf("第 %d 条 deny 非法: %w", i+1, err)
		}
		if err := validPattern(pattern.target); err != nil {
			return fmt.Errorf("第 %d 条 deny 非法: %w", i+1, err)
		}
		deny = append(deny, entry)
	}
	c.Deny = deny

	names := make([]string, 0, len(file.DenyNames))
	for i, name := range file.DenyNames {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("第 %d 条 deny_names 为空", i+1)
		}
		names = append(names, name)
	}
	c.DenyNames = names

	signers := make([]Signer, 0, len(file.Signers))
	// A signer name may appear only once: otherwise a later stricter entry would
	// silently lose to the first match, making the config look stricter while
	// actually relaxing it.
	seenUsers := make(map[string]int, len(file.Signers))
	for i, signer := range file.Signers {
		if strings.TrimSpace(signer.User) == "" {
			return fmt.Errorf("第 %d 个 signer 缺少 user", i+1)
		}
		if prev, dup := seenUsers[signer.User]; dup {
			return fmt.Errorf("第 %d 个 signer 的 user %q 与第 %d 个重复(同一签发者只允许一条)", i+1, signer.User, prev)
		}
		seenUsers[signer.User] = i + 1
		parsed := Signer{User: signer.User, MaxUses: signer.MaxUses}
		// Limits must be explicitly positive: treating missing/0 as unlimited would let omitting a field relax policy.
		if parsed.MaxUses <= 0 {
			return fmt.Errorf("第 %d 个 signer 的 max_uses 必须为正(缺省/0 不表示不限制)", i+1)
		}
		for j, maxScope := range signer.MaxScope {
			// Same strict grammar as the consumer side: anything accepted at load
			// time must be issuable as a grant, otherwise the config silently
			// accepts scopes that can never be signed.
			scope, err := ParseScope(maxScope)
			if err != nil {
				return fmt.Errorf("第 %d 个 signer 的第 %d 条 max_scope 非法(必须是含动作段的严格作用域): %w", i+1, j+1, err)
			}
			if err := validPattern(scope.Target); err != nil {
				return fmt.Errorf("第 %d 个 signer 的第 %d 条 max_scope 非法: %w", i+1, j+1, err)
			}
			parsed.MaxScope = append(parsed.MaxScope, maxScope)
		}
		if signer.MaxTTL == "" {
			return fmt.Errorf("第 %d 个 signer 缺少 max_ttl(必须显式写正时长,缺省不表示不限制)", i+1)
		}
		ttl, err := time.ParseDuration(signer.MaxTTL)
		if err != nil {
			return fmt.Errorf("第 %d 个 signer 的 max_ttl %q 非法: %w", i+1, signer.MaxTTL, err)
		}
		if ttl <= 0 {
			return fmt.Errorf("第 %d 个 signer 的 max_ttl 必须为正", i+1)
		}
		parsed.MaxTTL = ttl
		signers = append(signers, parsed)
	}
	c.Signers = signers
	c.DenySigners = file.DenySigners
	return nil
}
