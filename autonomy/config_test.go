// Strict-load behavior tests: unknown keys, invalid tier, relaxed misuse, TOML
// syntax errors, invalid scopes, missing files, user-only overrides, and the
// path resolution chain.
package autonomy_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// writeTemp writes content to a temporary file and returns its path: load tests only care about file contents.
func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("写入临时文件失败: %v", err)
	}
	return path
}

// TestLoadRejectsUnknownKey pins fail-closed behavior: typos must not be silently ignored.
func TestLoadRejectsUnknownKey(t *testing.T) {
	path := writeTemp(t, "autonomy.toml", "typo_key = 1\n")
	cfg, err := autonomy.Load(path)
	if err == nil {
		t.Fatalf("含未知键的文件竟然加载成功: %+v", cfg)
	}
	if !strings.Contains(err.Error(), "未知键") {
		t.Fatalf("错误信息应点明未知键: %v", err)
	}
}

// TestLoadRejectsBadTier pins the closed tier set: out-of-vocabulary tiers must not fall back to defaults.
func TestLoadRejectsBadTier(t *testing.T) {
	path := writeTemp(t, "autonomy.toml", `
[[rule]]
scope = "systemd:user:start:myapp.service"
tier = "sometimes"
`)
	cfg, err := autonomy.Load(path)
	if err == nil {
		t.Fatalf("非法 tier 竟然加载成功: %+v", cfg)
	}
	if !strings.Contains(err.Error(), "tier") {
		t.Fatalf("错误信息应点明 tier: %v", err)
	}
}

// TestLoadRejectsRelaxedOutsideConfirm pins that relaxed is an explicit-relaxation marker allowed only on confirm.
func TestLoadRejectsRelaxedOutsideConfirm(t *testing.T) {
	for _, tier := range []string{"auto", "human"} {
		t.Run(tier, func(t *testing.T) {
			path := writeTemp(t, "autonomy.toml", fmt.Sprintf(`
[[rule]]
scope = "systemd:user:start:myapp.service"
tier = %q
relaxed = true
`, tier))
			cfg, err := autonomy.Load(path)
			if err == nil {
				t.Fatalf("relaxed=true + tier=%q 竟然加载成功: %+v", tier, cfg)
			}
			if !strings.Contains(err.Error(), "relaxed") {
				t.Fatalf("错误信息应点明 relaxed: %v", err)
			}
		})
	}
}

// TestLoadRejectsBrokenToml pins TOML syntax errors: report an error, never fall back to defaults.
func TestLoadRejectsBrokenToml(t *testing.T) {
	path := writeTemp(t, "autonomy.toml", "[[rule]\nscope = \"systemd:user:start:myapp.service\"\n")
	cfg, err := autonomy.Load(path)
	if err == nil {
		t.Fatalf("TOML 语法错竟然加载成功: %+v", cfg)
	}
	if !strings.Contains(err.Error(), "解析") {
		t.Fatalf("错误信息应点明解析失败: %v", err)
	}
	// Type mismatches also land on this error, so do not label it "TOML corrupt" and mislead debugging.
	if strings.Contains(err.Error(), "损坏") {
		t.Fatalf("解析失败不应统称 TOML 损坏: %v", err)
	}
}

// TestLoadRejectsBadScope pins load-time scope/list validation: bad entries must not be silently dropped.
func TestLoadRejectsBadScope(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"rule 段数错", "[[rule]]\nscope = \"systemd:user:start\"\ntier = \"human\"\n"},
		{"deny 运行时不在词表", "deny = [\"notaruntime:start:x\"]\n"},
		{"deny 动作不在词表", "deny = [\"systemd:user:frobnicate:x\"]\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTemp(t, "autonomy.toml", tc.content)
			cfg, err := autonomy.Load(path)
			if err == nil {
				t.Fatalf("非法作用域竟然加载成功: %+v", cfg)
			}
		})
	}
}

// TestNonSystemdPatternRequiresAction pins that non-systemd deny patterns must
// specify action:target and never accept the looser target-only any-action form.
func TestNonSystemdPatternRequiresAction(t *testing.T) {
	bad := writeTemp(t, "bad.toml", "deny = [\"podman:test-*\"]\n")
	if cfg, err := autonomy.Load(bad); err == nil {
		t.Fatalf("非 systemd 名单只写目标竟然加载成功: %+v", cfg)
	}

	good := writeTemp(t, "good.toml", "deny = [\"podman:stop:test-*\"]\n")
	if _, err := autonomy.Load(good); err != nil {
		t.Fatalf("非 systemd 名单写 action:target 应通过: %v", err)
	}
}

// TestLoadRejectsDuplicateSigner pins that a signer name may appear only once:
// first-match-wins would silently drop a later stricter entry, making the config
// look stricter while behaving looser.
func TestLoadRejectsDuplicateSigner(t *testing.T) {
	path := writeTemp(t, "autonomy.toml", `
[[signer]]
user = "alice"
max_scope = ["systemd:user:restart:*"]
max_ttl = "1h"
max_uses = 5

[[signer]]
user = "alice"
max_scope = ["systemd:user:restart:nginx.service"]
max_ttl = "10m"
max_uses = 1
`)
	cfg, err := autonomy.Load(path)
	if err == nil {
		t.Fatalf("同名签发者竟然加载成功: %+v", cfg)
	}
	if !strings.Contains(err.Error(), "重复") || !strings.Contains(err.Error(), "第 2 个") {
		t.Fatalf("错误信息应指到重复的那一条 signer: %v", err)
	}
}

// TestLoadRejectsZeroSignerBounds pins that limits must be explicitly positive:
// treating missing/0 as unlimited would let omitting a field relax permissions.
func TestLoadRejectsZeroSignerBounds(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{"缺 max_ttl", `
[[signer]]
user = "alice"
max_scope = ["systemd:user:restart:*"]
max_uses = 2
`, "max_ttl"},
		{"max_ttl 为 0s", `
[[signer]]
user = "alice"
max_scope = ["systemd:user:restart:*"]
max_ttl = "0s"
max_uses = 2
`, "max_ttl"},
		{"缺 max_uses", `
[[signer]]
user = "alice"
max_scope = ["systemd:user:restart:*"]
max_ttl = "1h"
`, "max_uses"},
		{"max_uses 为 0", `
[[signer]]
user = "alice"
max_scope = ["systemd:user:restart:*"]
max_ttl = "1h"
max_uses = 0
`, "max_uses"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTemp(t, "autonomy.toml", tc.content)
			cfg, err := autonomy.Load(path)
			if err == nil {
				t.Fatalf("上限缺失/为 0 竟然加载成功: %+v", cfg)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误信息应点明 %s: %v", tc.want, err)
			}
		})
	}
}

// TestLoadRejectsLaxMaxScope pins that max_scope uses the same strict grammar
// as the consumer side: the looser form omitting the action (and target)
// segment must be rejected at load time, otherwise the config looks valid while
// issuance can never succeed.
func TestLoadRejectsLaxMaxScope(t *testing.T) {
	bad := writeTemp(t, "bad.toml", `
[[signer]]
user = "alice"
max_scope = ["systemd:user:restart"]
max_ttl = "1h"
max_uses = 2
`)
	cfg, err := autonomy.Load(bad)
	if err == nil {
		t.Fatalf("缺目标段的宽松 max_scope 竟然加载成功: %+v", cfg)
	}
	if !strings.Contains(err.Error(), "max_scope") {
		t.Fatalf("错误信息应点明 max_scope: %v", err)
	}

	good := writeTemp(t, "good.toml", `
[[signer]]
user = "alice"
max_scope = ["systemd:user:restart:*"]
max_ttl = "1h"
max_uses = 2
`)
	if _, err := autonomy.Load(good); err != nil {
		t.Fatalf("严格形态的 max_scope 应加载通过: %v", err)
	}
}

// TestLoadMissingReturnsErrNotFound pins the sentinel: callers decide whether a missing file falls back.
func TestLoadMissingReturnsErrNotFound(t *testing.T) {
	_, err := autonomy.Load(filepath.Join(t.TempDir(), "absent.toml"))
	if !errors.Is(err, autonomy.ErrNotFound) {
		t.Fatalf("文件不存在应返回 ErrNotFound: %v", err)
	}
}

// TestLoadOverridesRulesOnly pins the override surface: the file writes user sections only, presets always come from Default().
func TestLoadOverridesRulesOnly(t *testing.T) {
	path := writeTemp(t, "autonomy.toml", `
deny = ["systemd:user:db-*"]
deny_names = ["sshd"]
deny_signers = ["mallory"]

[[rule]]
scope = "systemd:user:start:myapp.service"
tier = "confirm"
relaxed = true
`)
	cfg, err := autonomy.Load(path)
	if err != nil {
		t.Fatalf("合法文件加载失败: %v", err)
	}
	if !reflect.DeepEqual(cfg.Presets, autonomy.Default().Presets) {
		t.Fatalf("文件不得覆盖出厂预设: %+v", cfg.Presets)
	}
	wantRules := []autonomy.Rule{{
		Scope:   "systemd:user:start:myapp.service",
		Tier:    autonomy.TierConfirm,
		Relaxed: true,
	}}
	if !reflect.DeepEqual(cfg.Rules, wantRules) {
		t.Fatalf("用户规则未按文件落地: %+v", cfg.Rules)
	}
	if !reflect.DeepEqual(cfg.Deny, []string{"systemd:user:db-*"}) {
		t.Fatalf("deny 未按文件落地: %+v", cfg.Deny)
	}
	if !reflect.DeepEqual(cfg.DenyNames, []string{"sshd"}) {
		t.Fatalf("deny_names 未按文件落地: %+v", cfg.DenyNames)
	}
	if !reflect.DeepEqual(cfg.DenySigners, []string{"mallory"}) {
		t.Fatalf("deny_signers 未按文件落地: %+v", cfg.DenySigners)
	}
}

// TestLoadConfiguredEnvOverride pins the path resolution chain: env takes precedence and must be absolute.
func TestLoadConfiguredEnvOverride(t *testing.T) {
	path := writeTemp(t, "autonomy.toml", "deny = [\"systemd:user:db-*\"]\n")
	t.Setenv(autonomy.EnvPath, path)
	cfg, err := autonomy.LoadConfigured()
	if err != nil {
		t.Fatalf("env 指向的合法文件加载失败: %v", err)
	}
	if len(cfg.Deny) != 1 {
		t.Fatalf("env 覆盖未生效: %+v", cfg.Deny)
	}

	// A relative path must be explicitly rejected as an invalid override, not accidentally pass via a production-path read failure.
	t.Setenv(autonomy.EnvPath, "relative.toml")
	if _, err := autonomy.LoadConfigured(); !errors.Is(err, autonomy.ErrEnvNotAbsolute) {
		t.Fatalf("env 为相对路径应返回 ErrEnvNotAbsolute,得到: %v", err)
	}

	t.Setenv(autonomy.EnvPath, "")
	if _, err := autonomy.LoadConfigured(); !errors.Is(err, autonomy.ErrEnvNotAbsolute) {
		t.Fatalf("env 为空值应返回 ErrEnvNotAbsolute,得到: %v", err)
	}
}

// TestLoadConfiguredFallsBackToProductionPath pins the final link: with env unset, read the production path.
func TestLoadConfiguredFallsBackToProductionPath(t *testing.T) {
	old, had := os.LookupEnv(autonomy.EnvPath)
	if err := os.Unsetenv(autonomy.EnvPath); err != nil {
		t.Fatalf("清除 %s 失败: %v", autonomy.EnvPath, err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(autonomy.EnvPath, old)
			return
		}
		_ = os.Unsetenv(autonomy.EnvPath)
	})

	_, err := autonomy.LoadConfigured()
	if _, statErr := os.Stat(autonomy.ProductionPath); os.IsNotExist(statErr) {
		if !errors.Is(err, autonomy.ErrNotFound) {
			t.Fatalf("env 未设且 %s 不存在时应返回 ErrNotFound: %v", autonomy.ProductionPath, err)
		}
		return
	}
	// When the production file exists it must actually be read: ErrNotFound is no longer acceptable.
	if errors.Is(err, autonomy.ErrNotFound) {
		t.Fatalf("env 未设时应读生产路径 %s: %v", autonomy.ProductionPath, err)
	}
}
