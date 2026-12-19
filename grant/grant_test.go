// Tests for grant parsing, coverage decisions, and signer authorization: all through the public API, asserting error semantics rather than exact wording.
package grant_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
	"github.com/Daedalusys/daedalus-sdk/grant"
)

// grantJSON builds a valid grant and overrides fields one by one; a nil override deletes that key.
func grantJSON(t *testing.T, overrides map[string]any) []byte {
	t.Helper()
	doc := map[string]any{
		"id":         "g-1",
		"scope":      []string{"systemd:user:restart:nginx.service"},
		"issued_by":  "alice",
		"issued_at":  "2026-11-20T10:00:00Z",
		"expires_at": "2026-11-20T12:00:00Z",
		"max_uses":   1,
		"note":       "半夜 nginx 挂了就重启",
	}
	for k, v := range overrides {
		if v == nil {
			delete(doc, k)
			continue
		}
		doc[k] = v
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("拼条子 JSON 失败: %v", err)
	}
	return data
}

func mustParse(t *testing.T, data []byte) *grant.Grant {
	t.Helper()
	g, err := grant.Parse(data)
	if err != nil {
		t.Fatalf("Parse 失败: %v", err)
	}
	return g
}

func assertErrContains(t *testing.T, err error, want ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("期望报错,实际 nil")
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("错误 %q 未含 %q", err.Error(), w)
		}
	}
}

func TestParseGrant(t *testing.T) {
	g := mustParse(t, grantJSON(t, nil))
	if g.ID != "g-1" {
		t.Errorf("ID = %q, 期望 g-1", g.ID)
	}
	if len(g.Scope) != 1 || g.Scope[0] != "systemd:user:restart:nginx.service" {
		t.Errorf("Scope = %v, 期望单条 systemd:user:restart:nginx.service", g.Scope)
	}
	if g.IssuedBy != "alice" {
		t.Errorf("IssuedBy = %q, 期望 alice", g.IssuedBy)
	}
	if g.MaxUses != 1 {
		t.Errorf("MaxUses = %d, 期望 1", g.MaxUses)
	}
	if g.Note != "半夜 nginx 挂了就重启" {
		t.Errorf("Note = %q", g.Note)
	}
	wantIssued := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	if !g.IssuedAt.Equal(wantIssued) {
		t.Errorf("IssuedAt = %s, 期望 %s", g.IssuedAt, wantIssued)
	}
	wantExpires := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	if !g.ExpiresAt.Equal(wantExpires) {
		t.Errorf("ExpiresAt = %s, 期望 %s", g.ExpiresAt, wantExpires)
	}
	if g.ExpiresAt.Location() != time.UTC {
		t.Errorf("ExpiresAt 时区 = %s, 期望 UTC", g.ExpiresAt.Location())
	}
}

func TestParseGrantNormalizesToUTC(t *testing.T) {
	g := mustParse(t, grantJSON(t, map[string]any{
		"issued_at":  "2026-11-20T18:00:00+08:00",
		"expires_at": "2026-11-20T20:00:00+08:00",
	}))
	want := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	if !g.IssuedAt.Equal(want) {
		t.Errorf("IssuedAt = %s, 期望 %s(UTC 归一)", g.IssuedAt, want)
	}
	if g.IssuedAt.Location() != time.UTC || g.ExpiresAt.Location() != time.UTC {
		t.Errorf("时间字段未归一到 UTC")
	}
}

func TestParseGrantMultipleScopes(t *testing.T) {
	g := mustParse(t, grantJSON(t, map[string]any{
		"scope": []string{"systemd:user:restart:nginx.service", "podman:stop:test-web"},
	}))
	if len(g.Scope) != 2 {
		t.Fatalf("Scope = %v, 期望两条", g.Scope)
	}
	if g.Scope[1] != "podman:stop:test-web" {
		t.Errorf("Scope[1] = %q", g.Scope[1])
	}
}

func TestParseGrantTreatsIssuedByAsClueOnly(t *testing.T) {
	// issued_by is only a hint (the file owner is authoritative), so omitting it must not reject parsing.
	g := mustParse(t, grantJSON(t, map[string]any{"issued_by": nil}))
	if g.IssuedBy != "" {
		t.Errorf("IssuedBy = %q, 期望空串", g.IssuedBy)
	}
}

func TestParseGrantRejects(t *testing.T) {
	cases := []struct {
		name      string
		overrides map[string]any
	}{
		{"缺 id", map[string]any{"id": nil}},
		{"id 为空串", map[string]any{"id": ""}},
		{"id 含路径分隔符", map[string]any{"id": "../g-1"}},
		{"缺 scope", map[string]any{"scope": nil}},
		{"scope 为空数组", map[string]any{"scope": []string{}}},
		{"scope 条目为空串", map[string]any{"scope": []string{""}}},
		{"scope 条目非法", map[string]any{"scope": []string{"systemd:start:x.service"}}},
		{"scope 条目运行时不在词表", map[string]any{"scope": []string{"unknown:start:x"}}},
		{"scope 目标通配非法", map[string]any{"scope": []string{"systemd:user:restart:["}}},
		{"缺 issued_at", map[string]any{"issued_at": nil}},
		{"issued_at 非 RFC3339", map[string]any{"issued_at": "2026-11-20 10:00:00"}},
		{"缺 expires_at", map[string]any{"expires_at": nil}},
		{"expires_at 早于 issued_at", map[string]any{"expires_at": "2026-11-20T09:00:00Z"}},
		{"expires_at 等于 issued_at", map[string]any{"expires_at": "2026-11-20T10:00:00Z"}},
		{"max_uses 为 0", map[string]any{"max_uses": 0}},
		{"max_uses 为负", map[string]any{"max_uses": -1}},
		{"未知字段", map[string]any{"forged": "x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := grant.Parse(grantJSON(t, tc.overrides)); err == nil {
				t.Fatalf("期望拒绝,实际解析通过")
			}
		})
	}
}

func TestParseGrantRejectsBrokenJSON(t *testing.T) {
	const valid = `{"id":"g-1","scope":["systemd:user:restart:x.service"],"issued_at":"2026-11-20T10:00:00Z","expires_at":"2026-11-20T12:00:00Z","max_uses":1}`
	cases := map[string][]byte{
		"非 JSON":   []byte("not json"),
		"JSON 语法错": []byte(`{"id":"g-1",`),
		"对象后有残余":   []byte(valid + ` {}`),
		// A trailing ] / } is a blind spot of dec.More(): all three trailing forms must be rejected.
		"对象后残余 ]":     []byte(valid + `]`),
		"对象后残余 }":     []byte(valid + `}`),
		"对象后残余 空格}":   []byte(valid + ` }`),
		"JSON 数组而非对象": []byte(`[]`),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := grant.Parse(data); err == nil {
				t.Fatalf("期望拒绝,实际解析通过")
			}
		})
	}
}

func TestGrantMarshalRoundTrip(t *testing.T) {
	// MarshalJSON and Parse must be inverses: the read and write sides of a grant file have one source of truth.
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	forUID := uint32(1000)
	want := &grant.Grant{
		ID:        "g-1",
		Scope:     []string{"systemd:user:restart:nginx.service", "podman:stop:test-web"},
		IssuedBy:  "alice",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Hour),
		MaxUses:   2,
		Note:      "半夜 nginx 挂了就重启",
		ForUID:    &forUID,
		ForUser:   "alice",
	}
	data, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("Marshal 失败: %v", err)
	}
	got, err := grant.Parse(data)
	if err != nil {
		t.Fatalf("Marshal 的产物必须能被 Parse 读回: %v", err)
	}
	if got.ID != want.ID || got.IssuedBy != want.IssuedBy || got.MaxUses != want.MaxUses || got.Note != want.Note {
		t.Fatalf("往返后字段不一致: %+v", got)
	}
	if got.ForUser != want.ForUser {
		t.Fatalf("往返后 for_user 丢失: %q, 期望 %q", got.ForUser, want.ForUser)
	}
	// for_uid is the authoritative decision field: losing it in a round trip = a grant "usable by anyone".
	if got.ForUID == nil || *got.ForUID != forUID {
		t.Fatalf("往返后 for_uid 丢失: %v, 期望 %d", got.ForUID, forUID)
	}
	if !got.IssuedAt.Equal(want.IssuedAt) || !got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Fatalf("往返后时间不一致: %s / %s", got.IssuedAt, got.ExpiresAt)
	}
	if len(got.Scope) != len(want.Scope) || got.Scope[0] != want.Scope[0] || got.Scope[1] != want.Scope[1] {
		t.Fatalf("往返后范围不一致: %v", got.Scope)
	}
	// Time fields must be UTC RFC3339, independent of the local timezone.
	if !strings.Contains(string(data), `"expires_at":"2026-11-20T11:00:00Z"`) {
		t.Fatalf("到期时间未按 UTC RFC3339 输出: %s", data)
	}
}

func TestGrantCovers(t *testing.T) {
	g := &grant.Grant{Scope: []string{"systemd:user:restart:*", "podman:stop:test-web"}}
	nginx := autonomy.Scope{Runtime: "systemd", Domain: "user", Action: "restart", Target: "nginx.service"}
	if !g.Covers(nginx) {
		t.Errorf("条子应覆盖 %s", nginx.String())
	}
	stop := autonomy.Scope{Runtime: "systemd", Domain: "user", Action: "stop", Target: "nginx.service"}
	if g.Covers(stop) {
		t.Errorf("条子不应覆盖 %s(动作不同)", stop.String())
	}
	system := autonomy.Scope{Runtime: "systemd", Domain: "system", Action: "restart", Target: "nginx.service"}
	if g.Covers(system) {
		t.Errorf("条子不应覆盖 %s(域不同)", system.String())
	}
	podman := autonomy.Scope{Runtime: "podman", Action: "stop", Target: "test-web"}
	if !g.Covers(podman) {
		t.Errorf("条子应覆盖 %s", podman.String())
	}
}

func TestGrantCoversFailsClosedOnBrokenScope(t *testing.T) {
	// A bad entry after valid entries must still void the whole grant; otherwise it would be silently skipped.
	g := &grant.Grant{Scope: []string{"systemd:user:restart:*", "systemd:start:x.service"}}
	nginx := autonomy.Scope{Runtime: "systemd", Domain: "user", Action: "restart", Target: "nginx.service"}
	if g.Covers(nginx) {
		t.Errorf("含坏作用域的条子不应覆盖任何对象")
	}
}

func TestGrantExpired(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	g := &grant.Grant{ExpiresAt: now.Add(time.Minute)}
	if g.Expired(now) {
		t.Errorf("未到期不应判过期")
	}
	if !g.Expired(now.Add(time.Minute)) {
		t.Errorf("到期瞬间应判过期")
	}
	if !g.Expired(now.Add(time.Hour)) {
		t.Errorf("过期后应判过期")
	}
	var nilGrant *grant.Grant
	if !nilGrant.Expired(now) {
		t.Errorf("空条子应判过期(fail-closed)")
	}
}

// aliceConfig is a signer list where "alice may sign systemd:user:restart:*, up to 1 hour, at most 2 uses".
func aliceConfig() *autonomy.Config {
	return &autonomy.Config{Signers: []autonomy.Signer{{
		User:     "alice",
		MaxScope: []string{"systemd:user:restart:*"},
		MaxTTL:   time.Hour,
		MaxUses:  2,
	}}}
}

func baseGrant(now time.Time) *grant.Grant {
	return &grant.Grant{
		ID:        "g-1",
		Scope:     []string{"systemd:user:restart:nginx.service"},
		IssuedBy:  "alice",
		IssuedAt:  now.Add(-time.Minute),
		ExpiresAt: now.Add(30 * time.Minute),
		MaxUses:   1,
	}
}

func TestAuthorizeGrant(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := aliceConfig()
	if err := grant.Authorize(cfg, baseGrant(now), 1000, "alice", now); err != nil {
		t.Fatalf("alice 在名单内、范围与时长都合规时应放行,实际: %v", err)
	}
}

func TestAuthorizeGrantRejectsUnlistedIssuer(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	err := grant.Authorize(aliceConfig(), baseGrant(now), 1000, "bob", now)
	assertErrContains(t, err, "无权")
}

func TestAuthorizeGrantRejectsScopeBeyondMaxScope(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	g := baseGrant(now)
	g.Scope = []string{"systemd:user:remove:nginx.service"}
	err := grant.Authorize(aliceConfig(), g, 1000, "alice", now)
	assertErrContains(t, err, "范围")
}

func TestAuthorizeGrantRejectsScopeBeyondMaxScopeForWildcard(t *testing.T) {
	// A grant scope wider than the signer's max_scope is escalation (a signer cannot sign that broad a grant).
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := &autonomy.Config{Signers: []autonomy.Signer{{
		User:     "alice",
		MaxScope: []string{"systemd:user:restart:nginx.service"},
		MaxTTL:   time.Hour,
		MaxUses:  2,
	}}}
	g := baseGrant(now)
	g.Scope = []string{"systemd:user:restart:*"}
	err := grant.Authorize(cfg, g, 1000, "alice", now)
	assertErrContains(t, err, "范围")
}

func TestAuthorizeGrantRejectsTTLOverSignerMax(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := &autonomy.Config{Signers: []autonomy.Signer{{
		User:     "alice",
		MaxScope: []string{"systemd:user:restart:*"},
		MaxTTL:   30 * time.Minute,
		MaxUses:  2,
	}}}
	g := baseGrant(now)
	g.ExpiresAt = now.Add(2 * time.Hour)
	err := grant.Authorize(cfg, g, 1000, "alice", now)
	assertErrContains(t, err, "有效期")
}

func TestAuthorizeGrantRejectsUsesOverSignerMax(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	g := baseGrant(now)
	g.MaxUses = 3
	err := grant.Authorize(aliceConfig(), g, 1000, "alice", now)
	assertErrContains(t, err, "次数")
}

func TestAuthorizeGrantIgnoresSelfReportedIssuer(t *testing.T) {
	// A grant claiming issued_by root does not help: the authoritative identity is the
	// caller-supplied owner/name. alice is not on the signer list here, and the self-claim cannot make her a signer.
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := &autonomy.Config{Signers: []autonomy.Signer{{
		User:     "bob",
		MaxScope: []string{"systemd:user:restart:*"},
		MaxTTL:   time.Hour,
		MaxUses:  2,
	}}}
	g := baseGrant(now)
	g.IssuedBy = "root"
	err := grant.Authorize(cfg, g, 1000, "alice", now)
	assertErrContains(t, err, "无权")
}

func TestAuthorizeGrantIgnoresSelfReportedIssuerOfOtherSigner(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	g := baseGrant(now)
	g.IssuedBy = "alice"
	err := grant.Authorize(aliceConfig(), g, 1000, "bob", now)
	assertErrContains(t, err, "无权")
}

func TestDenySignerWins(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := aliceConfig()
	cfg.DenySigners = []string{"alice"}
	err := grant.Authorize(cfg, baseGrant(now), 1000, "alice", now)
	// Assert the specific "disabled signer" reason: if it shared "not allowed" with "not on list",
	// swapping the two messages or merging them into one would not turn this test red.
	assertErrContains(t, err, "无权", "禁用签发者")
}

func TestDenySignerWinsOverWildcardGrant(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := aliceConfig()
	cfg.DenySigners = []string{"alice"}
	g := baseGrant(now)
	g.Scope = []string{"systemd:user:restart:*"}
	err := grant.Authorize(cfg, g, 1000, "alice", now)
	assertErrContains(t, err, "无权", "禁用签发者")
}

func TestAuthorizeRootBypassesSignerList(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := &autonomy.Config{}
	if err := grant.Authorize(cfg, baseGrant(now), 0, "root", now); err != nil {
		t.Fatalf("root 应可签(空名单只挡非 root),实际: %v", err)
	}
}

func TestAuthorizeRootStillBoundByGlobalCaps(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := &autonomy.Config{}

	g := baseGrant(now)
	g.MaxUses = 11
	assertErrContains(t, grant.Authorize(cfg, g, 0, "root", now), "次数")

	g = baseGrant(now)
	g.ExpiresAt = now.Add(25 * time.Hour)
	assertErrContains(t, grant.Authorize(cfg, g, 0, "root", now), "有效期")
}

func TestAuthorizeRejectsDangerousScopeForRoot(t *testing.T) {
	// Dangerous objects must not have autonomous grants, root included.
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := &autonomy.Config{Deny: []string{"systemd:user:db-*"}}
	g := baseGrant(now)
	g.Scope = []string{"systemd:user:restart:db-1.service"}
	err := grant.Authorize(cfg, g, 0, "root", now)
	assertErrContains(t, err, "危险名单")
}

func TestAuthorizeRejectsDangerousNameForSigner(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := aliceConfig()
	cfg.DenyNames = []string{"sshd"}
	g := baseGrant(now)
	g.Scope = []string{"systemd:user:restart:sshd.service"}
	err := grant.Authorize(cfg, g, 1000, "alice", now)
	assertErrContains(t, err, "危险名单")
}

func TestAuthorizeAllowsNonDangerousScopeWithDenyList(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := aliceConfig()
	cfg.Deny = []string{"systemd:user:db-*"}
	cfg.DenyNames = []string{"sshd"}
	if err := grant.Authorize(cfg, baseGrant(now), 1000, "alice", now); err != nil {
		t.Fatalf("不命中危险名单应放行,实际: %v", err)
	}
}

func TestAuthorizeRejectsExpiredGrant(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	g := baseGrant(now)
	g.ExpiresAt = now.Add(-time.Minute)
	// "already expired" and "TTL over the cap" are different conditions: downstream must
	// tell "renew an expired grant" from "shorten the TTL", so the messages must differ.
	assertErrContains(t, grant.Authorize(aliceConfig(), g, 1000, "alice", now), "已过期")
}

func TestAuthorizeRejectsBrokenScope(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	g := baseGrant(now)
	g.Scope = []string{"systemd:start:x.service"}
	assertErrContains(t, grant.Authorize(aliceConfig(), g, 1000, "alice", now), "范围")
}

func TestAuthorizeRejectsEmptyScope(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	g := baseGrant(now)
	g.Scope = nil
	assertErrContains(t, grant.Authorize(aliceConfig(), g, 1000, "alice", now), "范围")
}

func TestAuthorizeRejectsZeroUses(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	g := baseGrant(now)
	g.MaxUses = 0
	assertErrContains(t, grant.Authorize(aliceConfig(), g, 1000, "alice", now), "次数")
}

func TestAuthorizeRejectsZeroSignerBounds(t *testing.T) {
	// A cap of 0 can only come from programmatically built config (required at load time):
	// reject fail-closed, never treat it as "no extra limit". Otherwise a missing field widens permission.
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	scope := []string{"systemd:user:restart:*"}
	cases := []struct {
		name   string
		signer autonomy.Signer
		want   string
	}{
		{"缺 max_ttl", autonomy.Signer{User: "alice", MaxScope: scope, MaxUses: 2}, "max_ttl"},
		{"缺 max_uses", autonomy.Signer{User: "alice", MaxScope: scope, MaxTTL: time.Hour}, "max_uses"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &autonomy.Config{Signers: []autonomy.Signer{tc.signer}}
			assertErrContains(t, grant.Authorize(cfg, baseGrant(now), 1000, "alice", now), tc.want)
		})
	}

	// Nor may it fall back to the global hard caps: a zero-bound signer must also reject a 20h / 10-use grant.
	cfg := &autonomy.Config{Signers: []autonomy.Signer{{User: "alice", MaxScope: scope}}}
	g := baseGrant(now)
	g.ExpiresAt = now.Add(20 * time.Hour)
	g.MaxUses = 10
	assertErrContains(t, grant.Authorize(cfg, g, 1000, "alice", now), "max_ttl")
}

func TestAuthorizeRejectsDuplicateSigner(t *testing.T) {
	// Hand-built Config may bypass load-time dedup: the consumer side must reject duplicates too.
	// Picking the first would silently make a later tightening entry ineffective (stricter config, looser behavior).
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := &autonomy.Config{Signers: []autonomy.Signer{
		// Broad first: taking the first entry would allow this 30-minute / 1-use grant.
		{User: "alice", MaxScope: []string{"systemd:user:restart:*"}, MaxTTL: time.Hour, MaxUses: 5},
		// Strict second: 10 minutes / 1 use.
		{User: "alice", MaxScope: []string{"systemd:user:restart:nginx.service"}, MaxTTL: 10 * time.Minute, MaxUses: 1},
	}}
	err := grant.Authorize(cfg, baseGrant(now), 1000, "alice", now)
	assertErrContains(t, err, "重复")
}

func TestAuthorizeTTLUsesNowAsBasis(t *testing.T) {
	// TTL is judged from "now" to expiry, not total lifetime from issue time:
	// a grant issued 30 hours ago with 1 hour left must pass under max_ttl=2h.
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := &autonomy.Config{Signers: []autonomy.Signer{{
		User:     "alice",
		MaxScope: []string{"systemd:user:restart:*"},
		MaxTTL:   2 * time.Hour,
		MaxUses:  2,
	}}}
	g := &grant.Grant{
		ID:        "g-1",
		Scope:     []string{"systemd:user:restart:nginx.service"},
		IssuedBy:  "alice",
		IssuedAt:  now.Add(-30 * time.Hour),
		ExpiresAt: now.Add(time.Hour),
		MaxUses:   1,
	}
	if err := grant.Authorize(cfg, g, 1000, "alice", now); err != nil {
		t.Fatalf("TTL 应以 now 为基准(剩余 1h < 上限 2h),实际: %v", err)
	}
}

func TestAuthorizeSignerWithoutMaxScopeCoversNothing(t *testing.T) {
	// Empty max_scope = no scope authorization (must not be read as "unlimited scope").
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := &autonomy.Config{Signers: []autonomy.Signer{{
		User:    "alice",
		MaxTTL:  time.Hour,
		MaxUses: 2,
	}}}
	err := grant.Authorize(cfg, baseGrant(now), 1000, "alice", now)
	assertErrContains(t, err, "范围")
}

func TestAuthorizeLooseMaxScopeEntryDoesNotGrantCoverage(t *testing.T) {
	// Entries omitting the action segment are legal in autonomy, but grant recognizes
	// only parseable scopes; an unparseable entry counts as "not covered" (fail-closed).
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cfg := &autonomy.Config{Signers: []autonomy.Signer{{
		User:     "alice",
		MaxScope: []string{"systemd:user:db-*"},
		MaxTTL:   time.Hour,
		MaxUses:  2,
	}}}
	g := baseGrant(now)
	g.Scope = []string{"systemd:user:restart:db-1.service"}
	err := grant.Authorize(cfg, g, 1000, "alice", now)
	assertErrContains(t, err, "范围")
}

func TestAuthorizeNilConfigRejectsNonRoot(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	err := grant.Authorize(nil, baseGrant(now), 1000, "alice", now)
	assertErrContains(t, err, "无权")
}

func TestAuthorizeNilGrantRejected(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	if err := grant.Authorize(aliceConfig(), nil, 0, "root", now); err == nil {
		t.Fatalf("空条子应被拒绝")
	}
}

func TestBindExecutor(t *testing.T) {
	// Signer (file owner) and executor (consumer process identity) must stay separate:
	// an unbound grant is a node-level pass any local user's agent can use.
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	g := baseGrant(now)
	uid := func(v uint32) *uint32 { return &v }
	cases := []struct {
		name       string
		forUID     *uint32
		forUser    string
		ownerUID   uint32
		ownerName  string
		execUID    uint32
		execName   string
		wantErr    bool
		wantSubstr string
	}{
		{name: "属主=执行者 ⇒ 自己的条子自己用", ownerUID: 1000, ownerName: "alice", execUID: 1000, execName: "alice"},
		{name: "root 签给你 ⇒ 放行", forUID: uid(1000), forUser: "alice", ownerUID: 0, ownerName: "root", execUID: 1000, execName: "alice"},
		{name: "root 签的没写给谁 ⇒ 拒", ownerUID: 0, ownerName: "root", execUID: 1000, execName: "alice", wantErr: true, wantSubstr: "for_user"},
		{name: "root 签给别人 ⇒ 拒", forUID: uid(1001), forUser: "bob", ownerUID: 0, ownerName: "root", execUID: 1000, execName: "alice", wantErr: true, wantSubstr: "给"},
		{name: "别人的条子 ⇒ 拒", ownerUID: 1001, ownerName: "bob", execUID: 1000, execName: "alice", wantErr: true, wantSubstr: "属于"},
		{name: "非 root 属主自称绑给谁 ⇒ 拒", forUID: uid(1001), forUser: "bob", ownerUID: 1000, ownerName: "alice", execUID: 1000, execName: "alice", wantErr: true, wantSubstr: "root"},
		{name: "非 root 属主自称绑给别人 ⇒ 拒", forUID: uid(1001), forUser: "bob", ownerUID: 1000, ownerName: "alice", execUID: 1001, execName: "bob", wantErr: true, wantSubstr: "root"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := *g
			got.ForUID = tc.forUID
			got.ForUser = tc.forUser
			err := grant.BindExecutor(&got, tc.ownerUID, tc.ownerName, tc.execUID, tc.execName)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("期望拒绝,实际放行")
				}
				if !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Fatalf("错误信息应含 %q: %v", tc.wantSubstr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("期望放行,实际: %v", err)
			}
		})
	}
}

func TestBindExecutorNilGrant(t *testing.T) {
	if err := grant.BindExecutor(nil, 1000, "alice", 1000, "alice"); err == nil {
		t.Fatalf("空条子应被拒绝")
	}
}

// BoundExecutorUID must share logic with the binding half of BindExecutor: deriving
// it twice will drift, and drift is a privilege-escalation hole (grant list reading
// someone else's ledger, or looking up the wrong user by uid).
func TestBoundExecutorUIDMatchesBindExecutor(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	base := baseGrant(now)
	uid := func(v uint32) *uint32 { return &v }
	cases := []struct {
		name     string
		forUID   *uint32
		forUser  string
		ownerUID uint32
		owner    string
	}{
		{"非 root 属主未绑定", nil, "", 1000, "alice"},
		{"非 root 属主自称绑定", uid(1001), "bob", 1000, "alice"},
		{"root 属主绑定给 alice", uid(1000), "alice", 0, "root"},
		{"root 属主未绑定", nil, "", 0, "root"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := *base
			g.ForUID = tc.forUID
			g.ForUser = tc.forUser
			boundUID, bound := grant.BoundExecutorUID(&g, tc.ownerUID)
			if !bound {
				return
			}
			// When judged a "legal executor", BindExecutor must accept this uid.
			if err := grant.BindExecutor(&g, tc.ownerUID, tc.owner, boundUID, "executor"); err != nil {
				t.Fatalf("BoundExecutorUID 说 uid=%d 合法,BindExecutor 却拒绝: %v", boundUID, err)
			}
		})
	}
}

func TestBoundExecutorUIDNoLegalExecutor(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	base := baseGrant(now)
	// Root-signed without naming a user ⇒ no legal executor.
	if _, bound := grant.BoundExecutorUID(base, 0); bound {
		t.Fatalf("root 签的未绑定条子不该有合法执行者")
	}
	// Non-root owner claiming to be bound to bob ⇒ also no legal executor.
	g := *base
	other := uint32(1001)
	g.ForUID = &other
	if _, bound := grant.BoundExecutorUID(&g, 1000); bound {
		t.Fatalf("非 root 属主自称绑定的条子不该有合法执行者")
	}
}

func TestParseAcceptsBinding(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	raw := fmt.Sprintf(`{"id":"g-1","scope":["systemd:user:restart:x.service"],"issued_by":"root","issued_at":"%s","expires_at":"%s","max_uses":1,"for_uid":1000,"for_user":"alice"}`,
		now.Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	g, err := grant.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("带绑定字段的条子应能解析: %v", err)
	}
	if g.ForUser != "alice" {
		t.Fatalf("for_user 解析结果 = %q", g.ForUser)
	}
	if g.ForUID == nil || *g.ForUID != 1000 {
		t.Fatalf("for_uid 解析结果 = %v, 期望 1000", g.ForUID)
	}
}

// for_uid=0 must appear verbatim in JSON: the difference between omitted and 0 is
// "unbound" versus "bound to root"; dropping it during marshaling would conjure a
// node-level pass out of thin air.
func TestMarshalKeepsForUIDZero(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	zero := uint32(0)
	g := &grant.Grant{
		ID: "g-1", Scope: []string{"systemd:user:restart:nginx.service"},
		IssuedBy: "root", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
		MaxUses: 1, ForUID: &zero, ForUser: "root",
	}
	data, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("Marshal 失败: %v", err)
	}
	if !strings.Contains(string(data), `"for_uid":0`) {
		t.Fatalf("for_uid=0 在 JSON 里被抹掉了: %s", data)
	}
	back, err := grant.Parse(data)
	if err != nil {
		t.Fatalf("往返解析失败: %v", err)
	}
	if back.ForUID == nil || *back.ForUID != 0 {
		t.Fatalf("往返后 for_uid 丢了: %v", back.ForUID)
	}
}

// When unbound, no for_uid key may appear: the key's presence itself declares a binding.
func TestMarshalOmitsUnsetForUID(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	g := &grant.Grant{
		ID: "g-1", Scope: []string{"systemd:user:restart:nginx.service"},
		IssuedBy: "alice", IssuedAt: now, ExpiresAt: now.Add(time.Hour), MaxUses: 1,
	}
	data, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("Marshal 失败: %v", err)
	}
	if strings.Contains(string(data), "for_uid") {
		t.Fatalf("未绑定的条子不该出现 for_uid 键: %s", data)
	}
}

// for_uid=0 is root itself, not "unspecified": unspecified must omit the key entirely.
func TestParseKeepsForUIDZeroDistinctFromUnset(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	raw := fmt.Sprintf(`{"id":"g-1","scope":["systemd:user:restart:x.service"],"issued_by":"root","issued_at":"%s","expires_at":"%s","max_uses":1,"for_uid":0,"for_user":"root"}`,
		now.Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	g, err := grant.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("for_uid=0 的条子应能解析: %v", err)
	}
	if g.ForUID == nil {
		t.Fatalf("for_uid=0 解析成了未指定: uid 0 是 root,不是「没写」")
	}
	if *g.ForUID != 0 {
		t.Fatalf("for_uid 解析结果 = %d, 期望 0", *g.ForUID)
	}
	// Omitting for_uid ⇒ unspecified.
	raw2 := fmt.Sprintf(`{"id":"g-1","scope":["systemd:user:restart:x.service"],"issued_by":"alice","issued_at":"%s","expires_at":"%s","max_uses":1}`,
		now.Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	g2, err := grant.Parse([]byte(raw2))
	if err != nil {
		t.Fatalf("不带绑定字段的条子应能解析: %v", err)
	}
	if g2.ForUID != nil {
		t.Fatalf("不带 for_uid 时应解析成未指定,实际 = %v", *g2.ForUID)
	}
}

// Both binding fields must appear together: only one decouples "for whom" from "who may use".
func TestParseRejectsHalfBinding(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	base := fmt.Sprintf(`"id":"g-1","scope":["systemd:user:restart:x.service"],"issued_by":"root","issued_at":"%s","expires_at":"%s","max_uses":1`,
		now.Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	cases := map[string]string{
		"只有 for_user": fmt.Sprintf("{%s,\"for_user\":\"alice\"}", base),
		"只有 for_uid":  fmt.Sprintf("{%s,\"for_uid\":1000}", base),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := grant.Parse([]byte(raw)); err == nil {
				t.Fatalf("只写一半绑定字段的条子应被拒绝")
			}
		})
	}
}

func TestParseRejectsBadForUser(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	base := fmt.Sprintf(`"id":"g-1","scope":["systemd:user:restart:x.service"],"issued_by":"root","issued_at":"%s","expires_at":"%s","max_uses":1`,
		now.Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	for _, bad := range []string{"a/b", "a b", "a\\b", "a\x00b", "a:b"} {
		raw := fmt.Sprintf("{%s,\"for_uid\":1000,\"for_user\":%q}", base, bad)
		if _, err := grant.Parse([]byte(raw)); err == nil {
			t.Fatalf("非法 for_user %q 竟被接受", bad)
		}
	}
}
