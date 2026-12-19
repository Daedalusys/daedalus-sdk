package i18n

import "testing"

// reset zeros package-level state (white-box, same package) so each case starts clean.
// Callers should fix locale env with t.Setenv before reset (t.Setenv auto-restores after test).
func reset() {
	currentMu.Lock()
	current = ""
	currentMu.Unlock()
	localesMu.Lock()
	locales = map[string]map[string]string{}
	localesMu.Unlock()
}

// TestDetect_LCAllCodeset: LC_ALL with a codeset suffix drops the suffix and keeps language/region.
func TestDetect_LCAllCodeset(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "")
	if got := Detect(); got != "zh_CN" {
		t.Fatalf("Detect() = %q, 期望 %q", got, "zh_CN")
	}
}

// TestDetect_LangOnly: takes effect when only LANG is set.
func TestDetect_LangOnly(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LANG", "en_US.UTF-8")
	if got := Detect(); got != "en_US" {
		t.Fatalf("Detect() = %q, 期望 %q", got, "en_US")
	}
}

// TestDetect_Empty: falls back to en_US when all env is empty.
func TestDetect_Empty(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LANG", "")
	if got := Detect(); got != "en_US" {
		t.Fatalf("Detect() = %q, 期望 %q", got, "en_US")
	}
}

// TestDetect_LCAllWins: LC_ALL wins when both LC_ALL and LANG are set (POSIX standard).
func TestDetect_LCAllWins(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "en_US.UTF-8")
	if got := Detect(); got != "zh_CN" {
		t.Fatalf("Detect() = %q, 期望 %q", got, "zh_CN")
	}
}

// TestDetect_Modifier verifies @modifier stripping (zh_CN@pinyin → zh_CN).
func TestDetect_Modifier(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN@pinyin")
	t.Setenv("LANG", "")
	if got := Detect(); got != "zh_CN" {
		t.Fatalf("Detect() = %q, 期望 %q", got, "zh_CN")
	}
}

// TestT_ExactHit: exact locale hit (the zh_CN file contains this key).
func TestT_ExactHit(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "")
	reset()
	Init()
	if got := T("test.key"); got != "测试值" {
		t.Fatalf("T(test.key) = %q, 期望 %q", got, "测试值")
	}
	if got := Locale(); got != "zh_CN" {
		t.Fatalf("Locale() = %q, 期望 %q", got, "zh_CN")
	}
}

// TestT_LanguageFallback: when the locale file is missing, degrade along the fallback
// chain: fr_FR (no file) → fr (no file) → en_US fallback hit.
func TestT_LanguageFallback(t *testing.T) {
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	t.Setenv("LANG", "")
	reset()
	Init()
	if got := Locale(); got != "fr_FR" {
		t.Fatalf("Locale() = %q, 期望 %q", got, "fr_FR")
	}
	if got := T("test.key"); got != "test value" {
		t.Fatalf("T(test.key) = %q, 期望 en_US 兜底 %q", got, "test value")
	}
}

// TestT_MissReturnsKey: a missed key returns the key itself, never panics.
func TestT_MissReturnsKey(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "")
	reset()
	Init()
	if got := T("nonexistent.xyz"); got != "nonexistent.xyz" {
		t.Fatalf("T(nonexistent.xyz) = %q, 期望返 key 本身", got)
	}
}

// TestT_Placeholders: {0} {1} placeholders replaced by index; missing args clear them.
func TestT_Placeholders(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "")
	reset()
	Init()
	if got, want := T("test.placeholder", "a", "b"), "值=a 名=b"; got != want {
		t.Fatalf("T(test.placeholder, a, b) = %q, 期望 %q", got, want)
	}
	if got, want := T("test.placeholder"), "值= 名="; got != want {
		t.Fatalf("T(test.placeholder) 无参 = %q, 期望 %q", got, want)
	}
}

// TestT_LazyInit: calling T() without Init lazily triggers Init once and still hits.
func TestT_LazyInit(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "")
	reset()
	if got := T("test.key"); got != "测试值" {
		t.Fatalf("裸 T(test.key) = %q, 期望 lazy Init 后命中 %q", got, "测试值")
	}
}

// TestT_NilArg: a nil argument replaces the placeholder with empty string (no panic).
func TestT_NilArg(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "")
	reset()
	Init()
	if got, want := T("test.placeholder", nil, "b"), "值= 名=b"; got != want {
		t.Fatalf("T(test.placeholder, nil, b) = %q, 期望 %q", got, want)
	}
}

// TestInit_Idempotent: Init is idempotent across calls: locale fixed, not following env changes.
func TestInit_Idempotent(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "")
	reset()
	Init()
	Init()
	if got := Locale(); got != "zh_CN" {
		t.Fatalf("Locale() = %q, 期望 %q", got, "zh_CN")
	}
}

// TestLocale_BeforeInit: without Init, Locale() equals Detect().
func TestLocale_BeforeInit(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LANG", "ja_JP.UTF-8")
	reset()
	if got := Locale(); got != "ja_JP" {
		t.Fatalf("Locale() 未 Init = %q, 期望 Detect() 结果 %q", got, "ja_JP")
	}
}
