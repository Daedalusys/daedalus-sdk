// Package i18n provides Go-side localized string lookup, behavior-aligned with the
// copilot plugin's i18n.ts but independently implemented (Go lacks import.meta.url, so
// //go:embed embeds locales/*.json into the binary).
//
// Both sides share one flat JSON format; key namespaces are independent (Go uses the
// host.* prefix, TS uses existing flat keys), non-overlapping; drift is guarded by
// scripts/plugin-i18n-sync.sh --check-cross. Locale detection priority, POSIX parsing,
// and fallback chain see Detect; placeholders and miss behavior see T.
// Init fixes state once, no hot reload; without Init, T() lazily triggers it once so a
// bare call never returns a bare key.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

//go:embed locales/*.json
var localesFS embed.FS

const defaultLocale = "en_US"

// placeholderRe matches printf-style numbered placeholders {0} {1} etc.
var placeholderRe = regexp.MustCompile(`\{(\d+)\}`)

// locales is the loaded translation table: outer locale, inner key → translation.
var (
	localesMu sync.RWMutex
	locales   = map[string]map[string]string{}
)

// cache of the Locale() return value; fixed after Init.
var (
	currentMu sync.RWMutex
	current   string
)

// Init initializes package-level locale state: detects env and loads the matching locale json.
// Recommended once at main startup. Safe to call repeatedly (idempotent): already initialized returns directly.
func Init() {
	currentMu.Lock()
	defer currentMu.Unlock()
	if current != "" {
		return
	}
	loc := Detect()
	localesMu.Lock()
	locales[loc] = loadLocale(loc)
	localesMu.Unlock()
	current = loc
}

// Detect detects the current locale (computation only, no loading): LC_ALL > LANG > "en_US".
// Parses POSIX forms: strips codeset and modifier ("zh_CN.UTF-8" → "zh_CN",
// "zh_CN@pinyin" → "zh_CN"), keeps underscores without converting to hyphens (same as TS).
func Detect() string {
	raw := os.Getenv("LC_ALL")
	if raw == "" {
		raw = os.Getenv("LANG")
	}
	if raw == "" {
		return defaultLocale
	}
	base := strings.Split(raw, ".")[0]
	if i := strings.IndexByte(base, '@'); i >= 0 {
		base = base[:i]
	}
	base = strings.TrimSpace(base)
	if base == "" {
		return defaultLocale
	}
	return base
}

// Locale returns the locale active after Init; without Init it returns Detect()'s result.
func Locale() string {
	currentMu.RLock()
	defer currentMu.RUnlock()
	if current != "" {
		return current
	}
	return Detect()
}

// ResetForTest is test-only: clears package-level locale state (current and loaded tables),
// so the next Init/T re-detects from the current env. Production code must never call it.
func ResetForTest() {
	currentMu.Lock()
	current = ""
	currentMu.Unlock()
	localesMu.Lock()
	locales = map[string]map[string]string{}
	localesMu.Unlock()
}

// T looks up key under the current locale, replaces {N} placeholders, and never panics:
// a missed key returns the key itself; missing/out-of-range/nil arguments replace with
// empty string; without Init it lazily triggers Init once.
// Lookup order: current locale → language level (zh_CN → zh) → en_US fallback.
func T(key string, args ...any) string {
	currentMu.RLock()
	loc := current
	currentMu.RUnlock()
	if loc == "" {
		Init()
		currentMu.RLock()
		loc = current
		currentMu.RUnlock()
	}

	localesMu.RLock()
	msg, ok := lookup(loc, key)
	localesMu.RUnlock()
	if !ok {
		return key
	}
	return format(msg, args...)
}

// lookup searches the loaded locale tables along the fallback chain, loading files as
// needed. Callers must hold localesMu read or write lock.
func lookup(loc, key string) (string, bool) {
	for {
		dict, ok := locales[loc]
		if !ok {
			dict = loadLocale(loc)
			locales[loc] = dict
		}
		if v, ok := dict[key]; ok {
			return v, true
		}
		switch {
		case loc != defaultLocale && strings.Contains(loc, "_"):
			loc = loc[:strings.IndexByte(loc, '_')]
		case loc != defaultLocale:
			loc = defaultLocale
		default:
			return "", false
		}
	}
}

// loadLocale reads locales/<loc>.json from the embedded FS; missing file or corrupted JSON becomes an empty table.
func loadLocale(loc string) map[string]string {
	empty := map[string]string{}
	data, err := localesFS.ReadFile("locales/" + loc + ".json")
	if err != nil {
		return empty
	}
	dict := map[string]string{}
	if err := json.Unmarshal(data, &dict); err != nil {
		return empty
	}
	return dict
}

// format replaces numbered {N} placeholders: out-of-range N or nil argument becomes empty; same behavior as TS t().
func format(msg string, args ...any) string {
	return placeholderRe.ReplaceAllStringFunc(msg, func(m string) string {
		n, err := strconv.Atoi(m[1 : len(m)-1])
		if err != nil || n < 0 || n >= len(args) {
			return ""
		}
		v := args[n]
		if v == nil {
			return ""
		}
		return fmt.Sprint(v)
	})
}
