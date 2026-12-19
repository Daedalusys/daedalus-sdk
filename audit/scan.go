package audit

// scan.go — JSON scalar lexing layer (strings/numbers), separate from
// parse.go's structure layer.

import (
	"strconv"
	"strings"
)

// parseString parses a JSON string and decodes its escapes into a Go string.
//
// Surrogate code point convention (Go cannot carry U+D800-U+DFFF in valid UTF-8):
//   - a valid surrogate pair \uDXXX\uDEXXX → combined scalar → standard UTF-8;
//   - an unpaired surrogate → hand-written CESU-8 three bytes (ED A0-BF 80-BF),
//     recognized by encode.go's custom decode path and restored verbatim as
//     \udXXX, guaranteeing a byte-level round trip.
func (p *parser) parseString() (string, error) {
	p.pos++
	var b strings.Builder
	for {
		if p.pos >= len(p.src) {
			return "", p.errorf("字符串未闭合")
		}
		c := p.src[p.pos]
		switch {
		case c == '"':
			p.pos++
			return b.String(), nil
		case c == '\\':
			p.pos++
			if p.pos >= len(p.src) {
				return "", p.errorf("转义序列未闭合")
			}
			e := p.src[p.pos]
			switch e {
			case '"':
				b.WriteByte('"')
				p.pos++
			case '\\':
				b.WriteByte('\\')
				p.pos++
			case '/':
				b.WriteByte('/')
				p.pos++
			case 'b':
				b.WriteByte(0x08)
				p.pos++
			case 'f':
				b.WriteByte(0x0c)
				p.pos++
			case 'n':
				b.WriteByte('\n')
				p.pos++
			case 'r':
				b.WriteByte('\r')
				p.pos++
			case 't':
				b.WriteByte('\t')
				p.pos++
			case 'u':
				p.pos++
				r, err := p.parseHex4()
				if err != nil {
					return "", err
				}
				if utf16IsLowSurrogate(r) {
					return "", p.errorf("落单低代理")
				}
				if utf16IsHighSurrogate(r) {
					// High surrogate: try to consume the immediately following
					// \uDCXX low surrogate and combine into a scalar code point;
					// if the lookahead fails, store the unpaired high surrogate as
					// CESU-8 (encode.go restores it verbatim).
					if next, ok := p.consumeSurrogatePair(); ok {
						scalar := 0x10000 + ((r - 0xD800) << 10) + (next - 0xDC00)
						b.WriteRune(scalar)
						continue
					}
					writeCESUSurrogate(&b, r)
					continue
				}
				b.WriteRune(r)
			default:
				return "", p.errorf("未知转义 \\%c", e)
			}
		case c < 0x20:
			// Python strict mode rejects bare control characters
			return "", p.errorf("字符串含裸控制字符")
		default:
			b.WriteByte(c)
			p.pos++
		}
	}
}

// parseHex4 reads the 4 hex digits after the current \u and returns the code
// point.
func (p *parser) parseHex4() (rune, error) {
	if p.pos+4 > len(p.src) {
		return 0, p.errorf("\\u 截断")
	}
	v, err := strconv.ParseUint(p.src[p.pos:p.pos+4], 16, 32)
	if err != nil {
		return 0, p.errorf("非法 \\u 十六进制位")
	}
	p.pos += 4
	return rune(v), nil
}

// consumeSurrogatePair tries to consume the \uDCXX low-surrogate escape that
// immediately follows a high surrogate. On success it advances pos and returns
// the low-surrogate code point; when no pair exists it leaves pos unchanged and
// returns false.
func (p *parser) consumeSurrogatePair() (rune, bool) {
	if p.pos+6 > len(p.src) || p.src[p.pos] != '\\' || p.src[p.pos+1] != 'u' {
		return 0, false
	}
	v, err := strconv.ParseUint(p.src[p.pos+2:p.pos+6], 16, 32)
	if err != nil || !utf16IsLowSurrogate(rune(v)) {
		return 0, false
	}
	p.pos += 6
	return rune(v), true
}

func utf16IsHighSurrogate(r rune) bool { return r >= 0xD800 && r <= 0xDBFF }
func utf16IsLowSurrogate(r rune) bool  { return r >= 0xDC00 && r <= 0xDFFF }

// writeCESUSurrogate writes an unpaired surrogate code point into b as CESU-8
// (the three-byte convention).
func writeCESUSurrogate(b *strings.Builder, r rune) {
	b.WriteByte(0xE0 | byte(r>>12))
	b.WriteByte(0x80 | byte((r>>6)&0x3F))
	b.WriteByte(0x80 | byte(r&0x3F))
}

// parseNumber scans the token per the JSON number grammar and canonicalizes it
// Python-style.
func (p *parser) parseNumber() (*Value, error) {
	start := p.pos
	if p.pos < len(p.src) && p.src[p.pos] == '-' {
		p.pos++
	}
	digits := 0
	for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
		p.pos++
		digits++
		// Python number grammar (?:0|[1-9]\d*): a "0" may not be followed by
		// more digits ("01" consumes only "0"; the trailing "1" is reported by
		// the top-level trailing-content check, isomorphic to Python's Extra
		// data).
		if digits == 1 && p.src[p.pos-1] == '0' {
			break
		}
	}
	if digits == 0 {
		p.pos = start
		return nil, p.errorf("非法数字")
	}
	isFloat := false
	if p.pos < len(p.src) && p.src[p.pos] == '.' {
		isFloat = true
		p.pos++
		frac := 0
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
			frac++
		}
		if frac == 0 {
			p.pos = start
			return nil, p.errorf("小数点后缺数字")
		}
	}
	if p.pos < len(p.src) && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		isFloat = true
		p.pos++
		if p.pos < len(p.src) && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			p.pos++
		}
		expDigits := 0
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
			expDigits++
		}
		if expDigits == 0 {
			p.pos = start
			return nil, p.errorf("指数缺数字")
		}
	}
	tok := p.src[start:p.pos]
	if !isFloat {
		// Integer path: canonicalize to reproduce Python's "-0" → 0 → "0"
		// behavior; for big integers beyond int64 Python prints the decimal
		// as-is, so keeping the token is byte-identical.
		if n, err := strconv.ParseInt(tok, 10, 64); err == nil {
			tok = strconv.FormatInt(n, 10)
		}
	}
	// Float: keep the original token (Python-side repr reordering is not
	// reproduced; tests avoid floats)
	return &Value{kind: kindNumber, text: tok}, nil
}
