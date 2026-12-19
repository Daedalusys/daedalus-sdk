package audit

import (
	"bytes"
	"encoding/hex"
	"slices"
	"unicode/utf8"
)

// encMode describes the three orthogonal options of one JSON serialization,
// matching Python json.dumps argument combinations:
//
//	modeCompact: json.dumps(args, sort_keys=True, separators=(",", ":"))  → hash args_str
//	modeLine:    json.dumps(record, sort_keys=True)  default separators     → log line
//	modeStdout:  json.dumps(record, indent=2)  insertion order preserved    → CLI stdout
//
// All three imply ensure_ascii=True (audit-log.py always uses the default).
type encMode struct {
	sortKeys bool
	itemSep  string // separator between elements (in indent mode the newline comes from the indent logic)
	keySep   string // separator between key and value
	indent   int    // <=0 means no indentation
}

var (
	modeCompact = encMode{sortKeys: true, itemSep: ",", keySep: ":", indent: 0}
	modeLine    = encMode{sortKeys: true, itemSep: ", ", keySep: ": ", indent: 0}
	modeStdout  = encMode{sortKeys: false, itemSep: ",", keySep: ": ", indent: 2}
)

// lowerHex reuses the standard library's lowercase hex encoding, reproducing
// Python "%04x" output.
var lowerHex = hex.EncodeToString

// encodeValue is the convenience entry: serialize v in the given mode and
// return the text buffer.
func encodeValue(v *Value, m encMode) *bytes.Buffer {
	buf := &bytes.Buffer{}
	writeValue(buf, v, m, 0)
	return buf
}

// writeValue serializes v into buf as JSON text with Python json.dumps
// semantics.
func writeValue(buf *bytes.Buffer, v *Value, m encMode, depth int) {
	switch v.kind {
	case kindNull:
		buf.WriteString("null")
	case kindBool:
		if v.b {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case kindString:
		writeEscapedString(buf, v.text)
	case kindNumber:
		buf.WriteString(v.text)
	case kindArray:
		buf.WriteByte('[')
		for i, el := range v.elems {
			writeElementSep(buf, m, depth, i)
			writeValue(buf, el, m, depth+1)
		}
		writeContainerClose(buf, m, depth, len(v.elems), ']')
	case kindObject:
		members := v.members
		if m.sortKeys {
			// UTF-8 byte order == Unicode code point order, matching Python
			// sorted()'s str comparison
			members = slices.Clone(v.members)
			slices.SortStableFunc(members, func(a, b Member) int {
				return bytes.Compare([]byte(a.Key), []byte(b.Key))
			})
		}
		buf.WriteByte('{')
		for i, mem := range members {
			writeElementSep(buf, m, depth, i)
			writeEscapedString(buf, mem.Key)
			buf.WriteString(m.keySep)
			writeValue(buf, mem.Val, m, depth+1)
		}
		writeContainerClose(buf, m, depth, len(members), '}')
	}
}

// writeElementSep emits the separator before element i (>0); in indent mode it
// appends a newline plus indentation.
// Python detail: in indent mode the item separator is "," (the trailing space
// of the default ", " is stripped).
func writeElementSep(buf *bytes.Buffer, m encMode, depth, i int) {
	if i > 0 {
		buf.WriteString(m.itemSep)
	}
	if m.indent > 0 {
		buf.WriteByte('\n')
		buf.Write(bytes.Repeat([]byte(" "), m.indent*(depth+1)))
	}
}

// writeContainerClose emits the container close. Python detail: empty
// containers are always "{}"/"[]", never split across lines.
func writeContainerClose(buf *bytes.Buffer, m encMode, depth, n int, closeByte byte) {
	if n > 0 && m.indent > 0 {
		buf.WriteByte('\n')
		buf.Write(bytes.Repeat([]byte(" "), m.indent*depth))
	}
	buf.WriteByte(closeByte)
}

// writeEscapedString reproduces CPython c_encode_basestring_ascii(ensure_ascii=True):
//
//   - '"' → \" , '\\' → \\ ;
//   - 0x08/0x09/0x0a/0x0c/0x0d → \b \t \n \f \r ; other <0x20 and 0x7f → \u00xx;
//   - 0x20..0x7e are emitted verbatim: `<>&` and `/` are not escaped (Go's
//     encoding/json escapes `<>&` and would break the hash chain, hence the
//     hand-written encoder);
//   - >0x7e always becomes \uXXXX in lowercase hex; code points outside the BMP
//     split into a UTF-16 surrogate pair of two \uXXXX;
//   - CESU-8 unpaired surrogates (see parse.go) restore to the matching \udXXX;
//   - invalid UTF-8 bytes emit \udcXX under the surrogateescape convention —
//     byte-identical to Python's dumps of argv decoded with
//     str.from_entries surrogateescape.
func writeEscapedString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '"':
			buf.WriteString(`\"`)
			i++
		case c == '\\':
			buf.WriteString(`\\`)
			i++
		case c == 0x08:
			buf.WriteString(`\b`)
			i++
		case c == 0x09:
			buf.WriteString(`\t`)
			i++
		case c == 0x0a:
			buf.WriteString(`\n`)
			i++
		case c == 0x0c:
			buf.WriteString(`\f`)
			i++
		case c == 0x0d:
			buf.WriteString(`\r`)
			i++
		case c < 0x20 || c == 0x7f:
			buf.WriteString(`\u00`)
			buf.WriteString(lowerHex([]byte{c})[0:2])
			i++
		case c < 0x7f:
			buf.WriteByte(c)
			i++
		case isCESUSurrogateAt(s, i):
			cp := rune(s[i]&0x0F)<<12 | rune(s[i+1]&0x3F)<<6 | rune(s[i+2]&0x3F)
			writeU16(buf, cp)
			i += 3
		default:
			r, size := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && size == 1 {
				buf.WriteString(`\udc`)
				buf.WriteString(lowerHex([]byte{s[i]})[0:2])
				i++
				continue
			}
			if r <= 0xFFFF {
				writeU16(buf, r)
			} else {
				cp := r - 0x10000
				writeU16(buf, 0xD800+(cp>>10))
				writeU16(buf, 0xDC00+(cp&0x3FF))
			}
			i += size
		}
	}
	buf.WriteByte('"')
}

func writeU16(buf *bytes.Buffer, cp rune) {
	buf.WriteString(`\u`)
	buf.WriteString(lowerHex([]byte{byte(cp >> 8), byte(cp & 0xFF)}))
}

// isCESUSurrogateAt reports whether s[i:i+3] is the CESU-8 encoding of a
// U+D800..U+DFFF surrogate (lead byte 0xED + second byte 0xA0..0xBF — a
// compliant UTF-8 decoder rejects that sequence, so the check is unambiguous).
func isCESUSurrogateAt(s string, i int) bool {
	return i+2 < len(s) && s[i] == 0xED && s[i+1] >= 0xA0 && s[i+1] <= 0xBF &&
		s[i+2] >= 0x80 && s[i+2] <= 0xBF
}
