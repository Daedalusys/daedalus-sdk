package audit

import (
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidJSON is the sentinel error for parse failures.
//
// CLI semantics match audit-log.py: a failed --args parse falls back to the raw
// string, so callers test with errors.Is(err, ErrInvalidJSON) rather than
// relying on the error text.
var ErrInvalidJSON = errors.New("audit: 非法 JSON")

// maxNestDepth caps container nesting depth.
//
// CPython's json.loads raises RecursionError at ~1000 levels of nesting
// (caught by the CLI's except and degraded to the raw string); Go has no
// controllable stack overflow, so this caps at 1000 levels and treats anything
// deeper as a parse failure, letting the CLI fall back to the raw string —
// isomorphic to the Python side.
const maxNestDepth = 1000

// ParseValue parses one JSON text (any top-level value: object/array/string/
// number/boolean/null).
//
// Details aligned with Python json.loads (strict by default):
//   - leading and trailing whitespace allowed (' ' \t \n \r), trailing content
//     is an error;
//   - strings must be double-quoted, no NaN/Infinity literals, no single quotes
//     or comments;
//   - \uXXXX escapes: valid surrogate pairs combine into UTF-8; unpaired
//     surrogates are stored in the 3-byte CESU-8 convention (Go strings cannot
//     carry scalar surrogates) and restored verbatim as \udXXX when serialized;
//   - duplicate object keys: the later value wins and keeps the first
//     occurrence's position (Python dict semantics).
func ParseValue(text string) (*Value, error) {
	p := &parser{src: text}
	p.skipSpace()
	v, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.src) {
		return nil, p.errorf("尾随内容")
	}
	return v, nil
}

type parser struct {
	src string
	pos int
}

func (p *parser) errorf(format string, args ...any) error {
	return &parseError{
		msg: fmt.Sprintf("audit: 非法 JSON (offset %d): %s", p.pos, fmt.Sprintf(format, args...)),
	}
}

// parseError carries position information and chains onto the ErrInvalidJSON
// sentinel via Unwrap.
type parseError struct{ msg string }

func (e *parseError) Error() string { return e.msg }
func (e *parseError) Unwrap() error { return ErrInvalidJSON }

func (p *parser) skipSpace() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) parseValue(depth int) (*Value, error) {
	if depth > maxNestDepth {
		return nil, p.errorf("嵌套过深")
	}
	if p.pos >= len(p.src) {
		return nil, p.errorf("意外结束")
	}
	switch c := p.src[p.pos]; {
	case c == '{':
		return p.parseObject(depth)
	case c == '[':
		return p.parseArray(depth)
	case c == '"':
		s, err := p.parseString()
		if err != nil {
			return nil, err
		}
		return &Value{kind: kindString, text: s}, nil
	case c == 't':
		return p.parseLiteral("true", &Value{kind: kindBool, b: true})
	case c == 'f':
		return p.parseLiteral("false", &Value{kind: kindBool, b: false})
	case c == 'n':
		return p.parseLiteral("null", &Value{kind: kindNull})
	case c == '-' || (c >= '0' && c <= '9'):
		return p.parseNumber()
	default:
		return nil, p.errorf("意外的字符 %q", string(rune(c)))
	}
}

func (p *parser) parseLiteral(lit string, v *Value) (*Value, error) {
	if !strings.HasPrefix(p.src[p.pos:], lit) {
		return nil, p.errorf("期望 %s", lit)
	}
	p.pos += len(lit)
	return v, nil
}

func (p *parser) parseObject(depth int) (*Value, error) {
	p.pos++
	obj := NewObject()
	p.skipSpace()
	if p.pos < len(p.src) && p.src[p.pos] == '}' {
		p.pos++
		return obj, nil
	}
	for {
		p.skipSpace()
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return nil, p.errorf("对象键必须为字符串")
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return nil, p.errorf("期望 ':'")
		}
		p.pos++
		p.skipSpace()
		val, err := p.parseValue(depth + 1)
		if err != nil {
			return nil, err
		}
		obj.set(key, val)
		p.skipSpace()
		if p.pos < len(p.src) {
			switch p.src[p.pos] {
			case ',':
				p.pos++
				continue
			case '}':
				p.pos++
				return obj, nil
			}
		}
		return nil, p.errorf("期望 ',' 或 '}'")
	}
}

func (p *parser) parseArray(depth int) (*Value, error) {
	p.pos++
	arr := &Value{kind: kindArray}
	p.skipSpace()
	if p.pos < len(p.src) && p.src[p.pos] == ']' {
		p.pos++
		return arr, nil
	}
	for {
		p.skipSpace()
		val, err := p.parseValue(depth + 1)
		if err != nil {
			return nil, err
		}
		arr.elems = append(arr.elems, val)
		p.skipSpace()
		if p.pos < len(p.src) {
			switch p.src[p.pos] {
			case ',':
				p.pos++
				continue
			case ']':
				p.pos++
				return arr, nil
			}
		}
		return nil, p.errorf("期望 ',' 或 ']'")
	}
}
