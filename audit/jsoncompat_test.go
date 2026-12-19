package audit

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// ---- The expected values below all come from real CPython 3.9 json.dumps
// output on this machine (the same environment as the golden sample); they are
// "specification examples", not golden vectors. The byte-level golden
// assertions are replayed in golden_test.go. ----

func TestArgsString_MatchesPythonDumps(t *testing.T) {
	cases := []struct {
		name  string
		input string // raw --args text
		want  string // args_str used by Python's compute_entry_hash
	}{
		{"嵌套排序", `{"b": {"z":1,"a":[1,2]}, "A":"x"}`, `{"A":"x","b":{"a":[1,2],"z":1}}`},
		{"CJK", `{"文件": "测试", "路径": "/home/用户"}`,
			`{"\u6587\u4ef6":"\u6d4b\u8bd5","\u8def\u5f84":"/home/\u7528\u6237"}`},
		{"emoji代理对", `{"s": "😀"}`, `{"s":"\ud83d\ude00"}`},
		{"HTML不转义", `{"h": "<a>&b</a>"}`, `{"h":"<a>&b</a>"}`},
		{"引号反斜杠斜杠", `{"p": "a\"b\\c/d"}`, `{"p":"a\"b\\c/d"}`},
		{"控制字符与DEL", "{\"t\": \"a\\nb\\tc\\u0001\\u007f\"}", `{"t":"a\nb\tc\u0001\u007f"}`},
		{"空对象", `{}`, `{}`},
		{"数组", `[1, "two", true, null]`, `[1,"two",true,null]`},
		{"标量整数", `42`, `42`},
		{"标量布尔", `true`, `true`},
		{"重复键后者胜且原位", `{"k": 1, "k": 2}`, `{"k":2}`},
		{"负零规范化", `-0`, `0`},
		{"码点序键排序", `{"中": "1", "é": "2", "b": "3", "A": "4", "": "5"}`,
			`{"":"5","A":"4","b":"3","\u00e9":"2","\u4e2d":"1"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := ParseValue(tc.input)
			if err != nil {
				t.Fatalf("ParseValue(%q) 失败: %v", tc.input, err)
			}
			if got := v.ArgsString(); got != tc.want {
				t.Fatalf("ArgsString() =\n  %q\n期望\n  %q", got, tc.want)
			}
		})
	}
}

func TestArgsString_RawStringPassthrough(t *testing.T) {
	// A str args joins the hash as its raw text (no quotes, no escaping).
	v := NewString("not valid json { at all")
	if got := v.ArgsString(); got != "not valid json { at all" {
		t.Fatalf("原始字符串 args_str = %q, 期望原文直传", got)
	}
}

func TestLineMode_MatchesPythonDumpsDefaultSeparators(t *testing.T) {
	// json.dumps(record, sort_keys=True): the default separators ", " and ": "
	// apply to nested values as well.
	v, err := ParseValue(`{"z": 1, "args": {"b": 2, "a": 1}}`)
	if err != nil {
		t.Fatal(err)
	}
	got := encodeValue(v, modeLine).String()
	want := `{"args": {"a": 1, "b": 2}, "z": 1}`
	if got != want {
		t.Fatalf("line = %q, 期望 %q", got, want)
	}
}

func TestStdoutMode_MatchesPythonIndent2(t *testing.T) {
	// json.dumps(record, indent=2): unsorted, empty objects stay on one line,
	// arrays break per element with indentation.
	v, err := ParseValue(`{"timestamp": "T", "tool": "x", "args": {"b": 1, "a": {}, "c": [1, 2]}}`)
	if err != nil {
		t.Fatal(err)
	}
	got := encodeValue(v, modeStdout).String()
	want := strings.Join([]string{
		`{`,
		`  "timestamp": "T",`,
		`  "tool": "x",`,
		`  "args": {`,
		`    "b": 1,`,
		`    "a": {},`,
		`    "c": [`,
		`      1,`,
		`      2`,
		`    ]`,
		`  }`,
		`}`,
	}, "\n")
	if got != want {
		t.Fatalf("indent2 输出不符:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestParserRejectsMalformed(t *testing.T) {
	bad := []string{
		`{"a": 1,}`,         // trailing comma
		`{'a': 1}`,          // single quotes
		`{"a": 1} trailing`, // trailing content
		`[1, `,              // unclosed
		`{"a" 1}`,           // missing colon
		`tru`,               // truncated literal
		`01`,                // leading zero (rejected by Python)
		`1.`,                // trailing decimal point
	}
	for _, s := range bad {
		if _, err := ParseValue(s); !errors.Is(err, ErrInvalidJSON) {
			t.Errorf("ParseValue(%q) 应报 ErrInvalidJSON, 实得 %v", s, err)
		}
	}
}

func TestParserAcceptsPythonCompatible(t *testing.T) {
	// Surrounding whitespace / escapes / big integers stay faithful (Python
	// ints have arbitrary precision, so the decimal text passes through
	// byte-identically).
	for _, s := range []string{" \t{} ", `{"a":"é😀"}`, `123456789012345678901234567890`} {
		if _, err := ParseValue(s); err != nil {
			t.Errorf("ParseValue(%q) 失败: %v", s, err)
		}
	}
	v, err := ParseValue(`123456789012345678901234567890`)
	if err != nil {
		t.Fatal(err)
	}
	if got := v.ArgsString(); got != "123456789012345678901234567890" {
		t.Fatalf("大整数 args_str = %q", got)
	}
}

func TestDeepNestingRoundTrip(t *testing.T) {
	// Adversarial: 50 levels of nesting + a lone surrogate round trip.
	depth := 50
	var input strings.Builder
	for i := 0; i < depth; i++ {
		input.WriteString(`{"l": `)
	}
	input.WriteString(`"x"`)
	input.WriteString(strings.Repeat("}", depth))
	v, err := ParseValue(input.String())
	if err != nil {
		t.Fatalf("深度 %d 解析失败: %v", depth, err)
	}
	wantDeep := strings.Repeat(`{"l":`, depth) + `"x"` + strings.Repeat("}", depth)
	if got := encodeValue(v, modeCompact).String(); got != wantDeep {
		t.Fatalf("深嵌套紧凑序列化不符:\n got=%s\nwant=%s", got, wantDeep)
	}
	// Nesting beyond the cap is treated as a parse failure (the CLI falls back
	// to the raw string, isomorphic to Python's RecursionError)
	tooDeep := strings.Repeat(`{"l": `, maxNestDepth+5) + `"x"` + strings.Repeat("}", maxNestDepth+5)
	if _, err := ParseValue(tooDeep); !errors.Is(err, ErrInvalidJSON) {
		t.Fatalf("超深嵌套应报 ErrInvalidJSON, 实得 %v", err)
	}
}

func TestLoneSurrogateRoundTrip(t *testing.T) {
	// A lone surrogate \ud800 cannot be carried in valid UTF-8 → stored under
	// the CESU-8 convention and restored verbatim on serialization.
	v, err := ParseValue(`{"a": "\ud800x"}`)
	if err != nil {
		t.Fatalf("落单代理解析失败: %v", err)
	}
	if got := encodeValue(v, modeCompact).String(); got != `{"a":"\ud800x"}` {
		t.Fatalf("落单代理往返 = %q", got)
	}
	if got := v.ArgsString(); got != `{"a":"\ud800x"}` {
		t.Fatalf("落单代理 args_str = %q", got)
	}
}

func TestFormatTimestamp_QuirkParity(t *testing.T) {
	// datetime.isoformat(): microseconds == 0 omits the whole fractional-seconds
	// part; otherwise always 6 digits; suffix +00:00.
	if got := FormatTimestamp(time.Date(2026, 8, 28, 1, 2, 3, 0, time.UTC)); got != "2026-08-28T01:02:03+00:00" {
		t.Fatalf("零微秒 = %q", got)
	}
	if got := FormatTimestamp(time.Date(2026, 8, 28, 1, 2, 3, 5*1000, time.UTC)); got != "2026-08-28T01:02:03.000005+00:00" {
		t.Fatalf("微秒=5(6位补零) = %q", got)
	}
	if got := FormatTimestamp(time.Date(2026, 8, 28, 1, 2, 3, 123456789, time.UTC)); got != "2026-08-28T01:02:03.123456+00:00" {
		t.Fatalf("纳秒截断微秒 = %q", got)
	}
	if got := FormatTimestamp(time.Date(2026, 8, 28, 1, 2, 3, 100*1000, time.FixedZone("CST", 8*3600))); got != "2026-08-27T17:02:03.000100+00:00" {
		t.Fatalf("非 UTC 输入须先归一 = %q", got)
	}
}

func TestComputeEntryHash_PayloadConcatOrder(t *testing.T) {
	// An independent formula, consistent with the Python integration test.
	h := ComputeEntryHash("TS", "id", "tool", "{}", "success", GenesisHash)
	// The expected value of sha256("TSidtool{}success" + "0"*64) comes from an
	// independent recomputation:
	want := sha256Hex(t, "TSidtool{}success"+GenesisHash)
	if h != want {
		t.Fatalf("哈希不符: %q vs %q", h, want)
	}
}
