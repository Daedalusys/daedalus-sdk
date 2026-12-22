package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestParseRules_PermissionTokens pins the four rule tokens to their exact
// access bit sets, including the raw bit positions the kernel sees.
func TestParseRules_PermissionTokens(t *testing.T) {
	// Fine-grained constants must sit at the Landlock filesystem access bits.
	positions := []struct {
		name string
		got  Access
		want uint64
	}{
		{name: "AccessExecute", got: AccessExecute, want: 1 << 0},
		{name: "AccessWriteFile", got: AccessWriteFile, want: 1 << 1},
		{name: "AccessReadFile", got: AccessReadFile, want: 1 << 2},
		{name: "AccessReadDir", got: AccessReadDir, want: 1 << 3},
	}
	for _, p := range positions {
		if uint64(p.got) != p.want {
			t.Errorf("%s = %d, want %d", p.name, uint64(p.got), p.want)
		}
	}

	cases := []struct {
		token string
		want  Access
		bits  uint64
	}{
		{token: "read", want: AccessRead, bits: 0b1100},
		{token: "read+exec", want: AccessReadExec, bits: 0b1101},
		{token: "write", want: AccessWrite, bits: 0b0010},
		{token: "read+write", want: AccessReadWrite, bits: 0b1110},
	}

	for _, tc := range cases {
		t.Run(tc.token, func(t *testing.T) {
			rules, err := ParseRules([]byte("/etc/os-release | " + tc.token))
			if err != nil {
				t.Fatalf("ParseRules(%q) returned error: %v", tc.token, err)
			}
			if len(rules) != 1 {
				t.Fatalf("ParseRules(%q) returned %d rules, want 1", tc.token, len(rules))
			}
			if rules[0].Path != "/etc/os-release" {
				t.Errorf("ParseRules(%q) path = %q, want %q", tc.token, rules[0].Path, "/etc/os-release")
			}
			if rules[0].Access != tc.want {
				t.Errorf("ParseRules(%q) access = %d, want %d", tc.token, rules[0].Access, tc.want)
			}
			if uint64(rules[0].Access) != tc.bits {
				t.Errorf("ParseRules(%q) access bits = %b, want %b", tc.token, uint64(rules[0].Access), tc.bits)
			}
		})
	}
}

// TestParseRules_SkipsBlanksAndComments checks that comments and blank lines
// never reach the rule set.
func TestParseRules_SkipsBlanksAndComments(t *testing.T) {
	rules, err := ParseRules([]byte("# comment\n\n  \n/etc/os-release | read\n"))
	if err != nil {
		t.Fatalf("ParseRules returned error: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("ParseRules returned %d rules, want 1", len(rules))
	}
	if rules[0].Path != "/etc/os-release" {
		t.Errorf("path = %q, want %q", rules[0].Path, "/etc/os-release")
	}
}

// TestParseRules_RejectsRelativePath checks that a relative path is refused
// instead of being resolved against the process working directory.
func TestParseRules_RejectsRelativePath(t *testing.T) {
	_, err := ParseRules([]byte("etc/os-release | read"))
	if err == nil {
		t.Fatal("ParseRules accepted a relative path, want error")
	}
	if !strings.Contains(err.Error(), "absolute") {
		t.Errorf("error = %q, want it to mention \"absolute\"", err.Error())
	}
}

// TestParseRules_RejectsUnknownToken checks that an unrecognized permission
// word is reported back to the caller.
func TestParseRules_RejectsUnknownToken(t *testing.T) {
	_, err := ParseRules([]byte("/etc/os-release | rwx"))
	if err == nil {
		t.Fatal("ParseRules accepted an unknown permission token, want error")
	}
	if !strings.Contains(err.Error(), "rwx") {
		t.Errorf("error = %q, want it to mention \"rwx\"", err.Error())
	}
}

// TestParseRules_RejectsMissingSeparator checks that a line without the
// path/permission separator is refused.
func TestParseRules_RejectsMissingSeparator(t *testing.T) {
	_, err := ParseRules([]byte("/etc/os-release read"))
	if err == nil {
		t.Fatal("ParseRules accepted a line without a separator, want error")
	}
}

// TestParseRules_RejectsEmptyInput checks that an empty rule set fails closed.
func TestParseRules_RejectsEmptyInput(t *testing.T) {
	cases := []string{
		"",
		"# only a comment\n",
	}

	for _, raw := range cases {
		if _, err := ParseRules([]byte(raw)); err == nil {
			t.Fatalf("ParseRules(%q) returned no error, want ErrInvalidRules", raw)
		} else if !errors.Is(err, ErrInvalidRules) {
			t.Errorf("ParseRules(%q) error = %v, want ErrInvalidRules", raw, err)
		}
	}
}

// TestParseRulesFile_ReadsFile checks that a rule file is read and parsed.
func TestParseRulesFile_ReadsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.txt")
	content := "/etc/os-release | read\n/proc/meminfo | read+exec\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write rule file: %v", err)
	}

	rules, err := ParseRulesFile(path)
	if err != nil {
		t.Fatalf("ParseRulesFile returned error: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("ParseRulesFile returned %d rules, want 2", len(rules))
	}
	if rules[0].Path != "/etc/os-release" || rules[0].Access != AccessRead {
		t.Errorf("rule 0 = %+v, want path /etc/os-release with AccessRead", rules[0])
	}
	if rules[1].Path != "/proc/meminfo" || rules[1].Access != AccessReadExec {
		t.Errorf("rule 1 = %+v, want path /proc/meminfo with AccessReadExec", rules[1])
	}
}

// TestParseRulesFile_MissingFile checks that an unreadable rule file fails
// closed with the ErrInvalidRules sentinel.
func TestParseRulesFile_MissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.txt")

	_, err := ParseRulesFile(path)
	if err == nil {
		t.Fatal("ParseRulesFile accepted a missing file, want error")
	}
	if !errors.Is(err, ErrInvalidRules) {
		t.Errorf("error = %v, want ErrInvalidRules", err)
	}
}

// TestMergeRules_UnionsSamePath checks that repeated paths collapse into one
// rule with the union of their access rights, keeping first-seen order.
func TestMergeRules_UnionsSamePath(t *testing.T) {
	in := []Rule{
		{Path: "/a", Access: AccessRead},
		{Path: "/a", Access: AccessWrite},
		{Path: "/b", Access: AccessRead},
	}

	got := MergeRules(in)
	if len(got) != 2 {
		t.Fatalf("MergeRules returned %d rules, want 2", len(got))
	}
	if got[0].Path != "/a" {
		t.Errorf("rule 0 path = %q, want %q", got[0].Path, "/a")
	}
	if got[0].Access != AccessRead|AccessWrite {
		t.Errorf("rule 0 access = %d, want %d", got[0].Access, AccessRead|AccessWrite)
	}
	if got[1].Path != "/b" {
		t.Errorf("rule 1 path = %q, want %q", got[1].Path, "/b")
	}
	if got[1].Access != AccessRead {
		t.Errorf("rule 1 access = %d, want %d", got[1].Access, AccessRead)
	}
}
