// Table-driven tests for package shellpolicy: pin shell_server.ts allowlist semantics case by case.
package shellpolicy

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/policy"
)

// TestConstantsPinDenoSource pins all spec constants: counts and contents must match
// shell_server.ts verbatim (any drift requires changing this test and passing spec review).
func TestConstantsPinDenoSource(t *testing.T) {
	wantCommands := []string{
		"df", "ls", "cat", "pwd", "uname", "free", "ps", "uptime",
		"whoami", "ip", "arch", "hostname", "date", "ping", "systemctl",
		"journalctl",
	}
	if len(DefaultAllowCommands) != len(wantCommands) {
		t.Fatalf("DEFAULT_ALLOW_COMMANDS 数量漂移: got %d, want %d", len(DefaultAllowCommands), len(wantCommands))
	}
	for _, c := range wantCommands {
		if _, ok := DefaultAllowCommands[c]; !ok {
			t.Errorf("DEFAULT_ALLOW_COMMANDS 缺少 %q", c)
		}
	}

	wantPrefixes := []string{
		"/home", "/var/log", "/tmp", "/proc", "/sys",
		"/etc/os-release", "/usr/lib/os-release", "/etc/fedora-release", "/etc/almalinux-release",
	}
	if !slices.Equal(AllowedPathPrefixes, wantPrefixes) {
		t.Errorf("ALLOWED_PATH_PREFIXES 漂移: got %v", AllowedPathPrefixes)
	}

	wantBlocked := []string{"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/root"}
	if !slices.Equal(BlockedPaths, wantBlocked) {
		t.Errorf("BLOCKED_PATHS 漂移: got %v", BlockedPaths)
	}

	wantCleanEnv := []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C.UTF-8"}
	if !slices.Equal(CleanEnv, wantCleanEnv) {
		t.Errorf("CLEAN_ENV 漂移: got %v", CleanEnv)
	}

	// Numeric semantics: TIMEOUT_MS=30000; validation failure 126; timeout 124; start failure 1.
	if TimeoutSeconds != 30 || Timeout.Milliseconds() != 30000 {
		t.Errorf("超时漂移: TimeoutSeconds=%d Timeout=%v, want 30s/30000ms", TimeoutSeconds, Timeout)
	}
	if ValidationRejectionCode != 126 || TimeoutRejectionCode != 124 || ExecutionFailureCode != 1 {
		t.Errorf("退出码漂移: got %d/%d/%d, want 126/124/1",
			ValidationRejectionCode, TimeoutRejectionCode, ExecutionFailureCode)
	}
	if AuditPathEnv != "DAEDALUS_AUDIT_LOG_PATH" || DefaultAuditPath != "/var/log/daedalus/audit.jsonl" {
		t.Errorf("审计路径常量漂移: %s / %s", AuditPathEnv, DefaultAuditPath)
	}
}

func TestResolveAllowCommands(t *testing.T) {
	t.Run("缺省用默认 16 项", func(t *testing.T) {
		got := ResolveAllowCommands("")
		if len(got) != 16 {
			t.Fatalf("默认白名单数量 = %d, want 16", len(got))
		}
	})
	t.Run("环境变量整体替换而非并集", func(t *testing.T) {
		got := ResolveAllowCommands("df,ls")
		if len(got) != 2 {
			t.Fatalf("替换后数量 = %d, want 2(REPLACE 语义不得并入默认集)", len(got))
		}
		if _, ok := got["cat"]; ok {
			t.Error("cat 不应出现在替换后的白名单中")
		}
		// End-to-end proof the replacement took effect: cat is rejected.
		if _, err := ValidateCommand("cat", got); err == nil {
			t.Error("ALLOW_COMMANDS=df,ls 时 cat 竟然通过校验")
		}
		if _, err := ValidateCommand("df", got); err != nil {
			t.Errorf("df 应通过: %v", err)
		}
	})
	t.Run("逗号项 trim 且丢弃空项", func(t *testing.T) {
		got := ResolveAllowCommands(" df , ls ,")
		if len(got) != 2 {
			t.Fatalf("数量 = %d, want 2 (%v)", len(got), got)
		}
	})
	t.Run("空白值替换为空集", func(t *testing.T) {
		got := ResolveAllowCommands("  ")
		if len(got) != 0 {
			t.Fatalf("纯空白必须替换为空集(ts 真值分支), got %v", got)
		}
	})
}

// TestDefaultAllowCommands_JournalctlPresent pins journalctl in the default allowlist:
// patrol needs to read the journal for disk faults; without it those faults all slip by.
func TestDefaultAllowCommands_JournalctlPresent(t *testing.T) {
	if _, ok := DefaultAllowCommands["journalctl"]; !ok {
		t.Fatal("journalctl 不在默认白名单里")
	}
	if len(DefaultAllowCommands) != 16 {
		t.Errorf("默认白名单项数漂移: got %d, want 16", len(DefaultAllowCommands))
	}
}

// TestOutcomeConstants pins the shell_exec outcome vocabulary: four fixed states are a
// cross-language wire contract between Go plugins and copilot; either side changing requires syncing the other.
func TestOutcomeConstants(t *testing.T) {
	want := map[string]string{
		"ok":             OutcomeOK,
		"ran_and_failed": OutcomeRanAndFailed,
		"denied":         OutcomeDenied,
		"timeout":        OutcomeTimeout,
	}
	if len(want) != 4 {
		t.Fatalf("outcome 词表项数异常: %d, want 4", len(want))
	}
	for literal, got := range want {
		if got != literal {
			t.Errorf("outcome 常量值 = %q, want %q", got, literal)
		}
	}
}

// TestPostCheckAllowCommands pins the blueprint post_check command allowlist: factory
// default, independence from the main DefaultAllowCommands allowlist, and
// IsPostCheckAllowed hit/miss semantics. systemctl/grep are legal validation commands
// used by post_check scripts and must stay in the set.
func TestPostCheckAllowCommands(t *testing.T) {
	t.Run("出厂默认 7 条", func(t *testing.T) {
		want := []string{"nginx", "haproxy", "psql", "redis-cli", "systemctl", "grep"}
		if len(PostCheckAllowCommands) != len(want) {
			t.Fatalf("post_check 默认数量 = %d, want %d: %v",
				len(PostCheckAllowCommands), len(want), PostCheckAllowCommands)
		}
		for _, c := range want {
			if _, ok := PostCheckAllowCommands[c]; !ok {
				t.Errorf("post_check 默认缺少 %q", c)
			}
		}
	})
	t.Run("与主白名单相互独立", func(t *testing.T) {
		// post_check commands must not merge into the main allowlist (which stays at 16 entries).
		if len(DefaultAllowCommands) != 16 {
			t.Fatalf("主白名单被污染: 数量 = %d, want 16(必须保持 16 项)",
				len(DefaultAllowCommands))
		}
		for _, c := range []string{"nginx", "haproxy", "psql", "redis-cli"} {
			if _, ok := DefaultAllowCommands[c]; ok {
				t.Errorf("主白名单混入 post_check 命令 %q", c)
			}
		}
		// Conversely: main allowlist commands must not be automatically allowed in post_check (only explicit entries are).
		if IsPostCheckAllowed("df") {
			t.Error("主白名单命令不应命中 post_check 白名单")
		}
	})
	t.Run("IsPostCheckAllowed 命中/未命中", func(t *testing.T) {
		hits := []string{"nginx", "haproxy", "psql", "redis-cli", "systemctl", "grep"}
		for _, c := range hits {
			if !IsPostCheckAllowed(c) {
				t.Errorf("IsPostCheckAllowed(%q) = false, want true", c)
			}
		}
		misses := []string{"df", "bash", "rm", "whoami", "nginx -t", ""}
		for _, c := range misses {
			if IsPostCheckAllowed(c) {
				t.Errorf("IsPostCheckAllowed(%q) = true, want false", c)
			}
		}
	})
	t.Run("DefaultPostCheckAllowCommands 返回独立副本", func(t *testing.T) {
		got := DefaultPostCheckAllowCommands()
		got["injected"] = struct{}{}
		if _, ok := PostCheckAllowCommands["injected"]; ok {
			t.Error("改动默认集副本渗透了包级 PostCheckAllowCommands")
		}
		if len(DefaultPostCheckAllowCommands()) != 6 {
			t.Error("DefaultPostCheckAllowCommands() 数量被污染, want 6")
		}
	})
}

// TestRegisterBlueprintsPostCheckSource pins the blueprint post_check injection hook:
// after registration, the effective set WithPolicy injects = reader return value (an
// empty set is legal, fail-closed); when unregistered WithPolicy keeps the factory
// default; a nil registration is ignored.
func TestRegisterBlueprintsPostCheckSource(t *testing.T) {
	t.Cleanup(func() {
		blueprintsPostCheckSource = nil
		PostCheckAllowCommands = DefaultPostCheckAllowCommands()
	})

	t.Run("未注册时 WithPolicy 保持出厂默认", func(t *testing.T) {
		blueprintsPostCheckSource = nil
		WithPolicy(policy.Default())
		if len(PostCheckAllowCommands) != 6 {
			t.Fatalf("未注册钩子时 post_check 被改动: %v", PostCheckAllowCommands)
		}
		if !IsPostCheckAllowed("nginx") {
			t.Error("未注册钩子时 nginx 应仍在默认白名单")
		}
	})
	t.Run("注册后注入生效且空集 fail-closed", func(t *testing.T) {
		RegisterBlueprintsPostCheckSource(func(p *policy.Policy) []string {
			return []string{"nginx", "psql"}
		})
		WithPolicy(policy.Default())
		if len(PostCheckAllowCommands) != 2 {
			t.Fatalf("注册后注入数量 = %d, want 2: %v", len(PostCheckAllowCommands), PostCheckAllowCommands)
		}
		if !IsPostCheckAllowed("nginx") || !IsPostCheckAllowed("psql") {
			t.Error("注册注入的 nginx/psql 应命中")
		}
		if IsPostCheckAllowed("haproxy") || IsPostCheckAllowed("sudo") {
			t.Error("注册注入后默认命令应被整体替换(REPLACE,非并集)")
		}

		RegisterBlueprintsPostCheckSource(func(p *policy.Policy) []string {
			return nil // empty set: policy decides, reject all (fail-closed).
		})
		WithPolicy(policy.Default())
		if len(PostCheckAllowCommands) != 0 {
			t.Fatalf("注入空集后数量 = %d, want 0: %v", len(PostCheckAllowCommands), PostCheckAllowCommands)
		}
		if IsPostCheckAllowed("nginx") {
			t.Error("注入空集后 nginx 应被拒")
		}
	})
	t.Run("nil 注册被忽略", func(t *testing.T) {
		RegisterBlueprintsPostCheckSource(nil)
		if blueprintsPostCheckSource == nil {
			t.Fatal("nil 注册不得清空已注册的钩子")
		}
	})
}

// TestBlueprintsPolicyContract pins the hook contract: construct a Policy with
// Blueprints, register the reader, and the effective set WithPolicy injects =
// p.Blueprints.PostCheckCommands (the policy.toml single-source value, consumer-side
// proof of the three-point drift test; production wires this at MCP server startup).
// This test only proves the "Policy.Blueprints field → hook → effective allowlist"
// chain, avoiding a policy↔shellpolicy import cycle (policy does not import shellpolicy).
func TestBlueprintsPolicyContract(t *testing.T) {
	t.Cleanup(func() {
		blueprintsPostCheckSource = nil
		PostCheckAllowCommands = DefaultPostCheckAllowCommands()
	})

	// Use the real Default() Blueprints (whose PostCheckCommands is pinned to policy.toml
	// by TestPolicy_Blueprints), ensuring the contract test consumes the single-source value.
	RegisterBlueprintsPostCheckSource(func(p *policy.Policy) []string {
		return p.Blueprints.PostCheckCommands
	})
	WithPolicy(policy.Default())

	want := policy.Default().Blueprints.PostCheckCommands
	if len(PostCheckAllowCommands) != len(want) {
		t.Fatalf("钩子注入数量 = %d, want %d: %v", len(PostCheckAllowCommands), len(want), PostCheckAllowCommands)
	}
	for _, cmd := range want {
		if !IsPostCheckAllowed(cmd) {
			t.Errorf("钩子注入后 %q 应命中白名单", cmd)
		}
	}
	// Injection replaces the whole set (REPLACE): main allowlist commands must not leak into post_check.
	if IsPostCheckAllowed("df") {
		t.Error("主白名单命令 df 混入了 post_check 白名单(应 REPLACE 隔离)")
	}
}

func TestValidateCommand(t *testing.T) {
	def := ResolveAllowCommands("")
	tests := []struct {
		name      string
		command   string
		wantBase  string
		wantError string
	}{
		{"裸 df", "df", "df", ""},
		{"裸 rm 拒绝", "rm", "", "not in ALLOW_COMMANDS allowlist"},
		{"裸 bash 拒绝", "bash", "", "not in ALLOW_COMMANDS allowlist"},
		{"sudo 拒绝", "sudo", "", "not in ALLOW_COMMANDS allowlist"},
		{"空命令", "", "", "non-empty string"},
		{"空字节", "df\x00", "", "Null bytes are not allowed in command"},
		{"usr-bin-df", "/usr/bin/df", "df", ""},
		{"bin-df 经 realpath", "/bin/df", "df", ""},
		{"sbin-ip", "/sbin/ip", "ip", ""},
		{"usr-sbin-uname", "/usr/sbin/uname", "uname", ""},
		{"local-bin-df 拒绝", "/usr/local/bin/df", "", "not in a valid system bin directory"},
		{"首尾空白容忍", "  df  ", "df", ""},
		{"带参尾巴非 argv", "df -h", "", "not in ALLOW_COMMANDS allowlist"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateCommand(tc.command, def)
			if tc.wantError == "" {
				if err != nil {
					t.Fatalf("ValidateCommand(%q) 意外失败: %v", tc.command, err)
				}
				if got != tc.wantBase {
					t.Errorf("ValidateCommand(%q) = %q, want %q", tc.command, got, tc.wantBase)
				}
				return
			}
			if err == nil {
				t.Fatalf("ValidateCommand(%q) 意外成功: %q", tc.command, got)
			}
			if !strings.Contains(err.Error(), tc.wantError) {
				t.Errorf("ValidateCommand(%q) 错误 %q 不含 %q", tc.command, err, tc.wantError)
			}
		})
	}
}

func TestIsPathLike(t *testing.T) {
	tests := []struct {
		arg  string
		want bool
	}{
		{"/etc/passwd", true},
		{"a/b", true},
		{".", true},
		{"..", true},
		{"../x", true},
		{"a\x00b", true},
		{"plain", false},
		{"", false},
		{"-l", false},
		{"-file=x", false}, // value without '/': not path-like at all
	}
	for _, tc := range tests {
		if got := IsPathLike(tc.arg); got != tc.want {
			t.Errorf("IsPathLike(%q) = %v, want %v", tc.arg, got, tc.want)
		}
	}
}

func TestValidateArg(t *testing.T) {
	tests := []struct {
		name      string
		arg       string
		wantError string
	}{
		{"普通参数", "-l", ""},
		{"空字节", "a\x00b", "Null bytes are not allowed in arguments."},
		{"flag等号受阻路径", "--file=/etc/shadow", "Access to blocked path"},
		{"短flag等号受阻路径", "-f=/etc/sudoers.d/90x", "Access to blocked path"},
		{"flag等号允许路径", "--file=/tmp/x", ""},
		{"flag等号非路径值", "--format=json", ""},
		{"裸受阻路径", "/etc/gshadow", "Access to blocked path"},
		{"裸root家目录", "/root/.ssh/id_rsa", "Access to blocked path"},
		{"白名单目录", "/var/log", ""},
		{"白名单子路径", "/proc/meminfo", ""},
		{"前缀边界外", "/home2", "outside allowed directories:"},
		{"白名单外系统路径", "/usr/bin", "outside allowed directories:"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateArg(tc.arg)
			if tc.wantError == "" {
				if err != nil {
					t.Fatalf("ValidateArg(%q) 意外失败: %v", tc.arg, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("ValidateArg(%q) 意外通过", tc.arg)
			}
			if !strings.Contains(err.Error(), tc.wantError) {
				t.Errorf("ValidateArg(%q) 错误 %q 不含 %q", tc.arg, err, tc.wantError)
			}
		})
	}
}

// TestValidateArgs_RejectsJournalctlFollow pins the denied-argument table: journalctl's
// -f/--follow hangs until timeout, so even allowlisted commands must reject them.
func TestValidateArgs_RejectsJournalctlFollow(t *testing.T) {
	if err := ValidateArgs("journalctl", []string{"-f"}); err == nil {
		t.Fatal("journalctl -f 必须被拒")
	}
	if err := ValidateArgs("journalctl", []string{"--follow"}); err == nil {
		t.Fatal("journalctl --follow 必须被拒")
	}
	if err := ValidateArgs("journalctl", []string{"-p", "err", "-n", "50"}); err != nil {
		t.Fatalf("journalctl 常规只读参数不应被拒: %v", err)
	}
}

// TestValidateArgs_PassesThroughArgValidation pins ValidateArgs's two-part semantics:
// a denied-table hit is rejected, and other arguments still go through ValidateArg's path rules.
func TestValidateArgs_PassesThroughArgValidation(t *testing.T) {
	if err := ValidateArgs("journalctl", []string{"--file=/etc/shadow"}); err == nil {
		t.Fatal("受阻路径参数必须被拒")
	}
	if err := ValidateArgs("journalctl", []string{"-u", "root"}); err != nil {
		t.Fatalf("普通参数不应被拒: %v", err)
	}
	// Command name uses the basename: path-qualified invocations still hit the denied table.
	if err := ValidateArgs("/usr/bin/journalctl", []string{"-f"}); err == nil {
		t.Fatal("带路径的 journalctl -f 必须被拒")
	}
}

func TestValidatePath(t *testing.T) {
	// Message shape matches TS verbatim (note the shell version's resolved has no
	// quotes and no trailing period, unlike the fs version's message style).
	_, err := ValidatePath("/etc/shadow")
	if err == nil || !strings.Contains(err.Error(), "Access to blocked path '/etc/shadow'") {
		t.Errorf("受阻消息形态漂移: %v", err)
	}
	_, err = ValidatePath("/usr/bin")
	if err == nil || !strings.Contains(err.Error(), "outside allowed directories: /home, /var/log, /tmp, /proc, /sys, /etc/os-release, /usr/lib/os-release, /etc/fedora-release, /etc/almalinux-release") {
		t.Errorf("越界消息形态漂移: %v", err)
	}
	if _, err := ValidatePath(""); err == nil || !strings.Contains(err.Error(), "non-empty string") {
		t.Errorf("空路径消息漂移: %v", err)
	}
	if _, err := ValidatePath("/tmp/a\x00"); err == nil || !strings.Contains(err.Error(), "Null bytes are not allowed in path arguments.") {
		t.Errorf("空字节消息漂移: %v", err)
	}

	// Relative path: join with cwd first, then normalize.
	cwd := mustGetwd(t)
	if !strings.HasPrefix(cwd, "/tmp") && !strings.HasPrefix(cwd, "/home") {
		t.Skipf("当前工作目录 %q 不在白名单内,跳过相对路径正例", cwd)
	}
	if _, err := ValidatePath("./relative_ok"); err != nil {
		t.Errorf("白名单 cwd 下的相对路径应通过: %v", err)
	}

	// /etc/os-release realpaths to /usr/lib/os-release on this host; both prefixes are in the allowlist.
	resolved, err := ValidatePath("/etc/os-release")
	if err != nil {
		t.Fatalf("/etc/os-release 应允许: %v", err)
	}
	if resolved != "/etc/os-release" && resolved != "/usr/lib/os-release" {
		t.Errorf("解析异常: %q", resolved)
	}
}

func mustGetwd(t *testing.T) string {
	t.Helper()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("获取 cwd 失败: %v", err)
	}
	return cwd
}

func TestNormalizePath(t *testing.T) {
	tests := []struct{ in, want string }{
		{"/tmp/./a", "/tmp/a"},
		{"/tmp/a/../b", "/tmp/b"},
		{"/a/../../b", "/b"},
		{"/", "/"},
	}
	for _, tc := range tests {
		if got := normalizePath(tc.in); got != tc.want {
			t.Errorf("normalizePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestValidateArgs_TextOptionValuesAreNotPaths pins the "text value options" exemption:
// journalctl's -g/--grep value is a regex; even with '/' it is not a path and must not be blocked by pathguard.
func TestValidateArgs_TextOptionValuesAreNotPaths(t *testing.T) {
	ok := [][]string{
		{"-g", "I/O error"},
		{"--grep", "I/O error|dev/vdb"},
		{"--grep=out of memory"},
		{"-gI/O error"},
		{"-p", "err", "-g", "I/O error"},
		{"-g", ""},
		{"-g"},
	}
	for _, args := range ok {
		if err := ValidateArgs("journalctl", args); err != nil {
			t.Errorf("ValidateArgs(journalctl, %q) 意外失败: %v", args, err)
		}
	}
}

// TestValidateArgs_TextOptionExemptionIsNarrow pins the exemption boundary: only the
// named options' values are covered; other path arguments, other commands, and the
// denied table are unaffected.
// Cases always use absolute blocked paths (/etc/shadow): relative path decisions depend
// on the test process cwd; CI runs under /home/runner where `../etc/passwd` lands in the
// /home allowlist and the case would be a false green.
func TestValidateArgs_TextOptionExemptionIsNarrow(t *testing.T) {
	denied := []struct {
		name string
		cmd  string
		args []string
	}{
		{"同 argv 里的文件参数", "journalctl", []string{"-g", "I/O error", "--file=/etc/shadow"}},
		{"位置参数是路径", "journalctl", []string{"-g", "x", "/etc/shadow"}},
		{"等号形式换了个选项名", "journalctl", []string{"--grep-file=/etc/shadow"}},
		{"真文件选项", "journalctl", []string{"--file=/etc/shadow"}},
		{"豁免不跨命令", "cat", []string{"-g", "/etc/shadow"}},
		{"拒绝表优先", "journalctl", []string{"-g", "I/O error", "-f"}},
	}
	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateArgs(tc.cmd, tc.args); err == nil {
				t.Fatalf("ValidateArgs(%q, %q) 意外通过", tc.cmd, tc.args)
			}
		})
	}
}

// TestValidateArgs_TextOptionConsumesNextToken pins the "skip the next token" security
// premise boundary: --file=... in the value position is only a regex for -g
// (required_argument, opens no file), while the same file argument outside the value
// position must be rejected.
func TestValidateArgs_TextOptionConsumesNextToken(t *testing.T) {
	if err := ValidateArgs("journalctl", []string{"-g", "--file=/etc/shadow"}); err != nil {
		t.Errorf("-g 的取值位置应豁免(取值只作正则): %v", err)
	}
	if err := ValidateArgs("journalctl", []string{"-g", "--file", "/etc/shadow"}); err == nil {
		t.Error("离开取值位置的 /etc/shadow 必须被拒")
	}
}

// TestValidateArgs_DeniedArgsWinEvenAsOptionValue pins that the denied table takes
// priority over the exemption: a skipped value cannot hide a denied word (DeniedArgs
// scans the whole argv regardless of position).
func TestValidateArgs_DeniedArgsWinEvenAsOptionValue(t *testing.T) {
	cases := [][]string{
		{"-g", "-f"},
		{"--grep", "--follow"},
		{"-g", "I/O error", "-f"},
	}
	for _, args := range cases {
		if err := ValidateArgs("journalctl", args); err == nil {
			t.Errorf("ValidateArgs(journalctl, %q) 必须被拒", args)
		}
	}
}
