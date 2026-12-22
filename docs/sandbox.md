# sandbox —— 能力服务器自加 Landlock 约束(作者指南)

**状态**: 仓内已就位、**未发版 / 待发版**(`version/` 仍为 `0.8.1`,无 tag)。
发版前消费方经三仓 `go.work` 的本地 `replace` 联调;发版与跨仓版本钉另行审批。

`sandbox/` 让能力服务器在启动时给自己套一层内核级 Landlock 路径约束(读写都约束)。
它只约束**调用进程自己**:不做策略判定、不读 `policy.toml`、不替代 systemd drop-in。
接口形状以 `go doc ./sandbox` 为唯一权威;本文是接入指南。

## 何时调用

在 `main()` 的**第一件事**:读业务路径、起 goroutine、接 stdin **之前**调用
`sandbox.Apply`。原因:

- 规则集一旦施加不可撤销 ⇒ 必须一次给全,且已打开的路径/已起的线程无法补救;
- `reexec` 路径(ModeReexec)的预执行窗口只允许「构造 ruleset + 施加 + exec」。

```go
rules, err := sandbox.ParseRulesFile("/etc/daedalus/mycap.rules")
if err != nil {
	// fail-closed: 规则缺失 / 格式错 / 为空一律拒启
	log.Fatalf("sandbox rules: %v", err)
}
res, err := sandbox.Apply(sandbox.Config{Rules: rules})
if err != nil {
	// fail-closed: 不得继续启动,更不得打印「已沙箱化」
	log.Fatalf("sandbox apply: %v", err)
}
_ = res // Mode / ABI / Applied / Skipped / AlreadyApplied / Enforced
```

- **规则集为空 / 格式错 / 规则文件读不到 ⇒ fail-closed 报错**,不是 no-op。
- 规则里某条路径**不存在 ⇒ 跳过该条并把路径打到日志**(`Result.Skipped` + stderr),
  不是致命错误 —— 但拼写错误仍可观测。
- `reexec` 时 SDK 会把你自己的可执行文件并入规则(`read+exec`),无需手写。

## 规则语法

规则文本一行一条:`<绝对路径> | <权限>`;空行与 `#` 注释行忽略。
权限 token 封闭四个,每个对应精确的位集合(`Access` 位号即内核
`LANDLOCK_ACCESS_FS_*` 位):

| token | `Access` 常量 | 精确位集合 |
|-------|---------------|------------|
| `read` | `AccessRead` | `AccessReadFile \| AccessReadDir`(bit 2 + bit 3) |
| `read+exec` | `AccessReadExec` | `AccessReadFile \| AccessReadDir \| AccessExecute`(bit 2 + bit 3 + bit 0) |
| `write` | `AccessWrite` | `AccessWriteFile`(bit 1) |
| `read+write` | `AccessReadWrite` | `AccessReadFile \| AccessReadDir \| AccessWriteFile`(bit 2 + bit 3 + bit 1) |

基础位:`AccessExecute = 1 << 0`(bit 0)、`AccessWriteFile = 1 << 1`(bit 1)、
`AccessReadFile = 1 << 2`(bit 2)、`AccessReadDir = 1 << 3`(bit 3)。

`handled_access_fs` 固定含 `READ_FILE | READ_DIR | EXECUTE | WRITE_FILE`:白名单外
路径既不可读也不可写;**`read` 不含写 ⇒ 只给 `read` 的路径写不进去**。
没有任何 token 同时授予写与执行;需要执行的文件给 `read+exec`。

### 审计落点必须 `read+write`

SDK 的审计写入用 `O_RDWR` 打开日志(要读链尾算 `prev_hash`),**只给 `read` 写不进去**。
规则集漏了审计目录 ⇒ 「工具成功 + 审计文件 0 字节」,证据静默丢失。
`sandbox` 不替 cap 猜审计路径:每个 cap 必须把实际审计落点写进规则并给 `read+write`。

`/dev/null` 一般只需 `read`(`os/exec` 把未指定的 stdin 接成只读 `/dev/null`);
若某 cap 把子进程输出重定向到 `/dev/null`,那条规则要 `write`。

### 未纳入 handled 的写类权限

`MAKE_*` / `REMOVE_*` / `REFER` / `TRUNCATE` 本批**不管**:新建、删除、重命名、截断
仍只受 DAC 约束(收紧它们会抬高 ABI 下限,属另一个决定)。
`read+write` 只放开已有文件的写入,不授予创建或删除。

## 解析与合并 API

```go
func ParseRules(raw []byte) ([]Rule, error)
func ParseRulesFile(path string) ([]Rule, error)
func MergeRules(in []Rule, extra ...[]Rule) []Rule
```

- `Rule{Path string; Access Access}`:一条绝对路径上的权限。
- `ParseRules`:解析规则文本;路径不存在不在这里报错,空规则集报
  `ErrInvalidRules`。
- `ParseRulesFile`:读文件并解析;读不到也包成 `ErrInvalidRules`。
- `MergeRules`:同一路径合并为一条、权限取并集,保留首次出现顺序;
  追加集合按参数顺序合并到 `in` 之后。

## 失败语义(哨兵)

| 哨兵 | 含义 | 消费方动作 |
|------|------|-----------|
| `ErrUnsupported` | 内核/平台无 Landlock(非 Linux,或 `ENOSYS` / `EOPNOTSUPP`),错误串带 errno | **明确报错拒启**;不得写「已沙箱化」 |
| `ErrNoRules` | 规则集为空 | 拒启 |
| `ErrInvalidRules` | 规则格式错 / 规则文件读不到 / 空规则集 | 拒启 |
| `ErrNotEnforced` | 施加后自检未发现约束实际生效,或 reexec 血统计数已达上限 2 | 拒启 |

哨兵可用 `errors.Is` 识别。非 Linux 上 `ABI()` 与 `Apply` 直接返回
`ErrUnsupported`,不发行 Linux syscall。

## ABI 分档与 `reexec`

```go
func ABI() (int, error)
func SelectMode(abi int) Mode
```

- `ABI()` 返回内核支持的 Landlock ABI 版本。
- `SelectMode(abi)`:ABI 1–7(含 `abi <= 0`)→ `ModeReexec`;ABI ≥ 8 → `ModeTSync`。
- `ModeAuto`(零值 `""`)由 `Apply` 按实测 ABI 选 `ModeTSync` 或 `ModeReexec`;
  也可显式传 `ModeTSync`(`"tsync"`)/ `ModeReexec`(`"reexec"`)。

`ModeReexec` 的**预执行窗口**(已接受):进程从 `main()` 开始到 `execve` 完成之间
未受 Landlock 约束;窗口内只发生「构造 ruleset + 施加 + exec」,不读业务路径、
不处理 stdin。该路径单线程施加后 `execve` 自己一次,新镜像全部线程继承同一层。

**一条血缘只施加一次**:每调一次 `landlock_restrict_self` 叠一层(内核上限 16)。
reexec 血统用环境变量计数,上限 2;计数到 2 仍在 `Apply` 里发现未生效 ⇒
返回 `ErrNotEnforced` fail-closed,绝不继续无约束运行。

## `Config` / `Result` 与 `Enforced`

```go
type Config struct {
	Rules    []Rule    // 路径白名单,不得为空
	Mode     Mode      // 零值 ModeAuto 按 ABI 选
	ExecPath string    // reexec 用的二进制;空 = os.Executable
	Args     []string  // reexec 传入 argv[1:];空 = 复用 os.Args[1:]
	Env      []string  // reexec 基础环境;空 = os.Environ
	Log      io.Writer // 诊断输出;空 = os.Stderr
}

type Result struct {
	Mode           Mode
	ABI            int
	Applied        []Rule
	Skipped        []string
	AlreadyApplied bool
	Enforced       bool
}

func Apply(cfg Config) (Result, error)
func Enforced() bool
```

- `Enforced()` 是**行为级自检**:SDK 自建的探针文件(owner-readable、属当前 uid)
  必须被内核以 `EACCES` 拒开;只有 Landlock 会拒一个 DAC 本会允许的文件。
  它不是对标记的信任判定。

## 内部协议:消费方不得写这两个环境变量

`DAEDALUS_SANDBOX_APPLIED`(施加计数)与 `DAEDALUS_SANDBOX_PROBE`(探针文件路径)
是 **SDK 内部协议,消费方不得写**,也不得清除/伪造。
标记本身不被信任:伪造标记最多让子进程多施加一次(计数上限 2 后 fail-closed),
绕不过行为级自检;外部客户端直连 spawn 能控制 env,但无法靠伪造跳过约束。
