# 沙箱只读文件执行器（`sandboxed_fs`）

到目前为止，网关后面的所有工具都是模拟执行器（`controlled_executor.simulate_operation`），
不会碰真实资源。`sandboxed_fs` 是**第一个真实执行器**：`read_file`（可选再加 `list_dir`）会真的
读取文件，但只能读管理员配置的工作区根目录里的文件，而且结果要先经过 DLP 脱敏才交给 Agent。

它**需要显式开启**。不开启时网关行为和以前逐字节一致，默认仍是模拟执行器。

## 1. 启用方式

只能由可信宿主代码在启动时配置，Agent 无法选择、提供或替换执行器：

```python
from sandboxed_fs import FsSandboxConfig, sandboxed_fs_tools
from sqlite_store import SQLiteSecurityStore
from tool_gateway import ToolGateway

config = FsSandboxConfig(
    root="/srv/ai360/workspace",   # 必须是绝对路径、必须是目录
    max_bytes=8192,                # 单文件上限，1..8192 字节
    enable_list_dir=False,         # 需要时再开启 list_dir
)
gateway = ToolGateway(store=SQLiteSecurityStore(path), tools=sandboxed_fs_tools(config))
```

* `read_file` 绑定 `ReadFileExecutor`；`search_knowledge`、`execute_action` 仍是模拟执行器。
* `list_dir` 是新工具名，策略里没有它就会按 `default_action: deny` 被拒绝；要用就在
  策略的 `tools` 中显式允许，并在 `allowed_resources` 中列出目录（如 `demo_files`）。
* 资源字符串就是相对根目录的路径，必须与策略里的条目**完全一致**（策略匹配本身没有改动）。

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `root` | — | 根目录。配置时用 `realpath` 解析一次（管理员配置，可含符号链接，如 macOS 的 `/tmp`），并记录其 `(st_dev, st_ino)`；之后每次请求都核对，根目录被替换则拒绝 |
| `max_bytes` | 8192 | 字节上限；上界 8192，因为共享 DLP 检测器只能处理 2048 个字符 |
| `enable_list_dir` | `False` | 是否注册 `list_dir` |
| `max_entries` | 256 | `list_dir` 最多显示的条目数 |
| `allow_hardlinks` | `False` | 是否允许 `st_nlink != 1` 的文件（见第 6 节） |
| `allow_mount_crossing` | `False` | 是否允许路径中的目录跨越挂载点 |
| `allow_path_fallback` | `False` | 平台没有 `dir_fd` 时（Windows）是否接受基于路径的回退实现 |

`DlpGuard` 没有“关闭”选项：内容一定经过 DLP。

## 2. 调用链：允许、拒绝、审计、重放都不变

```
Agent ──AgentIntent──▶ ToolGateway.dispatch
    （绑定、操作登记、重放检查——未改）
        ▶ process_secure_event ▶ controlled_executor
            策略决定 + SQLite 登记/CLAIM（未改）
            decision != allow  → 直接返回，执行器不会被调用，文件不会被打开
            decision == allow 且 CLAIMED
                ├─ 操作上下文里没有执行器 → simulate_operation（原逻辑）
                └─ 有执行器 → executor.execute(resource)
```

* **执行器来源**：`ToolGateway.register_local_operation` 从自己的不可变工具注册表取出该工具的
  执行器，写入宿主签发的 `TrustedOperationContext.executor`。`dispatch` 会核对操作上下文里的执行器
  与注册表中的是同一个对象；`controlled_executor` 在任何持久化之前核对执行器绑定的工具名。
  `AgentIntent` 里没有任何字段能影响执行器。
* **返回内容**：成功时，脱敏后的文本放在新字段 `GatewayResult.tool_output`（≤ 2048 字符）。
  模拟执行器、拒绝、重放、未知状态时该字段一律为 `None`。
* **审计**：`SUCCEEDED` 记录只有元数据：`executor`、`output_chars`、`source_bytes`、`redactions`。
  **文件内容、路径之外的任何数据都不写入 SQLite**（测试会直接扫描数据库文件字节确认）。
* **回执**：新增固定回执类型 `sandboxed_fs_readonly`，摘要固定为
  `Authorized sandboxed read-only filesystem access completed`，不含路径、大小、摘要或内容。
  这样审计中不会把真实读取写成“simulated”。旧代码读到新类型回执会按“不支持”失败关闭。
* **执行器主动拒绝**（如遇到符号链接）：请求以 `FAILED` 结束，`execution_outcome = not_executed`，
  `status = executor_refused`，`reason_code` 为下表中的稳定代码。审计里记录拒绝代码以及
  `opened`（拒绝前是否已经打开过文件句柄），不记录内容。只读执行器的拒绝保证没有内容外流、
  没有写入副作用，所以不是“未知状态”。
* **意外异常**或输出不合规（超长、类型不对）：与模拟执行器一样记为 `UNKNOWN`，不返回任何内容。
* **重放**：同一请求 ID 或同一业务操作的重复请求仍然得到 `PRIOR_REQUEST_REDACTED`，
  **不会再次读取文件**，也不会返回上一次的内容。

## 3. 路径规则（“只拒绝，不修正”）

在调用任何 `open` 之前做纯字符串校验。资源必须**本来就是**下面这种唯一写法，执行器从不把输入
改写成另一种写法再去打开（否则会造成策略看到的和执行器打开的不是同一个东西）：

* `/` 分隔的相对路径；不能以 `/` 或 `~` 开头；
* 不能有空段、`.`、`..`；段首不能是空格，段尾不能是 `.` 或空格；
* 不能含 `\ : % < > " | ? *`（反斜杠、盘符、NTFS 备用数据流、通配符、百分号编码）；
* 不能含控制字符、格式字符（零宽、双向控制）、行/段分隔符、非 ASCII 空白，必须 NFKC 稳定（拒绝全角等兼容字符）；
* 不能是 Windows 设备名（`CON`、`NUL`、`COM1`、`LPT9`、`con.txt` 等）；
* 总长 ≤ 512 字符、≤ 32 段、每段 ≤ 255 字节。

这些规则与 #6 的 `resource_canonical._canonical_path` 一致或更严。#6 合并后策略层会先拒绝非规范
资源，执行器这层仍保留作为纵深防御（测试里有“策略写了 `../` 也打不开”的用例）。

## 4. 解析算法

### 4.1 POSIX（默认，必需）：`dir_fd` 逐级打开

1. 用 `O_DIRECTORY|O_NOFOLLOW` 打开根目录，`fstat` 核对 `(st_dev, st_ino)` 与配置时一致。
2. 每个中间目录都**相对上一级的文件描述符**用 `O_DIRECTORY|O_NOFOLLOW` 打开。路径中任何位置
   的符号链接都会以 `ELOOP`/`ENOTDIR` 失败而不会被跟随；已经打开的目录即使被改名、被换成符号链接，
   后续解析仍在原目录对象里进行。每级目录的 `st_dev` 必须等于根目录的（挂载点检查）。
3. 叶子文件：
   * **Linux**：先 `O_PATH|O_NOFOLLOW` 打开（对设备、FIFO 也没有任何打开副作用），对这个句柄
     `fstat`：必须是普通文件、链接数为 1、大小不超限；然后通过 `/proc/self/fd/N` 重新以只读打开——
     这个“魔法链接”直接指向同一个 inode，不再做路径解析；再 `fstat` 一次，inode 必须相同。
   * **其他 POSIX（macOS 等）**：先 `fstatat(..., AT_SYMLINK_NOFOLLOW)` 预检（仅作参考，目的是
     不按名字去打开设备或 FIFO），然后以 `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY` 打开，
     **对打开后的描述符 `fstat` 才是权威判断**（先打开再 fstat，而不是先 stat 再打开），
     inode 必须与预检一致，否则 `FS_RACE_DETECTED`。
4. 有界读取：最多读 `max_bytes + 1` 字节，超出即拒绝；`fstat` 报告的大小超限时根本不读。
   文件在读的过程中变大也绕不过上限。

所有描述符都在 `finally` 中关闭，测试会对比 `/proc/self/fd` 确认没有泄漏。

### 4.2 Windows / 无 `dir_fd`：需要显式开启的回退

Python 在 Windows 上没有 `dir_fd` 和 `O_NOFOLLOW`。此时构造函数直接拒绝，除非宿主设置
`allow_path_fallback=True`。回退实现：

* 对根目录和每一段做 `lstat`，拒绝符号链接以及所有重解析点（`FILE_ATTRIBUTE_REPARSE_POINT`，
  包括目录联接 junction）；中间段必须是目录，且 `st_dev` 与根一致；
* 打开叶子后对描述符 `fstat`，inode 必须与 `lstat` 一致；
* 打开之后**再对每一段重新 `lstat`**，任何一段的身份变化或变成链接都拒绝（`FS_RACE_DETECTED`）。

**残余风险**：基于路径的检查和打开之间仍有很窄的时间窗口；如果攻击者能在这个窗口内把中间
目录换成联接再换回来，理论上仍可能读到根目录之外的文件。在 Windows 上部署时，请确保 Agent
宿主进程及其他不可信方对工作区根目录**没有写权限**。8.3 短文件名可能是长文件名的别名：策略
允许的字符串打开的始终是同一个文件，不会扩大可读范围，但审计里看到的是请求中的写法。

## 5. 内容规则与 DLP

1. **只读普通文件**：目录、FIFO、套接字、字符/块设备一律拒绝；FIFO 不会导致阻塞。
2. **二进制检测**：含 NUL、TAB/LF/CR 以外的 C0 控制字符、DEL，或不是合法 UTF-8 → `FS_BINARY_REJECTED`。
   开头的 UTF-8 BOM 会被去掉。
3. **防止绕过检测器的文本**（`FS_TEXT_UNSUPPORTED`）：孤立的 CR、U+0085、U+2028/U+2029、
   C1 控制字符、格式字符（零宽、双向控制、文中 BOM）。共享的联系方式检测器只按 LF/CRLF
   分行，这些字符会让一行逃过检测；零宽字符可以把令牌拆开。这里选择拒绝而不是删除。
4. **长度**：解码后必须 ≤ 2048 字符（共享检测器的上限）。**不截断**：把私钥块截成一半会让
   检测器认不出来，从而泄露半个密钥。
5. **DLP**（`DlpGuard`，复用现有检测器，没有复制任何规则）：
   * `TextClassifier.classify` 判断：`CLEAR` 原样返回；
   * 其余敏感类别（目前是私钥块、GitHub 令牌、手机号/邮箱/身份证字段，以及检测器以后新增的类别）交给 `BoundedRedactor`
     （即 M2 脱敏预览用的 `scan_redaction`），脱敏结果**必须再分类一次且为 `CLEAR`**，否则
     `DLP_REDACTION_FAILED`；
   * 显式受限标记、Python 函数源码 → `DLP_BLOCKED`（与 M1 提交策略一致）；
   * 超时、不可用、出错、无法判断 → `DLP_UNAVAILABLE`（失败关闭）。
   每个检测器都在独立子进程中运行并受原有时间预算约束；并发调用串行化，等待超过 5 秒直接拒绝。
   检测覆盖范围以共享检测器为准，这里无需改动：已用 #3 试合并验证，正文中的手机号和
   `sk-ant-…` 等云平台密钥会自动被替换为 `[PHONE REDACTED]`、`[API KEY REDACTED]`。
   如果检测器新增了某个类别但脱敏器还不支持，内容会被扣留（`DLP_REDACTION_FAILED`），不会放行。
6. **依赖 #2**：在 Linux/macOS 上，main 分支的检测子进程会因退出码竞态随机返回 `ERROR`，
   本执行器会因此失败关闭（`DLP_UNAVAILABLE`）。本分支第一个提交包含与 #2（和 #7）
   **逐字节相同**的修复，任意合并顺序都不会冲突。

`list_dir` 每行一个条目，按名称排序：目录加 `/`，符号链接加 `@`（**不跟随**），其他特殊文件加 `?`。
名称含控制/格式字符的条目直接省略（不转义），超出 `max_entries` 或 2048 字符时在条目边界截断，
末尾附一行说明。整个列表同样经过 DLP。

## 6. 拒绝代码

| 代码 | 含义 |
| --- | --- |
| `FS_PATH_INVALID` | 资源不是合法的规范相对路径（未调用任何 open） |
| `FS_NOT_FOUND` | 文件或目录不存在 |
| `FS_SYMLINK_REJECTED` | 路径中有符号链接或重解析点（无论指向根内还是根外） |
| `FS_NOT_A_DIRECTORY` / `FS_IS_A_DIRECTORY` | 类型不符 |
| `FS_SPECIAL_FILE_REJECTED` | FIFO、套接字、设备等非普通文件 |
| `FS_HARDLINK_REJECTED` | 链接数不为 1 |
| `FS_MOUNT_CROSSING_REJECTED` | 路径中的目录位于其他文件系统 |
| `FS_ACCESS_DENIED` | 操作系统权限不足 |
| `FS_FILE_TOO_LARGE` | 超过字节上限或 2048 字符 |
| `FS_BINARY_REJECTED` / `FS_TEXT_UNSUPPORTED` | 二进制或可能绕过检测的文本 |
| `FS_RACE_DETECTED` | 检查与打开之间对象被替换 |
| `FS_ROOT_UNAVAILABLE` | 根目录无法打开或已被替换 |
| `FS_IO_ERROR` | 其他 I/O 错误 |
| `DLP_BLOCKED` / `DLP_REDACTION_FAILED` / `DLP_UNAVAILABLE` | 见第 5 节 |

## 7. 已知限制（有意不处理或无法处理）

* **硬链接**：根目录内指向根外 inode 的硬链接，单看路径无法分辨。默认拒绝所有 `st_nlink != 1`
  的文件；`allow_hardlinks=True` 会关闭这一保护（也就允许了这类链接）。
* **挂载点**：只检查目录的 `st_dev`。overlayfs（如 Docker）对普通文件报告的设备号与目录不同，
  所以不比较叶子文件的 `st_dev`；**单文件 bind mount 因此无法被发现**，同设备号的目录 bind mount
  也无法被发现。请不要在工作区里挂载其他内容。
* **改名竞态**：`dir_fd` 逐级打开能阻止符号链接和 `..` 逃逸，但如果攻击者能把根内已打开的目录
  `rename` 到根外，后续段会在那个目录里解析——这要求攻击者本来就能写根内和根外的同一文件系统，
  读到的也只是被移动的那个目录里的内容。Linux 的 `openat2(RESOLVE_BENEATH)` 可以彻底解决，
  但 Python 标准库没有提供，本项目只用标准库。
* `/proc` 不可用的 Linux 会自动使用 4.1 中“其他 POSIX”的方式。
* 这是只读执行器：没有写、删除、执行能力，也不打算加。

## 8. 与其他分支的关系 / 集成说明

* **基线**：基于 `main`。与 #6（资源规范化）、#11（MCP 网关）的试合并只有
  `tests/conftest.py` 的新增/新增冲突（各分支自带的 conftest 内容不同，功能相同，任选其一即可；
  本分支按要求逐字节复制了 #8 的版本）。合并后的全部测试通过。
* **MCP（#11）**：`mcp_gateway_server.build_tool_result` 目前在成功时固定返回“模拟执行器，不返回
  资源内容”。接入方式建议：
  1. 增加 `--fs-root`（以及 `--fs-list-dir`）参数，或环境变量 `AI360_FS_ROOT`；设置时
     `GatewaySession` 用 `sandboxed_fs_tools(FsSandboxConfig(root=...))` 构造工具注册表；
  2. `build_tool_result` 在 `succeeded` 且 `result.tool_output is not None` 时把它作为
     `content[0].text` 返回，并在 `OUTPUT_SCHEMA` 中增加可选的 `tool_output`；
  3. `_TOOL_DOCS["read_file"]` 的说明改为“读取工作区内文件，内容经 DLP 脱敏”，并为 `list_dir`
     增加条目；`GATEWAY_REASONS` 中补充第 6 节的拒绝代码说明；
  4. `executor_refused` 应作为 `isError: true` 返回，原因取 `reason_code`。
* **#6**：合并后可考虑让 `validate_relative_path` 在本地规则之外再调用
  `resource_canonical.is_canonical_resource`，两者规则一致，不影响行为。

## 9. 测试

* `tests/test_sandboxed_fs.py`：执行器单元测试，每个用例在 Linux O_PATH、通用 POSIX、路径回退
  三种模式下运行。覆盖 40+ 种路径逃逸写法（且通过替换 `os.open` 确认一次都没打开）、根内/根外/
  悬空/相对符号链接、中间目录符号链接、FIFO 不阻塞、套接字、硬链接、大小上限（读之前就拒绝、
  文件变大也不超）、二进制与绕过检测的文本、根目录被替换、挂载点、权限、描述符泄漏，以及
  确定性的竞态注入（检查与打开之间换成符号链接/别的文件/FIFO，O_PATH 之后换路径，已打开目录
  被换成符号链接）和一个持续翻转符号链接的并发攻击线程。
* `tests/test_fs_executor_gateway.py`：经过真实 `ToolGateway` 与真实 DLP 子进程的端到端测试：
  默认仍是模拟执行器；允许时返回内容；手机号与 GitHub 令牌被脱敏，且数据库文件字节中找不到
  原文；受限标记与源码被拦截；DLP 不可用或脱敏残留时失败关闭；策略拒绝的资源和工具从未调用
  `os.open`；策略即使写了 `../` 也打不开；重放不会再次读取；执行器异常记为 `UNKNOWN`；
  伪造的执行器绑定在持久化前被拒绝；`list_dir`；回执类型。

运行：`python -m pytest tests`
