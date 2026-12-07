# 审计导出（哈希链）

`audit_export.py` 把 V3 SQLite 权威库里的审计数据**只读**导出为 JSONL，并用 SHA-256 哈希链把每条记录串起来，让审计记录“可验证、可追溯”：任何一条被改、被删、被插入或被调换顺序，`verify` 都能发现，并报告第一个断点的序号。它只用 Python 标准库，不联网。

## 对应的要求

| 来源 | 条款 | 本工具做了什么 |
| --- | --- | --- |
| TC260-PG-20266A | 8 f 全量日志记录 | 导出经过网关的全部审计记录（判定、申领、成功/失败/未知、前置拒绝诊断、DLP 提交），并能接入 Syslog/OTel 现有日志系统 |
| TC260-PG-20266A | 附录 B c 3) 周期性分析排查日志并形成记录 | 增量导出可按周期执行，每段带清单，段与段首尾相接，可作为“形成记录”的载体 |
| TC260-PG-20266A | 第 10 章 停用阶段（10 a–c） | `decommission`：一致性备份 + 完整导出 + 校验 + 撤销凭证等后续步骤清单 |
| 《实施意见》 | 第 7 条“可验证、可追溯” | 哈希链 + 清单链头 + 可选 HMAC 密钥；`verify --against-db` 还能发现导出后库内的删改 |

这一项对应 `docs/strategy/strategy.md` 第二阶段的“审计导出”，以及 `docs/strategy/tc260-agent-guideline-mapping.md` 中 8 f、B c 3)、10 a–c、第 7 条（二）的“下一步”。

**边界**：它让“导出之后”的篡改可被发现，并在导出时核对库内已有的校验和；它**不能**阻止有文件系统权限的人在导出之前直接改 SQLite（`sqlite_store.py:_validate_existing_v3` 也写明了这一点）。不带密钥时，能同时重写记录文件和清单的人也能重算整条链，所以请把链头哈希保存在别处，或使用 HMAC 密钥（见下文“威胁模型”）。

## 快速开始

```bash
mkdir exports
# 完整导出（第一段）
python audit_export.py export --db ai360.db --out exports
# 校验
python audit_export.py verify exports/ai360-audit-20261207T080000Z-0000000001.manifest.json
# 校验并与当前数据库逐条比对
python audit_export.py verify exports/....manifest.json --against-db ai360.db
# 下一周期：增量导出，接着上一段的链头
python audit_export.py export --db ai360.db --out exports --continue-from exports/....manifest.json
# 多段一起校验（按导出先后顺序）
python audit_export.py verify exports/段1.manifest.json exports/段2.manifest.json
```

退出码：`0` 成功；`1` 校验发现断点；`2` 参数或环境错误（库不存在、结构不符、拒绝覆盖等）；`3` 泄漏防护拦截。

输出目录必须已存在。工具**从不覆盖**已有文件；失败时不留下部分文件。文件名只含 ASCII 字母、数字、`-`、`.` 和 `T`/`Z`，不含冒号，在 Windows 上同样合法。

## 导出了什么

V3 权威库（`sqlite_store.py`）中的全部审计相关表，按固定顺序、表内按 `rowid` 升序：

`security_events`、`security_requests`、`audit_records`、`tool_result_receipts`、`business_operations`、`operation_attempts`、`legacy_success_requests`、`legacy_import_batches`、`legacy_audit_records`；以后新增的普通表（有 rowid）按名称排序追加在后面，`WITHOUT ROWID` 表跳过并写入清单的 `skipped_tables`。`schema_meta` 只写进清单。

导出在**一个只读事务**里完成：以 `mode=ro` 打开数据库，先跑与审计台相同的结构校验 `_validate_existing_v3`（列、约束、索引、触发器、`integrity_check`、`foreign_key_check`），再读取全部行，所以得到的是同一时刻的一致快照。数据库文件和结构不会被修改，也没有 schema 变更。

导出时还会核对库内已有的校验和：`security_events.content_sha256`、`legacy_audit_records.content_sha256`、`tool_result_receipts.receipt_sha256`。不一致即拒绝导出（取证时可加 `--allow-integrity-findings`，问题逐条写入清单的 `integrity_findings`）。

`security_requests.state` 会随执行推进而更新（`READY → EXECUTING → SUCCEEDED`），导出的是导出时刻的状态；状态的每次变化本身都在 `audit_records` 里有一行。这一列不参与“已导出前缀”摘要和 `--against-db` 比对。

## 文件格式

### 记录文件（`*.jsonl`）

每行一个 JSON 对象，UTF-8，行尾只用 LF：

```json
{"canonical":"{\"row\":{...},\"rowid\":1,\"table\":\"audit_records\",\"v\":1}","hash":"9f…","prev_hash":"00…00","seq":1}
```

| 字段 | 含义 |
| --- | --- |
| `seq` | 全局序号，从 1 开始，增量段接着上一段继续 |
| `canonical` | 规范化 JSON 字符串（见下） |
| `prev_hash` | 前一条的 `hash`；第一段第一条为 64 个 `0`，增量段第一条为上一段的链头 |
| `hash` | 本条哈希（见下） |

### 规范化记录（`canonical`）

```json
{"v":1,"table":"<表名>","rowid":<整数>,"row":{"<列名>":<值>, ...}}
```

* 列值：TEXT → 字符串，INTEGER → 整数，NULL → `null`，BLOB → `{"$blob_base64":"..."}`；不允许 NaN/Infinity。
* 列名以 `_json` 结尾的列（`payload_json`、`details_json`、`receipt_json`、`body_json`）以**解析后的 JSON 值**嵌入，便于日志系统直接检索；解析使用严格模式（拒绝重复键）。
* 序列化规则：键按 Unicode 码点排序，分隔符 `,` 与 `:` 两侧无空白，非 ASCII 字符按 UTF-8 原样输出（`ensure_ascii=False`），换行等控制字符按 JSON 规则转义，因此始终是一行。这与 `sqlite_store._json` 的参数完全一致。

校验方**不需要**自己重做规范化：哈希针对的是 `canonical` 字符串本身的 UTF-8 字节。`verify` 另外会检查该字符串确实符合上述规则，防止“哈希对、格式不对”的手工编辑。

### 哈希链

```
message_n = "ai360-audit-chain/v1\n" + prev_hash_n + "\n" + 十进制(seq_n) + "\n"   （ASCII）
            + canonical_n                                                    （UTF-8）
hash_n    = SHA-256(message_n)                    不带密钥
hash_n    = HMAC-SHA256(key, message_n)           带密钥
prev_hash_1 = "0" × 64（或增量段的锚点）；prev_hash_{n+1} = hash_n
```

序号进入哈希，所以“不改序号只调换两行”和“调换后重新编号”都会断链。

### 清单（`*.manifest.json`）

记录文件写完并 fsync 之后才写清单；没有清单的记录文件视为未完成。主要字段：

| 字段 | 含义 |
| --- | --- |
| `format` | `ai360.audit-export/1` |
| `exported_at` | 导出时间，UTC，RFC 3339 |
| `chain.algorithm` | `sha256` 或 `hmac-sha256` |
| `chain.anchor_prev_hash` / `first_seq` / `last_seq` / `count` / `head_hash` | 锚点、序号范围、条数、链头（末条的 `hash`；空段等于锚点） |
| `chain.key_id` | 仅带密钥时：`HMAC(key, "ai360-audit-key-id/v1")` 前 32 位十六进制，用来区分“密钥不对”和“内容被改”，不泄露密钥 |
| `records_file` / `records_sha256` / `records_bytes` | 同目录下的记录文件名（只允许纯文件名）及其整体摘要和大小 |
| `source.file_name` | 源库文件名（**不含目录**，避免把用户名等路径信息写进清单） |
| `source.file_sha256` / `file_bytes` / `wal_bytes` | 源库主文件指纹（导出完成时读取；有写入者时可能与快照不同，仅作参考） |
| `source.logical_sha256` | 快照内全部行（不含可变列）的逻辑摘要，与页面布局、WAL 检查点无关 |
| `source.tables.<表>` | `rows`、`max_rowid`、`digest`（该表全部行的逻辑摘要）、`exported`（本段导出条数） |
| `previous` | 增量段：上一段清单文件名、清单 SHA-256、上一段链头、上一段记录是否已被重新校验 |
| `leak_guard` | 模式与命中位置（只有 seq/表/rowid/字段路径/类别，没有内容） |
| `integrity_findings` | 库内校验和问题（仅 `--allow-integrity-findings` 时可能非空） |
| `manifest_mac` | 仅带密钥时：清单其余字段的 HMAC |

## 校验（`verify`）

`verify` 按顺序逐条检查，遇到第一个问题就停下并报告：

| 现象 | 报告 |
| --- | --- |
| 某条内容被改 | 该条 `seq`，“哈希不匹配（记录内容被修改）” |
| 某条被改且攻击者重算了这一条的哈希 | 下一条 `seq`，“prev_hash 与前一条哈希不衔接” |
| 中间某条被删 | 缺失的 `seq`，“缺少 seq=N（记录被删除）” |
| 末尾被删 | 缺失的 `seq`，“末尾记录被删除” |
| 插入、重复 | 插入处的 `seq` |
| 调换顺序（无论是否重新编号） | 第一处被调换的 `seq` |
| 末尾追加伪造记录 | `last_seq + 1` |
| 文件被截断、出现非 JSON 行 | 所在 `seq` |
| 清单被改（链头、条数、摘要） | 不一致项；带密钥时还会因 `manifest_mac` 不符而失败 |
| 换行被转换为 CRLF | 逐条链完整，但文件摘要不符，单独说明 |

多段一起校验时，还检查后一段的锚点等于前一段链头、序号连续、后一段记录的“上一段清单摘要”与实际清单一致（换掉或改动上一段清单都会被发现）。

`--against-db 数据库`：在链校验通过后，逐条按 `(表, rowid)` 回查数据库，忽略可变列后比对。导出后库里的行被改或被删，会报告对应的 `seq`。

`render`、`decommission` 和增量导出在使用一段导出之前都会先校验它。

## HMAC 密钥（可选）

```bash
python audit_export.py export --db ai360.db --out exports --key-file /secure/audit.key
AI360_AUDIT_HMAC_KEY=... python audit_export.py verify exports/x.manifest.json --key-env
```

* 来源二选一：`--key-file 路径`（按字节读取，只去掉末尾一个 LF 或 CRLF；POSIX 上文件对他人可读时给出提示）或 `--key-env [变量名]`（默认 `AI360_AUDIT_HMAC_KEY`）。`--key-env` 不带变量名时请放在命令最后，或写明变量名。
* 长度 32–4096 字节。密钥不会出现在任何输出文件、清单、标准输出或错误信息中（测试会扫描全部输出确认）。
* 带密钥的导出，校验时必须提供同一密钥；增量段必须沿用同一密钥（`key_id` 一致），否则拒绝继续。
* 密钥的保管、轮换由使用方负责；建议与数据库分机保存。

## 增量导出

`--continue-from 上一段清单`：

1. 读取上一段清单；如果其记录文件就在旁边，先完整校验它；带密钥时还校验清单 HMAC。
2. 在新的只读快照中，对每张表重算 `rowid ≤ 上一段 max_rowid` 的行的逻辑摘要，必须与上一段清单一致——**已导出的行在库里被删除或改动，拒绝继续**（可变列除外）。
3. 只导出 `rowid` 大于上一段 `max_rowid` 的新行，`seq` 接着上一段，第一条的 `prev_hash` 是上一段链头。
4. 没有新行时也会生成一个空段（条数 0、链头等于锚点），用来证明“到这个时间点为止没有新增”。

适合按周（附录 B c 3) 的“周期性”）由计划任务执行，然后把新段交给日志平台或归档。

## 不含敏感原文

现有审计库的设计是只存判定和摘要：DLP 提交只记分类类别和参数指纹，附件另记长度与 SHA-256（`m1_browser_lab.py:SubmissionService._claim`），提交正文本身不入库，网关事件只记工具名和资源名，前置拒绝只记固定原因码。测试 `test_export_outputs_contain_no_corpus_secrets` 把手机号、身份证号、邮箱、GitHub 令牌、AWS 访问密钥、私钥、合成受限标记等合成语料走真实的网关和 DLP 提交路径写进库，然后逐字节扫描数据库文件、JSONL、清单、Syslog 和 OTel 输出，确认原文及其 JSON 转义形式都不存在。

但有一处例外值得注意：**历史 JSONL 导入**（`legacy_migration.py`）会保留源日志里的任意额外字段。所以导出时默认开启泄漏防护（`--leak-guard block`），逐条扫描记录里的每个字符串值（包括字符串里嵌套的 JSON，如 `policy_snapshot`）：

| 类别 | 规则 |
| --- | --- |
| `cn_mobile` | 前后不是字母数字的 `1[3-9]` 开头 11 位数字 |
| `cn_resident_id` | 18 位身份证号，出生日期有效且校验位正确 |
| `email` | 邮箱地址（`principal_id` 等身份字段除外，企业账号可能就是邮箱） |
| `github_token` / `aws_access_key` / `api_secret_key` | GitHub 令牌、`AKIA…`/`ASIA…`、`sk-…` |
| `private_key` | `-----BEGIN … PRIVATE KEY-----` |
| `synthetic_restricted_marker` | 项目的合成受限标记 |
| `contact_field` | 复用 `m1_text_classification.contact_spans`（如“手机号：…”） |

十六进制摘要、`scope-…`、`evt:…` 这类标识符不会误报（有测试覆盖）。命中时不写出任何文件，退出码 3，只报告 `seq`、表、rowid、字段路径和类别，**绝不回显内容**。确认可以出库时可用 `--leak-guard warn` 导出并在清单中留痕；`off` 关闭扫描。

## Syslog 与 OpenTelemetry 输出

两种输出都只写文件或标准输出（`-`），**没有任何网络发送**。可以在导出时顺带生成（`--syslog`、`--otel`），也可以之后从已有导出生成（`render`，会先校验）：

```bash
python audit_export.py render exports/x.manifest.json --format syslog --out audit.log
python audit_export.py render exports/x.manifest.json --format otel --out audit.otlp.jsonl
```

**Syslog（RFC 5424）**，每条记录一行：

```
<PRI>1 2026-12-07T13:29:15Z - ai360 - DECIDED [ai360@32473 seq="5" table="audit_records" rowid="5" hash="…" prev="…"] BOM{canonical}
```

* 设施 13（log audit）；严重级：允许/申领/成功等为 6（informational），拒绝、需审核、受限、前置拒绝、重复/冲突为 4（warning），失败与结果未知为 3（error）。
* 时间取记录自身的时间列（`created_at` 等，SQLite `CURRENT_TIMESTAMP`，UTC）；没有时间列的表为 `-`。
* HOSTNAME 默认 `-`，不暴露主机名，可用 `--syslog-hostname` 指定。
* `ai360@32473` 中的 32473 是 RFC 5612 留给文档示例的企业号；正式部署请换成自己的。
* MSG 以 UTF-8 BOM 开头（RFC 5424 规定的 UTF-8 标识），内容就是 `canonical`。写成文件后可由 rsyslog/syslog-ng 的文件输入读取并转发。

**OpenTelemetry（OTLP/JSON）**：每行一个 `ExportLogsServiceRequest`（与 OpenTelemetry Collector `otlpjsonfile` 接收器的格式一致），每行最多 512 条：`resource.attributes` 含 `service.name=ai360`；每条 `logRecord` 的 `body.stringValue` 为 `canonical`，`timeUnixNano`/`observedTimeUnixNano` 按 OTLP/JSON 约定写成十进制字符串，`severityNumber` 为整数（INFO=9、WARN=13、ERROR=17），属性包括 `ai360.audit.seq`、`table`、`rowid`、`hash`、`prev_hash` 以及（有的话）`action`、`request_id`、`event_id`、`event_type`。

## 停用前导出（第 10 章）

```bash
python audit_export.py decommission --db ai360.db --out /media/archive --confirm-workers-stopped
```

先停止所有使用该数据库的 Agent、网关和演示进程（与 `recover_interrupted`、迁移相同的“操作者确认”约定），然后工具会：

1. 对源库跑 `integrity_check`，用 SQLite 在线备份接口做一份一致性备份 `ai360-backup-<时间>.sqlite3`（改为单文件模式，不依赖 `-wal`/`-shm`），并校验备份；
2. 从备份完整导出（清单里记下备份的 SHA-256）；
3. 校验导出，并与备份逐条比对；
4. 写一份中文说明 `ai360-decommission-<时间>.README.txt`：链头哈希、各文件摘要，以及仍需操作者完成的事项（抄录链头、复制到离线介质、撤销 API 密钥等凭证、确认进程已停止后再清理）。

源库不会被修改或删除；撤销凭证等操作只列入清单，不由工具执行。

## 跨平台与路径

* 数据库通过 `Path.resolve().as_uri()` 以 URI 只读打开：Windows 盘符、空格、中文、`#`、`%` 都能正确处理（有测试）。
* 清单只记录纯文件名，校验时按清单所在目录查找，所以整个导出目录可以复制或移动到别处（包括另一种操作系统）再校验。清单里出现 `..`、`/`、`\`、盘符（`C:`）、UNC 路径或 Windows 保留名（`CON`、`NUL`、`COM1`…）都会被拒绝。
* 所有输出以二进制写入、行尾固定为 LF；Windows 上若被工具改成 CRLF，`verify` 会明确指出“逐条链完整但文件摘要不符”。
* 不依赖 `strftime` 的区域设置；文件名中的时间不含冒号。

## 威胁模型与限制

* **不带密钥**：能发现意外损坏和“只改一部分”的篡改；能同时重写记录和清单的人可以重算整条链。对策：把每段的链头哈希另行保存（工单、纸面、另一台机器），或加 HMAC 密钥。多段串联时，后一段记录了前一段清单的摘要，改动旧段会被发现。
* **带密钥**：没有密钥的人无法伪造通过校验的链和清单；密钥泄露则退化为不带密钥的情况。
* **导出前的篡改**：工具在导出时核对库内校验和、结构和外键，并在增量时核对已导出前缀，但无法发现“在第一次导出之前、且同时改了校验和”的直接改库。
* **不是外部锚定或签名**：没有时间戳服务、区块链或数字签名；需要时可把链头哈希提交到外部系统。
* **可变列**：`security_requests.state` 是快照值，不参与前缀摘要和库比对。
* 这是本地原型工具，不提供日志转发、集中存储或访问控制。

## 测试

`tests/test_audit_export.py`（标准库 + pytest）覆盖：空库、完整导出顺序、按文档公式独立重算链、只读不改库、拒绝覆盖、非 V3 / 结构漂移（触发器）、库内校验和不一致；修改、修改后重算、删中间、删末尾、插入、末尾追加、调换（含重新编号）、截断、垃圾行、CRLF、清单篡改、整链重写攻击（无密钥 vs 有密钥）；HMAC 必需/错误密钥/清单 HMAC、密钥来源与不外泄；增量续链、空段、多段串联与倒序、旧段清单被换、已导出行被改/被删时拒绝增量、可变列放行、密钥一致性、`--against-db`；合成敏感语料走真实网关与 DLP 路径后全部输出零命中、历史导入原文被拦截、各类别正例与标识符反例；RFC 5424 行格式与严重级、OTLP/JSON 结构、标准输出、渲染拒绝被篡改的导出；停用前导出；跨平台文件名规则、含空格/中文/`#`/`%` 的路径、导出目录搬迁后校验、仅 LF；5 万条规模（本机约 3.6 s 导出、1 s 校验）及大文件中间断点定位。
