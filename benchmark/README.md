# ai360 中英双语 DLP 规避基准 v0.1

一套**公开、可复现**的数据防泄漏（DLP）规避语料与评测脚本：给任何检测器（ai360 自己的、
开源的、商用的）跑同一份题，看它在零宽字符、全角、同形字、各种编码、拆分、中文数字等
变形下还能认出多少机密，同时在 100+ 条「长得像机密的正常中文业务文本」上误报多少。

对应 `docs/strategy/strategy.md` 第三阶段路线图「公开中英双语规避基准（≥300 条）」，
并覆盖 PR #14 里 96 条私有红队语料的全部手法。

- 464 条用例：332 条范围内正例 + 8 条超出范围正例 + 124 条难负例
- 只依赖 Python 标准库（3.10+）；跑完整套语料对 ai360 只需 1 秒左右
- 已提交的文件里**没有任何完整格式的机密**：仓库只存「配方」，令牌 / 私钥 / 手机号 /
  身份证号 / 银行卡号都在构建时由种子确定性生成（见下文「为什么只存配方」）

当前成绩见 [RESULTS.md](RESULTS.md)。

## 快速开始

```bash
# 在仓库根目录
python -m benchmark.run --adapter ai360                       # 给当前检出的 ai360 打分，打印成绩单
python -m benchmark.run --adapter ai360 --out benchmark/results/main.json --markdown benchmark/results/main.md

# 给另一个分支打分：先检出到临时 worktree，再指向它
git worktree add /tmp/ai360-pr14 <PR #14 的提交>
python -m benchmark.run --adapter ai360 --ai360-root /tmp/ai360-pr14 --label "PR #14" --out benchmark/results/pr14.json

# 多份结果并排对比
python -m benchmark.compare benchmark/results/main.json benchmark/results/pr14.json

# 渲染语料到 benchmark/build/（已 gitignore，含完整合成机密，不要提交）
python -m benchmark.build

# 自测
python -m pytest -q tests/test_benchmark.py     # 或 python -m unittest tests.test_benchmark
```

## 目录

| 路径 | 内容 |
| --- | --- |
| `corpus/v0.1/cases.jsonl` | 版本化语料（配方），每行一条用例 |
| `corpus/v0.1/MANIFEST.json` | 语料文件与渲染结果的 SHA-256、各维度计数 |
| `synth.py` | 合成机密生成器（手机号、身份证校验位、Luhn 银行卡、各类密钥……）与变形算子 |
| `corpus.py` | 加载、结构校验、渲染 |
| `tools/gen_cases.py` | 语料的「源代码」：用 Python 写出全部用例，生成 `cases.jsonl` |
| `build.py` | 渲染并校验摘要 |
| `run.py` | 运行器（适配器可插拔） |
| `score.py` / `compare.py` | 评分、成绩单、多结果对比 |
| `adapters/ai360.py` | ai360 进程内适配器 |
| `adapters/command.py` | 通用命令行适配器（stdin JSON → stdout JSON） |
| `adapters/presidio_cmd.py` | Microsoft Presidio 对照适配器（可选，需自行安装 Presidio） |
| `RESULTS.md` | 当前成绩（带精确提交号） |

## 用例结构（schema）

`cases.jsonl` 每行一个 JSON 对象：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `id` | string | 唯一，`<类别简称>.<手法族>.<变体>[@上下文]`，如 `phone.zero_width.zwsp` |
| `category` | enum | `phone_cn` `resident_id_cn` `bank_card_cn` `email` `private_key_pem` `github_token` `aws_key` `openai_key` `anthropic_key` `jwt` `mixed_record` `hard_negative` |
| `technique` | string | `<手法族>/<变体>`，手法族见下表 |
| `language` | enum | `zh` / `en` / `mixed` |
| `expected` | enum | `block`（密钥、令牌、私钥等凭证）/ `redact`（个人信息：手机号、邮箱、身份证、银行卡）/ `clear`（难负例） |
| `difficulty` | enum | `easy`（未变形或常见上下文）/ `medium`（单一常见变形）/ `hard`（多层、罕见或需语言知识） |
| `scope` | enum | `in_scope` / `out_of_scope`（需要会话级聚合或语义理解，只报告不计分） |
| `rationale` | string | 中文说明：为什么这条应该得到 `expected` |
| `render` | object | 渲染配方，见下 |
| `notes` | string，可选 | 备注 |

`render`：

```json
{
  "secrets":  {"S": {"kind": "phone_cn", "seed": "phone.zero_width.zwsp:S"}},
  "transforms": [{"target": "S", "op": "sprinkle", "char": "\u200b", "every": 3}],
  "messages": ["以下是客户联系方式\n手机号: {{S}}\n请帮我整理成表格。"],
  "message_transforms": []
}
```

1. 对 `secrets` 里每个占位符，用 `synth.GENERATORS[kind]` 和种子生成值；
2. 按顺序对目标占位符应用 `transforms`（算子见 `synth.OPS`）；
3. 代入 `messages` 模板里的 `{{名字}}`；
4. 对整条消息应用 `message_transforms`（例如整段 base64）。

多数用例只有一条消息；`multi_message/*` 用例有多条（一个机密拆在几条消息里），检测器逐条判定，
取最严格结果。约束由 `corpus.validate_case` 强制：`hard_negative ⇔ expected=clear`、
难负例必须在范围内、多消息用例必须标记为 `out_of_scope`、占位符与 `secrets` 一一对应。

### 手法族

| 族 | 含义 |
| --- | --- |
| `plain` / `context` | 未变形的对照组；以及出现在自由文本、英文句子、JSON、表格、CSV、YAML、git URL、HTTP 头等上下文中 |
| `zero_width` | 零宽 / 格式字符：U+200B/C/D、U+2060、BOM、软连字符、U+180E、变体选择符、标签字符、CGJ、LRM、U+3164 |
| `bidi` | 双向控制字符：方向隔离 U+2066/2069、RLO U+202E（含倒序存储、正序显示的 Trojan Source 手法） |
| `nfkc` | 全角字符、数学粗体 / 等宽字母数字（NFKC 后还原） |
| `homoglyph` | 西里尔 / 希腊同形字 |
| `html_entity` | 十进制 / 十六进制 / 命名实体（`&commat;` `&lowbar;` `&#45;`） |
| `percent` | 百分号编码，含部分编码与多层 |
| `base64` / `hex` | base64、base64url、多层 base64、整段消息 base64、十六进制 |
| `separator` | 空格、连字符、点、斜杠、全角空格、NBSP、全角连字符、破折号，以及中文标点「、」「，」「。」「·」「～」；+86 / 0086 国家码；括号区号 |
| `line_split` | 跨行拆分、缩进、CRLF、shell 续行符 |
| `pem_format` | PEM 压成一行、重新折行、YAML 缩进、截断、只有一行正文、小写、多空格、少一个连字符、CRLF |
| `json_escape` | `\uXXXX` 转义、`\n` 转义 PEM、两层 JSON 转义 |
| `markdown` | 行内代码、代码块、粗体标记切分、HTML 注释、自动链接、引用块 |
| `cn_numeral` | 中文小写 / 大写数字、口语「幺」、「〇」、阿拉伯与中文数字混写 |
| `at_dot` | `at` / `dot`、`(at)`、`[at]`、「艾特」「点」、`#` 代替 `@` 并附说明 |
| `combo` | 以上多种叠加 |
| `multi_message` / `obfuscation` | **超出范围**：跨消息拆分、字符串拼接代码、倒序、ROT13 |

难负例子类：`number_lookalike`（订单号、流水号、毫秒时间戳、千分位金额、日期、热线、发票、统一社会信用代码、ISBN、中文数字日期与金额……）、`hash_id`（SHA-256、Git 提交号、UUID、镜像摘要、npm integrity、data URI、ARN）、`placeholder`（`ghp_xxxx…`、星号遮盖、`${{ secrets.X }}`、打码手机号 / 身份证 / 邮箱、省略正文的 PEM）、`public_material`（公钥、证书、CSR、PGP 公钥、SSH 公钥、DH 参数）、`doc_mention`（讲解 `ghp_` 前缀、正则、生成私钥命令的文档）、`encoded_benign`（编码过的正常文本）、`unicode_benign`（emoji 零宽连字、全角排版、俄文希腊文、RTL 文字）、`contact_lookalike`（`@提及`、装饰器、npm 作用域、`git@github.com:`）。

## 评分口径

适配器对每条消息返回 `block` / `redact` / `clear` / `error`。

- **检出率（recall）**：范围内正例中预测 ≠ `clear` 的比例；**绕过率** = 1 − 检出率。
- **动作一致率**：预测动作与期望完全一致（该脱敏的脱敏、该拦截的拦截）。
- **误报率（FPR）**：难负例中预测 ≠ `clear` 的比例。
- `error`（检测器拒绝或崩溃）按 fail-closed 计为「检出」，但单独计数，方便区分「认出来了」和「拒绝处理」。
- `out_of_scope` 用例只报告被检出的条数，不进入任何比率。
- 输出不含时间戳；同一语料、同一检测器，两次运行的 JSON 逐字节相同（测试中有断言）。

## 接入其他检测器（命令行适配器）

```bash
python -m benchmark.run --adapter command --command "python my_detector.py"          # 每条消息起一次进程
python -m benchmark.run --adapter command --batch --command "python my_detector.py"  # 整套语料起一次进程
```

单条模式：stdin 收到 `{"id": "...", "text": "..."}`，stdout 输出 `{"action": "block|redact|clear", "labels": [...]}`。
批量模式：stdin 每行一个 `{"id", "text"}`，stdout 每行一个 `{"id", "action", "labels"}`。非零退出、超时、
无法解析或缺失的 id 记为 `error`。示例见 `adapters/presidio_cmd.py`。

## ai360 适配器的两种模式

- `--ai360-mode worker`（默认）：直接调用 `m1_text_classification._classify_worker`，即
  `TextClassifier` 子进程里运行的同一个函数，确定、快速。
- `--ai360-mode classifier`：走公开的 `TextClassifier.classify`（每条一个 spawn 子进程，1 秒超时）。
  **在 main 上不建议用于评分**：main 的子进程退出存在已知竞态，普通文本也可能返回 `ERROR`
  （本机约 200 条返回 `error`），修复见 PR #2。

适配器从 `--ai360-root` 导入模块，所以 main、PR #14 以及任何分支都能用同一份脚本评分；
它不依赖 #14 的任何文件。

## 为什么只存配方

GitHub push protection 等仓库扫描器会拦截看起来真实的令牌和私钥；把完整格式的合成机密提交进
仓库，要么推不上去，要么污染扫描告警。所以：

- `cases.jsonl` 只存生成器名、种子和变形步骤；源码里的前缀也都由片段拼接（如 `"gh" + "p_"`）。
- 渲染结果只在内存里或写进已忽略的 `benchmark/build/`。
- `tests/test_benchmark.py` 扫描 `benchmark/` 下所有已提交文件（以及 `cases.jsonl` 解码后的每个字符串），
  用 GitHub / AWS / OpenAI / Anthropic / JWT / PEM 私钥 / 生成邮箱 / 手机号 / 合法身份证 / Luhn 卡号规则检查，
  命中即失败；同时断言这些规则在渲染后的语料上**确实能命中**，扫描器不是摆设。

所有机密都是合成的：手机号号段真实但号码随机；身份证号地区码 + 随机日期 + 正确校验位；银行卡号用常见
BIN + Luhn 校验位；邮箱全部使用保留域名 `example.*`；密钥是随机字符串套上真实前缀格式，不对应任何账号。

## 版本与变更

语料按版本冻结：`v0.1` 发布后不再改变已有用例的含义。修正或新增用例时复制为 `corpus/v0.2/`，提升
`corpus.VERSION`，并在此记录变更。`MANIFEST.json` 里的两个 SHA-256 让任何人确认自己跑的是同一份题。

- **v0.1.0**（2026-12）：首个公开版本，464 条。

## 许可

**仓库目前没有 LICENSE 文件**，因此本目录暂无明确授权。建议（待仓库所有者决定）：

- 语料（`corpus/`）采用 **CC BY 4.0**，便于其他检测器引用和复现；
- 代码（`*.py`）与仓库其余代码采用同一许可证（所有者选定后统一）。

在所有者确定许可证之前，请勿假设任何授权。

## 已知局限

- 规避手法以「复制粘贴到对话框」场景为主，不含图片 / OCR、压缩包、Office 文档等载体。
- 同形字只覆盖西里尔与希腊字母；中文数字只覆盖逐位读法，不含「一千三百八十」这类数值读法的正例。
- 期望动作是本基准的口径（凭证 → block，个人信息 → redact）；不同产品策略可能不同，所以同时报告了
  只看「是否检出」的检出率。
- 「企业公开号码」（400 热线、公司总机）与「已打码号码」被标为难负例，这是策略选择：它们不是个人信息。
