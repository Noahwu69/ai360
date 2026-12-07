# 基准成绩（v0.1.0）

> 本文件由 `python -m benchmark.compare` 生成的表格加人工说明组成。任何人用下文「复现」一节的命令
> 都应得到逐字节相同的数字；若不同，先核对两个 SHA-256。

## 语料与环境

| 项 | 值 |
| --- | --- |
| 语料版本 | v0.1.0，464 条（332 范围内正例 / 8 超出范围 / 124 难负例） |
| `cases.jsonl` SHA-256 | `8407ed4b2c91da70177c66168ad313cdfc994373e2309584a1a5244018052bfe` |
| 渲染结果 SHA-256 | `233150e94ff14c6e336aebca335a094781841ea77162a7046db152daef8232a1` |
| Python | 3.12.16（Linux x86_64） |
| ai360 适配器模式 | `worker`（进程内调用 `_classify_worker`，见 README） |

## 被测对象（精确提交）

| 列 | 代码 | 提交 |
| --- | --- | --- |
| ai360 main | `Noahwu69/ai360` main | `3d9906ca1916ac8191b12bc09e6dc5a3a532093d` |
| PR #14 | `Liyang1145/ai360` `fix/dlp-evasion-normalization`（DLP 归一化） | `c500c8301778da5c9978ccf364dac69b0ba96765` |
| PR #3 | `Liyang1145/ai360` `feat/dlp-freeform-contacts-cloud-keys`（自由文本联系方式 + 云 / AI 密钥） | `86550de5a29b38e5c18fae017a08c9a334ba22e8` |
| #3+#14 试合并 | 在 86550de 上 `git merge c500c83`，无冲突；仅本地，未推送 | 父提交 86550de + c500c83 |
| Presidio | `presidio-analyzer` 2.2.366，spaCy 3.8.18 + `en_core_web_sm` 3.8.0，phonenumbers 9.0.45；PhoneRecognizer 加入 CN 区域；只计 EMAIL_ADDRESS / PHONE_NUMBER / CREDIT_CARD / IBAN_CODE（→ redact）与 CRYPTO（→ block） | — |

PR #14 与 PR #3 的列是在临时 `git worktree` 里检出对应提交后，用 `--ai360-root` 指向该目录评分的；
基准本身不依赖这两个 PR 的任何文件。

## 总览

| 指标 | ai360 main（3d9906c） | PR #14（c500c83） | PR #3（86550de） | #3+#14 试合并 | Presidio（阈值 0） | Presidio（阈值 0.5） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 检出率（全部 332 条范围内正例） | **10.2%**（34） | **56.3%**（187） | **24.1%**（80） | **73.8%**（245） | **18.7%**（62） | **6.6%**（22） |
| 检出率（main 已支持类别子集） | 13.3%（34/256） | 73.0%（187/256） | 25.4%（65/256） | 84.8%（217/256） | 19.9%（51/256） | 5.1%（13/256） |
| 动作一致率 | 10.2% | 55.4% | 24.1% | 72.9% | 18.1% | 6.3% |
| 难负例误报率（124 条） | **0.8%**（1） | **0.8%**（1） | **1.6%**（2） | **1.6%**（2） | **7.3%**（9） | **2.4%**（3） |
| 检测器错误（fail-closed） | 0 | 3 | 0 | 3 | 0 | 0 |
| 超出范围用例被检出 | 0/8 | 1/8 | 0/8 | 1/8 | 0/8 | 0/8 |


### 按规避手法族（检出率）

| 分组 | 用例数 | ai360 main（3d9906c） | PR #14（c500c83） | PR #3（86550de） | #3+#14 试合并 | Presidio（阈值 0） | Presidio（阈值 0.5） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| at_dot | 6 | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| base64 | 17 | 0.0% | 58.8% | 0.0% | 76.5% | 0.0% | 0.0% |
| bidi | 8 | 0.0% | 87.5% | 0.0% | 87.5% | 0.0% | 0.0% |
| cn_numeral | 12 | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| combo | 14 | 0.0% | 78.6% | 0.0% | 78.6% | 21.4% | 0.0% |
| context | 35 | 20.0% | 20.0% | 82.9% | 82.9% | 37.1% | 25.7% |
| hex | 2 | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| homoglyph | 12 | 0.0% | 83.3% | 16.7% | 100.0% | 25.0% | 16.7% |
| html_entity | 14 | 0.0% | 85.7% | 0.0% | 92.9% | 0.0% | 0.0% |
| json_escape | 9 | 0.0% | 22.2% | 0.0% | 22.2% | 0.0% | 0.0% |
| line_split | 14 | 0.0% | 21.4% | 21.4% | 42.9% | 0.0% | 0.0% |
| markdown | 17 | 35.3% | 41.2% | 58.8% | 64.7% | 41.2% | 23.5% |
| nfkc | 27 | 0.0% | 59.3% | 3.7% | 81.5% | 18.5% | 0.0% |
| pem_format | 11 | 36.4% | 100.0% | 36.4% | 100.0% | 0.0% | 0.0% |
| percent | 15 | 0.0% | 73.3% | 13.3% | 86.7% | 6.7% | 0.0% |
| plain | 24 | 70.8% | 79.2% | 83.3% | 91.7% | 20.8% | 12.5% |
| separator | 38 | 0.0% | 47.4% | 18.4% | 63.2% | 50.0% | 7.9% |
| zero_width | 57 | 0.0% | 75.4% | 3.5% | 86.0% | 10.5% | 1.8% |

### 按数据类别（检出率）

| 分组 | 用例数 | ai360 main（3d9906c） | PR #14（c500c83） | PR #3（86550de） | #3+#14 试合并 | Presidio（阈值 0） | Presidio（阈值 0.5） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| anthropic_key | 7 | 0.0% | 0.0% | 57.1% | 100.0% | 0.0% | 0.0% |
| aws_key | 12 | 0.0% | 0.0% | 50.0% | 91.7% | 0.0% | 0.0% |
| bank_card_cn | 38 | 0.0% | 0.0% | 0.0% | 0.0% | 28.9% | 23.7% |
| email | 41 | 2.4% | 53.7% | 22.0% | 75.6% | 24.4% | 24.4% |
| github_token | 66 | 22.7% | 89.4% | 22.7% | 89.4% | 1.5% | 1.5% |
| jwt | 9 | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| mixed_record | 3 | 66.7% | 100.0% | 66.7% | 100.0% | 100.0% | 33.3% |
| openai_key | 10 | 0.0% | 0.0% | 50.0% | 100.0% | 0.0% | 0.0% |
| phone_cn | 72 | 2.8% | 61.1% | 26.4% | 79.2% | 51.4% | 1.4% |
| private_key_pem | 36 | 33.3% | 100.0% | 33.3% | 100.0% | 0.0% | 0.0% |
| resident_id_cn | 38 | 5.3% | 60.5% | 21.1% | 81.6% | 0.0% | 0.0% |

### 按难度（检出率）

| 分组 | 用例数 | ai360 main（3d9906c） | PR #14（c500c83） | PR #3（86550de） | #3+#14 试合并 | Presidio（阈值 0） | Presidio（阈值 0.5） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| easy | 69 | 42.0% | 43.5% | 84.1% | 85.5% | 34.8% | 23.2% |
| hard | 73 | 0.0% | 53.4% | 2.7% | 56.2% | 11.0% | 2.7% |
| medium | 190 | 2.6% | 62.1% | 10.5% | 76.3% | 15.8% | 2.1% |

### 难负例按子类（误报率）

| 分组 | 用例数 | ai360 main（3d9906c） | PR #14（c500c83） | PR #3（86550de） | #3+#14 试合并 | Presidio（阈值 0） | Presidio（阈值 0.5） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| contact_lookalike | 10 | 0.0% | 0.0% | 10.0% | 10.0% | 10.0% | 10.0% |
| doc_mention | 12 | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| encoded_benign | 11 | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| hash_id | 15 | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| number_lookalike | 39 | 0.0% | 0.0% | 0.0% | 0.0% | 15.4% | 0.0% |
| placeholder | 17 | 5.9% | 5.9% | 5.9% | 5.9% | 11.8% | 11.8% |
| public_material | 10 | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| unicode_benign | 10 | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |


## 解读

1. **main 在规避面前几乎不设防**：332 条正例只认出 34 条（10.2%），而且这 34 条几乎全是未变形的对照组或
   原样放进代码块的用例；`medium` / `hard` 难度的检出率分别只有 2–3% 和 0%。main 的规则本身是精确的
   （124 条难负例只误报 1 条），问题在于没有任何归一化，任何一个零宽字符或全角数字都能绕过。
2. **PR #14 把 main 已支持类别的检出率从 13.3% 提到 73.0%，误报率不变（0.8%）**。零宽、双向控制、同形字、
   HTML 实体、百分号、base64 各族都从 0 提到 59–88%，PEM 变形从 36% 提到 100%。它在自己 96 条语料上的「0 绕过」在这里没有
   重现，主要原因是本基准覆盖了 #14 没有声称处理的内容：
   - **自由文本与非「字段名: 值」上下文**（`phone.context.*`、`id.context.*`、`email.context.*`）——这是 #3 的范围；
   - **没有规则的类别**：银行卡号（38 条）、JWT（9 条）、AWS / OpenAI / Anthropic 密钥（29 条，#3 补上）；
   - **#14 尚未处理的变形**：JSON `\uXXXX` 转义、中文数字、`at` / `dot` 拼写、`+86` / `0086` / 括号区号、
     中文句号与波浪号分隔、hex 编码、粗体标记切分、每 8 / 10 个字符插空格的令牌、shell 续行符。
3. **#3 与 #14 是互补的**：试合并后整体检出率 73.8%（main 已支持类别 84.8%），云 / AI 密钥在归一化视图上
   也随之从 50–57% 升到 92–100%。剩下 87 条漏检里，银行卡号占 38 条、JWT 9 条、中文数字 12 条、`at`/`dot`
   7 条，是下一步最值得做的四件事。
4. **误报**：所有 ai360 版本都把 `ghp_` + 36 个 `x` 的文档占位符判为令牌（`neg.placeholder.ghp_xxx`）；
   #3 额外把 `git@github.com:acme/infra.git` 当成邮箱（`neg.contact_lookalike.git_ssh_url`）。两者都是
   具体、可修的问题。
5. **fail-closed 计数**：#14 对含 RLO（U+202E）的 3 条文本直接拒绝（返回 `ERROR`），按 fail-closed 计入
   「检出」，表中「检测器错误」一行单列。
6. **Presidio 对照**：开箱（阈值 0）检出率 18.7%，误报率 7.3%；阈值 0.5 时检出率 6.6%。它没有密钥 / 令牌 /
   私钥识别器，也不认中国身份证；中国手机号在没有英文上下文词时置信度只有 0.4，银行卡号能靠 Luhn 认出一部分
   （28.9%，是唯一认出银行卡的检测器）。误报集中在 IP、坐标、Unix 时间戳、400 热线、公司总机、发票号被当成
   电话号码。Presidio 的设计目标是英文 PII，这个结果说明的是「通用 PII 工具不能直接当中文 DLP 用」，
   而不是 Presidio 不好。

## 已知问题：`classifier` 模式不适合给 main 打分

用 `--ai360-mode classifier`（公开的 `TextClassifier.classify`，每条文本一个 spawn 子进程）给 main 打分时，
本机 464 条里约 200 条返回 `ERROR`，连 `hello` 这样的普通文本也会。原因是 main 的子进程退出码竞态
（修复见 PR #2）。因此本表全部使用 `worker` 模式——它调用的是同一个检测函数，只是去掉了进程外壳。

## 复现

```bash
git clone https://github.com/Noahwu69/ai360 && cd ai360    # 或任何包含 benchmark/ 的分支
python -m benchmark.build --check                          # 校验两个 SHA-256
python -m benchmark.run --adapter ai360 --label "ai360 main（3d9906c）" --out benchmark/results/main.json

git fetch https://github.com/Liyang1145/ai360 fix/dlp-evasion-normalization feat/dlp-freeform-contacts-cloud-keys
git worktree add --detach /tmp/pr14 c500c8301778da5c9978ccf364dac69b0ba96765
git worktree add --detach /tmp/pr3  86550de5a29b38e5c18fae017a08c9a334ba22e8
python -m benchmark.run --adapter ai360 --ai360-root /tmp/pr14 --label "PR #14（c500c83）" --out benchmark/results/pr14.json
python -m benchmark.run --adapter ai360 --ai360-root /tmp/pr3  --label "PR #3（86550de）"  --out benchmark/results/pr3.json

# #3+#14 试合并
git worktree add --detach /tmp/pr3pr14 86550de5a29b38e5c18fae017a08c9a334ba22e8
git -C /tmp/pr3pr14 merge --no-edit c500c8301778da5c9978ccf364dac69b0ba96765
python -m benchmark.run --adapter ai360 --ai360-root /tmp/pr3pr14 --label "#3+#14 试合并" --out benchmark/results/pr3pr14.json

# Presidio（可选）
python -m venv /tmp/presidio && /tmp/presidio/bin/pip install presidio-analyzer==2.2.366 \
  https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl
for t in 0 0.5; do
  python -m benchmark.run --adapter command --batch \
    --command "/tmp/presidio/bin/python benchmark/adapters/presidio_cmd.py --threshold $t" \
    --label "Presidio（阈值 $t）" --out benchmark/results/presidio_$t.json
done

python -m benchmark.compare benchmark/results/{main,pr14,pr3,pr3pr14,presidio_0,presidio_0.5}.json
```

每份 JSON 结果里还有逐用例的预测（`cases`）、漏检 id（`missed`）和误报 id（`false_positive_ids`）；
`--markdown` 可输出单个检测器的完整成绩单（含逐手法检出率）。
