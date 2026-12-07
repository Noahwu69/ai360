# 浏览器扩展原型（Chrome / Edge，Manifest V3）

> **定位：演示原型，不是终端管控产品。** 它让“员工直接打开 chatgpt.com 就绕过 127.0.0.1 受管页面”这个问题在演示环境里有一个可见的回答，同时把它挡不住的情形写清楚（见第 7 节）。对应战略路线图第三阶段“浏览器扩展原型”。

## 1. 它做什么

在获准名单内的生成式 AI 网站上，扩展在**捕获阶段**拦下三类动作，先问本机 ai360，再决定是否放行：

| 动作 | 拦截方式 | 放行后如何继续 |
| --- | --- | --- |
| 粘贴文本 | `paste` 事件，读取剪贴板纯文本 | 用 `insertText` 插入原文或脱敏版本 |
| 粘贴 / 拖放文件 | `paste`、`drop` 事件中的 `files` | 用同一组文件重新派发事件 |
| 选择文件（附件按钮） | `<input type="file">` 的 `input` / `change` | 重新派发 `input` / `change` |
| 发送 | 回车（不含 Shift、输入法组字中不拦）、点击发送按钮、表单提交 | 点击发送按钮，或 `requestSubmit()`，或重新派发回车 |

本机 ai360 回答三种结果之一：

- **allow 放行**：无提示，动作照常进行。
- **redact 建议脱敏**：弹窗显示命中类别、处数和脱敏版本预览。员工选“使用脱敏版本”后，发送场景**只替换输入框内容、不自动发送**，让员工确认后再发；粘贴场景直接粘贴脱敏版本。
- **block 阻止**：弹窗说明原因，内容留在输入框里供员工自行修改。

默认生效站点（`extension/config.js`，团队可增删；战略文档第 8 节要求由团队选定 3 个）：

| id | 站点 | 主机名 |
| --- | --- | --- |
| chatgpt | ChatGPT | chatgpt.com、chat.openai.com |
| deepseek | DeepSeek | chat.deepseek.com |
| kimi | Kimi | kimi.moonshot.cn、www.kimi.com |
| tongyi | 通义 | tongyi.aliyun.com、www.tongyi.com |
| doubao | 豆包 | www.doubao.com |
| yiyan | 文心一言 | yiyan.baidu.com |

## 2. 组成

```
网页（chatgpt.com 等）
  └─ content.js  捕获粘贴/拖放/选文件/发送；Shadow DOM 弹窗；不持有令牌
        │ chrome.runtime.sendMessage（站点由发送方标签页的真实 URL 决定）
        ▼
  background.js（service worker）持有配对令牌
        │ POST http://127.0.0.1:<端口>/v1/check
        │ Authorization: Bearer <每安装令牌>；Origin: chrome-extension://<扩展 ID>（浏览器自动加）
        ▼
  extension_bridge.py（只监听 127.0.0.1）
        ├─ TextClassifier / classify_csv / classify_tsv   （m1_text_classification.py）
        ├─ BoundedRedactor 生成脱敏候选                    （m2_text_redaction.py）
        ├─ evaluate_submission_policy 决策                  （m1_browser_lab.py）
        └─ register_and_claim_operation / finalize_execution 写审计（sqlite_store.py）
```

桥接服务**不含任何检测规则**：识别范围、归一化、类别都来自现有分类器。#14（抗规避归一化）、#3（正文联系人、云平台密钥）合并后，扩展自动获得同样的识别能力；新类别若没有中文标签，界面显示通用的“受限内容”。

文件清单：

| 文件 | 作用 |
| --- | --- |
| `extension/manifest.json` | MV3 清单；`key` 字段固定扩展 ID 为 `ljpeppkidlomclhopappgifdmgfpbaln` |
| `extension/config.js` | **唯一需要随网站改版修改的文件**：站点、输入框与发送按钮选择器 |
| `extension/content.js` | 内容脚本：拦截与弹窗 |
| `extension/verdict.js` | 纯函数：把桥接回答整理成界面处置，失败即阻止 |
| `extension/background.js` | 后台：配对、调用桥接、本地计数 |
| `extension/options.html/js` | 设置页：配对、解除配对、服务不可用时的处理 |
| `extension/popup.html/js` | 工具栏弹窗：当前站点是否受保护、本机服务状态、本机计数 |
| `extension/managed_schema.json` | 企业策略可锁定的设置（端口、服务不可用时的处理） |
| `extension_bridge.py` | 本机桥接服务 |

## 3. 快速开始（演示）

1. 启动桥接服务（第一次会初始化审计库）：

   ```bash
   python extension_bridge.py --store demo/extension-audit.sqlite3
   # 演示模式：命中后允许员工自行继续
   python extension_bridge.py --store demo/extension-audit.sqlite3 --mode warn
   # 重启后免重新配对：保存令牌哈希（文件权限 0600）
   python extension_bridge.py --store demo/extension-audit.sqlite3 --state demo/extension-pairing.json
   ```

   终端会打印监听地址、允许的扩展 ID 和**一次性配对码**（形如 `K7QM-3XRP`，10 分钟内有效，只能用一次，连续输错 5 次作废，重启服务得到新码）。

2. 加载扩展：Chrome 打开 `chrome://extensions`，Edge 打开 `edge://extensions`，打开“开发者模式”，选择“加载已解压的扩展程序”，选中仓库里的 `extension/` 目录。扩展 ID 应为 `ljpeppkidlomclhopappgifdmgfpbaln`。

3. 配对：扩展会打开设置页（或在工具栏点扩展图标 →“设置与配对”），填端口（默认 47360）和配对码，点“配对”。看到“已配对……本机服务已连接，阻止模式”即可。

4. 试用：在名单内网站输入或粘贴含合成令牌的文本，例如 `ghp_` 后接 36 位字母数字，应弹出“建议脱敏”；含 `ai360-synthetic-restricted` 的文本应被阻止。**请只用合成数据演示。**

## 4. 判定与失败处理

| 情形 | 阻止模式（默认） | 演示模式 warn |
| --- | --- | --- |
| 未命中 | 放行 | 放行 |
| 命中且可脱敏（私钥、GitHub 令牌、手机号/邮箱/身份证号字段） | 建议脱敏；可取消 | 同左，另有“仍然继续” |
| 命中但不可脱敏（Python 源代码、受限标记、表格里的联系人列） | 阻止 | 阻止，另有“仍然继续” |
| 文本超过 2048 字符 | 阻止（无法检查） | 同左，可继续 |
| 文件不是 UTF-8 的 .txt/.csv/.tsv，或超过 8192 字节 | 阻止（无法检查） | 同左，可继续 |
| 分类器超时/不可用/出错，审计库不可写 | 阻止 | 同左，可继续 |
| 扩展未配对、令牌失效 | 阻止 | 取决于扩展设置（见下） |
| 桥接服务连不上、返回无法识别的内容 | 阻止 | 取决于扩展设置（见下） |

- 桥接服务能连上时，以服务端 `--mode` 为准；扩展设置页里的选项**只决定连不上或未配对时怎么办**，默认“阻止”。
- 企业可以用策略锁定这项设置（第 6 节），员工在设置页里就改不了。
- 分类器偶发的 `ERROR` 会重试一次，第二次仍失败即阻止。在 Linux/macOS 上，未合并 #2 时分类子进程会把部分正常文本误报为 `ERROR`，桥接因此会**按失败即阻止**处理正常内容，演示前请先合并 #2。

## 5. 安全设计

| 威胁 | 措施 |
| --- | --- |
| 网页脚本冒充扩展调用桥接 | 每个请求必须带 `Origin: chrome-extension://<允许的 ID>`；网页无法伪造这个 Origin。桥接**从不返回任何 `Access-Control-Allow-*` 头**，`OPTIONS` 一律 405，所以网页既过不了 Origin 校验，也读不到响应。扩展靠 `host_permissions: http://127.0.0.1/*` 访问桥接，不需要 CORS。 |
| DNS 重绑定 | 只接受 `Host: 127.0.0.1:<端口>`，`localhost` 和其他主机名一律 421。只绑定 127.0.0.1。 |
| 别的扩展调用桥接 | Origin 里的扩展 ID 不同，被拒绝；即使能伪造，也需要配对令牌。 |
| 未经同意的配对 | 配对码只打印在本机终端；一次性、10 分钟过期、错 5 次作废。配对成功返回每安装令牌，桥接只保存其 SHA-256。 |
| 令牌泄露 | 令牌只在后台 service worker 使用，网页拿不到。设置页“解除配对”会通知桥接作废令牌；桥接不带 `--state` 重启时所有令牌都失效。注意：令牌存放在 `chrome.storage.local`，同一扩展的内容脚本在技术上也能读取，本机能读浏览器配置目录的程序同样能读到。 |
| 滥用与资源耗尽 | 请求体 ≤ 16 KiB、文本 ≤ 2048 字符、文件 ≤ 8192 字节；每个安装每分钟 ≤ 60 次检查；同时处理 ≤ 8 个请求；套接字 5 秒超时；拒绝 chunked。 |
| 审计泄露内容 | 审计只记站点、动作、长度、类别、判定和模式，**不记原文、不记脱敏结果**。操作指纹用每进程随机密钥的 HMAC，而不是裸 SHA-256，避免手机号这类短值被暴力还原。测试会在数据库文件里搜索原文，确认不存在。 |
| 扩展页面以外的来源改设置 | 后台只接受本扩展页面（`sender.url` 以 `chrome-extension://<本扩展 ID>/` 开头）的配对、改设置请求；内容脚本只能发起检查，且站点由标签页真实 URL 决定，不由内容脚本自报。 |
| 远程代码 | 无构建、无第三方库、无远程脚本；扩展页面 CSP 为 `script-src 'self'; object-src 'none'`；弹窗内容全部用 `textContent` 写入。 |

**Origin 校验只防网页，不防本机进程。** 本机任何程序都可以伪造 Origin 头。它若拿到令牌，可以调用检查接口（只能得到判定、写入审计）；它若想绕过检测，直接访问 AI 网站即可，不需要碰桥接。本原型不防本机恶意软件。

## 6. 审计

每次检查都走现有 V3 审计路径，带可信归属（`audit_context`）：

- 主体：`extension-install:<安装编号>`；适配器：`m3-browser-extension`；来源：站点 id；动作：`extension_paste` / `extension_send` / `extension_file`。
- 放行：`DECIDED`（allow）→ `EXECUTION_CLAIMED` → `UNKNOWN`（`handed_to_browser`）。记为“结果未知”是**如实记录**：ai360 只是把放行交还给浏览器，看不到网站是否真的发出、发出了什么。
- 阻止或建议脱敏：`DECIDED`（deny），状态 `BLOCKED`。
- 无法检查（分类器异常）：`REJECTED_PRE_REQUEST` 诊断，不建请求。
- 配对成功时返回每个站点的 `scope_id`，管理员可把它加入审计控制台的获准范围。
- 演示模式下员工点“仍然继续”，审计里是这次检查的原判定（deny + `"mode": "warn"`），“继续”这一下本身**没有单独记录**。

## 7. 它挡不住什么

请在对外表述里照实说明（与战略文档第 5 节“不要说的话”一致）：

- **员工可以停用或卸载扩展。** 未受管的扩展，员工在 `chrome://extensions` 里一键就能关掉。只有企业策略强制安装（见第 8 节）后才有约束力。
- **其他浏览器**（Firefox、Safari、未受管的第二个 Chrome 配置文件）、**无痕/InPrivate 窗口**（扩展默认不在无痕运行）不经过扩展。
- **手机、平板**和 **AI 桌面客户端**（如 ChatGPT、豆包桌面版）不经过扩展。
- **直接调 API**（curl、脚本、IDE 插件、Agent）不经过扩展。
- **截图、拍照、手抄、口述、语音输入**都看不到；没有 OCR。
- **名单外的 AI 网站**不检查；浏览器自带的 AI 侧边栏不经过内容脚本。
- **网站改版**后选择器可能失效：输入框选择器失效时粘贴与回车不再被拦截；发送按钮选择器失效时点击发送不被拦截。选择器是 2026-12 根据公开页面结构整理的“尽力而为”值，**未在登录后的真实站点逐一验证**。
- **嵌在 iframe 里的输入框**不处理（`all_frames: false`）。
- **逐字输入、拆成多次发送、改写措辞**都可能绕过格式匹配；检测能力以分类器为准，是格式匹配，不是语义理解。
- 只能检查 ≤ 2048 字符的文本和 ≤ 8 KB 的 UTF-8 文本文件；更长或其他类型一律阻止（阻止模式）或提示（演示模式），**不会检查 PDF、Office、图片、压缩包的内容**。
- 开发者工具、书签脚本、修改扩展源码都能绕过。
- 内容脚本运行在网页进程里；网页被攻破时，攻击者可以干扰拦截逻辑。

## 8. 企业部署要点（未在本项目中验证）

要让扩展有约束力，至少需要浏览器策略配合：

1. **强制安装**：Chrome 的 `ExtensionInstallForcelist`、Edge 的同名策略，格式为 `<扩展 ID>;<update_url>`。强制安装的扩展员工无法停用或卸载。这需要把扩展打包为 CRX 并提供更新地址（或上架 Chrome 网上应用店 / Edge 加载项）。
2. **扩展 ID**：仓库只包含公钥（`manifest.json` 的 `key`），私钥不在仓库里。正式打包时由团队自行生成密钥、替换 `key`，并用 `python extension_bridge.py --extension-id <新 ID>` 告诉桥接。
3. **锁定设置**：通过 `3rdparty` 策略下发 `managed_schema.json` 里的 `bridgePort`、`failMode`。例如 Windows 注册表 `HKLM\Software\Policies\Google\Chrome\3rdparty\extensions\<扩展 ID>\policy`（Edge 为 `HKLM\Software\Policies\Microsoft\Edge\3rdparty\extensions\<扩展 ID>\policy`），设置 `failMode=enforce`。
4. **配套策略**（比扩展本身更有效）：用 `URLBlocklist` / `URLAllowlist` 屏蔽名单外的 AI 网站；`IncognitoModeAvailability` 禁用无痕；`DeveloperToolsAvailability` 限制开发者工具；`BrowserAddPersonEnabled` 禁止新增配置文件。
5. 其他浏览器、桌面客户端、手机需要 MDM、网络出口或终端 agent 等其他手段，超出本原型范围。

## 9. 维护站点选择器

1. 在真实站点打开开发者工具，找到输入框（`textarea` 或 `contenteditable`）和发送按钮。
2. 修改 `extension/config.js` 中对应站点的 `composer` / `send`。选择器按顺序尝试，优先用 `id`、`data-testid`、`aria-label` 这类相对稳定的属性。
3. 新增站点时，同时修改 `config.js`、`manifest.json` 的 `content_scripts.matches` 和 `extension_bridge.py` 的 `SITES`；`tests/test_extension_bridge.py::test_extension_package_consistency` 会检查三处是否一致。
4. 在 `chrome://extensions` 点“重新加载”，刷新目标站点后验证：粘贴、回车、点击发送、附件各试一次。

## 10. 测试

```bash
python -m pytest tests/test_extension_bridge.py tests/test_extension_js.py -q
# 端到端：需要 playwright 和可加载扩展的 Chromium（不是 headless shell）
pip install playwright && python -m playwright install chromium
AI360_EXT_SHOTS=shots/ext python -m pytest tests/e2e_extension -q
```

- `tests/test_extension_bridge.py`：Host/Origin 校验、无 CORS、配对码一次性/过期/作废、令牌校验与解除配对、令牌只存哈希、体积/长度/频率上限、分类器与审计库故障时阻止、演示模式、真实分类器的判定与审计行、数据库中不含原文、扩展包一致性与“无远程代码”检查。
- `tests/test_extension_js.py`：用 node 测 `verdict.js`（任何异常回答都按阻止处理，只有 warn 才出现“仍然继续”）和 `config.js`（主机名精确匹配）。没有 node 时跳过。
- `tests/e2e_extension/`：在无头 Chromium 里加载**真实的未打包扩展**，用 Playwright 把 `https://chatgpt.com/`、`https://chat.deepseek.com/` 拦截到本地替身页面（DOM 按 `config.js` 的选择器构造，**不会访问真实网站**），连接真实桥接服务，走完：未配对阻止 → 设置页配对 → 弹窗状态 → 正常发送 → 令牌建议脱敏并替换 → 发送按钮取消 → 粘贴源代码阻止 → 正常粘贴 → CSV 附件阻止、TXT 附件放行 → 第二站点深色模式阻止 → 审计库不含原文 → 桥接停止后阻止 → 切换为“仅提醒”后可继续。未合并 #2 的 Linux/macOS 上，分类器会误报，该用例自动跳过并说明原因。
- 替身页面只能证明扩展逻辑在与配置一致的 DOM 上可用，**不能证明真实站点上的选择器仍然有效**。
