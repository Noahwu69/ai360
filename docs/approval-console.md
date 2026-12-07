# 审批台（本机网页）

`approval_console.py` 是 `approval_cli.py` 的网页版：同一个可信管理面，只监听 `127.0.0.1`。
它不包含任何审批业务逻辑，所有状态变化都调用 `approval_workflow`（见 [approval.md](approval.md)）。

## 启动

```bash
python -m execution_runtime init                 # 已初始化过可跳过；会创建审批附加表
python approval_console.py --db authority.sqlite3 --port 8765
# 终端提示输入一次性启动凭据（≥32 个 ASCII 字符，不回显、不进 argv）
# 浏览器打开终端打印的 http://127.0.0.1:8765 ，输入同一凭据进入
```

数据库路径默认取 `AI360_SQLITE_DB`，与网关和 CLI 相同；本工具只连接已存在的库，不建库建表。
凭据只能用一次；会话最长 900 秒，到期或退出后需重启审批台取得新凭据。

## 页面

- **列表**：按状态筛选（待审批 / 已批准 / 已使用 / 已驳回 / 已过期 / 已作废 / 全部），显示发起 Agent 与适配器、工具与规范资源、风险等级、参数指纹前缀、策略指纹是否与当前策略一致、剩余有效期（待审截止或使用截止，页面内倒计时）。“清理到期记录”调用 `expire_stale`。
- **详情**：完整绑定（审批编号、Agent / 适配器 / 来源、工具、规范资源、参数指纹、业务操作、策略版本与指纹、判定原因、原拦截请求、审批人与备注、已用于哪个请求），以及该审批的 `approval_events` 只读时间线。
- **处理**：待审批可批准（选有效期 5 / 15 / 30 / 60 分钟）或驳回；已批准未使用可撤销。审批人主体为自报身份，会话内记住上一次成功使用的值。

## 拒绝与提示

| 情况 | HTTP | 页面提示 |
|---|---|---|
| 审批人是发起 Agent 或其适配器 | 403 | 已拒绝：不能自批（职责分离），本次尝试已记入审批审计 |
| 发起后策略已变化 | 409 | 已拒绝：策略已变化，审批作废，之后即使策略改回也不会恢复 |
| 已处理 / 已过期 | 409 | 状态不允许 / 已过期 |
| 审批人格式、有效期、备注无效 | 400 | 审批人主体格式无效 / 参数无效 |
| 编号不存在或格式错误 | 404 | 找不到该审批编号 |
| 无法加载当前策略 | 503 | 未批准（失败即拒绝），记录未改动 |
| 审批表缺失或库不可用 | 503 | 审批存储不可用 |

详情页在当前策略与发起时不一致或无法加载时，会提前显示警告并停用“批准”按钮；如果在旧页面上仍然提交，服务器照样按 `approval_workflow.approve` 的结果拒绝并作废。

## 安全措施

- 只绑定 `127.0.0.1`（构造时检查）；每个请求的 `Host` 必须恰为 `127.0.0.1:<端口>`，防 DNS 重绑定。
- `Origin`：POST 必须带且等于本页来源；GET 带了也必须同源。`Sec-Fetch-Site` 存在时，POST 只接受 `same-origin`，GET 接受 `same-origin` / `none`。
- 会话 Cookie：随机名称、`HttpOnly; SameSite=Strict; Path=/`，重复的同名 Cookie 视为未登录。
- CSRF：每个会话一个随机令牌，所有改变状态的 POST（批准、驳回、撤销、清理、退出）都要求表单字段 `csrf` 与之常量时间比对一致；登录 POST 要求同源 `Origin`。
- 表单：只接受 `application/x-www-form-urlencoded`，≤4096 字节，字段集合固定、不得重复；查询参数同样白名单。
- 方法：只接受 GET / POST，其余（含 HEAD、OPTIONS）返回 405。
- CSP：`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`，页面没有任何内联脚本、内联样式或事件属性；另有 `X-Frame-Options: DENY`、`nosniff`、`Cache-Control: no-store`、COOP/CORP `same-origin`。
- `Referrer-Policy: same-origin`，不用 `no-referrer`：Chrome 在 `no-referrer` 下对表单 POST 发送 `Origin: null`，同源校验就失效了。
- 所有数据库值经 HTML 转义后输出；日志不记录路径、Cookie 或表单内容。
- 页面在没有脚本时也能完整工作。`/approval.js` 只做倒计时、提交前确认、防重复提交和自批提示。

## 与其他页面的关系

样式变量与 #9 受管发送页的 `/ui.css` 同名同值，徽标和表格写法沿用 #10 审计台，三个页面在浅色、深色和窄屏下观感一致。资源以独立文件 `approval_console_assets.py` 提供、URL 为 `/approval.css`、`/approval.js`，不改动 #9、#10 的任何文件，合并顺序不限。

## 边界

与 CLI 相同：审批人身份**不是认证**，谁能拿到一次性凭据由启动审批台的操作者控制；审批台运行在本机，适合单个管理员使用。审批事件尚未写入 `audit_records`，审计台（#10）也还看不到它们；本页的时间线直接读 `approval_events`。
