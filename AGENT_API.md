# PrismMail · AI Agent 接入指南（MCP + Skill + REST API）

PrismMail 为 AI Agent（Claude Code、Cursor、Antigravity、Claude Desktop、Cherry Studio、Dify、n8n、OpenClaw / Hermes）与自动化脚本提供**原生 Remote MCP 服务 (`/mcp`)**、**跨平台 Agent Skill (`skills/prism-mail/`)** 以及**底层 REST API (`/api/agent/*`)**。

- **推荐接入方式**：原生 Streamable HTTP MCP 端点 `https://mail.example.com/mcp` + 配套 Skill [`skills/prism-mail/SKILL.md`](./skills/prism-mail/SKILL.md)
- **客户端 60 秒配置速查**：登录 Web 端 `/account` 打开 **「60 秒接入 AI Agent（MCP）」** 面板，或查阅 [`skills/prism-mail/references/client-configs.md`](./skills/prism-mail/references/client-configs.md)
- **交互式 OpenAPI 文档**：`https://mail.example.com/docs`
- **旧版自描述端点**：`GET /api/agent/spec`（**已废弃 / Deprecated**，请改用原生 `/mcp` 协议的 `tools/list` 工具发现或 `/docs`）

---

## 1. 推荐接入：原生 Remote MCP (`/mcp`) + Agent Skill

### 1.1 连接与安全边界

- **端点地址**：`https://mail.example.com/mcp`（本地开发：`http://127.0.0.1:8000/mcp`；请使用精确路径 `/mcp`，不带末尾斜杠）。
- **传输协议**：MCP Streamable HTTP（无状态 JSON 响应，`stateless_http=True, json_response=True`）。
- **严格鉴权**：`/mcp` 接受 `Authorization: Bearer <API_KEY>`，启用下方 OAuth 后也接受该资源的短期访问令牌。仅携带浏览器 Cookie 或 `X-API-Key` 时仍返回 `401 JSON` 和 `WWW-Authenticate: Bearer`。
- **Origin 防护**：非浏览器 MCP 客户端可省略 `Origin`；携带 `Origin` 的浏览器请求仅放行 `PRISM_PUBLIC_ORIGIN` 或 `localhost`/`127.0.0.1`/`[::1]`，否则返回 `403`。
- **内容隔离**：邮件正文与附件文本均经隐藏 CSS / 不可见 Unicode / MIME-cloak 清洗，并由随机 Nonce 不可信边界 (`<<<UNTRUSTED_*>>>`) 包裹，防止间接 Prompt Injection。

<a id="oauth-mcp"></a>

### 可选的 MCP OAuth 授权

**管理员配置**

在运行后端的环境中设置以下变量并重启。将示例域名替换为实际域名。

```dotenv
PRISM_PUBLIC_ORIGIN=https://mail.example.com
PRISM_MCP_OAUTH_GEMINI=1
```

仅支持单个 HTTPS 源。反向代理须保留原始 Host，并通过受信任的代理传递 HTTPS 协议。将 `/.well-known/` 下的发现请求和 `/oauth/` 转到同一后端。代理应限制注册请求速率，避免记录请求体、授权请求查询串及回调地址中的账号标识。各进程需要共享数据库和持久化的主密钥。

Gemini 选项只允许 Google 正式、测试及沙箱回调域名下符合 `/r/user_bound_custom-mcp-…` 或 `/a/user_bound_custom-mcp-…` 格式的地址。其他受信客户端可单独设置 `PRISM_MCP_OAUTH_REDIRECT_URIS`，填写以逗号分隔的完整 HTTPS 回调地址，不允许通配符、查询串或片段。授权和换取令牌时仍严格匹配注册时的具体地址。

**可选的 Gemini 直发**

- 默认关闭。额外设置 `PRISM_MCP_OAUTH_GEMINI_SEND=1` 并重启后端。成员需具备「写信与回复」和「允许 Agent 发信」两项管理员权限（`can_send` 和 `allow_agent_send`）。无需开启 API Key 的 `allow_send`。已有授权的权限不变。
- 仅为使用正式 Google 回调的 Gemini 连接提供此选项。勾选授权后，每次调用 `send_mail` 都会立即提交给 SMTP。[Gemini 当前要求手动确认写入操作](https://support.google.com/gemini/answer/17209137?hl=en)。工具按 [Google 的集成指南](https://developers.google.com/connected-apps/mcp/server-optimization) 声明为会对外产生影响的写操作。确认界面由 Gemini 控制，邮局无法独立验证点击，持有有效发信令牌的调用方可直接发信。需要邮局逐封审核时请保留只读权限。
- 必须指定已有发件邮箱 `from_address`、单一收件人 `to`、主题 `subject` 和纯文本正文 `text`。两个地址都需填写完整的 ASCII 邮箱地址，不支持显示名、抄送、密送、HTML 或附件。发件邮箱受账号归属和白名单限制。白名单不限制收件地址。
- 同一账号提交相同邮件后，30 秒内会拦截重复请求，满 30 秒可再次确认并发送。收件人、主题或正文不同的邮件可立即发送。超时或结果不明时请先核对已发送和投递日志，不要自动重试。收到 `submitted` 表示 SMTP 已接受，最终投递以邮件系统为准。

**用户操作**

1. 在「账户与 MCP」中检查邮箱白名单。留空时，客户端可读取账号允许访问的所有邮箱，正文可能含敏感信息。
2. 复制「MCP 授权」下的地址。在 [Gemini 网页版](https://gemini.google.com/apps) 的自定义应用中填入地址，使用自动注册。保留 Client ID 和 Client secret 为空。
3. 只批准自己发起的连接。请在邮局确认当前账号和完整回调地址。默认仅可读取。要直发时请重新连接，在授权页勾选「同时允许 Gemini 直接发信」。每封都在 Gemini 核对发件人、收件人、主题和正文后再确认。
4. 在「账户与 MCP」中可撤销本账号全部 OAuth 授权。重置 API 密钥、密码或会话密钥也会使旧授权失效。

**范围和排查**

- 授权范围 `mcp` 默认开放 `list_mailboxes`、`search_mails` 和 `read_mail`。仅明确授权的 Gemini 连接可额外使用 `send_mail`。每次调用均执行现有账号归属和白名单检查。禁止外部实时同步、其他 MCP 工具和 REST 接口。
- 未认证请求 `/mcp` 应返回 401。检查 `WWW-Authenticate` 中的 `resource_metadata` 地址及 `/.well-known/oauth-authorization-server`，两处均应无需登录便返回 200 JSON。
- 仅支持动态注册、`client_secret_post` 和授权码配合 PKCE S256。确认页 5 分钟有效，一次性授权码 90 秒有效。访问令牌最长 1 小时，刷新时替换旧访问令牌。刷新令牌固定，授权最长 30 天；注册凭据闲置 90 天过期，正常授权或刷新时会自动顺延。
- 配置不匹配时检查 HTTPS、Host 和回调地址。Gemini 的可用地区、账号限制与界面名称请以 [Google 帮助](https://support.google.com/gemini/answer/17209137?hl=en) 为准。另见 [Google OAuth 指南](https://developers.google.com/connected-apps/mcp/oauth?hl=zh-cn) 与 [MCP 授权规范](https://modelcontextprotocol.io/specification/latest/basic/authorization)。

### 1.2 MCP 工具

| 工具名 | 权限策略要求 | 能力与安全约束 |
| :--- | :--- | :--- |
| `list_mailboxes` | `allowed_addresses` | 列出可用自有域名 (`local_domains`)、邮箱列表、未读数及外部邮箱同步状态 (`is_external`, `provider`, `sync_status`, `last_synced_at`) |
| `create_mailbox` | `allow_provision` | 在自有域名下幂等开通新邮箱（自动同步 Postfix + Dovecot + Maildir）；默认关闭 |
| `search_mails` | `allowed_addresses`（开启 `sync_external` 时需 `allow_sync`） | 多条件检索邮件元数据与 `<=160` 字符清洗摘要（**零正文、零 HTML**）；`since` 基于服务端 `received_at`，支持 `inbox`/`sent`/`drafts`/`trash`/`starred`/`archive`/`all` |
| `wait_for_code` | `allowed_addresses`（外部同步需 `allow_sync`） | 异步轮询等待 OTP 验证码或验证链接（单次上限 `45s`，通过 `resume_since` 续查；**不返回正文**；仅从可见 DOM 提取 `auth_links`） |
| `read_mail` | `allowed_addresses` | 纯只读获取单封邮件的清洗可见文本（默认 `max_chars=4000` + `body_offset` 分页、随机 Nonce 不可信边界、MIME-cloak 检测，无 HTML、无 Base64、不改已读状态） |
| `read_attachment` | `allowed_addresses` | 服务端提取 PDF/TXT/CSV/JSON/HTML 附件纯文本（`<=10 MB`、`<=10` 页 PDF、分页 + 不可信边界，不内联 Base64） |
| `triage_mails` | `allow_triage` | 批量整理 1–50 封邮件（已读、星标、标签、AI 摘要/分类、移入 `inbox`/`archive`/`trash`；**禁止永久删除**） |
| `create_draft` | `allow_triage` | 零 SMTP 外发，直接保存草稿至 `drafts` 文件夹并返回 `review_url`，由用户在 Web 端草稿箱审阅并点击 **编辑并发送** |
| `send_mail` | 仅 Gemini OAuth 直发授权 | 提交一封纯文本邮件。请在 Gemini 逐封确认，详见上方说明。 |

API Key 连接的 MCP 工具仍仅能创建待审草稿。脚本直发使用独立的 REST 权限 `allow_send` 和 `POST /api/agent/send`。

### 1.3 配套 Agent Skill (`skills/prism-mail/`)

仓库内置符合 `agentskills.io` 开放标准的 [`skills/prism-mail/`](./skills/prism-mail/)，包含：
- [`SKILL.md`](./skills/prism-mail/SKILL.md)：OTP 验证码捕获（45s 续查循环与别名规范）、每日收件箱分诊与发票提取、草稿审阅闭环与防注入安全守则。
- [`references/client-configs.md`](./skills/prism-mail/references/client-configs.md)：Claude Code、Cursor、Antigravity、Cherry Studio、Dify、n8n、OpenClaw / Hermes、Claude Desktop (`mcp-remote`) 接入模板。
- [`references/troubleshooting.md`](./skills/prism-mail/references/troubleshooting.md)：策略拒绝、外部 IMAP 同步错误与超时排查手册。

---

## 2. 细粒度权限策略 (`agent_policy`)

所有 MCP 工具与 `/api/agent/*` 接口统一受控于 `/account` 页面的 **「AI Agent 权限策略」**（5 项独立配置）：

| 策略字段 | 默认值 | 控制范围 |
| :--- | :---: | :--- |
| `allow_triage` | `true` | `triage_mails`、`create_draft`、`mark_read=true`、`POST /api/agent/mails/{id}/summary`、`POST /api/agent/triage`、`POST /api/agent/drafts` |
| `allow_provision` | `false` | `create_mailbox`、`POST /api/agent/mailboxes` |
| `allow_sync` | `true` | 外部 IMAP 实时同步（`sync_external=true`、`wait_for_code` 实时拉取、`POST /api/external-mailboxes/{id}/sync`） |
| `allow_send` | `false` | REST 直接外发 SMTP（`POST /api/agent/send`、`POST /api/agent/reply`；**谨慎开启**） |
| `allowed_addresses` | `[]`（不限） | 允许访问的邮箱地址白名单（逗号/换行分隔；对所有 MCP 工具与 REST 端点生效） |

> **安全变更提示**：外部邮箱绑定接口 `POST /api/external-mailboxes` 已收紧为 **仅限管理员 Web 会话调用**（不再对 API Key 放行）；仅外部邮箱同步触发接口 `POST /api/external-mailboxes/{mailbox_id}/sync` 继续支持 API Key（受 `allow_sync` 控制）。

---

## 3. REST API 参考（自动化脚本 / Webhook / Cron）

REST 接口位于 `/api/agent/*`，支持 `Authorization: Bearer <API_KEY>`（或 `X-API-Key: <API_KEY>`）鉴权。

### 3.1 新增：保存草稿 (`POST /api/agent/drafts`) 与批量分诊 (`POST /api/agent/triage`)

与 MCP `create_draft` / `triage_mails` 共享同一后端服务与策略校验（均受 `allow_triage` 与 `allowed_addresses` 控制）：

```bash
# 保存邮件草稿（零 SMTP 外发，保存到草稿箱供 Web 端审阅发送）
curl -s -X POST "https://mail.example.com/api/agent/drafts" \
  -H "Authorization: Bearer <API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "from_address": "admin@example.com",
    "to": "partner@example.org",
    "subject": "Re: Project Sync",
    "text": "Thanks for the update. We can confirm Thursday 15:00.",
    "reply_to_mail_id": 90
  }'

# 批量整理邮件（已读 / 星标 / 归档 / 软删至废纸篓 / 写入标签与摘要）
curl -s -X POST "https://mail.example.com/api/agent/triage" \
  -H "Authorization: Bearer <API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "mail_ids": [90, 91],
    "is_read": true,
    "folder": "archive",
    "tags": ["invoice", "2026-q4"],
    "category": "账单发票",
    "summary": "十月云服务账单已归档"
  }'
```

### 3.2 一键获取最新验证码 / 最新邮件 (`GET /api/agent/code` & `GET /api/agent/mails/latest`)

- `GET /api/agent/code`：默认检索最近 `30` 分钟内（基于服务端 `received_at`）包含数字验证码 **或** 高置信度可见验证链接的邮件，跳过普通通知邮件。
- `GET /api/agent/mails/latest`：返回符合过滤条件的最新一封匹配邮件。

```bash
# 获取指定邮箱最新验证码或验证链接
curl -s -H "Authorization: Bearer <API_KEY>" \
  "https://mail.example.com/api/agent/code?address=verify@example.com"

# 仅获取最近 15 分钟内未读验证码并标记已读（mark_read=true 需 allow_triage=true）
curl -s -H "Authorization: Bearer <API_KEY>" \
  "https://mail.example.com/api/agent/code?address=verify@example.com&unread_only=true&within_minutes=15&mark_read=true"
```

返回示例：
```json
{
  "found": true,
  "verification_code": "198664",
  "verification_codes": ["198664"],
  "links": ["https://auth.example.org/..."],
  "mail": {
    "id": 90,
    "mailbox_address": "verify@example.com",
    "sender": "Service <noreply@example.org>",
    "subject": "你的登录验证码为 198664",
    "body_text": "...",
    "created_at": "2026-11-04T07:57:08Z"
  }
}
```

### 3.3 多条件检索邮件 (`GET /api/agent/mails`)

```bash
# 查询最近 24 小时所有未读邮件（建议先设 include_body=false 减少载荷）
curl -s -H "Authorization: Bearer <API_KEY>" \
  "https://mail.example.com/api/agent/mails?unread_only=true&since=24h&include_body=false&limit=20"

# 按邮箱地址与关键字检索
curl -s -H "Authorization: Bearer <API_KEY>" \
  "https://mail.example.com/api/agent/mails?address=admin@example.com&search=invoice"
```

常用参数：`address`、`mailbox_id`、`domain`、`folder`（`inbox` | `sent` | `drafts` | `trash` | `all`）、`unread_only`、`since`（`15m` / `2h` / `7d` 或 ISO 时间戳）、`sender`、`subject`、`search`、`include_body`（默认 `true`）、`include_html`（默认 `false`）、`mark_read`（默认 `false`，需 `allow_triage`）、`limit`（1..200）、`offset`。

### 3.4 单封读取与 AI 摘要写回 (`GET /api/agent/mails/{mail_id}` & `POST /api/agent/mails/{mail_id}/summary`)

```bash
# 读取单封邮件（无痕读取，建议传 include_html=false）
curl -s -H "Authorization: Bearer <API_KEY>" \
  "https://mail.example.com/api/agent/mails/90?include_html=false"

# 写回 AI 总结与标签（需 allow_triage=true）
curl -s -X POST "https://mail.example.com/api/agent/mails/90/summary" \
  -H "Authorization: Bearer <API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "category": "安全验证码",
    "summary": "登录验证码 198664",
    "action_items": ["使用验证码 198664 完成登录"],
    "tags": ["验证码"]
  }'
```

### 3.5 附件提取与下载 (`GET /api/agent/mails/{mail_id}/attachments`)

```bash
# 1) 提取 PDF / TXT / CSV / JSON / HTML 附件纯文本
curl -s "https://mail.example.com/api/agent/mails/90/attachments?extract_text=true" \
  -H "Authorization: Bearer <API_KEY>"

# 2) 按索引 (0, 1, ...) 流式下载原始二进制附件
curl -sL -OJ "https://mail.example.com/api/agent/mails/90/attachments/0" \
  -H "Authorization: Bearer <API_KEY>"
```

### 3.6 枚举与开通邮箱 (`GET /api/agent/mailboxes` & `POST /api/agent/mailboxes`)

```bash
# 列出所有允许访问的邮箱及未读数
curl -s -H "Authorization: Bearer <API_KEY>" \
  "https://mail.example.com/api/agent/mailboxes"

# 一键开通自有域名新邮箱（需 allow_provision=true）
curl -s -X POST "https://mail.example.com/api/agent/mailboxes" \
  -H "Authorization: Bearer <API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "address": "bot-01@example.com",
    "name": "Agent 自动化节点 01",
    "role": "bot"
  }'
```

### 3.7 脚本直发与回复 (`POST /api/agent/send` & `POST /api/agent/reply`)

> 默认禁用（`allow_send=false`），仅建议在受信任的自动化脚本中显式开启；调用 `POST /api/agent/send` 时建议始终传 `"auto_create_mailbox": false`，避免地址拼写错误误开新邮箱。

```bash
# 直接发信（需 allow_send=true）
curl -s -X POST "https://mail.example.com/api/agent/send" \
  -H "Authorization: Bearer <API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "from_address": "agent@example.com",
    "to": "user@example.org",
    "subject": "Task Completed",
    "text": "Here is the automated report...",
    "auto_create_mailbox": false
  }'

# 回复指定邮件（需 allow_send=true）
curl -s -X POST "https://mail.example.com/api/agent/reply" \
  -H "Authorization: Bearer <API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "mail_id": 90,
    "text": "Received and confirmed."
  }'
```

### 3.8 外部邮箱同步 (`POST /api/external-mailboxes/{mailbox_id}/sync`)

第三方外部邮箱（Gmail / QQ / 163 / iCloud / 自定义 IMAP+SMTP）请在 Web 工作台管理端绑定；绑定后，所有 MCP 工具与 `/api/agent/*` 接口透明收发，亦可通过 API 触发单箱同步（需 `allow_sync=true`）：

```bash
curl -s -X POST "https://mail.example.com/api/external-mailboxes/12/sync" \
  -H "Authorization: Bearer <API_KEY>"
```

### 3.9 发件身份通道（`GET /api/identities` · `POST /api/identities`）

发件身份 = 发件地址 + 通道类型 + 凭据引用。通道分三级：

| `channel_type` | 来源 | 状态 |
|---|---|---|
| `smtp` | 由现有邮箱派生（外部邮箱天然对应一个 smtp 身份；本地邮箱经本地 Postfix），身份 ID 形如 `smtp:mailbox:12` | 可用，行为与原邮箱发信一致 |
| `oauth2_graph` | Outlook / Microsoft 365 第三方身份，落 `send_identities` 表，ID 形如 `oauth2:3` | **占位，未实现** |
| `oauth2_gmail` | Gmail API 第三方身份，同上 | **占位，未实现** |

- `GET /api/identities`（仅登录会话，API Key 不可访问）：列全部身份的地址、通道、`available` 与不可用原因；永不返回密码/token。
- `POST /api/identities`（仅登录会话）：只创建 oauth2 身份占位元数据（`address`、`channel_type`，可选 `display_name`/`provider`/`oauth_client_id`/`oauth_tenant`/`scopes`），不接受令牌；令牌将来由 OAuth2 授权流程写入，落库为 Fernet 加密。
- 按身份发信：Web `POST /api/mails` 与 Agent `POST /api/agent/send` 均可传 `identity_id`（与 `mailbox_id`/`from_address` 二选一；Agent 仍受 `allow_send` 与地址白名单约束）。以 oauth2 身份发信返回 **501「OAuth2 通道尚未实现」**，不会降级到其他身份发出；`from_address` 只有 oauth2 身份、没有邮箱时同样 501，不会自动开通本地邮箱。MCP `send_mail` 对此类地址明确报通道未实现。
