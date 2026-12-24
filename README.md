<div align="center">

<img src="./frontend-editorial/public/favicon.svg" width="64" height="64" alt="PrismMail" />

# PrismMail

自建多域名虚拟邮局工作台、第三方 IMAP/SMTP 聚合客户端与自动化 REST 接口服务。

[![CI](https://github.com/ashvvvvv/prism-mail/actions/workflows/backend-tests.yml/badge.svg)](https://github.com/ashvvvvv/prism-mail/actions/workflows/backend-tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/fastapi-0.100%2B-009688)](https://fastapi.tiangolo.com/)
[![Vue](https://img.shields.io/badge/vue-3.5-4FC08D)](https://vuejs.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-171614)](./LICENSE)

[简介](#简介) · [界面预览](#界面预览) · [功能特性](#功能特性) · [快速开始](#快速开始) · [配置说明](#配置说明) · [Agent API](#agent-api) · [开发与测试](#开发与测试)

</div>

<p align="center">
  <img src="./docs/images/hero-banner.png" width="100%" alt="PrismMail Workstation Overview" />
</p>

## 简介

PrismMail 是一套面向个人与小团队的轻量级邮件管理系统，后端基于 FastAPI 与 SQLite（WAL 模式）构建，单进程常驻内存约 60 MB。

项目主要解决两类场景：
1. **自有域名邮局管理与外部信箱聚合**：在已部署 Postfix 与 Dovecot 的 Linux 主机上管理多个自定义域名及虚拟邮箱，同时通过标准 IMAP/SMTP 协议接入 Gmail、QQ 邮箱、网易 163/126、iCloud 等第三方账户，在同一工作台内集中收发与归类。
2. **程序化邮件读取与验证码提取**：为自动化脚本、MCP 服务及各类 AI Agent 提供结构化 HTTP 接口（`/api/agent/*`），支持按邮箱检索邮件、提取一次性验证码（OTP）或登录验证链接（Magic Link）、解析 PDF/文本附件以及发送回执。

## 界面预览

系统内置三套独立前端与对应登录页，每套主题均支持浅色（日间）、深色（夜间）与跟随系统模式，桌面端支持三栏宽度自由拖拽调节，移动端自动切换为抽屉导航与单栏阅读视图。可在设置面板或 `/ui` 路由下实时切换。

### Editorial（`/editorial/`）

| 日间模式（Paper） | 夜间模式（Espresso） |
| :---: | :---: |
| ![Editorial Light](./docs/images/editorial-light.png) | ![Editorial Dark](./docs/images/editorial-dark.png) |

### Cupertino（`/apple/`）

| 日间模式（Light） | 夜间模式（Dark） |
| :---: | :---: |
| ![Cupertino Light](./docs/images/cupertino-light.png) | ![Cupertino Dark](./docs/images/cupertino-dark.png) |

### Obsidian（`/v2/`）

| 日间模式（Porcelain） | 夜间模式（Obsidian） |
| :---: | :---: |
| ![Obsidian Light](./docs/images/obsidian-light.png) | ![Obsidian Dark](./docs/images/obsidian-dark.png) |

### 域名解析与外部邮箱接入

| 自有域名 DNS 记录生成（MX / SPF / DKIM / DMARC） | 第三方 IMAP / SMTP 账户接入 |
| :---: | :---: |
| ![Domain DNS Records](./docs/images/feature-dns.png) | ![External Mailbox Bridge](./docs/images/feature-external.png) |

## 功能特性

### 邮局与收发管理
- **多域名与虚拟邮箱编排**：支持添加多个自有域名，自动生成 `MX`、`SPF`、`DKIM`、`DMARC` 解析记录；开通新域名时自动配置 `postmaster@`、`abuse@`、`root@` 转发至 `admin@` 标准虚拟别名，创建或删除邮箱时同步更新 SQLite、Maildir 目录、Postfix `vmailbox` / `virtual` 与 Dovecot `users` 映射，底层失败时自动回滚。
- **第三方 IMAP / SMTP 桥接**：内置常见邮箱服务商主机与端口预设，支持连接测试、手动触发同步与直接作为发件人发信。
- **双通道外部同步策略**：同步外部 IMAP 邮箱时采用「最新缺失 UID 优先拉取 + 独立游标回填历史邮件」策略，避免存量邮件较多时阻塞新收信件。
- **多标签分组矩阵**：单个邮箱可关联多个业务分组标签，支持桌面端分组拖拽排序、跨组移动或共存、VIP 标记以及按分组/域名双视图切换。

### Agent 与自动化接口
- **验证码与验证链接识别**（`GET /api/agent/code`）：默认检索最近 30 分钟（服务端真实收信时间 `received_at`）内的匹配邮件，同时识别 4–8 位验证码与高置信度验证链接，忽略超期邮件与伪造的未来 `Date` 头。
- **定向增量同步**：指定目标邮箱地址轮询时，仅扫描对应本地 Maildir 目录或目标外部邮箱，避免全量目录遍历开销。
- **正文清洗与附件提取**：自动将 HTML 邮件清洗为纯文本，支持在线提取 PDF、TXT、CSV、JSON、HTML 附件文本内容，或按索引流式下载原始附件。
- **细粒度调用策略**：支持将 API Key 限制为只读模式、控制是否允许触发外部 IMAP 同步，以及配置允许访问的邮箱地址白名单。

### 安全与存储
- **凭据加密与哈希**：管理员口令使用 `PBKDF2-HMAC-SHA256`（310,000 次迭代）存储；外部邮箱授权码通过 `Fernet` 对称加密后落盘。
- **会话与请求防护**：Web 管理端使用 `HttpOnly`、`SameSite=Lax` 签名 Cookie，登出记录写入独立 SQLite WAL 吊销库；会话写操作校验 `X-Requested-With` 请求头，登录与密钥查看接口包含频率限制。
- **外部连接校验**：IMAP/SMTP 连接前校验目标主机解析 IP，拦截回环、内网、链路本地与云元数据网段，降低 SSRF 与 DNS Rebinding 风险；前端使用 `DOMPurify` 过滤邮件 HTML。

## 系统架构

```mermaid
flowchart LR
    subgraph Sources["邮件来源"]
        LOCAL["Postfix + Dovecot<br/>/var/vmail Maildir"]
        EXT["外部 IMAP / SMTP<br/>Gmail · QQ · 163 · iCloud"]
    end

    subgraph Backend["PrismMail Backend (FastAPI)"]
        SYNC["定向 Maildir 扫描与<br/>IMAP 增量/回填同步"]
        STORE[("SQLite (WAL)<br/>Fernet 凭据存储")]
        AUTH["Web 会话鉴权与<br/>Agent Bearer 策略校验"]
    end

    subgraph Consumers["访问端"]
        WEB["Vue 3 Web 工作台<br/>Editorial / Cupertino / Obsidian"]
        API["自动化脚本 / AI Agent<br/>/api/agent/*"]
    end

    LOCAL <--> SYNC
    EXT <--> SYNC
    SYNC <--> STORE
    STORE <--> AUTH
    AUTH <--> WEB
    AUTH <--> API
```

## 快速开始

### 环境要求

- Python `3.10` 及以上
- Node.js `18` 及以上（用于构建前端静态资源）
- 生产环境自建域名收发需配置 `Postfix` 与 `Dovecot`（仅使用外部邮箱桥接或本地开发调试时可不安装）

### 1. 本地运行（开发与外部邮箱体验）

```bash
git clone https://github.com/ashvvvvv/prism-mail.git
cd prism-mail

# 构建三套前端静态产物
for ui in frontend-editorial frontend-apple frontend-v2; do
  npm --prefix "$ui" install
  npm --prefix "$ui" run build
done

# 创建虚拟环境并安装后端依赖
cd backend
python -m venv .venv
source .venv/bin/activate   # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 启动服务（免本地 /var/vmail 模式）
export PRISM_INIT_PASSWORD="ChangeMe_AtLeast10Chars"
export PRISM_DEV_ALLOW_NO_VMAIL="1"
export PRISM_DEV_ALLOW_LOCAL_SAVE="1"
uvicorn main:app --host 127.0.0.1 --port 8000
```

启动后访问 `http://127.0.0.1:8000`，使用用户名 `admin` 与 `PRISM_INIT_PASSWORD` 登录。若未指定 `PRISM_INIT_PASSWORD`，首次启动会自动生成初始密码并写入 `backend/.initial_admin_credentials`（权限 `0600`）。

### 2. Linux 生产环境部署

1. 将仓库部署至 `/opt/prism-mail`，按上述步骤构建前端并安装 `backend/.venv` 依赖。
2. 参考根目录 [.env.example](./.env.example) 配置环境变量，确保运行用户对 `/var/vmail`、`/etc/postfix/vmailbox`、`/etc/postfix/virtual` 与 `/etc/dovecot/users` 具备读写权限。
3. 配置 `systemd` 服务单元管理 `uvicorn main:app --host 127.0.0.1 --port 8000`。
4. 使用 Caddy 或 Nginx 配置 HTTPS 反向代理至 `127.0.0.1:8000`，并在 `PRISM_TRUSTED_PROXIES` 中填入反代地址。
5. **出站送达率建议（Postfix + Rspamd）**：配置公网 IP 反向解析（PTR/rDNS）与 `myhostname` 一致，启用 Rspamd DKIM 签名（`sign_local = true`），并在 Postfix 中开启出站证书校验与本机环回 `Received` 头清理：
   ```bash
   postconf -e "smtp_tls_security_level = may"
   postconf -e "smtp_tls_CAfile = /etc/ssl/certs/ca-certificates.crt"
   echo '/^Received:\s+from\s+.*\(localhost\s+\[127\.0\.0\.1\]\)/ IGNORE' > /etc/postfix/smtp_header_checks
   postconf -e "smtp_header_checks = regexp:/etc/postfix/smtp_header_checks"
   postfix reload
   ```

## 配置说明

可通过环境变量配置运行参数（参考 [.env.example](./.env.example)）：

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `PRISM_INIT_PASSWORD` | 随机生成 | 首次初始化数据库时设置的 `admin` 初始密码 |
| `PRISM_ADMIN_EMAIL` | `admin@example.com` | 管理员默认显示邮箱 |
| `PRISM_DATA_DIR` | `backend/` | SQLite 数据库、`.master_key` 及会话吊销库目录 |
| `PRISM_DATABASE_URL` | `sqlite:///<DATA_DIR>/prism_mail.db` | SQLAlchemy 数据库连接串 |
| `PRISM_MASTER_KEY` | 自动生成并持久化 | 加密外部邮箱凭据的主密钥种子 |
| `PRISM_VMAIL_DIR` | `/var/vmail` | 本地虚拟邮箱 Maildir 根目录 |
| `PRISM_POSTFIX_VMAILBOX` | `/etc/postfix/vmailbox` | Postfix 虚拟邮箱表文件路径 |
| `PRISM_POSTFIX_VIRTUAL` | `/etc/postfix/virtual` | Postfix 虚拟别名表文件路径（自动维护 `postmaster@` / `abuse@` 转发） |
| `PRISM_DOVECOT_USERS` | `/etc/dovecot/users` | Dovecot 用户文件路径 |
| `PRISM_TRUSTED_PROXIES` | `127.0.0.1,::1` | 受信任反向代理 IP 列表（逗号分隔） |
| `PRISM_ALLOWED_MAIL_PORTS` | `143,993,465,587,2525` | 允许连接的外部 IMAP/SMTP 端口列表 |
| `PRISM_DEV_ALLOW_NO_VMAIL` | `0` | 设为 `1` 时允许在无 `/var/vmail` 环境下创建记录 |
| `PRISM_PUSH_TELEGRAM_BOT_TOKEN` / `PRISM_PUSH_TELEGRAM_CHAT_ID` | 空（关） | Telegram 推送，两者都配才启用；`PRISM_PUSH_TELEGRAM_API_BASE` 可改自建 Bot API 地址 |
| `PRISM_PUSH_NTFY_TOPIC` | 空（关） | ntfy 推送 topic（按密钥保管）；`PRISM_PUSH_NTFY_SERVER` 默认 `https://ntfy.sh`，`PRISM_PUSH_NTFY_TOKEN` 可选 |
| `PRISM_PUSH_BARK_KEY` | 空（关） | Bark 推送 key；`PRISM_PUSH_BARK_SERVER` 默认 `https://api.day.app` |
| `PRISM_PUSH_WEBHOOK_URL` | 空（关） | 通用 webhook 推送地址；`PRISM_PUSH_WEBHOOK_HEADERS` 为 JSON 对象字符串 |
| `PRISM_PUSH_ALLOWED_DOMAINS` | 空（全部） | 允许推送的收件人域（逗号分隔，含子域）；验证码邮件绕过此白名单 |
| `PRISM_PUSH_SILENT_DOMAINS` / `PRISM_PUSH_SILENT_TAGS` | 空 | 静默域/标签，绝对否决（含验证码邮件）；垃圾箱标签默认静默 |
| `PRISM_PUSH_FRESH_WINDOW_MINUTES` | `60` | 只推此窗口内的新近邮件，历史回填不推 |
| `PRISM_PUSH_ENABLED` | `1` | 设为 `0` 总关推送（渠道配了也不推） |

新邮件推送走 outbox：与入库同事务写入 `push_outbox` 表，后台 worker 异步分发、失败指数退避重试（`PRISM_PUSH_MAX_ATTEMPTS` 默认 8）。推送内容只含发件人、主题、收件人地址/域与时间，不带正文；验证码邮件只标注「含验证码」。管理员可经 `GET /api/push/status` 查看渠道配置状态与队列计数，`POST /api/push/retry-failed` 重置失败行。完整变量清单见 [.env.example](./.env.example)。

## Agent API

使用 Gemini 网页版等需要 OAuth 的 MCP 客户端时，管理员可启用 [MCP OAuth 授权](./AGENT_API.md#oauth-mcp)。默认仅可列出邮箱、搜索和阅读邮件，无需交出长期 API 密钥。Gemini 直发需管理员单独启用并由用户在连接时明确勾选。逐封确认由 Gemini 提供，邮局收到有效调用后会立即发送。既有授权和 API Key 权限保持不变。

REST 自动化接口使用 `Authorization: Bearer <API_KEY>`（或 `X-API-Key`）鉴权，密钥可在工作台「设置 → API 密钥」或 `/account` 页面查看与轮换。完整参数与返回结构请参阅 [AGENT_API.md](./AGENT_API.md)，运行实例亦提供 `/docs`（OpenAPI）与 `GET /api/agent/spec`。

### 常用端点

| 方法与路径 | 说明 |
| :--- | :--- |
| `GET /api/agent/code` | 按邮箱地址、发件人或时间范围提取最新验证码或验证链接 |
| `GET /api/agent/mails/latest` | 获取符合过滤条件的最新一封邮件 |
| `GET /api/agent/mails` | 多条件检索邮件列表（默认返回清洗后的纯文本正文与提取结果） |
| `GET /api/agent/mails/{id}/attachments` | 获取附件列表，支持 `?extract_text=true` 提取 PDF/文本内容 |
| `GET /api/agent/mails/{id}/attachments/{index}` | 按索引流式下载原始附件文件 |
| `POST /api/agent/mailboxes` | 在指定自有域名下开通新邮箱 |
| `POST /api/agent/send` / `POST /api/agent/reply` | 发送新邮件或回复指定邮件（支持自有域名与已接入外部邮箱） |

### 调用示例

```bash
# 提取指定邮箱最近 15 分钟内的验证码或登录验证链接
curl -s -H "Authorization: Bearer pm_live_xxx" \
  "https://mail.example.com/api/agent/code?address=verify@example.com&within_minutes=15"

# 提取指定邮件内附件的纯文本内容
curl -s -H "Authorization: Bearer pm_live_xxx" \
  "https://mail.example.com/api/agent/mails/128/attachments?extract_text=true"
```

## 目录结构

```text
prism-mail/
├── .github/workflows/        # GitHub Actions 自动化测试工作流
├── backend/
│   ├── main.py               # FastAPI 主入口、Maildir/IMAP 同步与 REST API
│   ├── auth_portal.py        # 登录鉴权、会话吊销与账户设置接口
│   ├── login_themes.py       # 三套主题对应的登录页模板渲染
│   ├── ui_showcase.html      # /ui 主题预览与切换页
│   ├── database.py           # SQLAlchemy 数据模型、加密工具与迁移逻辑
│   └── tests/                # 后端安全、同步与 API 回归测试
├── docs/images/              # 文档预览截图
├── frontend-editorial/       # Editorial（纸墨）前端工程
├── frontend-apple/           # Cupertino（清透）前端工程
├── frontend-v2/              # Obsidian（曜石）前端工程
├── .env.example              # 环境变量配置示例
├── AGENT_API.md              # Agent API 详细参考文档
└── LICENSE                   # MIT 开源许可证
```

## 开发与测试

运行后端回归测试套件：

```bash
pip install -r backend/requirements.txt pytest
python -m pytest backend/tests/ -q
```

单独启动某套前端进行本地开发调试（默认代理后端 `127.0.0.1:8000`）：

```bash
cd frontend-editorial
npm run dev
```

## 许可证

本项目基于 [MIT License](./LICENSE) 开源。
