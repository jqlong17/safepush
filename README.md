<p align="center">
  <img src="./assets/safepush-banner.jpg" alt="safepush — Zero-Config Global Git Pre-Push Guard" width="100%" />
</p>

# safepush

<p align="center">
  <strong>简体中文</strong> | <a href="./README.en.md">English</a>
</p>

> **`safepush` —— 面向 GitHub 发布与 AI 编程时代的「零配置全局隐私与密钥安检门禁」（Zero-Config Global Git Pre-Push Guard for Secrets, Personal Privacy & AI Leaks）**。  
> **全电脑只需执行一次 `safepush init --global`**。从此任何已有仓库、未来刚 `git init` 的新仓库、甚至 AI Agent 在后台自建的新仓库，在 `git push` 离开本机前都会自动触发毫秒级三层全身安检：同时拦住 **45 种密钥私钥 + 个人真实 IP / 本机路径 / 私人域名 / 私人邮箱 + 误提 `.env`/`.p8` 与照片 GPS EXIF 定位**。

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Made%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-brightgreen.svg)](https://github.com/jqlong17/safepush/releases)
[![Zero-C](https://img.shields.io/badge/Dependencies-Pure%20Rust%20Zero%20C-10b981.svg)](Cargo.toml)

---

## 为什么做 `safepush`？

在 AI Coding（Antigravity / Claude Code / Codex / Cursor）高频写代码、高频建仓开源的时代，传统单仓扫描工具（`gitleaks`、`husky`、`pre-commit`）存在两个致命盲区：

1. **新仓库第一次 `git push` 永远裸奔**：传统工具必须逐个仓库手动安装配置。只要你（或后台自动干活的 AI Agent）刚 `git init` 一个新项目、忘了装 hook 就推 GitHub，包含明文 Token 或真实 IP 的首条 Commit 就已经永久进了公网历史。
2. **只认商业 API Key，根本不管个人隐私与图片定位**：`gitleaks` 能认出 AWS Key，但拦不住你代码注释和文档里漏掉的**本机用户名绝对路径（`/Users/alice`）、家里真实公网/内网 IP、私人域名、真实私人 Commit 邮箱、AI 顺手 `git add .` 进去的 `.env`/`.p8`/宣传海报，以及手机截图里的 JPEG EXIF GPS 经纬度**。

`safepush` 用一个**纯 Rust 零 C 依赖的单文件二进制**彻底封死这些漏洞：

- **全电脑一次挂载，永不遗漏**：借助 Git 原生全局 `core.hooksPath`（指向 `~/.config/safepush/hooks`），一次 `safepush init --global` 覆盖全机所有老仓库、新仓库与 AI 自建仓库。**自动链式调用**你原有的全局 `hooksPath` 以及单仓 `.git/hooks/pre-push`，绝不破坏已有工作流。
- **新仓库首推全历史深扫**：精准识别 `pre-push` 标准输入里 `<remote_sha>` 为全 `0`（新仓库或新分支首次推远端）的场景，**自动从第 1 条 Commit 扫到最新 HEAD + 全部追踪文件 + 全部提交者邮箱**——哪怕第 1 条 Commit 误提交了密钥、第 2 条删掉了文件，也照样当场揪出阻断！常规增量推送只扫 `<remote_sha>..<local_sha>`，毫秒级无感放行。
- **三层纯 Rust 扫描引擎 + 原生 JPEG EXIF GPS 抹除**：无需 OpenSSL、libgit2 或任何 C 图像库，手写轻量 JPEG `APP1` Exif TIFF IFD 解析器直查 GPS Tag `0x8825`，配套 `safepush strip-exif` 无损一键清除图片 EXIF 隐私元数据。
- **AI-Native `--json` + 自愈式阻断提示**：所有查询、扫描与规则命令均支持 `--json`；拦截时自动对命中片段做脱敏打码（绝不把原样密钥回显进终端/AI 日志），并直接给出 `allkey set <KEY_NAME>` 迁移与修复步骤，宿主 AI 一眼就能看懂自愈。

---

## 三层纯 Rust 极速安检引擎

| 层级 | 防护范围 | 核心机制与智能防误报 |
| --- | --- | --- |
| **Layer 1**<br>45 种密钥与私钥 | GitHub (`ghp_`/`gho_`/`github_pat_`)、Cloudflare (`cfut_`)、OpenAI/Anthropic (`sk-`/`sk-ant-api03-`)、Gemini (`AIza`)、AWS (`AKIA`)、Resend (`re_`)、NPM、PyPI、Telegram/飞书/企微/Slack/Discord、Tailscale、代理订阅链接、PEM/SSH/PGP/`AGE-SECRET-KEY-` 私钥、带密码数据库 URI、WireGuard `PrivateKey =` | 智能跳过 `FAKE_` / `EXAMPLE_` / `YOUR_` / `PLACEHOLDER` 占位符、低熵重复字符、本地示例库密码，支持行内 `# safepush:ignore` 与仓库级 `.safepushignore` |
| **Layer 2**<br>本机个人隐私指纹 | 本机系统用户名路径（`/Users/<name>`、`/home/<name>`、`C:\Users\<name>`）、本机网卡真实局域网/VPN/公网 IP、自定义私人域名、自定义敏感词、个人邮箱（含 **Git Commit Author/Committer 历史邮箱**） | 离线存储于 `~/.config/safepush/profile.json`（严格 `0600` 权限，永不入库）；自动放行 `example.com`、`users.noreply.github.com` 及 RFC 文档网段（`192.168.10.x`、`203.0.113.x`、`2001:db8::/32`） |
| **Layer 3**<br>AI 误提文件 & EXIF GPS | 拦截 `.env` / `.env.*`（自动放行 `.env.example` / `.env.sample` / `.env.template`）、`*.pem`、`*.p8`、`*.key`、`id_ed25519`、`id_rsa`、`.git-credentials`、`*-poster-3x4*` 与自定义 `deny-file`；纯 Rust 检测 JPEG `APP1` Exif GPS Tag `0x8825` | 配套 `safepush strip-exif <file...>` 仅摘除 `APP1`（Exif/XMP）、`APP13`（IPTC）与 `COM` 注释段，**零重编码、零画质损耗**，完整保留像素数据与 ICC 色彩配置 |

---

## 快速安装

### 方式一：下载预编译单文件（推荐）

前往 [GitHub Releases](https://github.com/jqlong17/safepush/releases) 下载对应平台单文件（纯 Rust，零运行依赖）：

- **Linux x86_64**：`safepush-linux-x86_64.tar.gz`
- **macOS Apple Silicon (ARM64)**：`safepush-macos-arm64.tar.gz`
- **Windows x86_64**：`safepush-windows-x86_64.zip`

```bash
# Linux / macOS 示例
tar -xzf safepush-macos-arm64.tar.gz
sudo mv safepush-macos-arm64 /usr/local/bin/safepush
safepush --version
```

### 方式二：源码编译

```bash
git clone https://github.com/jqlong17/safepush.git
cd safepush
cargo build --release --locked
sudo cp target/release/safepush /usr/local/bin/safepush
```

---

## 30 秒上手

```bash
# 1. 全电脑一次初始化：挂载全局 Git 钩子 + 自动嗅探本机隐私指纹（离线存 0600 profile.json）
#    同时可选一键把 Git 邮箱切为 GitHub noreply 隐私邮箱，并追加私人域名/敏感词
safepush init --global \
  --add-domain home.private.example \
  --add-word InternalCodename \
  --noreply your-github-id

# 2. 查看全局门禁、隐私指纹条数与 allkey 联动状态
safepush status
safepush status --json

# 3. 随时追加更多隐私规则或禁止入库的文件 glob
safepush rule add-domain nas.private.example
safepush rule add-ip 198.51.100.42
safepush rule deny-file "*.secret.yaml"
safepush rule list --json

# 4. 手动体检当前仓库（暂存区 / 完整历史 / 指定 Commit 区间 / 任意目录）
safepush scan --staged --json
safepush scan --history --json
safepush scan --range origin/main..HEAD --json
safepush scan --path ./docs --json

# 5. 一键无损抹除图片 EXIF / GPS 定位元数据
safepush strip-exif ./screenshots/demo.jpg --json

# 6. 如需停用，无损恢复你原本的 Git core.hooksPath
safepush uninstall --global
```

当 `git push` 命中暗雷时，终端与 AI 会直接看到类似下面的清晰阻断报告：

```text
[safepush] BLOCKED pre-push — 2 issue(s) detected (4 ms)
========================================================================
1. [L1][CRITICAL] GitHub Personal Access Token (Classic) (secret.github_pat_classic)
   Location : a1b2c3d4 @ scripts/deploy.sh:12
   Match    : ghp_9x****...****U4vW
   Fix      : Move secret into `allkey` (`allkey set GITHUB_TOKEN`), remove plaintext from code/history, and inject via `allkey run`.
2. [L3][HIGH] JPEG Image Contains GPS EXIF Location Metadata (file.jpeg_exif_gps)
   Location : a1b2c3d4 @ docs/setup-photo.jpg
   Match    : JPEG EXIF GPS Tag 0x8825 (latitude/longitude coordinates present)
   Fix      : Strip EXIF metadata losslessly: `safepush strip-exif docs/setup-photo.jpg`, then re-stage/amend.
------------------------------------------------------------------------
Recommended zero-plaintext workflow with `allkey` (https://github.com/jqlong17/allkey):
  1) Store secret encrypted : allkey set GITHUB_TOKEN
  2) Run without plaintext  : allkey run -- <your-command>
  3) Clean Git history      : remove the secret from file/commit, amend or interactive rebase, then push again.
========================================================================
```

---

## 完整子命令一览（全部支持 `--json`）

| 命令 | 说明 |
| --- | --- |
| `safepush init [--global \| --repo] [--add-domain <d>...] [--add-word <w>...] [--noreply <user>] [--json]` | 安装全局（默认）或单仓 `pre-push`/`pre-commit` 钩子（自动链式兼容旧钩子），离线嗅探本机用户名路径、真实网卡 IP 与个人邮箱写入 `0600` `profile.json` |
| `safepush rule add-domain <domain> [--json]` | 追加禁止泄露的私人域名 |
| `safepush rule add-ip <ip> [--json]` | 追加禁止泄露的真实公网 / VPN IP |
| `safepush rule add-word <word> [--json]` | 追加自定义敏感词 |
| `safepush rule add-email <email> [--json]` | 追加禁止泄露的私人邮箱 |
| `safepush rule deny-file <glob> [--json]` | 追加禁止提交的文件路径 glob 规则 |
| `safepush rule rm <domain\|ip\|word\|email\|deny-file> <value> [--json]` | 移除指定隐私规则 |
| `safepush rule list [--json]` | 查看内置密钥规则数及本机已加载的全部隐私指纹规则 |
| `safepush scan [--staged \| --history \| --range <A..B> \| --path <dir>] [--json]` | 手动触发三层扫描（0 告警返回退出码 `0`，有告警返回 `1`） |
| `safepush strip-exif <file...> [--json]` | 纯 Rust 无损抹除 JPEG 中的 EXIF / GPS / XMP / IPTC / COM 元数据 |
| `safepush hook pre-push` / `safepush hook pre-commit` | Git 钩子内部入口（新仓全 `0` `remote_sha` 自动全历史深扫，通过后原样透传 stdin 链式调用旧钩子） |
| `safepush status [--json]` | 查看全局门禁状态、已加载隐私指纹条数、当前仓库邮箱状态与 `allkey` 联动状态 |
| `safepush uninstall [--global \| --repo] [--purge] [--json]` | 移除 `safepush` 钩子并无损恢复原有 `core.hooksPath`（加 `--purge` 同时清理 `profile.json`） |

---

## 黄金搭档：与 `allkey` 联动实现零明文开发

在 AI 时代做独立开发和开源项目，单靠“记得小心”迟早会翻车，最稳妥的做法是把**密钥收纳、多机协作、出站安检**串成一条闭环：

1. **[`allkey`](https://github.com/jqlong17/allkey) —— 管好进门与日常使用（零明文密钥盒）**  
   用官方标准 `age` 单文件加密纳管全部 API Token、SSH/WireGuard/Apple `.p8` 私钥。平时用 `allkey run --preset cloudflare -- <cmd>` 让 AI 盲用密钥且实时打码输出，从源头上消灭硬盘里四处散落的 `.env` 明文文件。
2. **[`safepush`](https://github.com/jqlong17/safepush) —— 把守 GitHub 出站大门（全局零配置安检门）**  
   全电脑一次 `safepush init --global` 兜底。哪怕某次手滑、或 AI Agent 临时生成测试脚本/新建仓库直接 `git push`，`safepush` 也会在代码离开本机前的最后一毫秒硬性拦截，并直接指引你用 `allkey set <KEY_NAME>` 迁入加密盲盒再洗净重推。
3. **[`bot2bot`](https://github.com/jqlong17/bot2bot) —— 多机 AI CLI 自动组队干活（标准 A2A 协作）**  
   当你把开发任务跨 Mac、Linux 家庭服务器和 Windows 节点派给多个 AI Agent（Antigravity / Claude Code / Codex）协同编码、建仓、提 PR 时，每台节点装上 `allkey` + `safepush`，就能放心放权给 AI 自治交付，既不泄露明文密钥，也不怕 AI 把本机路径或内网 IP 推上公网。

---

## 安全架构与诚实边界（Threat Model）

我们相信真正可靠的安全工具必须**如实说明它防什么、不防什么**。

### 1. `safepush` 保护什么
- **防新仓裸奔与首条历史残留**：通过全局 `core.hooksPath` 覆盖所有新旧仓库，并在新仓首推（`remote_sha == 0000...`）时扫描从第 1 条 Commit 到 HEAD 的全量历史，彻底拦截“先误提交、后删除但历史还在”的泄露。
- **防密钥、个人隐私与图片 GPS 同时外泄**：在纯本地离线环境下（**零联网、零遥测**）拦截 45 类主流密钥、本机路径/IP/私人域名/私人邮箱、危险文件以及 JPEG GPS EXIF 坐标。
- **防二次日志回显泄露**：终端与 `--json` 报告中的命中片段全部经过自动打码（如 `ghp_9x****...****U4vW`），不会把完整明文重新打印进聊天上下文。

### 2. `safepush` 不防什么（诚实边界）
- **不防显式 `--no-verify` 绕过或非 Git 上传渠道**：Git 原生允许用户手动执行 `git push --no-verify` 跳过客户端钩子；同时 `safepush` 只守住本地 Git 提交流程，无法拦截通过浏览器手动拖拽上传的文件。
- **不防已加密、强变形编码或无特征随机密码**：对于不具备已知前缀特征、也未在 `profile.json` 中登记的任意自定义短字符串（或经过 Base64/自定义编码混淆的文本），正则引擎无法 100% 识别；建议将个人高频敏感词通过 `safepush rule add-word` 主动纳入指纹库，并把密钥统一收进 `allkey`。
- **不替代密钥吊销**：若某个真实密钥在安装 `safepush` 之前已经推送过公开 GitHub 仓库，请务必先去对应平台立即吊销并轮换密钥，再用 `git filter-repo` 清理历史。

---

## License

MIT © 2026 jqlong17
