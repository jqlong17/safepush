<p align="center">
  <img src="./assets/safepush-banner.jpg" alt="safepush — Zero-Config Global Git Pre-Push Guard" width="100%" />
</p>

# safepush

<p align="center">
  <a href="./README.md">简体中文</a> | <strong>English</strong>
</p>

> **`safepush` — Zero-Config Global Git Pre-Push Guard for Secrets, Personal Privacy & AI Leaks.**  
> **Run `safepush init --global` once per machine.** From that moment on, every existing repository, every brand-new `git init` project, and every repo spun up autonomously by AI coding agents passes through a millisecond 3-layer gate before `git push` ever leaves your computer — blocking **45+ secret patterns, personal IPs/paths/domains/emails, accidental `.env`/`.p8` files, and JPEG EXIF GPS coordinates**.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Made%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-brightgreen.svg)](https://github.com/jqlong17/safepush/releases)
[![Zero-C](https://img.shields.io/badge/Dependencies-Pure%20Rust%20Zero%20C-10b981.svg)](Cargo.toml)

---

## Why `safepush`?

In the AI coding era (Antigravity / Claude Code / Codex / Cursor), traditional per-repo secret scanners (`gitleaks`, `husky`, `pre-commit`) leave two wide-open blind spots:

1. **Brand-new repositories push naked on day one**: Per-repo hooks require manual setup in every project. The moment you—or an autonomous AI agent—runs `git init` and pushes to GitHub without remembering to install hooks first, your initial commit is already public forever.
2. **Commercial tokens aren't the only leak**: Traditional scanners ignore your **local OS username paths (`/Users/alice`), real LAN/VPN/public IPs, personal domains, private Git commit author emails, accidentally staged `.env`/`.p8`/promo posters, and GPS coordinates embedded in JPEG EXIF headers**.

`safepush` closes both gaps in a **single zero-C-dependency pure Rust binary**:

- **Install once, protect every repo forever**: Configures Git's native global `core.hooksPath` (`~/.config/safepush/hooks`) and **automatically chain-calls** both your previous global `hooksPath` and each repo's `.git/hooks/pre-push` (preserving full stdin & arguments) so existing workflows never break.
- **First-push full-history deep scan**: When Git `pre-push` reports an all-zero `<remote_sha>` (new repo or first push of a new branch), `safepush` automatically scans **every commit from commit #1 to HEAD + all tracked files + commit author/committer emails** — catching secrets that were committed in commit #1 and "deleted" in commit #2. Incremental pushes scan only `<remote_sha>..<local_sha>` in milliseconds.
- **Pure-Rust JPEG EXIF GPS detector & lossless stripper**: Hand-written JPEG `APP1` Exif TIFF IFD parser inspects GPS tag `0x8825` with zero C imaging libraries, paired with `safepush strip-exif` to wipe EXIF/GPS/XMP/IPTC/COM metadata without re-encoding a single pixel.
- **AI-Native `--json` & self-healing guidance**: Every scan/query/rule subcommand supports `--json`. Blocked pushes print redacted snippets (never echoing raw secrets back into terminal/AI context) along with direct remediation steps and `allkey set <KEY_NAME>` commands.

---

## 3-Layer Pure Rust Scanning Engine

| Layer | Coverage | Smart Precision & Allowlists |
| --- | --- | --- |
| **Layer 1**<br>45+ Secrets & Private Keys | GitHub (`ghp_`/`gho_`/`github_pat_`), Cloudflare (`cfut_`), OpenAI/Anthropic (`sk-`/`sk-ant-api03-`), Gemini (`AIza`), AWS (`AKIA`), Resend (`re_`), NPM, PyPI, Telegram/Feishu/WeCom/Slack/Discord, Tailscale, proxy subscription URLs, PEM/SSH/PGP/`AGE-SECRET-KEY-` keys, DB URIs with passwords, WireGuard `PrivateKey =` | Automatically skips `FAKE_`, `EXAMPLE_`, `YOUR_`, `PLACEHOLDER`, repeated dummy strings, local example DB creds, inline `# safepush:ignore`, and repo `.safepushignore` |
| **Layer 2**<br>Personal Privacy Fingerprints | Local username home paths (`/Users/<name>`, `/home/<name>`, `C:\Users\<name>`), real NIC LAN/VPN/public IPs, custom private domains, custom sensitive words, and personal emails (including **Git Commit Author/Committer emails**) | Stored strictly offline in `~/.config/safepush/profile.json` (`0600` permissions, never committed); allows `example.com`, `users.noreply.github.com`, and RFC doc ranges (`192.168.10.x`, `203.0.113.x`, `2001:db8::/32`) |
| **Layer 3**<br>Dangerous Files & EXIF GPS | Blocks `.env` / `.env.*` (allowing `.env.example`, `.env.sample`, `.env.template`), `*.pem`, `*.p8`, `*.key`, `id_ed25519`, `id_rsa`, `.git-credentials`, `*-poster-3x4*`, and custom `deny-file` globs; detects JPEG EXIF GPS Tag `0x8825` | `safepush strip-exif <file...>` losslessly strips `APP1` (Exif/XMP), `APP13` (IPTC), and `COM` segments while preserving compressed image scan data and ICC color profiles |

---

## Installation

### Prebuilt Single Binaries (Recommended)

Download from [GitHub Releases](https://github.com/jqlong17/safepush/releases) (pure Rust, zero runtime dependencies):
- **Linux x86_64**: `safepush-linux-x86_64.tar.gz`
- **macOS Apple Silicon (ARM64)**: `safepush-macos-arm64.tar.gz`
- **Windows x86_64**: `safepush-windows-x86_64.zip`

```bash
tar -xzf safepush-macos-arm64.tar.gz
sudo mv safepush-macos-arm64 /usr/local/bin/safepush
safepush --version
```

### Build from Source

```bash
git clone https://github.com/jqlong17/safepush.git
cd safepush
cargo build --release --locked
sudo cp target/release/safepush /usr/local/bin/safepush
```

---

## 30-Second Quickstart

```bash
# 1. One-time global setup: install Git hooks + sniff local privacy fingerprints (0600 offline profile)
#    Optionally switch Git user.email to GitHub noreply and register personal domains/keywords
safepush init --global \
  --add-domain home.private.example \
  --add-word InternalCodename \
  --noreply your-github-id

# 2. Inspect global guard status, loaded fingerprint counts, and `allkey` pairing
safepush status --json

# 3. Manage custom privacy & file rules anytime
safepush rule add-domain nas.private.example
safepush rule add-ip 198.51.100.42
safepush rule deny-file "*.secret.yaml"
safepush rule list --json

# 4. Run manual scans (staged changes / full history / revision range / directory)
safepush scan --staged --json
safepush scan --history --json
safepush scan --range origin/main..HEAD --json
safepush scan --path ./docs --json

# 5. Losslessly strip EXIF / GPS location metadata from JPEGs
safepush strip-exif ./screenshots/demo.jpg --json

# 6. Cleanly uninstall and restore your original core.hooksPath
safepush uninstall --global
```

---

## CLI Reference (All Commands Support `--json`)

| Command | Description |
| --- | --- |
| `safepush init [--global \| --repo] [--add-domain <d>...] [--add-word <w>...] [--noreply <user>] [--json]` | Install global (default) or repo-local hooks with automatic legacy-hook chaining; sniff local paths, IPs, and personal Git email into `0600` `profile.json` |
| `safepush rule add-domain \| add-ip \| add-word \| add-email \| deny-file <val> [--json]` | Add custom personal privacy fingerprints or denied file globs |
| `safepush rule rm <kind> <val> [--json]` / `safepush rule list [--json]` | Remove or inspect configured rules |
| `safepush scan [--staged \| --history \| --range <A..B> \| --path <dir>] [--json]` | Run the 3-layer scanner (exit `0` on clean, `1` on findings) |
| `safepush strip-exif <file...> [--json]` | Pure-Rust lossless removal of JPEG EXIF / GPS / XMP / IPTC / COM metadata |
| `safepush hook pre-push` / `safepush hook pre-commit` | Git hook entrypoints (full-history scan on initial all-zero `remote_sha` push; transparent stdin chaining) |
| `safepush status [--json]` | Show global hook state, fingerprint counts, current repo email check, and `allkey` status |
| `safepush uninstall [--global \| --repo] [--purge] [--json]` | Remove hooks and cleanly restore previous `core.hooksPath` |

---

## Golden Pairing: Zero-Plaintext Development with `allkey`

Pair `safepush` with its companion pure-Rust CLIs for a complete, leak-free AI coding workflow:

1. **[`allkey`](https://github.com/jqlong17/allkey) — Encrypted AI-Blind Secret & VPN Vault**  
   Store API tokens, SSH/WireGuard configs, and Apple `.p8` keys inside one standard `age`-encrypted vault, and inject them in memory via `allkey run -- <cmd>` with real-time `[REDACTED:<NAME>]` stdout/stderr filtering — eliminating scattered `.env` files at the source.
2. **[`safepush`](https://github.com/jqlong17/safepush) — Zero-Config Global GitHub Gatekeeper**  
   Guards every repo on your machine automatically. Whenever a secret, private IP, local path, or GPS-tagged photo tries to leave via `git push`, `safepush` blocks it in milliseconds and points straight to `allkey set <KEY_NAME>` for safe migration.
3. **[`bot2bot`](https://github.com/jqlong17/bot2bot) — Multi-Machine AI CLI Teaming (Standard A2A)**  
   When delegating tasks across Mac, Linux HomeLab, and Windows agents (Antigravity / Claude Code / Codex), installing `allkey` + `safepush` on every node lets agents build, test, and open PRs autonomously without leaking credentials or personal network footprints.

---

## Security Architecture & Honest Threat Model

### What `safepush` Protects Against
- **Unprotected new repositories & buried initial-commit secrets**: Global `core.hooksPath` covers every repo immediately, and first-push all-zero `remote_sha` detection audits commit #1 through HEAD.
- **Secrets, personal privacy footprints, and photo GPS leaks**: Runs 100% locally offline (zero telemetry, zero network calls) across 45+ secret rules, local username paths, real NIC/VPN/public IPs, personal domains/emails, dangerous files, and JPEG EXIF GPS tag `0x8825`.
- **Secondary leaks into terminal / AI logs**: Every finding snippet is masked before printing.

### What `safepush` Does NOT Protect Against
- **Explicit `--no-verify` bypasses or non-Git uploads**: Git lets users pass `git push --no-verify` to bypass client-side hooks, and `safepush` does not intercept manual browser uploads.
- **Obfuscated / prefix-less arbitrary passwords**: Generic short strings without known token prefixes or custom `profile.json` rules cannot be detected with 100% certainty; register sensitive terms via `safepush rule add-word` and keep credentials inside `allkey`.
- **Already-pushed secrets**: If a secret was pushed to a public repo before installing `safepush`, revoke and rotate it immediately at the provider, then rewrite Git history with `git filter-repo`.

---

## License

MIT © 2026 jqlong17
