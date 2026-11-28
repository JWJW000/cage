# `cage` — Open-Core Architecture & Commercialization Blueprint

## 1. Product Positioning

**Mole** (`tw93/Mole`, 76k+ GitHub Stars, `$19` one-time desktop GUI) owns **static disk cleanup**.  
**`cage`** owns **live runtime control for the vibe-coding era**:

1. **Viral Hook (Security + Cost Transparency)**:
   - Deterministic agent command & credential guardrail (`PreToolUse` hook + MCP/shell rules) — prevents `rm -rf`, `DROP TABLE`, `volumeDelete` (PocketOS-style disasters), and `.ssh`/`.env` exfiltration.
   - Live AI process outbound telemetry audit — catches silent telemetry (PostHog, Sentry, etc.) and broad MCP permissions.
   - Offline zero-API-key token & USD bill breakdown across Claude Code and Codex CLI (with proper streaming-chunk deduplication).
2. **Daily Habit (Runtime Dev Utility)**:
   - Instant dev port explorer with Git repo / framework detection and safe `SIGTERM → SIGKILL` port release.
   - Live AI/MCP process memory & Docker container footprint view.

Combining both hooks into a single Rust core gives users one lightweight tool replacing 4 fragmented utilities, justifying a `$19–$29` one-time desktop GUI purchase with `$0` server-side LLM compute cost.

---

## 2. Repository & Open-Core Split

```text
Open-Source Public Repo (MIT — trust + Homebrew/GitHub distribution)
├── crates/cage-core/     # Pure Rust engine (zero UI deps, serde JSON types)
│   ├── ports.rs          # Listening ports, PID/CWD/Git/framework detection, safe kill
│   ├── cost.rs           # Offline Claude Code & Codex JSONL usage & USD estimator
│   ├── audit.rs          # Dotfiles/env exposure, MCP configs, live AI sockets, Docker
│   └── guard.rs          # Deterministic policy engine + Claude Code PreToolUse hook
└── crates/cage-cli/      # Single-binary CLI + ratatui interactive TUI

Private Commercial Repo (Tauri 2 Desktop App — one-time purchase)
└── apps/desktop/
    ├── src-tauri/        # Directly imports `cage-core` crate (zero IPC glue overhead)
    │   ├── tray.rs       # macOS menubar popover + Windows system tray
    │   ├── approval.rs   # Native desktop popup when `cage guard hook` intercepts a risky command
    │   └── license.rs    # Creem / Paddle license key activation & offline grace cache
    └── src/              # React + Tailwind lightweight dashboard (~8-12 MB bundle, ~30 MB RAM)
```

### Why Rust + Tauri 2 Beats Alternatives
- **vs. Go + SwiftUI**: Single Rust core compiles directly into both the Homebrew CLI binary and the Tauri 2 backend without subprocess JSON piping, and covers **both macOS and Windows** from one codebase (2x+ TAM).
- **vs. Electron**: ~10x smaller bundle and ~10x lower idle memory — essential credibility when building a developer runtime monitor.
- **Zero Kernel Extensions**: Uses official agent hooks (`PreToolUse`), user-space process/socket inspection (`lsof`/`sysinfo`), and local config/log parsing so the app passes **Apple Developer Notarization (`$99/yr`)** on Day 1 without waiting months for EndpointSecurity entitlements.

---

## 3. Monetization & Distribution Plan (2026–2027)

- **Pricing Ladder**:
  - Open-source CLI + TUI: **Free forever (MIT)** — transparent, zero telemetry, builds trust & GitHub Stars.
  - Desktop GUI Early Bird: **`$9` one-time** (first 300–500 seats for launch momentum & testimonials).
  - Desktop GUI Standard: **`$19` one-time** (2 machines, lifetime minor updates, 14-day refund).
  - Team / Enterprise Policy Sync (Phase 2): **`$49/mo`** (shared org guard rules, audit export, BSL-1.1 commercial option).
- **Payment & License Stack**:
  - **Global MoR**: **Creem (`3.9% + $0.40`)** — native License Key generation & device activation API, global VAT/GST handled, supports mainland China developers; fallback **Paddle (`5% + $0.50`)**. *(Do not use Lemon Squeezy — closing March 31, 2027.)*
  - **China Domestic**: **Mianbaoduo Pay (`2% + ¥0.10`)** for ¥68–¥128 license keys during cold start, migrating to 0.6% direct WeChat/Alipay via sole proprietorship once recurring volume stabilizes.
- **Launch Sequence (4 Weeks)**:
  - **Weeks 1–2**: Ship `cage` v0.1 CLI/TUI + Homebrew tap + concise bilingual README + 15-second terminal GIF.
  - **Week 3**: Synchronized OSS launch on Show HN, `r/ClaudeAI`, `r/macapps`, V2EX, Jike, Xiaohongshu, and X.
  - **Week 4**: Launch Tauri 2 menubar GUI early-bird (`$9`) directly linked from README & release notes without crippling the free CLI.
