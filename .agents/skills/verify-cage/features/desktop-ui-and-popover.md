# Desktop UI and Menu Bar Popover

Users interact with the 7-view `Cage.app` control plane, `⌘K` command palette, light/dark theme switching, and the compact menu bar popover (`?view=popover`) without requiring Tauri internals during web-layer verification.

## Sub-features

- `DUI-01` TypeScript typecheck and Vite production bundle (`pnpm --dir apps/desktop run build`) succeed with zero errors.
- `DUI-02` Main desktop workspace renders cleanly in browser preview at `/?demo=1` with all 7 navigation views and zero runtime console errors.
- `DUI-03` Menu bar popover renders cleanly at `/?view=popover&demo=1` and toggles dark/light theme (`document.documentElement.dataset.theme`).
- `DUI-04` Tauri 2 Rust backend passes `cargo clippy --features custom-protocol` and `cargo test`, and UI copy conforms to `clean-ui-copy` rules.

## How to get to it (user POV)

- Native macOS app: `Cage.app` window and menu bar icon popover.
- Local browser preview: Vite dev server at `http://127.0.0.1:<PORT>/?demo=1` and `http://127.0.0.1:<PORT>/?view=popover&demo=1`.

## Driving it with Vite preview, Cargo, and E2E harness

Preconditions: `apps/desktop/node_modules` installed (`pnpm --dir apps/desktop install --frozen-lockfile`), `target/debug/cage` built, `PROOF_DIR` created, proxy env vars unset.

- **Frontend typecheck & build (`DUI-01`)**: Run `pnpm --dir apps/desktop run build >"$PROOF_DIR/dui01-build.txt" 2>&1`. Observable result: `tsc` and `vite build` exit `0` and emit `apps/desktop/dist/`.
- **Main workspace & popover preview (`DUI-02`, `DUI-03`)**: Launch Vite per `SKILL.md` Launch section (`UI_PORT=4179`), verify HTTP 200 on both `http://127.0.0.1:4179/?demo=1` and `http://127.0.0.1:4179/?view=popover&demo=1`, and open both URLs in a browser tool to verify zero console errors, visible navigation tabs (`总览`, `项目记忆`, `运行时`, `AI 账单`, `Agent 与 MCP`, `护栏与清理`, `设置与授权`), and theme switching (`&theme=light` vs `&theme=dark`). Save screenshots into `$PROOF_DIR`.
- **Tauri backend & UI copy lint (`DUI-04`)**: Run:
  - `CAGE_CLI_BIN="$(pwd)/target/debug/cage" cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml --features custom-protocol --all-targets -- -D warnings`
  - `CAGE_CLI_BIN="$(pwd)/target/debug/cage" cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml`
  - `CAGE_BIN="$(pwd)/target/debug/cage" python3 -m unittest e2e/tests/test_tier1_r4_r5_packaging_ui_copy.py`
  Observable result: all three exit `0`.

## Gotchas

- `apps/desktop/src-tauri` is intentionally excluded from root `Cargo.toml` workspace members, so root `cargo test --workspace` does not compile or test Tauri backend code — always pass `--manifest-path apps/desktop/src-tauri/Cargo.toml`.
- Always stop `$UI_PID` in cleanup; never run `pkill node` or `pkill vite`, which could kill unrelated local dev servers.
