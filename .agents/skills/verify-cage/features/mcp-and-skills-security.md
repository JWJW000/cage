# MCP, Skills Security, Diet, and CI Gate

Users audit local MCP servers and Agent skills for supply-chain poisoning or shadowing, measure cold-start context token tax across workspace rules/skills/MCP schemas, and run deterministic zero-LLM PR security gates.

## Sub-features

- `MSD-01` Skills discovery and supply-chain scanning (`cage skills list` / `cage skills scan`) inspects local skills without mutating them.
- `MSD-02` MCP config listing and security probing (`cage mcp list` / `cage mcp scan`) reports configured servers and flags poisoning/shadowing risks.
- `MSD-03` Workspace context diet audit (`cage diet`) computes cold-start token tax across `AGENTS.md`, skills, and MCP schemas.
- `MSD-04` Deterministic zero-LLM CI gate (`cage ci`) emits structured findings (e.g., Markdown or SARIF) on a target repository.

## How to get to it (user POV)

- CLI commands: `cage skills list|scan|sync`, `cage mcp list|probe|scan|pin|gateway`, `cage diet`, `cage ci`.
- Desktop UI: `Agent 与 MCP` view in `Cage.app`.

## Driving it with isolated CLI and E2E harness

Preconditions: `CAGE_BIN`, `ISOLATED_HOME`, and `PROOF_DIR` are initialized with proxy env vars unset.

- **Skills scan (`MSD-01`)**: Copy or create a sample skill under `"$ISOLATED_HOME/.agents/skills/sample/SKILL.md"` and run `HOME="$ISOLATED_HOME" "$CAGE_BIN" skills scan --json >"$PROOF_DIR/msd01-skills-scan.json"` and validate with `jq -e '.scanned_skills >= 1 and .critical_count == 0' "$PROOF_DIR/msd01-skills-scan.json"`. Observable result: exits `0`, scans the sample skill, and reports zero critical findings on clean input.
- **MCP security regression (`MSD-02`)**: Run `CAGE_BIN="$CAGE_BIN" python3 -m unittest e2e/tests/test_tier1_r2_mcp_security.py >"$PROOF_DIR/msd02-mcp.txt" 2>&1`. Observable result: live stdio/HTTP `tools/list` probing, poisoning/shadowing detection, and SHA256 pinning tests pass.
- **Context diet (`MSD-03`)**: Run `HOME="$ISOLATED_HOME" "$CAGE_BIN" diet "$(git rev-parse --show-toplevel)" --json >"$PROOF_DIR/msd03-diet.json"` and validate with `jq -e 'type == "object"' "$PROOF_DIR/msd03-diet.json"`. Observable result: exit `0` and structured token-tax breakdown for the workspace.
- **Zero-LLM CI gate (`MSD-04`)**: Run `CAGE_BIN="$CAGE_BIN" python3 -m unittest e2e/tests/test_tier1_w7_features.py >"$PROOF_DIR/msd04-w7.txt" 2>&1`. Observable result: `ci`, `diet`, `doctor`, `policy`, `checkpoint`, and `trace` contracts pass.

## Gotchas

- Never run `cage mcp probe` or `cage mcp scan` with ambient proxy variables set; direct-first local HTTP servers will break or route through a proxy if env vars are not cleared.
- Running `cage skills sync` against real `$HOME` creates symlinks across `~/.claude`, `~/.codex`, `~/.cursor`, and `~/.gemini`; test sync only inside `$ISOLATED_HOME`.
