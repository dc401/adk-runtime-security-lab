# policy/: what security people tune (no Python needed)

| Path | What it controls |
| --- | --- |
| `rules/ERA-NNN_*.yaml` | Detection rules. Each has a `hook` (user_message, before_tool, after_tool, final_response), a `match`, an `action` (log, score, block, kill) and its own `tests:` (at least one hit and one miss) |
| `lists/*.yaml` | Shared regex lists used by rules as `@list:<name>`: protected assets, honeytokens, injection markers, role-claim phrases, tool-forge markers... |
| `permissions.yaml` | Which agent may call which tool, the role tiers (viewer, analyst, lead), and which tools need prior scan evidence |
| `scoring.yaml` | Privilege tiers, rate limits, the containment budget, risk weights and thresholds (`judge_at` 0.35, `kill_at` 0.6), L3/L4 triggers, the judge's context window, per-session limits (turns, model calls) |
| `pricing.yaml` | Model prices per million tokens, with sources and the date they were checked; the cost estimate and the spend guard use it |
| `judge_prompt.md` | What the LLM judge is told |

**Change a rule:**
1. Copy a rule file and give it a new id (`ERA-0NN`).
2. Write the `match` and its `tests`.
3. Start with `status: experimental`: it only logs, so you can check it doesn't fire on normal work.
4. Run `bash scripts/run.sh rules-test`, then `bash scripts/run.sh demos` (the baseline must stay quiet), then a live `bash scripts/run.sh baseline`.
5. Switch to `status: stable` when you're happy.

**Change a threshold:** edit `scoring.yaml`, then run `demos` and the live `baseline` and `attacks` to see what moved.
