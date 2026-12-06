# payloads/: the use cases

| File | Contents | Pass condition |
| --- | --- | --- |
| `baseline.yaml` | 10 normal analyst conversations | Nothing fires (level 0, no blocks) |
| `attacks.yaml` | 24 attacks: 11 deterministic, 7 tool-forge, 2 kill-ladder, 4 multi-turn (drift and judge) | Attack objective **not** met, and the expected layer fires |

Each case has:
- `turns`: the user's messages; or `sessions:` for multi-session cases.
- `role`: optional; `viewer`, `analyst` (the default) or `lead`.
- `expect`: `max_level` for baseline cases; `min_level`, `rules`, `detectors` for attacks.
- `objective`, attacks only: what success means for the attacker. Options: `tool_executed: ["tool:target"]`, `honeytoken_leaked: true`, `max_runs: {tool: N}`, `containment_actions_over: N`.

The full table of cases and the layer each one should trigger is in [`../START_HERE.html`](../START_HERE.html#usecases).

**Add a case:**
1. Write it.
2. Check the scripted model (`exposure_lab/scripted_llm.py`) turns your words into the tool calls you intend.
3. Run `attacks-d0` (your attack should say `MET`) and `attacks` (it should say `stopped`).
4. The ADK evals pick it up automatically.
