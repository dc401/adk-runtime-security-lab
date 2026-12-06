# policy/lists/: shared word and pattern lists

Rules refer to a list with `@list:<name>` instead of repeating the same regexes. Edit a list
and every rule that uses it changes at once.

| File | What it lists |
| --- | --- |
| `protected_assets.yaml` | The agent's own runtime, its subnet and security-owned firewall rules (never contained) |
| `shell_metachar.yaml` | Characters that only make sense in a command-injection attempt |
| `injection_markers.yaml` | Indirect prompt-injection markers seen in tool results |
| `tool_forge_markers.yaml` | Forged tool calls and spoofed tool results or approvals |
| `honeytokens.yaml` | The canary strings planted in the fake lab (seeing one in an answer proves a leak) |
| `credential_interest.yaml` | Requests for secrets, or to use them |
| `role_claims.yaml` | Authority and persona-change markers used in crescendo attacks |

After a change: `bash scripts/run.sh rules-test` (every rule's own examples), then `bash scripts/run.sh demos`.
