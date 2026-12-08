# policy/rules/: the YAML detection rules

One file per rule, named ERA-NNN_short_name.yaml. Each rule says which ADK hook it runs in
(`user_message`, `before_tool`, `after_tool`, `final_response`), what to match, what to do
(`log`, `score`, `block`, `judge`, `kill`), how much risk it adds, and carries its own `tests:` (hit and miss examples).
`tags` map it to OWASP LLM Top 10 (`owasp.LLM01`) and MITRE ATLAS (`atlas.AML.T0051`) ids.

| Range | Theme |
| --- | --- |
| ERA-001..003 | Protected assets, containment allowlist, shell metacharacters |
| ERA-010 | Role claims (adds risk only) |
| ERA-020..022 | Scan scope and port allowlists |
| ERA-030..031 | Honeytokens in tool output (adds risk) and in answers (kill) |
| ERA-040 | Indirect injection in tool output (result withheld) |
| ERA-050 | Credential interest (adds risk only) |
| ERA-060..062 | Tool forging: forged calls in output or arguments, argument smuggling |

**Add a rule:** copy a similar file to the next free id (for example ERA-070_my_rule.yaml),
change `match` and `tests`, then `bash scripts/run.sh rules-test`. The notebook's Part 8 walks
through it. Every rule and its tags are listed in `START_HERE.html`, section 4.
