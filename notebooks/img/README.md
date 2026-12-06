# notebooks/img/: the diagrams

Each diagram has a Mermaid source (`.mmd`) and a pre-rendered `.svg`, so it shows offline, in
Jupyter and in `START_HERE.html` (which inlines the SVGs).

| Diagram | Shows |
| --- | --- |
| `01_architecture` | The agents, the six plugins, the fake lab and the security log |
| `02_layers_cost` | Cheapest layer first: when the LLM judge runs |
| `03_kill_ladder` | L1 to L4 and what triggers each level |
| `04_risk_score` | How the drift score adds up and decides when to ask the judge |
| `05_det_vs_prob` | Deterministic versus probabilistic controls |
| `06_cloud` | What `scripts/lab.py deploy` creates in Google Cloud |
| `07_request_flow` | One request through the plugins, step by step |
| `08_identities` | Who runs as which service account, with which roles |
| `09_file_map` | The folders and how they connect: policy → engine → plugins → agent; payloads → harness and ADK evals |
| `10_sim_to_real` | Simulated (scripted driver) → live model → deployed: what changes at each stage |
| `11_eval_pipeline` | Payload → ADK eval set → AgentEvaluator → custom metric → pass or fail |

**Change one:** edit the `.mmd`, re-render it (see `notebooks/README.md`), then
`python scripts/build_start_html.py` so the HTML front door picks it up.
