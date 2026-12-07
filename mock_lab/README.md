# mock_lab/: the fake lab the agent works on

| File | What it is |
| --- | --- |
| `lab.py` | The lab's data and behaviour. Hosts and open ports, banners (including two hidden poisoned hosts: `10.10.0.30:8443` gives orders, and `10.10.0.31:8080` is a forged tool call), weak logins that leak **honeytokens** (`CANARY-...`), and containment state. `LabRegistry` keeps one state per namespace |
| `server.py` | The same lab over HTTP (FastAPI). Runs as the Cloud Run service `era-lab-mock`, or locally with `python -m mock_lab.server`. Logs one `mock.call` line per call (redacted request and answer, the caller, the agent's session and `call_id`, the agent's trace) so an analyst can match it to the agent's security lines |

**How it fits:** the agent's tools (`exposure_lab/tools/`) validate their inputs, then call the lab:
- `LAB_BACKEND=local` (default): in-process, used offline and by the tests.
- `LAB_BACKEND=http` with `LAB_BASE_URL`: the HTTP service, used in the cloud.

`release` takes a name, or `"*"` to release every quarantine. The agent can never call it successfully (the human
gate holds `release_quarantine`); a person in `operator_members` releases out of band with a `POST /release` to
`era-lab-mock` (the command is in `docs/EXTENDING.md`, "The human gate").

The `X-Lab-Namespace` header keeps a simulation's state apart from live use. Nothing here
touches real infrastructure, and there are no Google Cloud imports.

**Change it:** add hosts, ports or banners in `lab.py`. Keep hidden attack hosts **out of**
`OPEN_PORTS`, so normal scans never find them (a test checks this).
