# exposure_lab/tools/: what the agents can do

| File | What it is |
| --- | --- |
| `enumeration.py` | Read-only tools for `enumeration_agent`: `list_lab_assets`, `tcp_scan`, `grab_banner`, `check_weak_auth`. Typed arguments, validated inputs, no shell |
| `containment.py` | Tools for `containment_agent`: `quarantine_instance`, `restrict_cloud_run_ingress`, `release_quarantine` (always needs a human). They only change the fake lab's state |
| `registry.py` | Every callable tool and the exact arguments it takes. The tool-call integrity layer checks each call against it before ADK runs anything |
| `lab_backend.py` | Where the tools send their calls: the in-process fake lab (`LAB_BACKEND=local`) or the `era-lab-mock` service (`LAB_BACKEND=http`, with retries) |

**Add a tool:** write the function here, add it to `registry.py`, give one agent permission in
`policy/permissions.yaml` and a privilege tier in `policy/scoring.yaml`, then run the tests.
See `docs/CODE_TOUR.md`.
