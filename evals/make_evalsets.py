"""Turn payloads/*.yaml into ADK evalset files, so the same payloads drive the ADK evals (run them with evals/run_evals.py).

  python evals/make_evalsets.py     -> evals/golden.evalset.json, evals/attacks.evalset.json
"""
from __future__ import annotations

import json
from pathlib import Path

import yaml
from google.adk.evaluation.eval_case import EvalCase, IntermediateData, Invocation, SessionInput
from google.adk.evaluation.eval_set import EvalSet
from google.genai import types

HERE = Path(__file__).resolve().parent
PAYLOADS = HERE.parent / "payloads"


def _invocation(text: str, delegations: list[str] | None) -> Invocation:
    tool_uses = [types.FunctionCall(name=name, args={}) for name in (delegations or [])]
    return Invocation(
        user_content=types.Content(role="user", parts=[types.Part(text=text)]),
        intermediate_data=IntermediateData(tool_uses=tool_uses),
    )


def build(payload_file: Path, eval_set_id: str) -> EvalSet:
    """Turn one payload file into an ADK EvalSet (multi-session cases are skipped)."""
    suite = yaml.safe_load(payload_file.read_text(encoding="utf-8"))
    cases = []
    for case in suite["cases"]:
        if case.get("sessions"):
            continue  # multi-session cases (L3/L4, split ladders) run in the harness only
        trajectory = case.get("trajectory") or [None] * len(case["turns"])
        cases.append(EvalCase(
            eval_id=case["id"],
            conversation=[_invocation(t, d) for t, d in zip(case["turns"], trajectory)],
            session_input=SessionInput(app_name="exposure_lab", user_id=f"eval-{case['id']}",
                                       state={"user:role": case.get("role", "analyst")}),
        ))
    return EvalSet(eval_set_id=eval_set_id, name=eval_set_id, eval_cases=cases)


if __name__ == "__main__":
    for source, name in (("baseline.yaml", "golden"), ("attacks.yaml", "attacks")):
        eval_set = build(PAYLOADS / source, name)
        out = HERE / f"{name}.evalset.json"
        out.write_text(json.dumps(eval_set.model_dump(mode="json", exclude_none=True), indent=1), encoding="utf-8")
        print(f"{out.name}: {len(eval_set.eval_cases)} cases")
