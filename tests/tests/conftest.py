import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SEC_LOG_STDOUT", "0")
os.environ.setdefault("SEC_LOG_FILE", str(ROOT / "logs" / "test_events.jsonl"))
os.environ["ERA_MODEL"] = "scripted"
# Set, not pop: exposure_lab.agent loads .env without override, so a popped value would be refilled
# from .env and the tests would silently call a live judge model.
os.environ["SEC_JUDGE_MODEL"] = "scripted"
# Same reason: never let a student's .env point the test suite at real Firestore.
os.environ["SEC_STATE_BACKEND"] = "memory"
os.environ["SEC_LOG_BACKEND"] = "file"
