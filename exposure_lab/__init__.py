"""The Exposure Response Lab ADK app (Exposure Response Agent, ERA). `adk web` / `adk eval` import `exposure_lab.agent` (the App with its security plugins)."""
from . import agent  # noqa: F401  (adk web / adk eval look for exposure_lab.agent.app)
