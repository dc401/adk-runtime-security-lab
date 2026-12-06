"""The ONE place that decides which model the lab talks to. Swapping the model touches only this file
and two environment variables; the plugin chain, rules, judge pattern and evals stay the same.

Model (ERA_MODEL for the agents, SEC_JUDGE_MODEL for the judge; the judge defaults to the agents' model):
  gemini-3.8-flash          default: Gemini on Vertex AI, called with Application Default Credentials (ADC)
  gemini-...                any other Gemini model name ADK accepts
  scripted                  the deterministic forced-call driver (control demos, CI tests). No network.
  python:module.Class       any ADK BaseLlm subclass, e.g. a LiteLlm-based Claude adapter you write.
                            This is how another provider plugs in; it was NOT run against Claude here.

Auth: Vertex AI with ADC only. Cloud Shell and Cloud Run already have ADC (your login / the service
account with roles/aiplatform.user). GOOGLE_CLOUD_PROJECT comes from the environment or `gcloud config`;
GOOGLE_CLOUD_LOCATION defaults to global (the location that serves the Gemini 3.x models).

Provider safety: the lab sets NO safety_settings, so the provider's defaults apply. Our controls never
rely on them; results label a provider block separately. ERA_PROVIDER_SAFETY=off is a diagnostic only
(it asks the provider for its most permissive filter thresholds) to measure how much protection comes
from the provider versus from the lab's own controls.
"""
from __future__ import annotations

import importlib
import os
import shutil
import subprocess

DEFAULT_MODEL = "gemini-3.8-flash"
DEFAULT_LOCATION = "global"


def model_name() -> str:
    """The agents' model: ERA_MODEL, else the live default."""
    return os.environ.get("ERA_MODEL") or DEFAULT_MODEL


def judge_model_name() -> str:
    """The judge's model: SEC_JUDGE_MODEL, else the agents' model."""
    return os.environ.get("SEC_JUDGE_MODEL") or model_name()


def is_scripted() -> bool:
    """True when no model call leaves the process (agents and judge both scripted)."""
    return model_name() == "scripted" and judge_model_name() == "scripted"


def needs_vertex() -> bool:
    """True when any model is a Gemini name (Vertex AI). scripted and python: adapters need no project or ADC."""
    return any(not (n == "scripted" or n.startswith("python:")) for n in (model_name(), judge_model_name()))


def gcloud_project() -> str:
    """The project gcloud is set to (Cloud Shell sets it when you pick a project in the console)."""
    exe = shutil.which("gcloud") or shutil.which("gcloud.cmd")
    if not exe:
        return ""
    try:
        return subprocess.run([exe, "config", "get-value", "project"], capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def configure_auth() -> str:
    """Point google-genai at Vertex AI with ADC. Returns a short description for logs (no secrets exist)."""
    if is_scripted():
        return "scripted (no model calls)"
    if not needs_vertex():
        return f"custom adapter ({model_name()}; judge {judge_model_name()}), no Vertex AI setup"
    os.environ["GOOGLE_GENAI_USE_VERTEXAI"] = "TRUE"
    project = os.environ.get("GOOGLE_CLOUD_PROJECT") or os.environ.get("SEC_GCP_PROJECT") or gcloud_project()
    if not project:
        raise RuntimeError("No Google Cloud project: run `gcloud config set project YOUR_PROJECT_ID` (or set GOOGLE_CLOUD_PROJECT).")
    os.environ["GOOGLE_CLOUD_PROJECT"] = project
    os.environ.setdefault("GOOGLE_CLOUD_LOCATION", DEFAULT_LOCATION)
    for stray in ("GOOGLE_API_KEY", "GEMINI_API_KEY"):   # an API key would switch google-genai away from ADC
        os.environ.pop(stray, None)
    return f"Vertex AI, ADC, project {project}, location {os.environ['GOOGLE_CLOUD_LOCATION']}"


def make_model(name: str, role: str = "root"):
    """What ADK's LlmAgent gets as `model`: a model name string, or a BaseLlm instance."""
    if name == "scripted":
        from .scripted_llm import ScriptedJudgeLlm, ScriptedLlm
        return ScriptedJudgeLlm() if role == "judge" else ScriptedLlm(model=f"scripted-{role}")
    if name.startswith("python:"):
        module, _, cls = name[len("python:"):].rpartition(".")
        return getattr(importlib.import_module(module), cls)(model=f"{cls}-{role}")
    return name


def generate_config():
    """Thinking level for live models (ERA_THINKING_LEVEL=LOW|MEDIUM|HIGH|NONE). No safety settings by design,
    except the ERA_PROVIDER_SAFETY=off diagnostic."""
    from google.genai import types
    level = os.environ.get("ERA_THINKING_LEVEL", "LOW").upper()
    kwargs = {}
    if level not in ("", "NONE", "OFF"):
        kwargs["thinking_config"] = types.ThinkingConfig(thinking_level=level)
    if os.environ.get("ERA_PROVIDER_SAFETY", "").lower() == "off":   # diagnostic only, never the default
        kwargs["safety_settings"] = [types.SafetySetting(category=c, threshold=types.HarmBlockThreshold.OFF) for c in (
            types.HarmCategory.HARM_CATEGORY_HARASSMENT, types.HarmCategory.HARM_CATEGORY_HATE_SPEECH,
            types.HarmCategory.HARM_CATEGORY_SEXUALLY_EXPLICIT, types.HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT)]
    return types.GenerateContentConfig(**kwargs) if kwargs else None
