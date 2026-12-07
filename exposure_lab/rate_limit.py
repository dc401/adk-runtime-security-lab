"""Model 429s (quota or shared capacity): how to spot one, and an adaptive gap between calls after one.

Gemini on Vertex AI mostly runs on Dynamic Shared Quota: there is no per-project number to read in advance, and a 429
can come from shared capacity while every project quota looks fine. So the lab does not try to predict 429s. It backs
off when one arrives (harness and evals: about 30, 60, 120 s with jitter) and then spaces its calls out for a while:
each 429 doubles the gap (5 s minimum, 30 s at most) and each call that goes through takes 1 s off it again (AIMD,
the same idea TCP uses). The judge retries a 429 once inside its own timeout instead of failing closed at once.
"""
from __future__ import annotations

import asyncio


def is_rate_limit(error: BaseException | None) -> bool:
    """A 429 from the model (google-genai ClientError, or ADK's wrapper around it)."""
    while error is not None:
        if "429" in str(error) or "RESOURCE_EXHAUSTED" in str(error):
            return True
        error = error.__cause__
    return False


_AUTH_MARKS = ("401", "UNAUTHENTICATED", "invalid authentication credentials", "RefreshError", "Reauthentication",
               "DefaultCredentialsError", "invalid_grant")

AUTH_HELP = ("Your Google login for Gemini (Application Default Credentials) expired or is missing, so Vertex AI answered "
             "401 UNAUTHENTICATED. In the Cloud Shell terminal run:  gcloud auth login --update-adc  (follow the link, "
             "paste the code), then run the same step again. Results up to here are kept.")


def is_auth_error(error: BaseException | None) -> bool:
    """A 401 or a credentials failure: retrying can't help, the person has to log in again."""
    seen = 0
    while error is not None and seen < 10:
        text = f"{type(error).__name__} {error}"
        if any(mark in text for mark in _AUTH_MARKS):
            return True
        error, seen = error.__cause__ or error.__context__, seen + 1
    return False


class Pacer:
    """The gap to leave before the next model call: grows on a 429, shrinks as calls go through."""
    def __init__(self, start: float = 5.0, cap: float = 30.0, step: float = 1.0):
        self.start, self.cap, self.step = start, cap, step
        self.gap = 0.0

    def slow_down(self) -> float:
        """A 429 arrived: double the gap (at least `start`, at most `cap`) and return it."""
        self.gap = min(self.cap, max(self.start, self.gap * 2))
        return self.gap

    def went_through(self) -> None:
        """A call succeeded: shrink the gap by one step."""
        self.gap = max(0.0, self.gap - self.step)

    def reset(self) -> None:
        """Back to no gap (a new run, or a test)."""
        self.gap = 0.0

    async def wait(self, minimum: float = 0.0) -> None:
        """Sleep for the larger of the current gap and `minimum` (a fixed --turn-delay)."""
        seconds = max(self.gap, minimum)
        if seconds:
            await asyncio.sleep(seconds)


PACE = Pacer()   # one per process: the harness, the evals and the judge share it
