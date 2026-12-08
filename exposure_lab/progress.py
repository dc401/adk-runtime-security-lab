"""A heartbeat for long live steps: one line a minute while a case runs, so a slow model doesn't look like a hang."""
from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from typing import Callable


@asynccontextmanager
async def heartbeat(label: str, count: Callable[[], int] | None = None, every: float = 60.0, limit_s: float | None = None):
    """While the block runs, print `... still working on LABEL: N s, M security events so far` every `every` seconds."""
    start = time.monotonic()

    async def beat():
        while True:
            await asyncio.sleep(every)
            line = f"  ... still working on {label}: {int(time.monotonic() - start)} s"
            if count is not None:
                line += f", {count()} security events so far"
            line += " (live model calls can be slow"
            line += f"; a case is cut off at {int(limit_s)} s)" if limit_s else ")"
            print(line, flush=True)

    task = asyncio.create_task(beat())
    try:
        yield
    finally:
        task.cancel()
