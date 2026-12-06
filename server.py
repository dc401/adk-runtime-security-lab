"""Cloud Run entry point: the ADK API server with our App (plugins included).

Local test:  python server.py   then POST http://127.0.0.1:8080/run
"""
import os

import uvicorn
from google.adk.cli.fast_api import get_fast_api_app

app = get_fast_api_app(
    agents_dir=os.path.dirname(os.path.abspath(__file__)),
    web=os.environ.get("ADK_WEB_UI", "0") == "1",
    host="0.0.0.0",
    port=int(os.environ.get("PORT", "8080")),
    use_local_storage=False,
)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
