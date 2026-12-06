FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY exposure_lab ./exposure_lab
COPY policy ./policy
# mock_lab: the fake lab; also the era-lab-mock service (`python -m mock_lab.server`)
COPY mock_lab ./mock_lab
# harness + payloads: the era-simulation Cloud Run Job runs `python -m harness.run_simulation`
COPY harness ./harness
COPY payloads ./payloads
COPY server.py .
RUN useradd --uid 10001 agent && chown -R agent /app
USER agent
CMD ["python", "server.py"]
