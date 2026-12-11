FROM python:3.11-slim

# Reproducible, offline-capable research image. Raw feeds are downloaded at build/run time, never baked in.
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY phishield ./phishield
COPY tests ./tests
COPY demo ./demo
COPY demo.py README.md ./
RUN mkdir -p data/raw models reports

# Default: run unit tests. Override, e.g.:
#   docker run --rm -v "$PWD/data:/app/data" -v "$PWD/reports:/app/reports" phishield-tr python -m phishield.train
CMD ["python", "-m", "pytest", "-q", "tests"]
