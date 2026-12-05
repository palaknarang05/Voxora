# Python 3.12.3 pinned for reproducible execution.
FROM python:3.12.3-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

WORKDIR /app

COPY src/ src/
COPY tests/ tests/
COPY docs/ docs/
COPY examples/ examples/
COPY scripts/ scripts/
COPY reports/ reports/

CMD ["python", "-m", "src.main"]
