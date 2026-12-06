# Voxora - reproducible, offline-capable image. No pip install, no network at build or run time:
# src/ uses only the Python standard library (see requirements.txt). The base image tag pins the exact
# interpreter version the tests, mutation run and benchmarks were executed on (CPython 3.12.3).
FROM python:3.12.3-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml requirements.txt requirements-dev.txt ./
COPY src/ src/
COPY tests/ tests/
COPY scripts/ scripts/
COPY examples/ examples/
COPY docs/ docs/
# Non-root. `make run` additionally passes --user $(id -u):$(id -g) so the mounted ./reports directory is writable.
RUN useradd --create-home --uid 10001 app && mkdir -p reports && chown -R app /app
USER app
EXPOSE 8080
# Default command = what `make run` executes: demo + invariant tests + generated hostile agent + 100k-call/day workload
# + crash recovery + event adapter + benchmark. Exit code 1 if any stage fails.
CMD ["python", "-m", "src.verify"]
# API mode instead:  docker run --rm -p 8080:8080 -e VOXORA_ADMIN_KEY=change-me IMAGE python -m src.main --serve --host 0.0.0.0
# (the server binds 127.0.0.1 by default; there is no TLS or rate limiting - put it behind a gateway.)
