# Voxora - one command: `make run` (Docker). `make run-local` does the same without Docker.
IMAGE ?= voxora:latest
PY    ?= python

.PHONY: run run-local test mutation bench bench-full clean

# Builds the image and runs the full demonstration + essential-invariant verification inside it.
# Exit code is non-zero if any stage fails. Reports are copied back to ./reports.
run:
	docker build -t $(IMAGE) .
	mkdir -p reports
	docker run --rm --user "$(shell id -u):$(shell id -g)" -v "$(CURDIR)/reports:/app/reports" $(IMAGE)

run-local:
	$(PY) -m src.verify

test:
	$(PY) -m unittest discover -s tests -t . 

mutation:
	$(PY) scripts/mutation_check.py

bench:
	$(PY) scripts/benchmark_suite.py --requests 20000 --repeats 3

bench-full:
	$(PY) scripts/benchmark_suite.py --requests 100000 --repeats 3

clean:
	rm -rf reports/*.json reports/*.jsonl reports/*.txt .pytest_cache __pycache__
