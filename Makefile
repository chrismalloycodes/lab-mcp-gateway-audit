PYTHON := $(shell if [ -x .venv/bin/python ]; then echo .venv/bin/python; else echo python3; fi)
CASE ?= c
MODE ?= local
FORMAT ?= md

.PHONY: help install reset demo fix verify all probe report engagement-demo test docker-up docker-down docker-ps gifs node-test

help:
	@echo "lab-mcp-gateway-audit — Green Monkey Town Simulation Lab"
	@echo ""
	@echo "  make reset CASE=<a|b|c|d|e|f>               Reset .workspace/<case> to vulnerable state"
	@echo "  make demo  CASE=<a|b|c|d|e|f> [MODE=local|docker]  Show flaw + scanner finding (0-15s)"
	@echo "  make fix   CASE=<a|b|c|d|e|f>               Apply remediation + diff (15-35s)"
	@echo "  make verify CASE=<a|b|c|d|e|f> [MODE=local|docker] Prove fix via tests + rescan (35-55s)"
	@echo "  make all                                    Verify all 6 labs end-to-end"
	@echo "  make probe                                  Run mini mcpvenom-style probe scorecard"
	@echo "  make report [FORMAT=md|html]                Generate Section 4 Executive Report"
	@echo "  make engagement-demo                        Full Day 1-14 Green Monkey Town walkthrough"
	@echo "  make test                                   Run tooling unit tests + Node self-test"
	@echo "  make docker-up / docker-down / docker-ps    Manage 127.0.0.1-only Docker services"
	@echo "  make gifs                                   Render README GIFs from tapes/*.tape via vhs"

install:
	$(PYTHON) -m pip install -e ".[server,dev]"

reset:
	$(PYTHON) -m tooling.lab_runner.cli reset $(CASE)

demo:
	$(PYTHON) -m tooling.lab_runner.cli demo $(CASE) --mode $(MODE)

fix:
	$(PYTHON) -m tooling.lab_runner.cli fix $(CASE)

verify:
	$(PYTHON) -m tooling.lab_runner.cli verify $(CASE) --mode $(MODE)

all:
	$(PYTHON) -m tooling.lab_runner.cli all --mode $(MODE)

probe:
	$(PYTHON) -m tooling.mcp_probe.cli run --target both

report:
	$(PYTHON) -m tooling.mcp_report.cli demo --format $(FORMAT)

engagement-demo:
	$(PYTHON) -m tooling.lab_runner.cli engagement

node-test:
	node mocks/node_mcp_server/self-test.mjs

test:
	$(PYTHON) -m unittest discover -s tests/test_tooling -v
	node mocks/node_mcp_server/self-test.mjs

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down --remove-orphans

docker-ps:
	docker compose ps

gifs:
	@command -v vhs >/dev/null 2>&1 || { echo "vhs not installed — see https://github.com/charmbracelet/vhs"; exit 1; }
	@mkdir -p tapes/out
	@for t in tapes/*.tape; do echo "Rendering $$t..."; vhs "$$t"; done
