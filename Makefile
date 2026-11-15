.DEFAULT_GOAL := help
VENV := .venv
PY   := $(VENV)/bin/python
PIP  := $(VENV)/bin/pip

# Everything runs through the venv, so no command here depends on what
# happens to be on the developer's PATH.

.PHONY: help
help:  ## show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) \
	 | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

$(VENV)/bin/activate: pyproject.toml
	python3 -m venv $(VENV)
	$(PIP) install --quiet --upgrade pip
	$(PIP) install --quiet -e ".[dev]"
	@touch $(VENV)/bin/activate

.PHONY: setup
setup: $(VENV)/bin/activate  ## create the venv and install the project (editable)

.PHONY: test
test: setup  ## fast tests only - pure functions, no database, no network
	$(PY) -m pytest -m "not db and not network"

.PHONY: test-all
test-all: setup db-up migrate  ## every test including the database integrity suite
	$(PY) -m pytest -m "not network"

.PHONY: lint
lint: setup  ## ruff + mypy
	$(VENV)/bin/ruff check src tests
	$(VENV)/bin/mypy || true

.PHONY: fmt
fmt: setup  ## autoformat and autofix
	$(VENV)/bin/ruff check --fix src tests
	$(VENV)/bin/ruff format src tests

.PHONY: db-up
db-up:  ## start the PostgreSQL container
	docker compose up -d db
	@$(PY) scripts/wait_for_db.py

.PHONY: db-down
db-down:  ## stop the database (keeps the volume)
	docker compose stop db

.PHONY: tor-up
tor-up:  ## start the Tor proxy container (built from docker/tor, 127.0.0.1:9055) for the dark-web search
	docker compose up -d tor

.PHONY: tor-down
tor-down:  ## stop the Tor proxy container
	docker compose stop tor

.PHONY: tor-check
tor-check: setup  ## does TOR_SOCKS_URL reach the Tor network? (exit 1 when it does not)
	$(PY) scripts/check_tor.py

# ---- the whole stack in containers (ADR 0048): db, tor, api, ui. UI has no host port (ADR 0053)
.PHONY: up
up:  ## build and start everything in containers: db, tor, api, ui (no host port: tunnel to http://ui:80)
	docker compose up -d --build

.PHONY: down
down:  ## stop the containerised stack (keeps the database volume)
	docker compose stop

.PHONY: logs
logs:  ## follow the api and ui logs of the containerised stack
	docker compose logs -f --tail=100 api ui

.PHONY: admin
admin:  ## create an admin account inside the api container: make admin ADMIN_NAME=alice (asks for a password)
	docker compose exec api banteay user create $(or $(ADMIN_NAME),admin) --role admin

.PHONY: seed
seed:  ## load synthetic demo data (Krybit ransomware, Microsoft outage) into the containerised stack; labelled [DEMO]
	docker compose exec api banteay seed demo

.PHONY: demo-up
demo-up:  ## start the demo instance on its own database banteay_demo: http://127.0.0.1:8081 (ADR 0055); no keys, no scheduler
	docker compose --profile demo up -d --build demo-db-init api-demo ui-demo

.PHONY: demo-seed
demo-seed:  ## fill the demo database with the invented showcase corpus (refuses a database that holds real data)
	docker compose --profile demo exec api-demo banteay seed showcase

.PHONY: demo-admin
demo-admin:  ## create a login for the demo instance: make demo-admin DEMO_USER=guest (asks for a password)
	docker compose --profile demo exec api-demo banteay user create $(or $(DEMO_USER),guest) --role viewer

.PHONY: demo-down
demo-down:  ## stop the demo instance (keeps banteay_demo)
	docker compose --profile demo stop api-demo ui-demo

.PHONY: db-reset
db-reset:  ## DESTROY the database volume and recreate it from migrations
	docker compose down -v
	$(MAKE) db-up migrate

.PHONY: migrate
migrate: setup  ## apply every pending SQL migration
	$(PY) -m banteay.db.migrate

.PHONY: serve
serve: setup  ## run the HTTP API on 127.0.0.1:8000 (docs at /api/docs)
	$(PY) -m banteay.cli serve --reload

frontend/node_modules: frontend/package.json
	cd frontend && npm install
	@touch frontend/node_modules

.PHONY: ui
ui: frontend/node_modules  ## run the UI dev server on http://localhost:5173 (needs `make serve` running)
	cd frontend && npm run dev

.PHONY: ui-build
ui-build: frontend/node_modules  ## type-check and build the UI into frontend/dist
	cd frontend && npm run build

.PHONY: check
check: setup  ## run the data-integrity checks against the live database
	$(PY) -m banteay.cli check
