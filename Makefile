.PHONY: bootstrap lint test fixture-replay demo eval serve docker docker-up lab-fixture clean

bootstrap:  ## install NetSentinel with test and lint tools into the active environment
	python -m pip install -e ".[dev]"

lint:
	ruff check .

test:
	python -m pytest -q

fixture-replay:  ## golden fixture contract (expected values written by hand)
	netsentinel check-fixture

demo:  ## full end-to-end demo in .netsentinel-demo
	sh scripts/demo.sh

eval:  ## labelled evaluation; writes docs/eval (report + SVG charts)
	netsentinel eval --out docs/eval --strict

serve:
	netsentinel serve

docker:
	docker build -t netsentinel:1.0.0 .

docker-up:
	docker compose up --build

lab-fixture:  ## regenerate fixtures/lab (seeded, reproducible)
	python scripts/make_lab_fixture.py

clean:  ## delete local workspaces (databases, credentials, exports)
	rm -rf .netsentinel .netsentinel-demo .netsentinel-collector
