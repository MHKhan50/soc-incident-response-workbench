.PHONY: install test lint format run docker

install:
	python -m pip install "fastapi>=0.110,<1" "uvicorn[standard]>=0.27,<1" "pydantic>=2.6,<3" "typer>=0.12,<1" "rich>=13.7,<15" "pytest>=8,<9" "httpx>=0.27,<1" "ruff>=0.4,<1" -r requirements-dev.txt
	python -m pip install -e .

test:
	python -m pytest -q

lint:
	ruff check .
	ruff format --check .

format:
	ruff check --fix .
	ruff format .

run:
	socsentry --help

docker:
	docker build -t soc-incident-response-workbench .
	docker run --rm soc-incident-response-workbench
