.PHONY: test lint cov
test:
	python -m pytest -q
cov:
	python -m pytest -q --cov=pifw --cov-report=term-missing
lint:
	ruff check pifw tests
