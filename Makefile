.PHONY: test lint cov corpus corpus-check eval-val
test:
	python -m pytest -q
cov:
	python -m pytest -q --cov=pifw --cov=eval --cov-report=term-missing
lint:
	ruff check pifw tests eval
corpus:
	python -m eval.data.validate && python -m eval.corpus
corpus-check:
	python -m eval.corpus --check
# the test split is only evaluated explicitly: python -m eval.run_eval --split test --name <name>
eval-val:
	python -m eval.run_eval --split val --config rules
